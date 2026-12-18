use super::*;
use prost::Message;
use schema::{Decision, Event, Hello, Limits};
use std::io::Cursor;

const GENERATION: u64 = 9_007_199_254_740_993;

// These sessions carry an invocation and must never reach the compiler.
fn unprepared(_: Vec<u8>) -> Result<Vec<u8>, Failure> {
    unreachable!()
}

fn frame(body: Body) -> Frame {
    Frame {
        major: PROTOCOL_MAJOR,
        generation: GENERATION,
        body: Some(body),
    }
}

fn hello() -> Frame {
    frame(Body::Hello(Hello {
        nonce: vec![0x42; 32],
    }))
}

// Valid only at the IPC layer. These bytes must never be treated as an
// executable component just because the transport accepted the digest.
fn invoke() -> Invoke {
    let component = b"transport-test".to_vec();
    Invoke {
        request_id: "req-1".into(),
        component_sha256: Sha256::digest(&component).to_vec(),
        component,
        limits: Some(Limits {
            wasm_memory_bytes: 64 * 1024,
            fuel: 1,
            wall_ms: 20,
            reply_bytes: 2,
            ..Default::default()
        }),
        event: Some(Event {
            id: "event-1".into(),
            kind: Kind::Request.into(),
            ..Default::default()
        }),
        revision: GENERATION,
        ..Default::default()
    }
}

fn framed(message: &Frame) -> Vec<u8> {
    let mut buffer = vec![];
    write_frame(&mut buffer, message).unwrap();
    buffer
}

fn next_response(stream: &mut &[u8]) -> Frame {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).unwrap();
    let size = u32::from_be_bytes(prefix) as usize;
    let (payload, rest) = stream.split_at(size);
    *stream = rest;
    Frame::decode(payload).unwrap()
}

// Generate transport cases at every unsigned varint width and near length
// boundaries. A short read or EINTR must not alter the decoded request.
#[test]
fn generated_frames_round_trip_across_fragment_boundaries() {
    struct Fragments<'a> {
        input: &'a [u8],
        width: usize,
        interrupt: bool,
    }

    impl Read for Fragments<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.interrupt = !self.interrupt;
            if self.interrupt {
                return Err(ErrorKind::Interrupted.into());
            }
            let size = self.width.min(buf.len());
            self.input.read(&mut buf[..size])
        }
    }

    let generations = (0..64)
        .step_by(7)
        .flat_map(|shift| [1_u64 << shift, (1_u64 << shift).saturating_sub(1)])
        .chain([GENERATION, u64::MAX])
        .filter(|&value| value != 0);
    for generation in generations {
        for size in [0, 1, 126, 127, 128, 255, 16_383, 16_384] {
            let mut request = invoke();
            request.event.as_mut().unwrap().payload =
                (0..size).map(|i| (i as u8) ^ generation as u8).collect();
            let mut h = hello();
            h.generation = generation;
            let mut v = frame(Body::Invoke(request.clone()));
            v.generation = generation;
            let packet = [framed(&h), framed(&v)].concat();
            for width in [1, 3, 4, 17, 128] {
                let mut stream = Fragments {
                    input: &packet,
                    width,
                    interrupt: false,
                };
                let mut output = Vec::new();
                serve_one(
                    &mut stream,
                    &mut output,
                    |decoded| {
                        assert_eq!(decoded, request);
                        Outcome::Decision(Decision::default())
                    },
                    unprepared,
                )
                .unwrap();
                assert!(stream.input.is_empty());
                let mut responses = output.as_slice();
                assert_eq!(next_response(&mut responses).generation, generation);
                let result = next_response(&mut responses);
                assert_eq!(result.generation, generation);
                assert!(
                    matches!(result.body, Some(Body::Result(r)) if r.request_id == request.request_id)
                );
                assert!(responses.is_empty());
            }
        }
    }
}

#[test]
fn no_incomplete_request_or_single_bit_digest_change_dispatches() {
    let handshake = framed(&hello());
    let ready = framed(&frame(Body::Ready(Ready {
        nonce: vec![0x42; 32],
    })));
    let reject = |bytes: &[u8]| {
        let mut output = Vec::new();
        let input = handshake.as_slice().chain(bytes);
        assert!(serve_one(input, &mut output, |_| unreachable!(), unprepared).is_err());
        assert_eq!(output, ready);
    };
    let request = framed(&frame(Body::Invoke(invoke())));
    for end in 0..request.len() {
        reject(&request[..end]);
    }
    for bit in 0..256 {
        let mut changed = invoke();
        changed.component_sha256[bit / 8] ^= 1 << (bit % 8);
        reject(&framed(&frame(Body::Invoke(changed))));
    }
}

#[test]
fn handshake_and_result_match_the_go_vector_exactly_once() {
    let first = framed(&frame(Body::Invoke(invoke())));
    let mut stream = Cursor::new([framed(&hello()), first.clone(), first.clone()].concat());
    let mut output = vec![];
    serve_one(
        &mut stream,
        &mut output,
        |request| {
            assert_eq!(request, invoke());
            Outcome::Decision(Decision {
                next_state: Some(vec![]),
                reply: Some(b"ok".to_vec()),
                effects: vec![],
            })
        },
        unprepared,
    )
    .unwrap();
    assert_eq!(
        stream.get_ref().len() - stream.position() as usize,
        first.len()
    );
    let mut responses = output.as_slice();
    assert_eq!(
        next_response(&mut responses),
        frame(Body::Ready(Ready {
            nonce: vec![0x42; 32]
        }))
    );
    let golden = include_str!("../../../tests/fixtures/worker-result.hex").trim();
    let actual = responses[4..]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("");
    assert_eq!(actual, golden);
    let Some(Body::Result(result)) = next_response(&mut responses).body else {
        panic!()
    };
    let Some(Outcome::Decision(decision)) = result.outcome else {
        panic!()
    };
    assert_eq!(decision.next_state, Some(vec![]));
    assert!(responses.is_empty());
}

#[test]
fn bad_handshakes_and_unsupported_major_fail_before_ready() {
    let wrong_nonce = frame(Body::Hello(Hello {
        nonce: vec![0x42; 31],
    }));
    for bad in [
        Frame {
            major: 2,
            ..hello()
        },
        Frame {
            generation: 0,
            ..hello()
        },
        wrong_nonce,
        frame(Body::Ready(Ready {
            nonce: vec![0x42; 32],
        })),
    ] {
        let mut output = vec![];
        assert!(
            serve_one(
                framed(&bad).as_slice(),
                &mut output,
                |_| unreachable!(),
                unprepared
            )
            .is_err()
        );
        assert!(output.is_empty());
    }
}

#[test]
fn invalid_nested_and_ambiguous_encodings_are_rejected() {
    let mut original = hello();
    original.generation = 1;
    let mut nested = framed(&original);
    // The pinned vector has a one-byte Hello length at position 9.
    assert_eq!(nested[9], 34);
    nested[9] += 2;
    nested[3] += 2;
    nested.extend([0x10, 0x01]); // unknown Hello field
    let mut duplicate = framed(&original);
    duplicate[3] += 2;
    duplicate.extend([0x08, 0x01]); // repeated major
    let mut nonminimal = framed(&original);
    nonminimal[3] += 1;
    nonminimal.splice(5..6, [0x81, 0x00]); // non-minimal varint for major
    for bad in [nested, duplicate, nonminimal] {
        assert!(read_frame(&mut bad.as_slice(), MAX_HELLO_BYTES).is_err());
    }
}

#[test]
fn malformed_invoke_fields_cannot_reach_the_handler() {
    let cases: &[fn(&mut Invoke)] = &[
        |r| r.request_id.clear(),
        |r| r.component[0] ^= 1,
        |r| r.component_sha256.clear(),
        |r| r.limits = None,
        |r| r.limits.as_mut().unwrap().fuel = 0,
        |r| r.limits.as_mut().unwrap().wasm_memory_bytes = 0,
        |r| r.limits.as_mut().unwrap().wall_ms = 0,
        |r| r.snapshot.push(0),
        |r| r.event = None,
        |r| r.event.as_mut().unwrap().id.clear(),
        |r| r.event.as_mut().unwrap().kind = Kind::Completion.into(),
        |r| r.event.as_mut().unwrap().kind = 0,
        |r| r.event.as_mut().unwrap().kind = 99,
        |r| r.event.as_mut().unwrap().caused_by = Some("unrelated".into()),
    ];
    for case in cases {
        let mut request = invoke();
        case(&mut request);
        let input = [framed(&hello()), framed(&frame(Body::Invoke(request)))].concat();
        assert!(serve_one(input.as_slice(), io::sink(), |_| unreachable!(), unprepared).is_err());
    }
}

#[test]
fn cross_generation_replay_and_second_hello_are_rejected() {
    let valid = frame(Body::Invoke(invoke()));
    for second in [
        Frame {
            major: 2,
            ..valid.clone()
        },
        Frame {
            generation: GENERATION - 1,
            ..valid
        },
        hello(),
        frame(Body::Result(schema::Result::default())),
    ] {
        let input = [framed(&hello()), framed(&second)].concat();
        assert!(serve_one(input.as_slice(), io::sink(), |_| unreachable!(), unprepared).is_err());
    }
}

#[test]
fn truncated_and_over_limit_frames_end_the_stream() {
    let good = framed(&hello());
    for end in 0..good.len() {
        assert!(read_frame(&mut &good[..end], MAX_HELLO_BYTES).is_err());
    }
    for (size, limit) in [
        (0_u32, MAX_FRAME_BYTES),
        (u32::MAX, MAX_FRAME_BYTES),
        (MAX_FRAME_BYTES as u32 + 1, MAX_FRAME_BYTES),
        (65, MAX_HELLO_BYTES),
    ] {
        assert_eq!(
            read_frame(&mut size.to_be_bytes().as_slice(), limit)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidData
        );
    }
    let huge = frame(Body::Ready(Ready {
        nonce: vec![0; MAX_FRAME_BYTES],
    }));
    let mut sink = vec![];
    assert!(write_frame(&mut sink, &huge).is_err());
    assert!(sink.is_empty());
}

#[test]
fn effect_cap_applies_to_ingress_and_decisions() {
    let mut request = invoke();
    request.limits.as_mut().unwrap().effects_per_event = MAX_EFFECTS + 1;
    assert!(validate_invoke(&request).is_err());
    request.limits.as_mut().unwrap().effects_per_event = MAX_EFFECTS;
    let limits = validate_invoke(&request).unwrap();
    let mut decision = Decision::default();
    let send = schema::Effect {
        kind: effect::Kind::Send.into(),
        ..Default::default()
    };
    decision.effects = vec![send.clone(); MAX_EFFECTS as usize];
    let outcome = Outcome::Decision(decision.clone());
    assert_eq!(bounded_outcome(outcome.clone(), limits).unwrap(), outcome);
    decision.effects.push(send);
    assert_eq!(
        bounded_outcome(Outcome::Decision(decision), limits).unwrap(),
        Outcome::Failure(Failure::Limit.into())
    );
}

#[test]
fn invalid_output_is_not_truncated_or_forwarded() {
    let limits = validate_invoke(&invoke()).unwrap();
    for rejected in [
        Decision {
            reply: Some(b"123".to_vec()),
            ..Default::default()
        },
        Decision {
            next_state: Some(vec![1]),
            ..Default::default()
        },
        Decision {
            effects: vec![schema::Effect {
                kind: effect::Kind::Send.into(),
                ..Default::default()
            }],
            ..Default::default()
        },
    ] {
        assert_eq!(
            bounded_outcome(Outcome::Decision(rejected), limits).unwrap(),
            Outcome::Failure(Failure::Limit.into())
        );
    }
    for kind in [0, 99] {
        assert!(bounded_outcome(Outcome::Failure(kind), limits).is_err());
        let bad = Decision {
            effects: vec![schema::Effect {
                kind,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(
            bounded_outcome(
                Outcome::Decision(bad),
                Limits {
                    effects_per_event: 1,
                    ..limits
                }
            )
            .is_err()
        );
    }
}

// A stored-form request carries the program digest and the stored length,
// never the program as well. Only such a request reaches the handler.
#[test]
fn stored_form_invoke_carries_digest_and_length_only() {
    let mut stored = invoke();
    stored.component.clear();
    stored.prepared_bytes = 4096;
    let cases: &[fn(&mut Invoke)] = &[
        |r| r.component = b"transport-test".to_vec(),
        |r| r.component_sha256.truncate(31),
        |r| r.component_sha256.clear(),
        |r| r.prepared_bytes = 0,
    ];
    for case in cases {
        let mut request = stored.clone();
        case(&mut request);
        assert!(validate_invoke(&request).is_err());
        let input = [framed(&hello()), framed(&frame(Body::Invoke(request)))].concat();
        assert!(serve_one(input.as_slice(), io::sink(), |_| unreachable!(), unprepared).is_err());
    }
    let input = [
        framed(&hello()),
        framed(&frame(Body::Invoke(stored.clone()))),
    ]
    .concat();
    let mut output = vec![];
    serve_one(
        input.as_slice(),
        &mut output,
        |request| {
            assert_eq!(request, stored);
            Outcome::Failure(Failure::Temporary.into())
        },
        unprepared,
    )
    .unwrap();
}

fn order_for(program: &[u8]) -> Prepare {
    Prepare {
        component_sha256: Sha256::digest(program).to_vec(),
        component_bytes: program.len() as u64,
    }
}

// Fails the test if the session reads past the Prepare frame.
struct Untouched;

impl Read for Untouched {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("read a program the order had already refused")
    }
}

fn prepare_session(
    order: Prepare,
    program: impl Read,
    prepare: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, Failure>,
) -> io::Result<Vec<u8>> {
    let head = [framed(&hello()), framed(&frame(Body::Prepare(order)))].concat();
    let mut output = vec![];
    serve_one(
        head.as_slice().chain(program),
        &mut output,
        |_| unreachable!(),
        prepare,
    )?;
    Ok(output)
}

// The raw program follows its order. Only exactly the announced number of
// bytes with the announced digest, then end of input, reach the compiler. An
// order outside the program limit is refused before any program byte is read.
#[test]
fn prepare_reads_exactly_the_announced_program() {
    let program = b"\0asm stand-in program".to_vec();
    let refused = |order: Prepare, bytes: &[u8]| {
        assert!(prepare_session(order, bytes, |_| unreachable!()).is_err());
    };
    let mut wrong = order_for(&program);
    wrong.component_sha256[31] ^= 1;
    refused(wrong, &program);
    let mut longer = order_for(&program);
    longer.component_bytes += 1;
    refused(longer, &program);
    let mut shorter = order_for(&program);
    shorter.component_bytes -= 1;
    refused(shorter, &program);
    refused(order_for(&program), &[program.as_slice(), b"\0"].concat());
    refused(order_for(&program), &program[..program.len() - 1]);
    let mut digestless = order_for(&program);
    digestless.component_sha256.truncate(31);
    assert!(prepare_session(digestless, Untouched, |_| unreachable!()).is_err());
    let empty = Prepare {
        component_sha256: Sha256::digest(b"").to_vec(),
        component_bytes: 0,
    };
    assert!(prepare_session(empty, Untouched, |_| unreachable!()).is_err());
    let oversize = vec![0; MAX_COMPONENT_BYTES + 1];
    assert!(prepare_session(order_for(&oversize), Untouched, |_| unreachable!()).is_err());
    let mut huge = order_for(&program);
    huge.component_bytes = u64::MAX;
    assert!(prepare_session(huge, Untouched, |_| unreachable!()).is_err());

    let largest = vec![0; MAX_COMPONENT_BYTES];
    let output = prepare_session(order_for(&largest), largest.as_slice(), |received| {
        assert_eq!(received.len(), MAX_COMPONENT_BYTES);
        Err(Failure::InvalidArtifact)
    })
    .unwrap();
    let mut rest = output.as_slice();
    assert!(matches!(
        next_response(&mut rest).body,
        Some(Body::Ready(_))
    ));
    assert!(matches!(
        next_response(&mut rest).body,
        Some(Body::Prepared(_))
    ));
}

// One Prepared frame, then exactly the compiled bytes it describes. A refusal
// carries no digest and no bytes. An empty form or a reasonless failure ends
// the session without an answer.
#[test]
fn prepared_answer_describes_exactly_the_bytes_that_follow() {
    let program = b"\0asm stand-in program".to_vec();
    let form: Vec<u8> = (0..70_000).map(|i| i as u8).collect();
    let output = prepare_session(order_for(&program), program.as_slice(), |received| {
        assert_eq!(received, program);
        Ok(form.clone())
    })
    .unwrap();
    let mut rest = output.as_slice();
    assert!(matches!(
        next_response(&mut rest).body,
        Some(Body::Ready(_))
    ));
    let answer = next_response(&mut rest);
    assert_eq!(answer.generation, GENERATION);
    assert_eq!(
        answer.body,
        Some(Body::Prepared(Prepared {
            failure: 0,
            sha256: Sha256::digest(&form).to_vec(),
            bytes: form.len() as u64,
        }))
    );
    assert_eq!(rest, form.as_slice());

    let output = prepare_session(order_for(&program), program.as_slice(), |_| {
        Err(Failure::InvalidArtifact)
    })
    .unwrap();
    let mut rest = output.as_slice();
    next_response(&mut rest);
    assert_eq!(
        next_response(&mut rest).body,
        Some(Body::Prepared(Prepared {
            failure: Failure::InvalidArtifact.into(),
            sha256: vec![],
            bytes: 0,
        }))
    );
    assert!(rest.is_empty());

    for bad in [Ok(vec![]), Err(Failure::Unspecified)] {
        assert!(prepare_session(order_for(&program), program.as_slice(), |_| bad).is_err());
    }
}
