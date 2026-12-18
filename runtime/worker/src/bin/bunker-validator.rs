//! One private request, one validated component. The supervisor provides the
//! sandbox, challenge, process deadline, cleanup and independent rebuild.
use std::{
    env,
    io::{self, ErrorKind, Read, Write},
    process::ExitCode,
};

use bunker_wasm::{
    CompiledAgent, Limits, MAX_COMPONENT_BYTES, componentize, componentize_local,
    handler::{Decision, Event, EventKind, Failure, Snapshot},
};
use sha2::{Digest, Sha256};

const LIMITS: Limits = Limits {
    wasm_memory_bytes: 64 << 20,
    fuel: 10_000_000,
    wall_ms: 1000,
    reply_bytes: 65_536,
    state_bytes: 0,
    effects_per_event: 0,
};

// Independently reviewed expectations. An author cannot replace these with
// their own tests. The byte pin also rejects an unreviewed fixture update.
const FIXTURE: &[u8] = include_bytes!("../../../../tests/fixtures/papers.json");
const FIXTURE_SHA256: &str = "d10d9c9888a48e4bc98824b2421bbf1692f817c6387dea65c0bf1b1d756b96ab";

enum Expected {
    Reply(&'static str),
    Unsupported,
}

use Expected::{Reply, Unsupported};

const CASES: [(&str, &str, Expected); 7] = [
    ("search", "search", Reply("p002\np003")),
    ("search", "  AGENT ", Reply("p001\np003")),
    ("search", "absent", Reply("")),
    ("search", "", Reply("")),
    ("document", "p002", Reply("Encrypted search")),
    ("document", "p999", Unsupported),
    ("unknown", "p001", Unsupported),
];

fn matches_case(expected: Expected, outcome: Result<Decision, Failure>) -> bool {
    match (expected, outcome) {
        (Reply(reply), Ok(decision)) => {
            decision.reply.as_deref() == Some(reply.as_bytes())
                && decision.next_state.is_none()
                && decision.effects.is_empty()
        }
        (Unsupported, Err(Failure::Unsupported)) => true,
        _ => false,
    }
}

fn verify(component: &[u8]) -> io::Result<()> {
    if format!("{:x}", Sha256::digest(FIXTURE)) != FIXTURE_SHA256 {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut agent = CompiledAgent::compile(component).map_err(|_| ErrorKind::InvalidData)?;
    let empty = Snapshot {
        revision: 0,
        data: Vec::new(),
    };
    // CompiledAgent creates a fresh store, fuel budget and epoch deadline
    // for every invoke. Only the validated compiled code is shared.
    for (index, (route, input, expected)) in CASES.into_iter().enumerate() {
        let event = Event {
            id: format!("validation-{index}"),
            kind: EventKind::Request,
            route: route.into(),
            payload: input.as_bytes().to_vec(),
            caused_by: None,
        };
        let outcome = agent
            .invoke(LIMITS, &event, &empty)
            .map_err(|_| ErrorKind::InvalidData)?;
        if !matches_case(expected, outcome) {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    Ok(())
}

fn field<const N: usize>(source: &mut impl Read) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    source.read_exact(&mut buf)?;
    Ok(buf)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    PackPaper,
    CheckPaper,
    PackLocal,
}

struct Request {
    mode: Mode,
    challenge: [u8; 32],
    input_hash: [u8; 32],
    input: Vec<u8>,
}

fn read_request(mut source: impl Read) -> io::Result<Request> {
    let mode = match &field::<4>(&mut source)? {
        b"BPK1" => Mode::PackPaper,
        b"BVC1" => Mode::CheckPaper,
        b"BAG1" => Mode::PackLocal,
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    let challenge = field::<32>(&mut source)?;
    let input_hash = field::<32>(&mut source)?;
    let size = u32::from_be_bytes(field(&mut source)?) as usize;
    if challenge == [0; 32] || !(1..=MAX_COMPONENT_BYTES).contains(&size) {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut input = vec![0; size];
    source.read_exact(&mut input)?;
    // Require a clean EOF rather than treating a transport error as EOF.
    loop {
        match source.read(&mut [0]) {
            Ok(0) => break,
            Ok(_) => return Err(ErrorKind::InvalidData.into()),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if input_hash != <[u8; 32]>::from(Sha256::digest(&input)) {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(Request {
        mode,
        challenge,
        input_hash,
        input,
    })
}

fn serve(source: impl Read, mut sink: impl Write) -> io::Result<()> {
    let request = read_request(source)?;
    let component = match request.mode {
        Mode::PackPaper => componentize(&request.input).map_err(|_| ErrorKind::InvalidData)?,
        Mode::CheckPaper => request.input,
        Mode::PackLocal => {
            componentize_local(&request.input).map_err(|_| ErrorKind::InvalidData)?
        }
    };
    if !(1..=MAX_COMPONENT_BYTES).contains(&component.len()) {
        return Err(ErrorKind::InvalidData.into());
    }
    // Structural validation of a local component can never stand in for
    // independent execution of the paper-index conformance cases.
    let response = match request.mode {
        Mode::PackLocal => b"BAK1",
        Mode::PackPaper | Mode::CheckPaper => {
            verify(&component)?;
            b"BOK1"
        }
    };
    let output_hash = Sha256::digest(&component);
    sink.write_all(response)?;
    sink.write_all(&request.challenge)?;
    sink.write_all(&request.input_hash)?;
    sink.write_all(&output_hash)?;
    sink.write_all(&(component.len() as u32).to_be_bytes())?;
    sink.write_all(&component)?;
    sink.flush()
}

fn main() -> ExitCode {
    // No diagnostics, including library panic messages, on this channel.
    std::panic::set_hook(Box::new(|_| {}));
    let mut args = env::args_os().skip(1);
    if !matches!((args.next(), args.next()), (Some(flag), None) if flag == "--stdio") {
        return ExitCode::FAILURE;
    }
    match serve(io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bunker_wasm::handler::{Command, Effect};

    #[test]
    fn cases_match_every_reviewed_fixture_byte() {
        assert_eq!(format!("{:x}", Sha256::digest(FIXTURE)), FIXTURE_SHA256);
        let rows = CASES.map(|(route, input, expected)| {
            let field = match expected {
                Reply(s) => format!(r#""reply":{s:?}"#),
                Unsupported => r#""failure":"unsupported""#.into(),
            };
            format!(r#"  {{"route":{route:?},"input":{input:?},{field}}}"#)
        });
        assert_eq!(format!("[\n{}\n]\n", rows.join(",\n")).as_bytes(), FIXTURE);
    }

    #[test]
    fn empty_reply_is_distinct_from_absence_and_state_or_effects_are_denied() {
        let empty = || Decision {
            reply: Some(Vec::new()),
            next_state: None,
            effects: Vec::new(),
        };
        assert!(matches_case(Reply(""), Ok(empty())));
        assert!(!matches_case(Reply("wrong"), Ok(empty())));
        assert!(!matches_case(
            Reply(""),
            Ok(Decision {
                reply: None,
                ..empty()
            })
        ));
        assert!(!matches_case(
            Reply(""),
            Ok(Decision {
                next_state: Some(Vec::new()),
                ..empty()
            })
        ));
        assert!(!matches_case(
            Reply(""),
            Ok(Decision {
                effects: vec![Effect::Send(Command {
                    binding: "send".into(),
                    payload: Vec::new(),
                })],
                ..empty()
            })
        ));
        assert!(matches_case(Unsupported, Err(Failure::Unsupported)));
        assert!(!matches_case(Unsupported, Err(Failure::Malformed)));
        assert!(!matches_case(Unsupported, Ok(empty())));
        assert!(!matches_case(Reply(""), Err(Failure::Unsupported)));
    }

    fn frame(mode: &[u8; 4], bytes: &[u8]) -> Vec<u8> {
        let mut frame = mode.to_vec();
        frame.extend_from_slice(&[42; 32]);
        frame.extend_from_slice(&Sha256::digest(bytes));
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);
        frame
    }

    struct Fragments<'a>(&'a [u8], bool);

    impl Read for Fragments<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1 = !self.1;
            if self.1 {
                return Err(ErrorKind::Interrupted.into());
            }
            let cap = buf.len().min(1);
            self.0.read(&mut buf[..cap])
        }
    }

    #[test]
    fn fragmented_inputs_remain_bound_to_the_mode_challenge_and_digest() {
        for mode in [b"BPK1", b"BVC1", b"BAG1"] {
            let bytes = frame(mode, b"example");
            let request = read_request(Fragments(&bytes, false)).unwrap();
            assert_eq!(request.mode == Mode::PackPaper, mode == b"BPK1");
            assert_eq!(request.mode == Mode::PackLocal, mode == b"BAG1");
            assert_eq!(request.challenge, [42; 32]);
            assert_eq!(
                request.input_hash,
                <[u8; 32]>::from(Sha256::digest(b"example"))
            );
            assert_eq!(request.input.as_slice(), b"example");
        }
    }

    #[test]
    fn malformed_or_invalid_requests_produce_no_bytes() {
        let reject = |bytes: &[u8]| {
            let mut output = Vec::new();
            assert!(serve(bytes, &mut output).is_err());
            assert!(output.is_empty());
        };
        for mode in [b"BPK1", b"BVC1", b"BAG1"] {
            let bytes = frame(mode, b"invalid wasm");
            for n in 0..=bytes.len() {
                reject(&bytes[..n]);
            }
            let mut invalid = bytes.clone();
            invalid[4..36].fill(0);
            assert!(read_request(invalid.as_slice()).is_err());
            for i in 36..68 {
                let mut invalid = bytes.clone();
                invalid[i] ^= 1;
                assert!(read_request(invalid.as_slice()).is_err());
            }
            for size in [0, (MAX_COMPONENT_BYTES + 1) as u32, u32::MAX] {
                let mut invalid = bytes.clone();
                invalid[68..72].copy_from_slice(&size.to_be_bytes());
                assert!(read_request(invalid.as_slice()).is_err());
            }
            let mut extra = bytes;
            extra.push(0);
            assert!(read_request(extra.as_slice()).is_err());
        }
        assert!(read_request(frame(b"BOK1", b"invalid").as_slice()).is_err());
    }
}
