//! Single-use worker channel. The parent owns timeouts and reaps this process.

use std::io::{self, ErrorKind, Read, Write};

use sha2::{Digest, Sha256};

pub mod schema {
    include!(concat!(env!("OUT_DIR"), "/bunker.worker.v1.rs"));
}

mod framing;
use framing::{MAX_FRAME_BYTES, read_frame, write_frame};
use schema::{
    Failure, Frame, Invoke, Limits, Prepare, Prepared, Ready, effect, event::Kind, frame::Body,
    result::Outcome,
};

pub const PROTOCOL_MAJOR: u32 = 1;
pub const MAX_EFFECTS: u32 = 64;
// The same bound as the program validator applies before compiling.
const MAX_COMPONENT_BYTES: usize = bunker_wasm::MAX_COMPONENT_BYTES;

// Two scalar fields and a nested 32-byte nonce fit in 64 bytes.
const MAX_HELLO_BYTES: usize = 64;

fn malformed() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid worker protocol")
}

fn validate_invoke(request: &Invoke) -> io::Result<Limits> {
    let limits = request.limits.ok_or_else(malformed)?;
    let event = request.event.as_ref().ok_or_else(malformed)?;
    let kind = Kind::try_from(event.kind).map_err(|_| malformed())?;
    // Either the whole program arrives here, or its stored compiled form
    // is on descriptor 3. Never both.
    let whole = request.prepared_bytes == 0
        && !request.component.is_empty()
        && request.component_sha256.as_slice() == Sha256::digest(&request.component).as_slice();
    let stored = request.prepared_bytes != 0
        && request.component.is_empty()
        && request.component_sha256.len() == 32;
    if request.request_id.is_empty()
        || !(whole || stored)
        || limits.wasm_memory_bytes == 0
        || limits.fuel == 0
        || limits.wall_ms == 0
        || limits.effects_per_event > MAX_EFFECTS
        || request.snapshot.len() > limits.state_bytes as usize
        || event.id.is_empty()
        || kind == Kind::Unspecified
        || event.caused_by.is_some() != (kind == Kind::Completion)
        || event.caused_by.as_deref() == Some("")
    {
        return Err(malformed());
    }
    Ok(limits)
}

// Never forward a partial decision. Preserve presence even for zero-length
// writes so the daemon can independently enforce a stateless profile.
fn bounded_outcome(outcome: Outcome, limits: Limits) -> io::Result<Outcome> {
    match &outcome {
        Outcome::Decision(d) => {
            if d.effects.len() > limits.effects_per_event as usize
                || d.reply
                    .as_ref()
                    .is_some_and(|b| b.len() > limits.reply_bytes as usize)
                || d.next_state
                    .as_ref()
                    .is_some_and(|b| b.len() > limits.state_bytes as usize)
            {
                return Ok(Outcome::Failure(Failure::Limit.into()));
            }
            if d.effects
                .iter()
                .any(|e| e.kind() == effect::Kind::Unspecified)
            {
                return Err(malformed());
            }
        }
        Outcome::Failure(f) => {
            if Failure::try_from(*f).map_err(|_| malformed())? == Failure::Unspecified {
                return Err(malformed());
            }
        }
    }
    Ok(outcome)
}

// Read the raw program that follows a Prepare frame, compile it and answer
// with one Prepared frame followed by the raw compiled form.
fn prepare_one(
    mut source: impl Read,
    mut sink: impl Write,
    reply: impl Fn(Body) -> Frame,
    order: Prepare,
    prepare: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, Failure>,
) -> io::Result<()> {
    let size = usize::try_from(order.component_bytes).map_err(|_| malformed())?;
    if order.component_sha256.len() != 32 || size == 0 || size > MAX_COMPONENT_BYTES {
        return Err(malformed());
    }
    let mut program = vec![0; size];
    source.read_exact(&mut program)?;
    if source.read(&mut [0])? != 0
        || Sha256::digest(&program).as_slice() != order.component_sha256.as_slice()
    {
        return Err(malformed());
    }
    let answer = |failure: Failure, sha256, bytes| {
        reply(Body::Prepared(Prepared {
            failure: failure.into(),
            sha256,
            bytes,
        }))
    };
    match prepare(program) {
        Ok(form) if !form.is_empty() => {
            let digest = Sha256::digest(&form).to_vec();
            write_frame(
                &mut sink,
                &answer(Failure::Unspecified, digest, form.len() as u64),
            )?;
            sink.write_all(&form)?;
            sink.flush()
        }
        Ok(_) | Err(Failure::Unspecified) => Err(malformed()),
        Err(failure) => write_frame(&mut sink, &answer(failure, Vec::new(), 0)),
    }
}

/// Accept one handshake and one order, then return one terminal result. The
/// order is an invocation or a request to compile a program once.
/// Invalid frames end the session with no opportunity to retry under the same nonce.
pub fn serve_one(
    mut source: impl Read,
    mut sink: impl Write,
    run: impl FnOnce(Invoke) -> Outcome,
    prepare: impl FnOnce(Vec<u8>) -> Result<Vec<u8>, Failure>,
) -> io::Result<()> {
    let hello = read_frame(&mut source, MAX_HELLO_BYTES)?;
    let Some(Body::Hello(challenge)) = hello.body else {
        return Err(malformed());
    };
    if hello.major != PROTOCOL_MAJOR || hello.generation == 0 || challenge.nonce.len() != 32 {
        return Err(malformed());
    }
    let reply = |body| Frame {
        major: PROTOCOL_MAJOR,
        generation: hello.generation,
        body: Some(body),
    };
    write_frame(
        &mut sink,
        &reply(Body::Ready(Ready {
            nonce: challenge.nonce,
        })),
    )?;

    let frame = read_frame(&mut source, MAX_FRAME_BYTES)?;
    if frame.major != PROTOCOL_MAJOR || frame.generation != hello.generation {
        return Err(malformed());
    }
    let request = match frame.body {
        Some(Body::Invoke(request)) => request,
        Some(Body::Prepare(order)) => return prepare_one(source, sink, reply, order, prepare),
        _ => return Err(malformed()),
    };
    let limits = validate_invoke(&request)?;
    let request_id = request.request_id.clone();
    let result = schema::Result {
        request_id,
        outcome: Some(bounded_outcome(run(request), limits)?),
    };
    write_frame(&mut sink, &reply(Body::Result(result)))
}

#[cfg(test)]
mod tests;
