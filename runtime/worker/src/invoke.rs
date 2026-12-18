//! Pure translation between the private process channel and public WIT.
//! No ambient imports, effect dispatch or durable writes here.
use std::{fs::File, mem::ManuallyDrop, os::fd::FromRawFd};

use bunker_wasm::{CompiledAgent, Fault, Limits, handler};
use bunker_worker::schema::{self, Failure, effect, event, result::Outcome};

pub fn prepare(program: Vec<u8>) -> Result<Vec<u8>, Failure> {
    CompiledAgent::prepare(&program).map_err(classify)
}

// The daemon keeps compiled forms where only it can write, checks one before
// each use and hands it to this single-use process on descriptor 3.
#[allow(unsafe_code)]
fn stored(expected: u64) -> Result<CompiledAgent, Fault> {
    // SAFETY: nothing else in this process owns descriptor 3, and this runs
    // at most once. The mapping needs the file for the whole process, so it
    // is never closed here. A missing descriptor fails the size check below.
    let file = ManuallyDrop::new(unsafe { File::from_raw_fd(3) });
    if file.metadata().map_err(|_| Fault::Unavailable)?.len() != expected {
        return Err(Fault::InvalidArtifact);
    }
    // SAFETY: see above. The file is the daemon's own compiled form.
    unsafe { CompiledAgent::load(&file) }
}

pub fn execute(input: schema::Invoke) -> Outcome {
    match run(input) {
        Ok(decision) => Outcome::Decision(decision),
        Err(failure) => Outcome::Failure(failure.into()),
    }
}

fn classify(fault: Fault) -> Failure {
    match fault {
        Fault::InvalidArtifact => Failure::InvalidArtifact,
        Fault::InvalidInput => Failure::Malformed,
        Fault::Limit => Failure::Limit,
        Fault::Trap => Failure::Trap,
        Fault::Unavailable => Failure::Temporary,
    }
}

fn run(input: schema::Invoke) -> Result<schema::Decision, Failure> {
    let source = input.event.ok_or(Failure::Malformed)?;
    let kind = match source.kind() {
        event::Kind::Message => handler::EventKind::Message,
        event::Kind::Timer => handler::EventKind::Timer,
        event::Kind::Completion => handler::EventKind::Completion,
        event::Kind::Request => handler::EventKind::Request,
        event::Kind::Unspecified => return Err(Failure::Malformed),
    };
    let event = handler::Event {
        kind,
        id: source.id,
        route: source.route,
        payload: source.payload,
        caused_by: source.caused_by,
    };
    let snapshot = handler::Snapshot {
        revision: input.revision,
        data: input.snapshot,
    };
    let l = input.limits.ok_or(Failure::Malformed)?;
    let limits = Limits {
        wasm_memory_bytes: l.wasm_memory_bytes,
        fuel: l.fuel,
        wall_ms: l.wall_ms,
        reply_bytes: l.reply_bytes,
        state_bytes: l.state_bytes,
        effects_per_event: l.effects_per_event,
    };
    let agent = if input.prepared_bytes == 0 {
        CompiledAgent::compile(&input.component)
    } else {
        stored(input.prepared_bytes)
    };
    let decision = agent
        .map_err(classify)?
        .invoke(limits, &event, &snapshot)
        .map_err(classify)?
        .map_err(|error| match error {
            handler::Failure::Malformed => Failure::Malformed,
            handler::Failure::Temporary => Failure::Temporary,
            handler::Failure::Unsupported => Failure::Unsupported,
        })?;
    Ok(schema::Decision {
        reply: decision.reply,
        next_state: decision.next_state,
        effects: decision.effects.into_iter().map(translate).collect(),
    })
}

fn translate(effect: handler::Effect) -> schema::Effect {
    use handler::Effect;
    let (kind, command) = match effect {
        Effect::Send(c) => (effect::Kind::Send, c),
        Effect::Schedule(c) => (effect::Kind::Schedule, c),
        Effect::Infer(c) => (effect::Kind::Infer, c),
        Effect::Tool(c) => (effect::Kind::Tool, c),
        Effect::Build(c) => (effect::Kind::Build, c),
        Effect::ProposeRelease(c) => (effect::Kind::ProposeRelease, c),
        Effect::StartService(c) => (effect::Kind::StartService, c),
    };
    schema::Effect {
        kind: kind.into(),
        binding: command.binding,
        payload: command.payload,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_effect_kinds_are_inert_and_lossless() {
        use handler::Effect;
        let command = || handler::Command {
            binding: "test".into(),
            payload: vec![0, 0xff],
        };
        for (src, expected) in [
            (Effect::Send(command()), effect::Kind::Send),
            (Effect::Schedule(command()), effect::Kind::Schedule),
            (Effect::Infer(command()), effect::Kind::Infer),
            (Effect::Tool(command()), effect::Kind::Tool),
            (Effect::Build(command()), effect::Kind::Build),
            (
                Effect::ProposeRelease(command()),
                effect::Kind::ProposeRelease,
            ),
            (Effect::StartService(command()), effect::Kind::StartService),
        ] {
            let encoded = translate(src);
            assert_eq!(encoded.kind(), expected);
            assert_eq!(encoded.binding, "test");
            assert_eq!(encoded.payload, [0, 0xff]);
        }
    }
}
