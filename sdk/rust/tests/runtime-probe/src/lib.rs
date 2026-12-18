//! Test-only guest. Never package as the public service.
#![cfg(target_arch = "wasm32")]

use bunker_agent::bindings::{
    self,
    exports::moltbunker::runtime::handler::{
        Command, Decision, Effect, Event, Failure, Guest, Snapshot,
    },
};
use core::sync::atomic::{AtomicU8, Ordering};

struct Probe;
static OLD_VALUE: AtomicU8 = AtomicU8::new(0);

impl Guest for Probe {
    fn handle(input: Event, current: Snapshot) -> Result<Decision, Failure> {
        let mut decision = Decision {
            next_state: None,
            reply: None,
            effects: vec![],
        };
        match input.route.as_str() {
            "owner-append" => {
                let mut next = current.data;
                next.extend_from_slice(&input.payload);
                decision.reply = Some(next.clone());
                decision.next_state = Some(next);
                decision.effects.push(Effect::Send(Command {
                    binding: "send".into(),
                    payload: input.payload,
                }));
            }
            "memory" => {
                let previous = OLD_VALUE.load(Ordering::Relaxed);
                OLD_VALUE.store(42, Ordering::Relaxed);
                decision.reply = Some(vec![previous]);
            }
            "loop" => loop {
                core::hint::spin_loop();
            },
            "grow" => decision.reply = Some(vec![0; 4 * 1024 * 1024]),
            "echo" => decision.reply = Some(input.payload),
            "bulk" => {
                for _ in 0..5 {
                    decision.effects.push(Effect::Send(Command {
                        binding: "test".into(),
                        payload: input.payload.clone(),
                    }));
                }
            }
            "empty-write" => decision.next_state = Some(Vec::new()),
            "effect" => decision.effects.push(Effect::Send(Command {
                binding: "test".into(),
                payload: input.payload,
            })),
            _ => return Err(Failure::Unsupported),
        }
        Ok(decision)
    }
}

bindings::export!(Probe with_types_in bindings);
