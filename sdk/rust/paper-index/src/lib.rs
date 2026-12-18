//! Immutable public corpus. A search or document request can only return bytes.
#[cfg(any(test, target_arch = "wasm32"))]
mod index;

#[cfg(target_arch = "wasm32")]
mod component {
    use super::index::{self, Error};
    use bunker_agent::bindings::{
        self,
        exports::moltbunker::runtime::handler::{
            Decision, Event, EventKind, Failure, Guest, Snapshot,
        },
    };

    struct PaperIndex;

    impl Guest for PaperIndex {
        fn handle(input: Event, current: Snapshot) -> Result<Decision, Failure> {
            if !matches!(input.kind, EventKind::Request) {
                return Err(Failure::Unsupported);
            }
            if input.id.is_empty() || input.caused_by.is_some() || !current.data.is_empty() {
                return Err(Failure::Malformed);
            }
            let reply = index::lookup(&input.route, &input.payload).map_err(|e| match e {
                Error::Unsupported => Failure::Unsupported,
                Error::Malformed => Failure::Malformed,
            })?;
            Ok(Decision {
                next_state: None,
                reply: Some(reply),
                effects: Vec::new(),
            })
        }
    }

    bindings::export!(PaperIndex with_types_in bindings);
}
