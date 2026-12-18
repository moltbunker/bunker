//! Typed host interface generated from the same world as the SDK.
pub mod bindings {
    wasmtime::component::bindgen!({
        path: "../../agent.wit",
        world: "agent",
    });
}

/// Interface 0.2. Its form checks are ready. The worker still runs 0.1 only.
pub mod bindings_v2 {
    wasmtime::component::bindgen!({
        path: "../../protocol/wit/agent-0.2.wit",
        world: "agent",
    });
}
pub mod step;

mod artifact;
pub use artifact::{MAX_COMPONENT_BYTES, componentize, componentize_local, validate_agent};

mod preflight;

mod execute;
mod output;
pub use bindings::exports::moltbunker::runtime::handler;
pub use execute::{CompiledAgent, Fault, Limits};
