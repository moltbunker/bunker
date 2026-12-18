//! Portable guest interface shared by the SDK and the build tools.
#![no_std]

/// Embedded from the deployment contract so a source edit invalidates consumers.
pub const AGENT_WIT: &str = include_str!("../../../agent.wit");

/// Exact world identifier expected by deployment manifests.
pub const AGENT_WORLD: &str = "moltbunker:runtime/agent@0.1.0";

/// Guest bindings are emitted only for Wasm. Native tests can still inspect the
/// exact source contract without linking WebAssembly-specific exports.
#[cfg(target_arch = "wasm32")]
pub mod bindings {
    wit_bindgen::generate!({
        path: "../../agent.wit",
        world: "agent",
        pub_export_macro: true,
    });
}
