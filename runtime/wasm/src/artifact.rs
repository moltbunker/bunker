use anyhow::{Result, bail, ensure};
use bunker_agent::AGENT_WIT;
use wit_component::{
    ComponentEncoder, DecodedWasm, StringEncoding, WitPrinter, embed_component_metadata,
};
use wit_parser::{Resolve, WorldId, WorldItem};

pub const MAX_COMPONENT_BYTES: usize = 64 * 1024 * 1024;

/// Assemble a local, pinned build. This function never compiles native code.
pub fn componentize(module: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        module.len() <= MAX_COMPONENT_BYTES && wasmparser::Parser::is_core_wasm(module),
        "expected a bounded core wasm module"
    );
    // module() decodes embedded component types immediately, before encode().
    crate::preflight::check_core(module)?;
    encode_checked(module)
}

/// Package a stripped core from a local builder without accepting any
/// author-supplied component metadata. Only the embedded SDK WIT is trusted.
pub fn componentize_local(module: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        module.len() <= MAX_COMPONENT_BYTES && wasmparser::Parser::is_core_wasm(module),
        "expected a bounded core wasm module"
    );
    crate::preflight::check_stripped_core(module)?;
    let mut resolve = Resolve::default();
    let pkg = resolve.push_str("agent.wit", AGENT_WIT)?;
    let world = resolve.select_world(&[pkg], Some("agent"))?;
    let mut annotated = module.to_vec();
    embed_component_metadata(&mut annotated, &resolve, world, StringEncoding::UTF8, false)?;
    ensure!(annotated.len() <= MAX_COMPONENT_BYTES, "oversized module");
    encode_checked(&annotated)
}

fn encode_checked(module: &[u8]) -> Result<Vec<u8>> {
    let bytes = ComponentEncoder::default()
        .module(module)?
        .validate(true)
        .encode()?;
    validate_agent(&bytes)?;
    Ok(bytes)
}

// Compare the exported interface, including named records, parameter names,
// variants and order. The implicit component wrapper's name is not on the wire.
fn interface(resolve: &Resolve, world: WorldId) -> Result<(String, String)> {
    let world = &resolve.worlds[world];
    ensure!(
        world.imports.is_empty() && world.exports.len() == 1,
        "agent requires zero imports and a single export"
    );
    let Some(WorldItem::Interface { id, .. }) = world.exports.values().next() else {
        bail!("missing handler interface");
    };
    let Some(name) = resolve.id_of(*id) else {
        bail!("missing handler identity");
    };
    let mut printer = WitPrinter::default();
    printer.emit_docs(false).print_interface(resolve, *id)?;
    Ok((name, printer.output.into()))
}

/// Accept portable components only. No Wasmtime serialization or native cache
/// is an input to this profile.
pub fn validate_agent(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() <= MAX_COMPONENT_BYTES && wasmparser::Parser::is_component(bytes),
        "expected a bounded wasm component"
    );
    crate::preflight::check(bytes)?;
    let DecodedWasm::Component(resolve, world) = wit_component::decode(bytes)? else {
        bail!("not a runnable component");
    };
    let mut expected = Resolve::default();
    let pkg = expected.push_str("agent.wit", AGENT_WIT)?;
    let agent = expected.select_world(&[pkg], Some("agent"))?;
    ensure!(
        interface(&resolve, world)? == interface(&expected, agent)?,
        "incompatible handler"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_encoder::{
        CodeSection, CustomSection, ExportKind, ExportSection, Function, FunctionSection,
        Instruction, Module, RawSection, TypeSection, ValType,
    };

    #[test]
    fn local_package_requires_stripped_agent_abi() {
        let mut core = Module::new();
        let mut types = TypeSection::new();
        let mut handler = [ValType::I32; 13];
        handler[10] = ValType::I64;
        types.ty().function([ValType::I32; 4], [ValType::I32]);
        types.ty().function(handler, [ValType::I32]);
        types.ty().function([ValType::I32], []);
        let mut functions = FunctionSection::new();
        let mut exports = ExportSection::new();
        let mut code = CodeSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        for (index, name) in [
            "cabi_realloc",
            "moltbunker:runtime/handler@0.1.0#handle",
            "cabi_post_moltbunker:runtime/handler@0.1.0#handle",
        ]
        .into_iter()
        .enumerate()
        {
            functions.function(index as u32);
            exports.export(name, ExportKind::Func, index as u32);
            // These are deliberate traps. Packaging must never invoke guest code.
            let mut body = Function::new([]);
            body.instruction(&Instruction::Unreachable)
                .instruction(&Instruction::End);
            code.function(&body);
        }
        core.section(&types)
            .section(&functions)
            .section(&RawSection {
                id: 5,
                data: &[1, 0, 1],
            })
            .section(&exports)
            .section(&code);
        let stripped = core.as_slice();
        assert!(componentize(stripped).is_err());
        let packaged = componentize_local(stripped).unwrap();
        assert_eq!(componentize_local(stripped).unwrap(), packaged);
        let mut wrong = stripped.to_vec();
        let pos = wrong
            .windows(12)
            .position(|w| w == b"cabi_realloc")
            .unwrap();
        wrong[pos] = b'x';
        assert!(componentize_local(&wrong).is_err());
        core.section(&CustomSection {
            name: "component-type".into(),
            data: vec![0].into(),
        });
        assert!(componentize_local(core.as_slice()).is_err());
    }
}
