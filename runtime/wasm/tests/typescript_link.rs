#![cfg(feature = "typescript-guest-tests")]

//! Local linker for the trusted AssemblyScript example. Never run guest code.
use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::Path,
};

use anyhow::{Result, bail, ensure};
use bunker_wasm::{MAX_COMPONENT_BYTES, componentize};
use sha2::{Digest, Sha256};
use wasm_encoder::{CustomSection, ExportKind, ExportSection, Module, RawSection};
use wasmparser::{ExternalKind, Parser, Payload};

fn read_fixture(path: &Path) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected regular file"
    );
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_COMPONENT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_COMPONENT_BYTES, "oversized fixture");
    Ok(bytes)
}

fn rename_exports(core: &[u8]) -> Result<Module> {
    ensure!(Parser::is_core_wasm(core), "expected core module");
    let mut module = Module::new();
    let mut exported = false;
    for payload in Parser::new(0).parse_all(core) {
        match payload? {
            Payload::ImportSection(_) | Payload::StartSection { .. } => bail!("import or start"),
            Payload::CustomSection(s) => ensure!(
                matches!(s.name(), "name" | "producers" | "target_features"),
                "unexpected guest metadata"
            ),
            Payload::ExportSection(s) => {
                ensure!(!exported && s.count() == 4, "expected four exports");
                exported = true;
                let mut exports = ExportSection::new();
                for export in s {
                    let e = export?;
                    let (name, kind) = match (e.name, e.kind) {
                        ("memory", ExternalKind::Memory) => (e.name, ExportKind::Memory),
                        ("cabi_realloc", ExternalKind::Func) => (e.name, ExportKind::Func),
                        ("handle", ExternalKind::Func) => {
                            ("moltbunker:runtime/handler@0.1.0#handle", ExportKind::Func)
                        }
                        ("post_handle", ExternalKind::Func) => (
                            "cabi_post_moltbunker:runtime/handler@0.1.0#handle",
                            ExportKind::Func,
                        ),
                        _ => bail!("unexpected guest export"),
                    };
                    exports.export(name, kind, e.index);
                }
                module.section(&exports);
            }
            other => {
                // CodeSectionStart already includes all function bodies.
                if let Some((id, range)) = other.as_section() {
                    module.section(&RawSection {
                        id,
                        data: &core[range.start as usize..range.end as usize],
                    });
                }
            }
        }
    }
    ensure!(exported, "missing exports");
    Ok(module)
}

#[test]
fn link_typescript_example() -> Result<()> {
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let reference = read_fixture(&target.join("wasm32-unknown-unknown/guest/paper_index.wasm"))?;
    let digest = Sha256::digest(componentize(&reference)?);
    assert_eq!(
        format!("{digest:x}"),
        include_str!("../../../sdk/rust/paper-index/component.sha256").trim()
    );

    let mut module = rename_exports(&read_fixture(&target.join("paper-typescript.raw.wasm"))?)?;
    // Both calls to componentize enforce the exact two SDK metadata pins,
    // their order, the core limits, the canonical ABI and the component world.
    for payload in Parser::new(0).parse_all(&reference) {
        if let Payload::CustomSection(s) = payload? {
            module.section(&CustomSection {
                name: s.name().into(),
                data: s.data().into(),
            });
        }
    }
    let component = componentize(&module.finish())?;
    ensure!(
        format!("{:x}", Sha256::digest(&component))
            == include_str!("../../../sdk/typescript/guest/component.sha256").trim(),
        "unexpected TypeScript component digest"
    );
    let output = target.join("paper-typescript.component.wasm");
    match File::create_new(&output) {
        Ok(mut file) => file.write_all(&component)?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            ensure!(
                read_fixture(&output)? == component,
                "existing output differs"
            );
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}
