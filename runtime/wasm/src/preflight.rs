//! Bound compilation work before either WIT decoding or Cranelift. The initial
//! profile is one self-contained 32-bit core module plus its WIT adapter.
//! These structural bounds complement the supervisor's process budget.
use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};
use wasmparser::{
    CanonicalFunction, CanonicalOption, ComponentExternalKind, Encoding, ExternalKind, Parser,
    Payload::*, Validator, WasmFeatures,
};

pub const HANDLER: &str = "moltbunker:runtime/handler@0.1.0";
// The most any agent may be granted: all of a 32-bit linear memory. The
// grant for one request is usually far lower and is enforced separately.
pub const MAX_MEMORY: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_TABLE: usize = 262_144;
// Shape limits for one program. They bound validation and compilation for a
// program of up to MAX_COMPONENT_BYTES, with room for a bundled interpreter.
const MAX_FUNCTIONS: u32 = 262_144;
const MAX_FUNCTION_BYTES: u64 = 4 * 1024 * 1024;
// All function bodies together. Compiling takes about 32 times this much
// memory and stores about five times as much, which a host must hold.
pub const MAX_CODE_BYTES: u64 = 48 * 1024 * 1024;
const MAX_LOCALS: u64 = 50_000;
const MAX_TYPES: u32 = 65_536;
const MAX_TYPE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_GLOBALS: u32 = 4096;
const MAX_DATA_SEGMENTS: u32 = 65_536;
const MAX_ELEMENT_SEGMENTS: u32 = 4096;

// Both stripped SDK guests carry these two encoded worlds in this order.
// Pin the opaque data (excluding the name) before wit-component can recursively
// decode it. Review these pins alongside changes to agent.wit or wit-bindgen.
const SDK_METADATA: [(&str, usize, &str); 2] = [
    (
        "component-type:wit-bindgen:0.62.0:moltbunker:runtime@0.1.0:agent:imports and exports",
        626,
        "57e5a1a86e423846c9801362839fed79004942c2c939aa782f2dcea9b761f014",
    ),
    (
        "component-type:wit-bindgen:0.62.0:moltbunker:runtime@0.1.0:agent-with-all-of-its-exports-removed:encoded world",
        228,
        "5c21e8efbe1e47f67159b79b10044012df707810bd0b7d8423a76ac9ffbdde1f",
    ),
];

pub fn check_core(bytes: &[u8]) -> Result<()> {
    inspect(bytes, Profile::SdkCore)
}

pub fn check_stripped_core(bytes: &[u8]) -> Result<()> {
    inspect(bytes, Profile::StrippedCore)
}

pub fn check(bytes: &[u8]) -> Result<()> {
    inspect(bytes, Profile::Component)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    SdkCore,
    StrippedCore,
    Component,
}

fn inspect(bytes: &[u8], profile: Profile) -> Result<()> {
    let core = profile != Profile::Component;
    let expected = if core {
        Encoding::Module
    } else {
        Encoding::Component
    };
    let mut metadata = SDK_METADATA.iter();
    let (mut depth, mut modules, mut adapters, mut exports) = (0, 0, 0, 0);
    let (mut core_instances, mut component_instances, mut lifts) = (0u64, 0u64, 0u64);
    // Every instruction takes at least one byte. Locals are charged to the
    // same budget, because a short declaration can name very many of them.
    let mut budget = crate::MAX_COMPONENT_BYTES as u64;
    let mut code = 0u64;
    let mut component_types = 0;
    for (index, item) in Parser::new(0).parse_all(bytes).enumerate() {
        // The parser reports each function body as its own item.
        ensure!(index < 2 * MAX_FUNCTIONS as usize + 4096, "section count");
        match item? {
            Version { encoding, .. } => {
                if depth == 0 {
                    ensure!(encoding == expected, "wrong encoding");
                }
                depth += 1;
                ensure!(depth <= if core { 1 } else { 2 }, "component depth");
            }
            End(_) => depth -= 1,
            UnknownSection { .. } => bail!("unknown section"),
            CustomSection(section) if core => {
                ensure!(profile == Profile::SdkCore, "metadata on stripped core");
                let Some(&(name, length, pin)) = metadata.next() else {
                    bail!("unexpected core custom section");
                };
                ensure!(
                    section.name() == name
                        && section.data().len() == length
                        && format!("{:x}", Sha256::digest(section.data())) == pin,
                    "unapproved core metadata"
                );
            }
            ModuleSection { .. } => {
                modules += 1;
                ensure!(modules == 1, "core module count");
            }
            ComponentSection { .. } => {
                adapters += 1;
                ensure!(adapters == 1, "adapter count");
            }
            ComponentImportSection(s) if depth == 1 => ensure!(s.count() == 0, "guest import"),
            ImportSection(s) => ensure!(s.count() == 0, "core import"),
            ExportSection(s) if profile == Profile::StrippedCore => {
                ensure!(
                    s.count() == 4 && s.range().end - s.range().start <= 8192,
                    "core export shape"
                );
                // Wasm validation below also enforces unique export names.
                for export in s {
                    let e = export?;
                    match (e.name, e.kind) {
                        ("memory", ExternalKind::Memory)
                        | ("cabi_realloc", ExternalKind::Func)
                        | ("moltbunker:runtime/handler@0.1.0#handle", ExternalKind::Func)
                        | (
                            "cabi_post_moltbunker:runtime/handler@0.1.0#handle",
                            ExternalKind::Func,
                        ) => {}
                        _ => bail!("unexpected core export"),
                    }
                    exports += 1;
                }
            }
            ExportSection(s) => ensure!(
                s.count() <= 64 && s.range().end - s.range().start <= 8192,
                "core export complexity"
            ),
            ComponentExportSection(s) if depth == 1 => {
                for export in s {
                    let export = export?;
                    exports += 1;
                    ensure!(
                        export.kind == ComponentExternalKind::Instance
                            && export.name.full_name() == HANDLER
                            && export.name.implements.is_none()
                            && export.name.external_id.is_none(),
                        "unexpected export"
                    );
                }
            }
            StartSection { .. } | ComponentStartSection { .. } => bail!("start function"),
            InstanceSection(s) => {
                core_instances += u64::from(s.count());
                ensure!(core_instances <= 1, "instance count");
            }
            ComponentInstanceSection(s) => {
                component_instances += u64::from(s.count());
                ensure!(component_instances <= 1, "component instance count");
            }
            ComponentTypeSection(s) => {
                component_types += u64::from(s.count());
                ensure!(
                    component_types <= 128 && s.range().end - s.range().start <= 8192,
                    "component type complexity"
                );
            }
            ComponentCanonicalSection(s) => {
                lifts += u64::from(s.count());
                ensure!(lifts <= 1, "canonical function count");
                for function in s {
                    let CanonicalFunction::Lift { options, .. } = function? else {
                        bail!("unsupported canonical function");
                    };
                    ensure!(
                        options.iter().all(|o| matches!(
                            o,
                            CanonicalOption::UTF8
                                | CanonicalOption::Memory(_)
                                | CanonicalOption::Realloc(_)
                                | CanonicalOption::PostReturn(_)
                        )),
                        "unsupported canonical option"
                    );
                }
            }
            TypeSection(s) => ensure!(
                s.count() <= MAX_TYPES && s.range().end - s.range().start <= MAX_TYPE_BYTES,
                "core type complexity"
            ),
            GlobalSection(s) => ensure!(s.count() <= MAX_GLOBALS, "global count"),
            FunctionSection(s) => ensure!(s.count() <= MAX_FUNCTIONS, "function count"),
            CodeSectionStart { count, .. } => ensure!(count <= MAX_FUNCTIONS, "function count"),
            TableSection(s) => {
                ensure!(s.count() <= 1, "table count");
                for table in s {
                    let ty = table?.ty;
                    ensure!(
                        !ty.table64 && !ty.shared && ty.initial <= MAX_TABLE as u64,
                        "table limit"
                    );
                }
            }
            MemorySection(s) => {
                ensure!(s.count() == 1, "memory count");
                for memory in s {
                    let m = memory?;
                    ensure!(
                        !m.shared
                            && !m.memory64
                            && m.page_size_log2.is_none()
                            && m.initial <= MAX_MEMORY / 65536,
                        "memory profile"
                    );
                }
            }
            CodeSectionEntry(body) => {
                ensure!(
                    body.range().end - body.range().start <= MAX_FUNCTION_BYTES,
                    "function size"
                );
                code += body.range().end as u64 - body.range().start as u64;
                ensure!(code <= MAX_CODE_BYTES, "code size");
                let mut locals = 0u64;
                for group in body.get_locals_reader()? {
                    locals += u64::from(group?.0);
                    ensure!(locals <= MAX_LOCALS, "local count");
                }
                ensure!(budget >= locals, "instruction budget");
                budget -= locals;
                let mut ops = body.get_operators_reader()?;
                while !ops.eof() {
                    ensure!(budget > 0, "instruction budget");
                    budget -= 1;
                    ops.read()?;
                }
            }
            DataSection(s) => ensure!(s.count() <= MAX_DATA_SEGMENTS, "data segments"),
            ElementSection(s) => ensure!(s.count() <= MAX_ELEMENT_SEGMENTS, "element segments"),
            _ => {}
        }
    }
    match profile {
        Profile::SdkCore => ensure!(metadata.len() == 0, "missing core metadata"),
        Profile::StrippedCore => ensure!(exports == 4, "missing core exports"),
        Profile::Component => ensure!(
            modules == 1 && exports == 1 && lifts == 1 && core_instances == 1,
            "agent shape"
        ),
    }
    // WIT decoding alone does not validate function bodies.
    let profile = (WasmFeatures::WASM2 - WasmFeatures::SIMD) | WasmFeatures::COMPONENT_MODEL;
    Validator::new_with_features(profile).validate_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_DATA_SEGMENTS, MAX_ELEMENT_SEGMENTS, MAX_FUNCTION_BYTES, MAX_FUNCTIONS, MAX_GLOBALS,
        MAX_LOCALS, MAX_MEMORY, MAX_TABLE, MAX_TYPE_BYTES, MAX_TYPES, SDK_METADATA, check,
        check_core,
    };
    use wasm_encoder::{
        Component, CustomSection, Encode, Module, NestedComponentSection, RawSection,
    };

    fn rejected(module: &[u8], reason: &str) {
        assert_eq!(check_core(module).unwrap_err().to_string(), reason);
        assert_eq!(crate::componentize(module).unwrap_err().to_string(), reason);
    }

    fn module(id: u8, data: &[u8]) -> Vec<u8> {
        let mut module = Module::new();
        module.section(&RawSection { id, data });
        module.finish()
    }

    fn leb(n: u64) -> Vec<u8> {
        let mut out = Vec::new();
        n.encode(&mut out);
        out
    }

    // One function body of exactly `size` bytes: its i32 locals, then `nop`
    // up to the final `end`.
    fn body(size: u64, locals: u64) -> Vec<u8> {
        let mut body = match locals {
            0 => vec![0],
            n => [vec![1], leb(n), vec![0x7f]].concat(),
        };
        body.resize(size as usize - 1, 0x01);
        body.push(0x0b);
        [leb(size), body].concat()
    }

    // A module that declares and defines these numbers of functions, all
    // with the same encoded body.
    fn functions(declared: u64, defined: u64, body: &[u8]) -> Vec<u8> {
        let mut module = Module::new();
        module
            .section(&RawSection {
                id: 3,
                data: &[leb(declared), vec![0; declared as usize]].concat(),
            })
            .section(&RawSection {
                id: 10,
                data: &[leb(defined), body.repeat(defined as usize)].concat(),
            });
        module.finish()
    }

    #[test]
    fn rejects_core_limits_before_metadata_decoding() {
        for (id, data, reason) in [
            (2, &[1, 1, b'm', 1, b'f', 0, 0][..], "core import"),
            (7, &[65], "core export complexity"),
            (8, &[0], "start function"),
        ] {
            rejected(&module(id, data), reason);
        }

        // At each limit every section is read and only the missing SDK
        // metadata stops the module. One more is refused by that limit.
        let empty = body(2, 0);
        let cases: [(u64, &dyn Fn(u64) -> Vec<u8>, &str); 10] = [
            (
                MAX_TYPES.into(),
                &|n: u64| module(1, &leb(n)),
                "core type complexity",
            ),
            (
                MAX_TYPE_BYTES,
                &|n: u64| module(1, &[leb(1), vec![0; n as usize - 1]].concat()),
                "core type complexity",
            ),
            (
                MAX_FUNCTIONS.into(),
                &|n: u64| functions(n, n, &empty),
                "function count",
            ),
            (
                MAX_TABLE as u64,
                &|n: u64| module(4, &[vec![1, 0x70, 0], leb(n)].concat()),
                "table limit",
            ),
            (
                MAX_MEMORY / 65536,
                &|n: u64| module(5, &[vec![1, 0], leb(n)].concat()),
                "memory profile",
            ),
            (
                MAX_GLOBALS.into(),
                &|n: u64| module(6, &leb(n)),
                "global count",
            ),
            (
                MAX_ELEMENT_SEGMENTS.into(),
                &|n: u64| module(9, &leb(n)),
                "element segments",
            ),
            (
                MAX_FUNCTION_BYTES,
                &|n: u64| functions(1, 1, &body(n, 0)),
                "function size",
            ),
            (
                MAX_LOCALS,
                &|n: u64| functions(1, 1, &body(8, n)),
                "local count",
            ),
            (
                MAX_DATA_SEGMENTS.into(),
                &|n: u64| module(11, &leb(n)),
                "data segments",
            ),
        ];
        for (limit, build, reason) in cases {
            rejected(&build(limit), "missing core metadata");
            rejected(&build(limit + 1), reason);
        }
    }

    // The parser reports each function body as its own item, so the item
    // limit follows the function limit. Custom sections are the cheapest items.
    #[test]
    fn item_limit_follows_function_limit() {
        let items = 2 * MAX_FUNCTIONS as usize + 4096;
        let component = |sections: usize| {
            let mut bytes = b"\0asm\x0d\0\x01\0".to_vec();
            for _ in 0..sections {
                bytes.extend([0, 1, 0]);
            }
            bytes
        };
        // The header and the end are items too.
        assert_eq!(
            check(&component(items - 2)).unwrap_err().to_string(),
            "agent shape"
        );
        assert_eq!(
            check(&component(items - 1)).unwrap_err().to_string(),
            "section count"
        );
    }

    #[test]
    fn rejects_nested_world_even_with_pinned_name_and_size() {
        let (name, length, _) = SDK_METADATA[0];
        let mut nested = Component::new();
        for _ in 0..54 {
            let mut outer = Component::new();
            outer.section(&NestedComponentSection(&nested));
            nested = outer;
        }
        nested.section(&CustomSection {
            name: "".into(),
            data: vec![0; 33].into(),
        });
        let data = nested.finish();
        assert_eq!(data.len(), length);
        rejected(&Module::new().finish(), "missing core metadata");
        for section_name in [name, "component-type", "producers", "name"] {
            let mut module = Module::new();
            module.section(&CustomSection {
                name: section_name.into(),
                data: data.as_slice().into(),
            });
            rejected(&module.finish(), "unapproved core metadata");
        }
    }

    #[cfg(feature = "reference-tests")]
    #[test]
    fn requires_both_exact_sdk_worlds_once() {
        use wasm_encoder::Section;
        use wasmparser::{Parser, Payload};

        let paper = include_bytes!("../../../target/wasm32-unknown-unknown/guest/paper_index.wasm");
        let probe =
            include_bytes!("../../../target/wasm32-unknown-unknown/guest/runtime_probe.wasm");
        for core in [paper.as_slice(), probe.as_slice()] {
            check_core(core).unwrap();
            for item in Parser::new(0).parse_all(core) {
                if let Payload::CustomSection(section) = item.unwrap() {
                    let mut changed = core.to_vec();
                    changed[section.data_offset() as usize] ^= 1;
                    rejected(&changed, "unapproved core metadata");

                    let mut duplicate = core.to_vec();
                    CustomSection {
                        name: section.name().into(),
                        data: section.data().into(),
                    }
                    .append_to(&mut duplicate);
                    rejected(&duplicate, "unexpected core custom section");
                }
            }
        }
    }
}
