#![cfg(feature = "typescript-guest-tests")]
//! Run each trusted, portable SDK example in a fresh test process. These are
//! Wasmtime timings, excluding process startup, IPC and the Mac supervisor.

use bunker_wasm::{
    CompiledAgent, Fault, Limits,
    handler::{Decision, Event, EventKind, Failure, Snapshot},
    validate_agent,
};
use sha2::{Digest, Sha256};
use std::{env, process::Command, time::Instant};
use wasm_encoder::{ComponentImportSection, ComponentSection, ComponentTypeRef, TypeBounds};
use wasmparser::{Parser, Payload, Validator};

const RUST: &[u8] = include_bytes!("../../../target/paper-index.component.wasm");
const TYPESCRIPT: &[u8] = include_bytes!("../../../target/paper-typescript.component.wasm");
const LIMITS: Limits = Limits {
    wasm_memory_bytes: 64 << 20,
    fuel: 10_000_000,
    wall_ms: 1000,
    reply_bytes: 65_536,
    state_bytes: 0,
    effects_per_event: 0,
};

fn request(route: &str, data: &[u8]) -> Event {
    Event {
        id: "request-1".into(),
        kind: EventKind::Request,
        route: route.into(),
        payload: data.to_vec(),
        caused_by: None,
    }
}

fn reply(result: Result<Result<Decision, Failure>, Fault>, expected: &[u8]) {
    let decision = result.unwrap().unwrap();
    assert_eq!(decision.reply.as_deref(), Some(expected));
    assert!(decision.next_state.is_none() && decision.effects.is_empty());
}

fn inspect(name: &str, bytes: &[u8]) {
    validate_agent(bytes).unwrap();
    let (mut depth, mut imports, mut core_bytes, mut initial_pages) = (0, 0u32, 0u64, 0u64);
    for payload in Parser::new(0).parse_all(bytes) {
        match payload.unwrap() {
            Payload::Version { .. } => depth += 1,
            Payload::End(_) => depth -= 1,
            // The component adapter can refer to its enclosing types. It
            // cannot add imports to the world or its embedded core module.
            Payload::ComponentImportSection(section) if depth == 1 => imports += section.count(),
            Payload::ImportSection(section) => imports += section.count(),
            Payload::ModuleSection {
                unchecked_range, ..
            } => core_bytes += unchecked_range.end - unchecked_range.start,
            Payload::MemorySection(section) => {
                for memory in section {
                    initial_pages += memory.unwrap().initial;
                }
            }
            _ => {}
        }
    }
    assert_eq!(imports, 0);
    assert!(core_bytes > 0 && initial_pages > 0);
    println!(
        "guest-check {name} component_bytes={} core_bytes={core_bytes} imports={imports} initial_pages={initial_pages} sha256={:x}",
        bytes.len(),
        Sha256::digest(bytes)
    );

    // Keep the modified component structurally valid so the test exercises
    // the import policy instead of simply rejecting broken binary encoding.
    let mut extra = bytes.to_vec();
    ComponentImportSection::new()
        .import(
            "new-capability",
            ComponentTypeRef::Type(TypeBounds::SubResource),
        )
        .append_to_component(&mut extra);
    Validator::new().validate_all(&extra).unwrap();
    assert!(validate_agent(&extra).is_err());
    assert!(matches!(
        CompiledAgent::compile(&extra),
        Err(Fault::InvalidArtifact)
    ));
}

fn exercise(name: &str, bytes: &[u8]) {
    let empty = Snapshot {
        revision: 0,
        data: vec![],
    };
    let search = request("search", b"search");
    let start = Instant::now();
    let mut guest = CompiledAgent::compile(bytes).unwrap();
    let compiled = start.elapsed();
    let start = Instant::now();
    let result = guest.invoke(LIMITS, &search, &empty);
    let first = start.elapsed();
    println!(
        "guest-check {name} cold_compile_us={} first_invoke_us={}",
        compiled.as_micros(),
        first.as_micros()
    );
    reply(result, b"p002\np003");
    inspect(name, bytes);

    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../tests/fixtures/papers.json")).unwrap();
    for case in cases {
        let input = request(
            case["route"].as_str().unwrap(),
            case["input"].as_str().unwrap().as_bytes(),
        );
        let result = guest.invoke(LIMITS, &input, &empty);
        if let Some(expected) = case["reply"].as_str() {
            reply(result, expected.as_bytes());
        } else {
            assert_eq!(case["failure"], "unsupported");
            assert!(matches!(result, Ok(Err(Failure::Unsupported))));
        }
    }
    // Rust trim follows Unicode White_Space. A BOM is data, unlike JS trim.
    for (input, expected) in [
        ("\u{85}\u{a0}\u{2003}SeArCh\u{202f}\u{3000}", "p002\np003"),
        ("\u{feff}search", ""),
        ("\t\r\n", ""),
    ] {
        reply(
            guest.invoke(LIMITS, &request("search", input.as_bytes()), &empty),
            expected.as_bytes(),
        );
    }
    for bytes in [
        &[0xff][..],
        &[0xc0, 0xaf],
        &[0xed, 0xa0, 0x80],
        &[0xf0, 0x9f],
    ] {
        let result = guest.invoke(LIMITS, &request("search", bytes), &empty);
        assert!(matches!(result, Ok(Err(Failure::Malformed))), "{bytes:?}");
    }
    for input in [
        request("document", b" p002 "),
        request("SEARCH", b"search"),
        Event {
            kind: EventKind::Timer,
            ..request("search", b"search")
        },
    ] {
        assert!(matches!(
            guest.invoke(LIMITS, &input, &empty),
            Ok(Err(Failure::Unsupported))
        ));
    }
    for input in [
        request(&"a".repeat(257), b""),
        Event {
            id: String::new(),
            ..request("search", b"")
        },
        Event {
            caused_by: Some("unrelated".into()),
            ..request("search", b"")
        },
    ] {
        assert_eq!(
            guest.invoke(LIMITS, &input, &empty).unwrap_err(),
            Fault::InvalidInput
        );
    }
    let full = request("search", &vec![b'a'; 262_144]);
    let response = guest.invoke(LIMITS, &full, &empty);
    // Record the measured budget difference explicitly. Never treat a trap
    // on either guest as equivalent to an empty reply under these limits.
    if name == "rust" {
        assert_eq!(response.unwrap_err(), Fault::Limit);
        println!("guest-check rust full_input=limited");
    } else {
        reply(response, b"");
        println!("guest-check typescript full_input=empty_reply");
    }
    // Diagnostic only. Demonstrate equivalent lookup semantics in a new
    // test invocation with the same fuel and a longer interpreter deadline.
    // The provider policy and all acceptance cases stay unchanged.
    let diagnostic = Limits {
        wall_ms: 15_000,
        ..LIMITS
    };
    reply(guest.invoke(diagnostic, &full, &empty), b"");
    let too_large = request("search", &vec![b'a'; 262_145]);
    let state = Snapshot {
        revision: 1,
        data: vec![1],
    };
    for (limits, input, snapshot) in [
        (LIMITS, &too_large, &empty),
        (LIMITS, &search, &state),
        (Limits { fuel: 1, ..LIMITS }, &search, &empty),
        (
            Limits {
                wasm_memory_bytes: 65_535,
                ..LIMITS
            },
            &search,
            &empty,
        ),
        (
            Limits {
                reply_bytes: 8,
                ..LIMITS
            },
            &search,
            &empty,
        ),
    ] {
        assert_eq!(
            guest.invoke(limits, input, snapshot).unwrap_err(),
            Fault::Limit,
            "{limits:?}"
        );
        reply(guest.invoke(LIMITS, &search, &empty), b"p002\np003");
    }
}

#[test]
fn paper_guest_compatibility() {
    const CHILD: &str = "BUNKER_SDK03_TEST_GUEST";
    assert_eq!(
        format!("{:x}", Sha256::digest(TYPESCRIPT)),
        include_str!("../../../sdk/typescript/guest/component.sha256").trim()
    );
    match env::var(CHILD).as_deref() {
        Ok("rust") => return exercise("rust", RUST),
        Ok("typescript") => return exercise("typescript", TYPESCRIPT),
        Err(env::VarError::NotPresent) => {}
        _ => panic!("unknown guest fixture"),
    }
    assert_eq!(
        format!("{:x}", Sha256::digest(RUST)),
        include_str!("../../../sdk/rust/paper-index/component.sha256").trim()
    );
    assert_ne!(Sha256::digest(RUST), Sha256::digest(TYPESCRIPT));
    for name in ["rust", "typescript"] {
        let result = Command::new(env::current_exe().unwrap())
            .env_clear()
            .env(CHILD, name)
            .args(["--exact", "paper_guest_compatibility", "--nocapture"])
            .output()
            .unwrap();
        let output = String::from_utf8(result.stdout).unwrap();
        for line in output.lines() {
            if let Some((_, metric)) = line.split_once("guest-check ") {
                println!("guest-check {metric}");
            }
        }
        assert!(
            result.status.success() && output.contains(&format!("guest-check {name} component_bytes=")),
            "{name} guest failed\n{output}\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
