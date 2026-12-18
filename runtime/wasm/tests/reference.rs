//! Exercise the real compiled and packed SDK guest, never a stand-in.
use bunker_wasm::{
    bindings::{
        Agent,
        exports::moltbunker::runtime::handler::{Event, EventKind, Failure, Snapshot},
    },
    componentize, validate_agent,
};
use sha2::{Digest, Sha256};
use wasmtime::{
    Config, Engine, Store,
    component::{Component, Linker},
};

const GUEST: &[u8] = include_bytes!("../../../target/paper-index.component.wasm");
const CORE: &[u8] = include_bytes!("../../../target/wasm32-unknown-unknown/guest/paper_index.wasm");

fn check_digest() {
    let digest = include_str!("../../../sdk/rust/paper-index/component.sha256").trim();
    assert_eq!(format!("{:x}", Sha256::digest(GUEST)), digest);
}

#[test]
fn packaging_is_deterministic_and_matches_the_exact_world() {
    check_digest();
    assert_eq!(componentize(CORE).unwrap(), GUEST);
    validate_agent(GUEST).unwrap();
    assert!(validate_agent(CORE).is_err());
    assert!(componentize(GUEST).is_err());
}

#[test]
fn guest_matches_public_corpus_and_fails_closed() {
    check_digest();
    let engine = Engine::new(Config::new().consume_fuel(true)).unwrap();
    let component = Component::from_binary(&engine, GUEST).unwrap();
    let mut store = Store::new(&engine, ());
    store.set_fuel(100_000_000).unwrap();
    let instance = Agent::instantiate(&mut store, &component, &Linker::new(&engine)).unwrap();
    let mut invoke = |route: &str, payload: &[u8]| {
        let input = Event {
            id: "fixture-1".into(),
            kind: EventKind::Request,
            route: route.into(),
            payload: payload.to_vec(),
            caused_by: None,
        };
        let empty = Snapshot {
            revision: 0,
            data: vec![],
        };
        instance
            .moltbunker_runtime_handler()
            .call_handle(&mut store, &input, &empty)
            .unwrap()
    };
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../tests/fixtures/papers.json")).unwrap();
    for case in cases {
        let result = invoke(
            case["route"].as_str().unwrap(),
            case["input"].as_str().unwrap().as_bytes(),
        );
        if let Some(reply) = case["reply"].as_str() {
            let decision = result.unwrap();
            assert_eq!(decision.reply.as_deref(), Some(reply.as_bytes()));
            assert!(decision.next_state.is_none() && decision.effects.is_empty());
        } else {
            assert_eq!(case["failure"], "unsupported");
            assert!(matches!(result, Err(Failure::Unsupported)));
        }
    }
    assert!(matches!(invoke("search", &[0xff]), Err(Failure::Malformed)));
    assert!(matches!(
        invoke("document", &vec![0; 262145]),
        Err(Failure::Malformed)
    ));
}

use bunker_wasm::{CompiledAgent, Fault, Limits, handler::Effect};

const LIMITS: Limits = Limits {
    wasm_memory_bytes: 64 * 1024 * 1024,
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

fn empty() -> Snapshot {
    Snapshot {
        revision: 0,
        data: vec![],
    }
}

const PROBE: &[u8] =
    include_bytes!("../../../target/wasm32-unknown-unknown/guest/runtime_probe.wasm");

fn probe() -> CompiledAgent {
    CompiledAgent::compile(&componentize(PROBE).unwrap()).unwrap()
}

#[test]
fn public_guest_runs_inside_bounded_host() {
    check_digest();
    let mut guest = CompiledAgent::compile(GUEST).unwrap();
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../tests/fixtures/papers.json")).unwrap();
    for case in cases {
        let input = request(
            case["route"].as_str().unwrap(),
            case["input"].as_str().unwrap().as_bytes(),
        );
        let response = guest.invoke(LIMITS, &input, &empty()).unwrap();
        if let Some(reply) = case["reply"].as_str() {
            let outcome = response.unwrap();
            assert!(outcome.effects.is_empty() && outcome.next_state.is_none());
            assert_eq!(outcome.reply.as_deref(), Some(reply.as_bytes()));
        } else {
            assert!(matches!(response, Err(Failure::Unsupported)));
        }
    }
}

// A program compiled once and stored must behave exactly like a fresh compile.
// A file that is not a stored form of this engine is refused, not executed.
#[test]
#[allow(unsafe_code)]
fn stored_form_matches_fresh_compile() {
    let form = CompiledAgent::prepare(GUEST).unwrap();
    let path = std::env::temp_dir().join(format!("bunker-stored-{}", std::process::id()));
    std::fs::write(&path, &form).unwrap();
    // SAFETY: the file holds what `prepare` just returned and stays unchanged.
    let mut stored = unsafe { CompiledAgent::load(&std::fs::File::open(&path).unwrap()) }.unwrap();
    let mut fresh = CompiledAgent::compile(GUEST).unwrap();
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../tests/fixtures/papers.json")).unwrap();
    for case in cases {
        let input = request(
            case["route"].as_str().unwrap(),
            case["input"].as_str().unwrap().as_bytes(),
        );
        let (a, b) = (
            stored.invoke(LIMITS, &input, &empty()).unwrap(),
            fresh.invoke(LIMITS, &input, &empty()).unwrap(),
        );
        match (a, b) {
            (Ok(a), Ok(b)) => assert_eq!(a.reply, b.reply),
            (Err(a), Err(b)) => assert_eq!(a, b),
            _ => panic!("stored and fresh results differ"),
        }
    }
    for wrong in [GUEST, &form[..form.len() / 2], b"".as_slice()] {
        std::fs::write(&path, wrong).unwrap();
        // SAFETY: Wasmtime checks the header and refuses these before any use.
        let refused = unsafe { CompiledAgent::load(&std::fs::File::open(&path).unwrap()) };
        assert!(matches!(refused, Err(Fault::InvalidArtifact)));
    }
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        CompiledAgent::prepare(b"not a program"),
        Err(Fault::InvalidArtifact)
    ));
}

#[test]
fn fresh_memory_after_success_and_quota_traps() {
    let mut guest = probe();
    let fresh = |guest: &mut CompiledAgent| {
        let reply = guest
            .invoke(LIMITS, &request("memory", &[]), &empty())
            .unwrap()
            .unwrap()
            .reply;
        assert_eq!(reply, Some(vec![0]));
    };
    fresh(&mut guest);
    fresh(&mut guest);
    for (limits, route) in [
        (Limits { fuel: 1, ..LIMITS }, "memory"),
        (
            Limits {
                wasm_memory_bytes: 65536,
                ..LIMITS
            },
            "memory",
        ),
        (
            Limits {
                wasm_memory_bytes: 2 << 20,
                ..LIMITS
            },
            "grow",
        ),
        (
            Limits {
                fuel: 1_000_000_000,
                wall_ms: 20,
                ..LIMITS
            },
            "loop",
        ),
        (
            Limits {
                reply_bytes: 0,
                ..LIMITS
            },
            "memory",
        ),
        (LIMITS, "effect"),
    ] {
        let outcome = guest.invoke(limits, &request(route, &[]), &empty());
        assert_eq!(
            outcome.unwrap_err(),
            Fault::Limit,
            "route {route}, {limits:?}"
        );
        fresh(&mut guest);
    }
}

#[test]
fn borrowed_outputs_preserve_presence_and_effects() {
    let mut guest = probe();
    let outcome = guest
        .invoke(LIMITS, &request("empty-write", &[]), &empty())
        .unwrap()
        .unwrap();
    assert_eq!(outcome.next_state, Some(vec![]));
    assert_eq!(outcome.reply, None);
    let response = guest
        .invoke(
            Limits {
                effects_per_event: 1,
                ..LIMITS
            },
            &request("effect", b"data"),
            &empty(),
        )
        .unwrap()
        .unwrap();
    let [Effect::Send(command)] = response.effects.as_slice() else {
        panic!("unexpected effect");
    };
    assert_eq!(command.binding, "test");
    assert_eq!(command.payload, b"data");
}

#[test]
fn well_formed_but_incompatible_components_are_rejected() {
    use wasm_encoder::{
        ComponentExportKind, ComponentExportSection, ComponentImportSection, ComponentSection,
        ComponentTypeRef, TypeBounds,
    };
    let mut import = GUEST.to_vec();
    ComponentImportSection::new()
        .import(
            "new-capability",
            ComponentTypeRef::Type(TypeBounds::SubResource),
        )
        .append_to_component(&mut import);

    let mut export = GUEST.to_vec();
    ComponentExportSection::new()
        .export("an-extra-export", ComponentExportKind::Instance, 0, None)
        .append_to_component(&mut export);

    let replace = |old: &[u8], new: &[u8]| {
        let mut bytes = GUEST.to_vec();
        let indices: Vec<_> = bytes
            .windows(old.len())
            .enumerate()
            .filter_map(|(i, part)| (part == old).then_some(i))
            .collect();
        assert!(!indices.is_empty());
        for i in indices {
            bytes[i..i + old.len()].copy_from_slice(new);
        }
        bytes
    };

    for bytes in [
        import,
        export,
        replace(
            b"moltbunker:runtime/handler@0.1.0",
            b"moltbunker:runtime/handler@0.2.0",
        ),
        replace(b"reply", b"other"),
    ] {
        wasmparser::Validator::new().validate_all(&bytes).unwrap();
        assert!(matches!(
            CompiledAgent::compile(&bytes),
            Err(Fault::InvalidArtifact)
        ));
    }
}

#[test]
fn malformed_or_native_artifacts_fail_before_execution() {
    use bunker_wasm::MAX_COMPONENT_BYTES;
    let mut too_big = GUEST.to_vec();
    too_big.resize(MAX_COMPONENT_BYTES + 1, 0);
    for bytes in [
        &[][..],
        CORE,
        &GUEST[..GUEST.len() - 1],
        b"\x7fELF",
        &too_big,
    ] {
        assert!(matches!(
            CompiledAgent::compile(bytes),
            Err(Fault::InvalidArtifact)
        ));
    }
}

#[test]
fn memory_probe_really_persists_within_one_store() {
    // Positive control for the fresh Store test. Reusing the same instance
    // should expose the previous byte. Only use the known test fixture here.
    // Rust 1.93 links two groups of internal functions in the opposite
    // order on Linux amd64. Pin each build of this test-only guest. The
    // public paper-index guest has a single platform-independent digest.
    let expected = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "90752e29ddd0b87607d70956b60e70afb71bc460b98a9dad7f95b089abbdeaf4"
    } else {
        "7fe010256f266f7dd275b850a138fff6114cbf2b5c2c21264e823552454f4b38"
    };
    assert_eq!(format!("{:x}", Sha256::digest(PROBE)), expected);
    let mut config = Config::new();
    config.target("pulley64").unwrap().consume_fuel(true);
    let engine = Engine::new(&config).unwrap();
    let component = Component::from_binary(&engine, &componentize(PROBE).unwrap()).unwrap();
    let mut store = Store::new(&engine, ());
    store.set_fuel(100_000_000).unwrap();
    let guest = Agent::instantiate(&mut store, &component, &Linker::new(&engine)).unwrap();
    for byte in [0, 42] {
        let response = guest
            .moltbunker_runtime_handler()
            .call_handle(&mut store, &request("memory", &[]), &empty())
            .unwrap()
            .unwrap();
        assert_eq!(response.reply, Some(vec![byte]));
    }
}

#[test]
fn deadline_on_one_engine_does_not_interrupt_another() {
    use std::{
        sync::Barrier,
        thread,
        time::{Duration, Instant},
    };
    let mut looping = probe();
    let mut active = probe();
    let ready = Barrier::new(2);
    thread::scope(|scope| {
        let blocked = scope.spawn(|| {
            ready.wait();
            let start = Instant::now();
            let limits = Limits {
                wall_ms: 20,
                fuel: 1_000_000_000,
                ..LIMITS
            };
            let result = looping.invoke(limits, &request("loop", &[]), &empty());
            assert_eq!(result.unwrap_err(), Fault::Limit);
            assert!(start.elapsed() < Duration::from_secs(2));
        });
        ready.wait();
        for _ in 0..8 {
            let outcome = active
                .invoke(LIMITS, &request("echo", b"healthy"), &empty())
                .unwrap()
                .unwrap();
            assert_eq!(outcome.reply.as_deref(), Some(b"healthy".as_slice()));
        }
        blocked.join().unwrap();
    });
}

#[test]
fn aggregate_effect_size_and_inbound_ceilings() {
    let mut guest = probe();
    let limit = Limits {
        effects_per_event: 5,
        fuel: 100_000_000,
        ..LIMITS
    };
    let allowed = request("bulk", &vec![0; 200_000]);
    let response = guest.invoke(limit, &allowed, &empty()).unwrap().unwrap();
    assert_eq!(response.effects.len(), 5);
    for size in [220_000, 262_145] {
        let result = guest.invoke(limit, &request("bulk", &vec![0; size]), &empty());
        assert_eq!(result.unwrap_err(), Fault::Limit);
    }
    let mut event = request("echo", &[]);
    event.caused_by = Some("unrelated".into());
    assert_eq!(
        guest.invoke(LIMITS, &event, &empty()).unwrap_err(),
        Fault::InvalidInput
    );
}
