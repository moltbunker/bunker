use bunker_agent::{AGENT_WIT, AGENT_WORLD};
use wit_parser::{FunctionKind, Resolve, Type, TypeDefKind, WorldItem};

#[test]
fn exact_guest_contract_has_only_the_synchronous_handler() {
    let mut resolve = Resolve::default();
    let pkg = resolve.push_str("agent.wit", AGENT_WIT).unwrap();
    let world = resolve.select_world(&[pkg], Some("agent")).unwrap();
    let world = &resolve.worlds[world];
    assert_eq!(resolve.id_of_name(pkg, &world.name), AGENT_WORLD);
    assert!(world.imports.is_empty());
    assert_eq!(world.exports.len(), 1);
    let Some(WorldItem::Interface { id, .. }) = world.exports.values().next() else {
        panic!("the agent must export the handler interface");
    };
    assert_eq!(
        resolve.id_of(*id).as_deref(),
        Some("moltbunker:runtime/handler@0.1.0")
    );
    let api = &resolve.interfaces[*id];
    assert_eq!(api.functions.len(), 1);
    let handle = &api.functions["handle"];
    assert_eq!(handle.kind, FunctionKind::Freestanding);
    let named = |name: &str| Type::Id(api.types[name]);
    assert_eq!(handle.params.len(), 2);
    assert_eq!(handle.params[0].ty, named("event"));
    assert_eq!(handle.params[1].ty, named("snapshot"));
    let Some(Type::Id(result)) = handle.result else {
        panic!("handle must have a result");
    };
    let TypeDefKind::Result(result) = &resolve.types[result].kind else {
        panic!("handle must distinguish decisions from failures");
    };
    assert_eq!(result.ok, Some(named("decision")));
    assert_eq!(result.err, Some(named("failure")));
}

#[test]
fn decision_preserves_optional_bytes_and_effects() {
    let mut resolve = Resolve::default();
    let pkg = resolve.push_str("agent.wit", AGENT_WIT).unwrap();
    let handler = resolve.packages[pkg].interfaces["handler"];
    let types = &resolve.interfaces[handler].types;
    let TypeDefKind::Record(decision) = &resolve.types[types["decision"]].kind else {
        panic!("expected decision record");
    };
    assert_eq!(
        resolve.types[types["bytes"]].kind,
        TypeDefKind::List(Type::U8)
    );
    assert_eq!(decision.fields.len(), 3);
    for (field, (name, expected)) in decision.fields.iter().zip([
        ("next-state", TypeDefKind::Option(Type::Id(types["bytes"]))),
        ("reply", TypeDefKind::Option(Type::Id(types["bytes"]))),
        ("effects", TypeDefKind::List(Type::Id(types["effect"]))),
    ]) {
        assert_eq!(field.name, name);
        let Type::Id(id) = field.ty else {
            panic!("unexpected field type")
        };
        assert_eq!(resolve.types[id].kind, expected);
    }
}
