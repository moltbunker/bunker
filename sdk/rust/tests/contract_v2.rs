//! Version 0.2 keeps the shape that makes 0.1 safe: no imports, one handler.
use wit_parser::{Resolve, WorldItem};

const V1: &str = include_str!("../../../agent.wit");
const V2: &str = include_str!("../../../protocol/wit/agent-0.2.wit");

#[test]
fn both_versions_have_no_imports_and_one_handler() {
    for (text, name) in [
        (V1, "moltbunker:runtime/handler@0.1.0"),
        (V2, "moltbunker:runtime/handler@0.2.0"),
    ] {
        let mut resolve = Resolve::default();
        let pkg = resolve.push_str("agent.wit", text).unwrap();
        let world = resolve.select_world(&[pkg], Some("agent")).unwrap();
        let world = &resolve.worlds[world];
        assert!(world.imports.is_empty());
        assert_eq!(world.exports.len(), 1);
        let Some(WorldItem::Interface { id, .. }) = world.exports.values().next() else {
            panic!("the agent must export the handler interface");
        };
        assert_eq!(resolve.id_of(*id).as_deref(), Some(name));
        let functions = &resolve.interfaces[*id].functions;
        assert_eq!(functions.len(), 1);
        assert!(functions.contains_key("handle"));
    }
}
