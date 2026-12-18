//! Limits on the code and locals of one program, checked through the public
//! entry point. Kept outside the library so that the worker's bytes do not
//! depend on its tests.
use bunker_wasm::{MAX_COMPONENT_BYTES, componentize};
use wasm_encoder::{Encode, Module, RawSection};

// The worker's limits, as in src/preflight.rs.
const MAX_CODE_BYTES: u64 = 48 * 1024 * 1024;
const MAX_FUNCTION_BYTES: u64 = 4 * 1024 * 1024;
const MAX_LOCALS: u64 = 50_000;

// Every limit below is checked before the SDK metadata, so a module that
// passes them all is refused for that metadata instead.
const PASSED: &str = "missing core metadata";

fn reason(module: &[u8]) -> String {
    componentize(module).unwrap_err().to_string()
}

fn leb(n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    n.encode(&mut out);
    out
}

// One function body of exactly `size` bytes: its i32 locals, then `nop` up
// to the final `end`.
fn body(size: u64, locals: u64) -> Vec<u8> {
    let mut body = match locals {
        0 => vec![0],
        n => [vec![1], leb(n), vec![0x7f]].concat(),
    };
    body.resize(size as usize - 1, 0x01);
    body.push(0x0b);
    [leb(size), body].concat()
}

// A module that declares and defines one function for each encoded body.
fn bodies(list: &[Vec<u8>]) -> Vec<u8> {
    let count = list.len() as u64;
    let mut module = Module::new();
    module
        .section(&RawSection {
            id: 3,
            data: &[leb(count), vec![0; list.len()]].concat(),
        })
        .section(&RawSection {
            id: 10,
            data: &[leb(count), list.concat()].concat(),
        });
    module.finish()
}

// All function bodies together may hold MAX_CODE_BYTES. Bodies of the
// largest size reach it exactly; one more small body is refused.
#[test]
fn total_code_is_capped() {
    let count = (MAX_CODE_BYTES / MAX_FUNCTION_BYTES) as usize;
    assert_eq!(count as u64 * MAX_FUNCTION_BYTES, MAX_CODE_BYTES);
    let mut list = vec![body(MAX_FUNCTION_BYTES, 0); count];
    assert_eq!(reason(&bodies(&list)), PASSED);
    list.push(body(2, 0));
    assert_eq!(reason(&bodies(&list)), "code size");
}

// Declared locals are charged to the instruction budget with the operators,
// so a small program cannot name very many of them.
#[test]
fn locals_are_charged_to_the_instruction_budget() {
    let budget = MAX_COMPONENT_BYTES as u64;
    // body(8, MAX_LOCALS): five bytes declare the locals, then nop, nop and
    // end. Each such body costs its locals and three operators.
    assert_eq!(leb(MAX_LOCALS).len(), 3);
    let full = body(8, MAX_LOCALS);
    let each = MAX_LOCALS + 3;
    let count = budget / each;
    let rest = budget - count * each;
    // The last body declares with a two-byte count: four bytes, then three
    // nops and end, so four operators.
    let last = rest - 4;
    assert_eq!(leb(last).len(), 2);
    let program = |locals: u64| {
        let mut list = vec![full.clone(); count as usize];
        list.push(body(8, locals));
        bodies(&list)
    };
    // Locals plus operators equal the budget exactly.
    assert_eq!(reason(&program(last)), PASSED);
    assert_eq!(reason(&program(last + 1)), "instruction budget");

    // More than 64 Mi locals in total, in a program of about 12 KiB.
    let over = budget / MAX_LOCALS + 1;
    assert!(over * MAX_LOCALS > budget);
    let small = bodies(&vec![full.clone(); over as usize]);
    assert!(small.len() < 16 * 1024);
    assert_eq!(reason(&small), "instruction budget");

    // A small program that was slow to compile before locals were charged:
    // 20,000 functions with 49,999 locals each.
    assert_eq!(
        reason(&bodies(&vec![body(8, 49_999); 20_000])),
        "instruction budget"
    );
}

// One local more than MAX_LOCALS in a single function is refused for its
// own reason, before the budget.
#[test]
fn locals_per_function_are_capped() {
    assert_eq!(reason(&bodies(&[body(8, MAX_LOCALS)])), PASSED);
    assert_eq!(reason(&bodies(&[body(8, MAX_LOCALS + 1)])), "local count");
}
