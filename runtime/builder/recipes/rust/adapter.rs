//! One request per Wasmtime instance. This module owns the canonical ABI
//! memory. The supplied handler gets safe slices and returns a byte count.
#![no_std]

use core::arch::wasm32::unreachable;
use core::slice;

#[forbid(unsafe_code)]
mod agent;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unreachable()
}

const CAPACITY: usize = 262144 + 1024;
const MAX_REPLY: usize = 65536;

#[repr(align(16))]
struct Arena([u8; CAPACITY]);

static mut INPUTS: Arena = Arena([0; CAPACITY]);
static mut USED: usize = 0;
static mut OUTPUT: [u8; MAX_REPLY] = [0; MAX_REPLY];
static mut RESULT: [u32; 9] = [0; 9];

#[unsafe(export_name = "cabi_realloc")]
unsafe extern "C" fn allocate(old: u32, old_len: u32, align: usize, len: usize) -> *mut u8 {
    if old != 0 || old_len != 0 || align > 16 || !align.is_power_of_two() {
        unreachable()
    }
    // The host serially lowers the event and snapshot into disjoint regions.
    unsafe {
        let offset = (USED + align - 1) & !(align - 1);
        if offset > CAPACITY || len > CAPACITY - offset {
            unreachable()
        }
        USED = offset + len;
        (&raw mut INPUTS.0).cast::<u8>().add(offset)
    }
}

unsafe fn span<'a>(data: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    // Reject pointers outside the allocation even for calls from the guest.
    let base = unsafe { (&raw const INPUTS.0).cast::<u8>() };
    let offset = (data as usize).wrapping_sub(base as usize);
    if offset > CAPACITY || len > CAPACITY - offset {
        unreachable()
    }
    unsafe { slice::from_raw_parts(base.add(offset), len) }
}

#[unsafe(export_name = "moltbunker:runtime/handler@0.1.0#handle")]
unsafe extern "C" fn dispatch(
    _id: u32,
    id_len: u32,
    kind: u32,
    route: *const u8,
    route_len: usize,
    input: *const u8,
    len: usize,
    caused: u32,
    _cause: u32,
    _cause_len: u32,
    revision: u64,
    _state: u32,
    state_len: u32,
) -> *const u32 {
    let mut result = [0u32; 9];
    if kind == 3
        && id_len != 0
        && caused == 0
        && revision == 0
        && state_len == 0
        && route_len <= 256
        && len <= 262144
    {
        // Distinct static buffers and no re-entrant imports in this profile.
        let (route, input) = unsafe { (span(route, route_len), span(input, len)) };
        let output = (&raw mut OUTPUT).cast::<u8>();
        let n = agent::handle(route, input, unsafe {
            slice::from_raw_parts_mut(output, MAX_REPLY)
        });
        if n > MAX_REPLY {
            unreachable()
        }
        // ok, next-state=None, reply=Some(bytes), effects=[]
        result[4] = 1;
        result[5] = output as u32;
        result[6] = n as u32;
    } else {
        // err(unsupported)
        result[0] = 1;
        result[1] = 1;
    }
    unsafe { RESULT = result };
    (&raw const RESULT).cast::<u32>()
}

#[unsafe(export_name = "cabi_post_moltbunker:runtime/handler@0.1.0#handle")]
extern "C" fn post_return(_result: u32) {}
