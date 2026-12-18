// AssemblyScript-only canonical ABI for agent.wit. The host gives each event
// a fresh instance, so the bump allocator lives for exactly one call.
import { lookup } from "../paper";

export function cabi_realloc(old: usize, oldSize: usize, align: usize, size: usize): usize {
  if (align == 0 || align > 16 || (align & (align - 1)) != 0 || size > 262144) unreachable();
  if (size == 0) return align;
  return oldSize == 0 ? heap.alloc(size) : heap.realloc(old, size);
}

function failure(kind: u8): usize {
  const pointer = heap.alloc(36);
  memory.fill(pointer, 0, 36);
  store<u8>(pointer, 1);
  store<u8>(pointer + 4, kind);
  return pointer;
}

// WIT validates strings, but the payload is a list of arbitrary bytes.
// Reject overlong sequences, surrogates, truncation and out-of-range scalars
// before using the unchecked UTF-8 conversion in the AssemblyScript runtime.
function validText(p: usize, n: usize): bool {
  const end = p + n;
  while (p < end) {
    if (end - p >= 8 && (load<u64>(p) & 0x8080808080808080) == 0) {
      p += 8;
      continue;
    }
    const a = load<u8>(p++);
    if (a < 0x80) continue;
    if (a < 0xc2 || a > 0xf4) return false;
    const extra: usize = a < 0xe0 ? 1 : a < 0xf0 ? 2 : 3;
    if (end - p < extra) return false;
    const b = load<u8>(p);
    if ((a == 0xe0 && b < 0xa0) || (a == 0xed && b > 0x9f) ||
        (a == 0xf0 && b < 0x90) || (a == 0xf4 && b > 0x8f)) return false;
    for (let i: usize = 0; i < extra; i++) {
      if ((load<u8>(p++) & 0xc0) != 0x80) return false;
    }
  }
  return true;
}

export function handle(
  _id: usize, idLength: usize, kind: i32,
  route: usize, routeLength: usize, payload: usize, size: usize,
  caused: i32, _cause: usize, _causeLength: usize, _revision: u64,
  _state: usize, stateLength: usize,
): usize {
  if (kind != 3) return failure(1);
  if (!idLength || caused || stateLength || size > 262144 || !validText(payload, size)) return failure(0);
  const reply = lookup(String.UTF8.decodeUnsafe(route, routeLength), String.UTF8.decodeUnsafe(payload, size));
  if (reply === null) return failure(1);
  const data = String.UTF8.encode(reply);
  if (data.byteLength > 65536) return failure(0);
  // result::ok at byte zero, then next-state=None, reply=Some(bytes),
  // effects=[] with four-byte aligned canonical wasm32 pointers.
  const decision = heap.alloc(36);
  memory.fill(decision, 0, 36);
  store<u8>(decision + 16, 1);
  store<usize>(decision + 20, changetype<usize>(data));
  store<usize>(decision + 24, data.byteLength);
  return decision;
}

export function post_handle(_pointer: usize): void {
  // The host discards the entire instance immediately after post-return.
}
