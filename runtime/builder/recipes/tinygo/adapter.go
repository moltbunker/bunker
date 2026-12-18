// Canonical wasm32 ABI for one stateless agent.wit request per instance.
// All persistent buffers start zeroed. No Go heap is needed.
package main

import (
	"math/bits"
	"unsafe"
)

const bunkerCapacity = 262144 + 1024

var (
	bunkerInputs [bunkerCapacity + 15]byte
	bunkerUsed   uint32
	bunkerOutput [65536]byte
	bunkerResult [9]uint32
)

func main() {}

func bunkerBase() uint32 {
	return uint32(uintptr(unsafe.Pointer(&bunkerInputs[0])))
}

//go:wasmexport bunker_alloc
func bunkerAlloc(old, oldLen, align, size uint32) uint32 {
	if old != 0 || oldLen != 0 || align > 16 || bits.OnesCount32(align) != 1 {
		panic(0)
	}
	base := bunkerBase()
	offset := ((base + bunkerUsed + align - 1) &^ (align - 1)) - base
	if offset > uint32(len(bunkerInputs)) || size > uint32(len(bunkerInputs))-offset {
		panic(0)
	}
	bunkerUsed = offset + size
	return base + offset
}

func bunkerSpan(ptr, size uint32) []byte {
	if size == 0 {
		return nil
	}
	offset := ptr - bunkerBase()
	if offset > bunkerUsed || size > bunkerUsed-offset {
		panic(0)
	}
	end := offset + size
	return bunkerInputs[offset:end:end]
}

//go:wasmexport bunker_handle
func bunkerDispatch(id, idLen, kind, route, routeLen, input, size, caused, cause, causeLen uint32,
	revision uint64, state, stateLen uint32) uint32 {
	n := -2
	if kind == 3 && idLen != 0 && caused == 0 && revision == 0 && stateLen == 0 && routeLen <= 256 && size <= 262144 {
		n = handle(bunkerSpan(route, routeLen), bunkerSpan(input, size), bunkerOutput[:])
	}
	if n < -3 || n > len(bunkerOutput) {
		panic(0)
	}
	if n < 0 {
		bunkerResult = [9]uint32{1, uint32(-n - 1)}
	} else {
		// ok, next-state=None, reply=Some(bytes), effects=[]
		bunkerResult = [9]uint32{4: 1, 5: uint32(uintptr(unsafe.Pointer(&bunkerOutput[0]))), 6: uint32(n)}
	}
	return uint32(uintptr(unsafe.Pointer(&bunkerResult[0])))
}

//go:wasmexport bunker_post
func bunkerPost(ptr uint32) {}
