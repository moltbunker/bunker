// Canonical wasm32 ABI for a single stateless agent.wit request.
// Each call owns a fresh instance. No allocation or reply survives it.
#include "bunker.h"

_Static_assert(sizeof(void *) == 4 && sizeof(size32) == 4, "wasm32 only");
static _Alignas(16) byte inputs[262144 + 1024];
static size32 used;
static byte output[BUNKER_REPLY_MAX];
static size32 result[9];

__attribute__((export_name("cabi_realloc")))
size32 allocate(size32 old, size32 old_len, size32 align, size32 len) {
    if (old || old_len || !align || align > 16 || (align & (align - 1)))
        __builtin_trap();
    size32 offset = (used + align - 1) & ~(align - 1);
    if (offset > sizeof(inputs) || len > sizeof(inputs) - offset)
        __builtin_trap();
    used = offset + len;
    return (size32)(inputs + offset);
}

__attribute__((export_name("moltbunker:runtime/handler@0.1.0#handle")))
size32 dispatch(size32 id, size32 id_len, size32 kind, const byte *route,
                size32 route_len, const byte *input, size32 len,
                size32 caused, size32 cause, size32 cause_len,
                unsigned long long revision, size32 state, size32 state_len) {
    int n = BUNKER_UNSUPPORTED;
    if (kind == 3 && id_len && !caused && !revision && !state_len &&
        route_len <= 256 && len <= 262144)
        n = handle(route, route_len, input, len, output);
    if (n < BUNKER_TEMPORARY || n > (int)BUNKER_REPLY_MAX)
        __builtin_trap();
    if (n < 0) {
        result[0] = 1;
        result[1] = (size32)(-n - 1);
    } else {
        // ok, next-state=None, reply=Some(bytes), effects=[]
        result[4] = 1;
        result[5] = (size32)output;
        result[6] = (size32)n;
    }
    return (size32)result;
}

__attribute__((export_name("cabi_post_moltbunker:runtime/handler@0.1.0#handle")))
void post_return(size32 ptr) { (void)ptr; }
