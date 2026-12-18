// Restricted byte-handler runtime for emitted ECMAScript. Each unsupported
// index or integer conversion traps before a C load, store or narrowing cast.
#include "bunker.h"

static size32 index_of(double n, size32 len) {
    if (!(n >= 0.0 && n < len) || n != (size32)n) __builtin_trap();
    return (size32)n;
}

static int reply_len(double n) {
    if (!(n >= -3.0 && n <= BUNKER_REPLY_MAX) || n != (int)n) __builtin_trap();
    return (int)n;
}

static long long integer(double n) {
    if (!(n >= -9007199254740991.0 && n <= 9007199254740991.0)) __builtin_trap();
    return (long long)n;
}

static size32 bits(double n) {
    return (size32)integer(n);
}

static double remainder(double a, double b) {
    long long i = integer(a), j = integer(b);
    if (i != a || j != b || !j) __builtin_trap();
    long long r = i % j;
    return r == 0 ? __builtin_copysign(0.0, a) : (double)r;
}
