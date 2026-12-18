// local-python-v1 runs checked signed 32-bit arithmetic on wasm32.
// All possible pairwise sums, differences and products fit in long long.
#include "bunker.h"

_Static_assert(sizeof(int) == 4 && (-1 >> 1) == -1, "wasm32 arithmetic required");

static int integer(long long n) {
    if (n < -2147483648LL || n > 2147483647LL) __builtin_trap();
    return (int)n;
}

static int local(int value, int bound) {
    if (!bound) __builtin_trap();
    return value;
}

static int index_of(int n, int len) {
    if (n < 0) n += len;
    if (n < 0 || n >= len) __builtin_trap();
    return n;
}

static byte as_byte(int n) {
    if (n < 0 || n > 255) __builtin_trap();
    return (byte)n;
}

// Python rounds division down. Its remainder has the divisor's sign.
static int floor_div(long long a, long long b) {
    if (!b) __builtin_trap();
    long long q = a / b;
    if (a % b && (a < 0) != (b < 0)) --q;
    return integer(q);
}

static int modulo(long long a, long long b) {
    if (!b) __builtin_trap();
    long long r = a % b;
    if (r && (a < 0) != (b < 0)) r += b;
    return integer(r);
}

static int shift_left(int n, int count) {
    if (count < 0 || (n && count > 31)) __builtin_trap();
    return n ? integer((long long)n * (1LL << count)) : 0;
}

static int shift_right(int n, int count) {
    if (count < 0) __builtin_trap();
    return n >> (count > 31 ? 31 : count);
}
