#include "bunker.h"

static int matches(const byte *route, size32 len, const char *word) {
    for (size32 i = 0; i < len; ++i)
        if (!word[i] || route[i] != (byte)word[i]) return 0;
    return word[len] == 0;
}

// Reverse raw bytes or uppercase ASCII letters, preserving all other bytes.
int handle(const byte *route, size32 route_len, const byte *input,
           size32 len, byte reply[BUNKER_REPLY_MAX]) {
    if (len > BUNKER_REPLY_MAX) return BUNKER_MALFORMED;
    if (matches(route, route_len, "reverse")) {
        for (size32 i = 0; i < len; ++i) reply[i] = input[len - i - 1];
    } else if (matches(route, route_len, "upper")) {
        for (size32 i = 0; i < len; ++i) {
            byte c = input[i];
            reply[i] = c >= 'a' && c <= 'z' ? c - 32 : c;
        }
    } else return BUNKER_UNSUPPORTED;
    return (int)len;
}
