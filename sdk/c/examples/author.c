#include "bunker.h"

// A small deterministic author. The input selects an ASCII shift from 1 to 9.
// Only a checked digit becomes code. No network or model key is involved.
static const char prefix[] =
    "#include \"bunker.h\"\n\n"
    "int handle(const byte *route, size32 r, const byte *input, size32 n,\n"
    "           byte reply[BUNKER_REPLY_MAX]) {\n"
    "    if (r != 5 || route[0]!='s' || route[1]!='h' || route[2]!='i' ||\n"
    "        route[3]!='f' || route[4]!='t') return BUNKER_UNSUPPORTED;\n"
    "    if (n > BUNKER_REPLY_MAX) return BUNKER_MALFORMED;\n"
    "    const int shift = ";
static const char suffix[] =
    ";\n"
    "    for (size32 i = 0; i < n; ++i) {\n"
    "        byte c = input[i];\n"
    "        reply[i] = c >= 'a' && c <= 'z' ? 'a' + (c - 'a' + shift) % 26 : c;\n"
    "    }\n"
    "    return (int)n;\n"
    "}\n";

int handle(const byte *route, size32 r, const byte *input, size32 n,
           byte reply[BUNKER_REPLY_MAX]) {
    if (r != 5 || route[0]!='w' || route[1]!='r' || route[2]!='i' ||
        route[3]!='t' || route[4]!='e') return BUNKER_UNSUPPORTED;
    if (n != 1 || input[0] < '1' || input[0] > '9') return BUNKER_MALFORMED;
    size32 k = 0;
    for (size32 i = 0; i < sizeof(prefix)-1; ++i) reply[k++] = prefix[i];
    reply[k++] = input[0];
    for (size32 i = 0; i < sizeof(suffix)-1; ++i) reply[k++] = suffix[i];
    return (int)k;
}
