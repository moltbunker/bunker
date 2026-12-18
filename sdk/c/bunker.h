#ifndef BUNKER_AGENT_H
#define BUNKER_AGENT_H

typedef unsigned char byte;
typedef unsigned int size32;

#define BUNKER_REPLY_MAX 65536u
#define BUNKER_MALFORMED (-1)
#define BUNKER_UNSUPPORTED (-2)
#define BUNKER_TEMPORARY (-3)

// Inputs are byte spans, never zero-terminated. Return the number of bytes
// written to reply or one of the negative failures. Zero is an empty reply.
int handle(const byte *route, size32 route_len, const byte *input,
           size32 input_len, byte reply[BUNKER_REPLY_MAX]);

#endif
