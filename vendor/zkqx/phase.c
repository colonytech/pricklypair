/* each process owns one 4096-byte qbit register. each call handles one
 * complete frame, most significant bit first. the public schedule adds
 * no secrecy. dropped bits or mismatched frame boundaries corrupt output.
 * the caller must authenticate recovered bytes before accepting them. */
#include "qbit.h"
#include <limits.h>
#include <stddef.h>

_Static_assert(CHAR_BIT == 8, "the link uses octets");
#define RADIX UINT64_C(1000000000000000)
#define LAST (RADIX - 1)

int phase_init(void) {
    if (q_bytes() != 4096) return Q_INVALID;
    return q_init(RADIX, 0, 0);
}

static int frame(unsigned char *data, size_t len, int receive) {
    if ((!data && len) || phase_init() != Q_OK) return Q_INVALID;
    unsigned previous = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned output = 0;
        for (unsigned mask = 0x80u; mask; mask >>= 1) {
            const unsigned input = !!(data[i] & mask);
            /* both sides toggle on the first, third, fifth and seventh
             * bits. only the sender also toggles for a set input bit. */
            if ((mask & 0xaau) && q_gate(Q_Z, LAST, LAST) != Q_OK)
                return Q_INVALID;
            if (!receive && input && q_gate(Q_Z, LAST, LAST) != Q_OK)
                return Q_INVALID;
            const int even = q_even(0, 0);
            if (even != 0 && even != 2) return Q_INVALID;
            unsigned bit = (even == 0);
            if (receive) {
                const unsigned difference = input ^ bit;
                bit = difference ^ previous;
                previous = difference;
            }
            output = (output << 1) | bit;
        }
        data[i] = (unsigned char)output;
    }
    return Q_OK;
}

int phase_encode(unsigned char *data, size_t len) {
    return frame(data, len, 0);
}

int phase_decode(unsigned char *data, size_t len) {
    return frame(data, len, 1);
}
