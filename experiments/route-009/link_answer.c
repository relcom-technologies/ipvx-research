/* Host adapter. Copy the exercise identifier and consume one bounded
 * task record at a time. Input framing errors stop the stream with exit 2.
 * A refused local event still produces a complete answer row. */
#include "link.h"
#include <stdio.h>

int main(void)
{
    struct ipvx_links state = {0};
    uint8_t exercise[32], record[4 + 1514], answer[201];
    int first = 1;
    size_t n;

    if (fread(exercise, 1, sizeof exercise, stdin) != sizeof exercise ||
        fread(state.profile, 1, sizeof state.profile, stdin) != sizeof state.profile)
        return 2;
    while ((n = fread(record, 1, 4, stdin)) == 4) {
        size_t length = ((size_t)record[2] << 8) | record[3];
        if (length > sizeof record - 4 || fread(record + 4, 1, length, stdin) != length)
            return 2;
        ipvx_links_record(&state, record, answer);
        if (first) {
            if ((record[0] != IPVX_LINK_BOOT && record[0] != IPVX_LINK_RECOVER) ||
                answer[0] != IPVX_LINK_OK ||
                fwrite(exercise, 1, sizeof exercise, stdout) != sizeof exercise)
                return 2;
            first = 0;
        }
        if (fwrite(answer, 1, sizeof answer, stdout) != sizeof answer)
            return 2;
    }
    return (first || n || ferror(stdin) || fflush(stdout) == EOF) ? 2 : 0;
}
