/* Host adapter for the ROUTE-009 device exercise. Read the binary task
 * on stdin, write the exercise ID and the result of every step on stdout. */
#include "attempt.h"
#include <stdio.h>

int main(void)
{
    struct ipvx_attempt ports[4];
    uint8_t exercise[32], step[35];
    unsigned count = 0;
    size_t length;

    if (fread(exercise, 1, sizeof exercise, stdin) != sizeof exercise ||
        fwrite(exercise, 1, sizeof exercise, stdout) != sizeof exercise)
        return 2;
    while ((length = fread(step, 1, sizeof step, stdin)) == sizeof step) {
        struct ipvx_attempt *slot = step[1] < count ? &ports[step[1]] : NULL;
        int ok;
        unsigned i;

        if (step[0] != 0 && !count)
            return 2;
        switch (step[0]) {
        case 0:
            count = step[1];
            if (!count || count > 4)
                return 2;
            for (i = 0; i < 4; ++i)
                ipvx_attempt_clear(&ports[i]);
            ok = 1;
            break;
        case 1:
            ok = ipvx_attempt_start(slot, step[2], step + 3);
            break;
        case 2:
            ok = ipvx_attempt_matches(slot, step[2], step + 3);
            break;
        case 3:
            ok = ipvx_attempt_complete(slot, step[2], step + 3);
            break;
        default:
            return 2;
        }
        if (putchar(ok) == EOF || fwrite(ports, 1, sizeof ports, stdout) != sizeof ports)
            return 2;
    }
    return (!count || length || ferror(stdin) || fflush(stdout) == EOF) ? 2 : 0;
}
