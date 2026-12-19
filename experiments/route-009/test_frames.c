/* Host-only check of the WIRE-001 adapter on complete recorded transcripts.
 * Input consists of one profile followed by HELLO, CHALLENGE, CONFIRM triples.
 * The caller has already grouped the frames by handshake. */
#include "attempt.h"
#include <stdio.h>

int main(void)
{
    uint8_t profile[32], frame[402];
    struct ipvx_view view;
    unsigned count = 0;
    size_t n;

    if (fread(profile, 1, sizeof profile, stdin) != sizeof profile)
        return 2;
    while ((n = fread(frame, 1, 282, stdin)) == 282) {
        struct ipvx_attempt initiator = {0}, responder = {0};
        if (ipvx_parse(frame, n, profile, &view) != IPVX_PARSED ||
            view.kind != IPVX_HELLO ||
            !ipvx_attempt_start(&initiator, IPVX_CHALLENGE, ipvx_initiator_nonce(&view)))
            return 1;
        /* Recycle the same buffer for all three frames. */
        if (fread(frame, 1, sizeof frame, stdin) != sizeof frame ||
            ipvx_parse(frame, sizeof frame, profile, &view) != IPVX_PARSED ||
            view.kind != IPVX_CHALLENGE ||
            !ipvx_attempt_matches(&initiator, IPVX_CHALLENGE, ipvx_initiator_nonce(&view)) ||
            !ipvx_attempt_start(&responder, IPVX_CONFIRM, view.session))
            return 1;
        if (fread(frame, 1, sizeof frame, stdin) != sizeof frame ||
            ipvx_parse(frame, sizeof frame, profile, &view) != IPVX_PARSED ||
            view.kind != IPVX_CONFIRM ||
            !ipvx_attempt_complete(&initiator, IPVX_CHALLENGE, ipvx_initiator_nonce(&view)) ||
            !ipvx_attempt_complete(&responder, IPVX_CONFIRM, view.session))
            return 1;
        if (fwrite(view.session, 1, 32, stdout) != 32)
            return 2;
        ++count;
    }
    return (!count || n || ferror(stdin) || fflush(stdout) == EOF) ? 2 : 0;
}
