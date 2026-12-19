#include "attempt.h"

typedef char ipvx_attempt_size_check[sizeof(struct ipvx_attempt) == 33 ? 1 : -1];

void ipvx_attempt_clear(struct ipvx_attempt *slot)
{
    size_t i;
    if (!slot)
        return;
    slot->expected = 0;
    for (i = 0; i < sizeof slot->binding; ++i)
        slot->binding[i] = 0;
}

static int valid_reply(uint8_t reply)
{
    return reply == IPVX_CHALLENGE || reply == IPVX_CONFIRM;
}

int ipvx_attempt_start(struct ipvx_attempt *slot, uint8_t reply,
                       const uint8_t binding[32])
{
    size_t i;
    if (!slot || !binding || !valid_reply(reply))
        return 0;
    for (i = 0; i < sizeof slot->binding; ++i)
        slot->binding[i] = binding[i];
    slot->expected = reply;
    return 1;
}

int ipvx_attempt_matches(const struct ipvx_attempt *slot, uint8_t reply,
                         const uint8_t binding[32])
{
    size_t i;
    if (!slot || !binding || !valid_reply(reply) || slot->expected != reply)
        return 0;
    for (i = 0; i < sizeof slot->binding; ++i)
        if (slot->binding[i] != binding[i])
            return 0;
    return 1;
}

int ipvx_attempt_complete(struct ipvx_attempt *slot, uint8_t reply,
                          const uint8_t binding[32])
{
    if (!ipvx_attempt_matches(slot, reply, binding))
        return 0;
    ipvx_attempt_clear(slot);
    return 1;
}
