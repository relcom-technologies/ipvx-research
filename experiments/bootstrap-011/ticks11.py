"""Adapt a bounded integer millisecond clock to the laboratory BCP seconds API."""


def seconds(ms):
    """Preserve ordering on the ms grid and exact shifts by whole seconds.

    The input is elapsed local time, not UTC. Its high 32 seconds bits and
    20 fractional bits fit exactly in a binary64 significand. Reserve a
    further bit for additions such as the Core's 300-second session lease.
    The original integer is still required for subsecond policy decisions.
    """
    if type(ms) is not int or not 0 <= ms < 1000*(1 << 32):
        raise ValueError("elapsed milliseconds")
    return ((ms << 20)//1000)/(1 << 20)


def sample(epoch, ms):
    return dict(now=epoch+ms//1000, monotonic=seconds(ms), clock_trusted=True)
