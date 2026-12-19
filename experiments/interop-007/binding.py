"""Local C99 interface for the lab and offline checks. Load a trusted build only."""
from ctypes import (CDLL, c_int, c_size_t, c_uint, c_uint64, c_void_p, create_string_buffer)
from pathlib import Path


def uint(x, bits):
    if type(x) is not int or not 0 <= x < (1 << bits):
        raise ValueError("integer outside binding")
    return x


def load(path):
    if not Path(path).is_absolute():
        raise ValueError("use an absolute library path")
    lib = CDLL(str(path))
    ptr = c_void_p
    for func, out, args in (
        (lib.ix_new, ptr, [c_uint, c_uint, c_uint64, ptr, ptr, ptr]),
        (lib.ix_grant, c_int, [ptr, c_uint64, c_uint64]),
        (lib.ix_current, c_int, [ptr, c_uint64]),
        (lib.ix_frame, c_int, [ptr, c_uint, c_uint64, ptr, c_size_t, ptr, c_size_t]),
        (lib.ix_free, None, [ptr]),
    ):
        func.restype, func.argtypes = out, args
    bounded = getattr(lib, "ix_new_bounded", None)
    if bounded is not None:
        bounded.restype = ptr
        bounded.argtypes = [*lib.ix_new.argtypes, c_uint64]
    return lib


class Relay:
    def __init__(self, path, lane, index, total, nodes, context, keys, *, hard_until=None):
        self.lib = load(path)
        if (len(nodes) != 8 or type(context) is not bytes or len(context) != 32 or
                type(keys) is not bytes or len(keys) != 128):
            raise ValueError("incorrect provisioned buffer")
        ids = bytes(uint(n, 8) for n in nodes)
        args = (uint(lane, 32), uint(index, 32), uint(total, 64), ids, context, keys)
        if hard_until is None:
            self.r = self.lib.ix_new(*args)
        else:
            if type(hard_until) is not int or not 1 <= hard_until <= 190_000_000:
                raise ValueError("invalid hard deadline")
            bounded = getattr(self.lib, "ix_new_bounded", None)
            if bounded is None:
                raise ValueError("relay lacks bounded creation")
            self.r = bounded(*args, hard_until)
        if not self.r:
            raise ValueError("creation rejected")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.lib.ix_free(self.r)
        self.r = None

    def grant(self, now, until):
        if self.lib.ix_grant(self.r, uint(now, 64), uint(until, 64)) != 1:
            raise ValueError("grant rejected")

    def current(self, now):
        return self.lib.ix_current(self.r, uint(now, 64)) == 1

    def frame(self, side, now, raw, capacity=None):
        if type(raw) is not bytes or len(raw) > 1515:
            raise ValueError("invalid input buffer")
        n = len(raw)
        cap = n if capacity is None else uint(capacity, 32)
        if cap > 1515:
            raise ValueError("invalid capacity")
        marker = b"\xa5" * (max(n, cap)+16)
        result = create_string_buffer(marker, len(marker))
        ok = self.lib.ix_frame(self.r, uint(side, 32), uint(now, 64), raw, n, result, cap)
        value = result.raw
        if ok not in (0, 1) or value[n if ok else 0:] != marker[n if ok else 0:]:
            raise RuntimeError("invalid return code or unexpected write")
        if not ok:
            raise ValueError("frame rejected")
        if n > cap:
            raise RuntimeError("oversize output")
        return value[:n]
