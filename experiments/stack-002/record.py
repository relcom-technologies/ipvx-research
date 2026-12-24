"""Domain-separated endpoint statements for public test evidence only."""
from bcp.wire import fixed, uint


def statement(stage, checkpoint, nft, identity, size, checksum):
    tag = {"start": b"\x01", "result": b"\x02"}[stage]
    return (b"IPvX STACK-002 endpoint evidence v1\0" + tag + fixed(checkpoint, 32)
            + uint(nft, 32) + fixed(identity, 16) + uint(size, 8) + fixed(checksum, 32))
