//! Offline trial only. One fresh module per worker process.
const std = @import("std");
const Ed25519 = std.crypto.sign.Ed25519;
comptime {
    _ = @import("portable.zig");
}

var identity: ?Ed25519.KeyPair = null;

export fn bind_identity(seed: *[32]u8, expected: *const [32]u8) c_int {
    defer std.crypto.secureZero(u8, seed);
    if (identity != null) return 0;
    const pair = Ed25519.KeyPair.generateDeterministic(seed.*) catch return 0;
    if (!std.mem.eql(u8, &pair.public_key.toBytes(), expected)) return 0;
    identity = pair;
    return 1;
}

// Private C linkage within the guest. The Wasm interface exports no signer.
export fn ipvx_sign(message: [*]const u8, len: usize, signature: *[64]u8) c_int {
    const key = identity orelse return 0;
    if (len == 0 or len > 1500) return 0;
    const signed = key.sign(message[0..len], null) catch return 0;
    signature.* = signed.toBytes();
    return 1;
}
