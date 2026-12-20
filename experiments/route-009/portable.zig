//! Pure Ed25519 verification and SHA-256 using the Zig standard library.
//! Synchronous calls for one bounded history at a time. No imported services.
const std = @import("std");
const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

var verified: c_uint = 0;
var attempts: c_uint = 0;
var digests: c_uint = 0;
var registry_hash: Sha256 = undefined;

export fn ipvx_verify(key: *const [32]u8, sig: *const [64]u8, message: [*]const u8, len: usize) c_int {
    attempts += 1;
    const pk = Ed25519.PublicKey.fromBytes(key.*) catch return 0;
    const signature = Ed25519.Signature.fromBytes(sig.*);
    signature.verify(message[0..len], pk) catch return 0;
    verified += 1;
    return 1;
}

export fn ipvx_sha256(data: [*]const u8, len: usize, digest: *[32]u8) c_int {
    Sha256.hash(data[0..len], digest, .{});
    digests += 1;
    return 1;
}

// Registry construction is separate from the per-frame totals.
export fn root_begin() void {
    registry_hash = Sha256.init(.{});
}

export fn root_add(data: [*]const u8, len: usize) void {
    registry_hash.update(data[0..len]);
}

export fn root_end(dst: *[32]u8) void {
    registry_hash.final(dst);
}

export fn frame_count(index: c_uint) c_uint {
    return switch (index) {
        3 => verified,
        4 => attempts,
        5 => digests,
        else => 0,
    };
}
