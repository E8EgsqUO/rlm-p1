const std = @import("std");

const Aes256 = std.crypto.core.aes.Aes256;

/// AES-256 ECB encryption of `src` into `dst`. Both slices must have the same
/// length and a multiple of 16 bytes.
pub fn encryptEcb(key: [32]u8, src: []const u8, dst: []u8) void {
    std.debug.assert(src.len == dst.len);
    std.debug.assert(src.len % 16 == 0);
    const ctx = Aes256.initEnc(key);
    var i: usize = 0;
    while (i < src.len) : (i += 16) {
        var in: [16]u8 = src[i..][0..16].*;
        var out: [16]u8 = undefined;
        ctx.encrypt(&out, &in);
        dst[i..][0..16].* = out;
    }
}

/// AES-256 ECB decryption of `src` into `dst`. Both slices must have the same
/// length and a multiple of 16 bytes.
pub fn decryptEcb(key: [32]u8, src: []const u8, dst: []u8) void {
    std.debug.assert(src.len == dst.len);
    std.debug.assert(src.len % 16 == 0);
    const ctx = Aes256.initDec(key);
    var i: usize = 0;
    while (i < src.len) : (i += 16) {
        var in: [16]u8 = src[i..][0..16].*;
        var out: [16]u8 = undefined;
        ctx.decrypt(&out, &in);
        dst[i..][0..16].* = out;
    }
}

test "AES-256 ECB roundtrip" {
    const key: [32]u8 = @splat(0);
    const plain = "0123456789abcdef";
    var ct: [16]u8 = undefined;
    var pt: [16]u8 = undefined;
    encryptEcb(key, plain, &ct);
    decryptEcb(key, &ct, &pt);
    try std.testing.expectEqualSlices(u8, plain, &pt);
}
