const std = @import("std");
const Io = std.Io;
const keys = @import("keys.zig");
const aes = @import("aes256.zig");

const rlmsign_template = @embedFile("assets/rlmsign.exe");

// ---------------------------------------------------------------------------
// RLM 12 / RLM 13 constants
// ---------------------------------------------------------------------------

const BLOB_SIZE: usize = 240;

// RLM 13 stores the ISV public key inside a 240-byte AES-256-ECB blob:
//   plaintext = [1-byte DER length][DER DSA public key][padding]
// The key below is the 32-byte constant appended after the AES Rcon table in
// the statically linked RLM AES module; it is the same in slm.exe and
// SimericsMP+.exe. We also try to locate it dynamically via the S-box/Rcon
// table layout, so a future build that rotates this constant will still work.
const RLM13_AES_KEY_FALLBACK = [32]u8{
    0x33, 0x0f, 0xd3, 0x45, 0xf5, 0x28, 0xe3, 0x9a,
    0x5e, 0x2b, 0xda, 0x13, 0x6a, 0x4e, 0x73, 0xcb,
    0xed, 0x80, 0xaf, 0x5e, 0xea, 0x82, 0x8b, 0xa6,
    0xd0, 0xa3, 0xa6, 0x8d, 0xd0, 0x18, 0xff, 0xac,
};

const SBOX_PREFIX = [16]u8{
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
};

const RCON = [40]u8{
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02,
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08,
    0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x20,
    0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x80,
    0x00, 0x00, 0x00, 0x1b, 0x00, 0x00, 0x00, 0x36,
};

// Offsets inside the embedded rlmsign.exe (RLM v11.3, 0x80c00 bytes).
const RLMSIGN_SIZE: usize = 0x80c00;
const OFFSET_KEY_AREA: usize = 0x5d698;
const OFFSET_PUBKEY: usize = 0x5d798;
const OFFSET_KEY_AREA_END: usize = 0x5d87b;
const OFFSET_ISV: usize = 0x6e878;
const OFFSET_ISVKEY: usize = 0x6e888;
const OFFSET_ISVKEY_END: usize = 0x6e9a8;

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

const IsvInfo = struct {
    name: []const u8,
    key: []const u8,
};

const Node = struct {
    filename: []const u8,
    filesize: usize,
    offset: usize,
    pubkey: []const u8,
    pubkeylen: usize,
    isvname: []const u8,
    isvkey: []const u8,
    encrypted: bool = false,
    blob_len: usize = 0,
    enckey: [32]u8 = @splat(0),
};

const BlobCandidate = struct {
    off: usize,
};

const known_keys = [_][]const u8{
    keys.rlm_internal_pubkey_1[0..],
    keys.rlm_internal_pubkey_2[0..],
    keys.rlm_internal_pubkey_3[0..],
    keys.rlm_internal_pubkey_4[0..],
    keys.rlm_internal_pubkey_5[0..],
    keys.pubkey_223[0..],
    keys.pubkey_224[0..],
    keys.pubkey_225[0..],
    keys.pubkey_226[0..],
    keys.pubkey_227[0..],
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn isAlnum(c: u8) bool {
    return (c >= '0' and c <= '9') or
        (c >= 'A' and c <= 'Z') or
        (c >= 'a' and c <= 'z');
}

/// Return total DER key length when `b` begins with the RLM 12/13 DSA public
/// key header (`30 81 LL 02 3F|40|41`). Returns null otherwise.
fn derKeyHeader(b: []const u8) ?usize {
    if (b.len < 5) return null;
    if (b[0] != 0x30 or b[1] != 0x81) return null;
    const total = @as(usize, b[2]) + 3;
    if (total < 223 or total > 227) return null;
    if (b[3] != 0x02) return null;
    if (!(b[4] == 0x3f or b[4] == 0x40 or b[4] == 0x41)) return null;
    if (b.len < total) return null;
    return total;
}

fn isKnownKey(k: []const u8) bool {
    for (known_keys) |kk| {
        if (kk.len == k.len and std.mem.eql(u8, kk, k)) return true;
    }
    return false;
}

fn replacementPubkey(len: usize) ?[]const u8 {
    return switch (len) {
        223 => keys.pubkey_223[0..],
        224 => keys.pubkey_224[0..],
        225 => keys.pubkey_225[0..],
        226 => keys.pubkey_226[0..],
        227 => keys.pubkey_227[0..],
        else => null,
    };
}

fn replacementPrivkey(len: usize) ?[]const u8 {
    return switch (len) {
        223 => keys.priv_key_223[0..],
        224 => keys.priv_key_224[0..],
        225 => keys.priv_key_225[0..],
        226 => keys.priv_key_226[0..],
        227 => keys.priv_key_227[0..],
        else => null,
    };
}

fn validateBlobPlaintext(pt: []const u8) ?usize {
    if (pt.len < 6) return null;
    const klen: usize = pt[0];
    if (klen < 223 or klen > 227) return null;
    if (pt[1] != 0x30 or pt[2] != 0x81 or pt[3] != klen - 3) return null;
    if (pt[4] != 0x02) return null;
    if (!(pt[5] == 0x3f or pt[5] == 0x40 or pt[5] == 0x41)) return null;
    if (pt.len < 1 + klen) return null;
    return klen;
}

/// Locate the RLM 13 AES key via the S-box + Rcon table layout, or fall back
/// to the known constant if it appears in the file.
fn findRlm13AesKey(data: []const u8) ?[32]u8 {
    var start: usize = 0;
    while (std.mem.indexOfPos(u8, data, start, &SBOX_PREFIX)) |p| {
        if (p + 0x148 <= data.len) {
            if (std.mem.eql(u8, data[p + 0x100 .. p + 0x128], &RCON)) {
                var key: [32]u8 = undefined;
                @memcpy(&key, data[p + 0x128 .. p + 0x148]);
                return key;
            }
        }
        start = p + 1;
    }
    if (std.mem.indexOf(u8, data, &RLM13_AES_KEY_FALLBACK) != null) {
        return RLM13_AES_KEY_FALLBACK;
    }
    return null;
}

/// Mimic RLMPubkey's checkisvname(): walk backwards from `value` through
/// alphanumeric bytes and return the run if its length is at least 3.
fn findIsvName(data: []const u8, value: usize) ?[]const u8 {
    var i: isize = @intCast(value);
    var steps: usize = 0;
    while (steps < 32 and i >= 0) : (steps += 1) {
        const idx: usize = @intCast(i);
        if (!isAlnum(data[idx])) {
            // `value - (idx + 1) >= 2` in the original C code.
            if (value >= idx + 3) return data[idx + 1 .. value + 1];
            return null;
        }
        i -= 1;
    }
    return null;
}

/// Mimic checkisvflag(): scan for a `sig="` line, take the NUL-terminated line
/// as isvkey and look for an ISV name immediately before that line.
fn findIsvInfo(data: []const u8) ?IsvInfo {
    var search: usize = 0;
    while (std.mem.indexOfPos(u8, data, search, "sig=\"")) |sig_pos| {
        const prev_nul = std.mem.lastIndexOfScalar(u8, data[0..sig_pos], 0);
        const line_start: usize = if (prev_nul) |p| p + 1 else 0;
        const end_pos = std.mem.indexOfScalarPos(u8, data, sig_pos, 0) orelse {
            search = sig_pos + 5;
            continue;
        };
        if (line_start < data.len and data[line_start] != '<') {
            const isvkey = data[line_start..end_pos];
            if (line_start > 0) {
                var p: isize = @intCast(line_start - 1);
                while (p >= 0) : (p -= 1) {
                    const c = data[@intCast(p)];
                    if (c != 0 and c != '\n') {
                        if (findIsvName(data, @intCast(p))) |name| {
                            return .{ .name = name, .key = isvkey };
                        }
                        break;
                    }
                }
            }
        }
        search = end_pos + 1;
    }
    return null;
}

fn resolveIsv(arena: std.mem.Allocator, data: []const u8, isv_arg: []const u8) !?IsvInfo {
    if (findIsvInfo(data)) |info| {
        return IsvInfo{
            .name = try arena.dupe(u8, info.name),
            .key = try arena.dupe(u8, info.key),
        };
    }
    if (isv_arg.len > 0) {
        return IsvInfo{
            .name = try arena.dupe(u8, isv_arg),
            .key = try std.fmt.allocPrint(arena, "sig=\"{s}_default_key\"", .{isv_arg}),
        };
    }
    return null;
}

fn getBlobPlaintext(data: []const u8, full_pt: ?[]const u8, aeskey: [32]u8, off: usize) [BLOB_SIZE]u8 {
    if (full_pt) |fp| {
        if (off + BLOB_SIZE <= fp.len) {
            var tmp: [BLOB_SIZE]u8 = undefined;
            @memcpy(&tmp, fp[off .. off + BLOB_SIZE]);
            return tmp;
        }
    }
    var tmp: [BLOB_SIZE]u8 = undefined;
    aes.decryptEcb(aeskey, data[off .. off + BLOB_SIZE], &tmp);
    return tmp;
}

// ---------------------------------------------------------------------------
// Per-file analysis
// ---------------------------------------------------------------------------

fn analyzeFile(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    out: *Io.Writer,
    path: []const u8,
    data: []const u8,
    isv_arg: []const u8,
    nodes: *std.ArrayList(Node),
) !void {
    _ = io;
    try out.print("\nAnalyzing file: {s}\n", .{path});
    try out.flush();

    var have_aes = false;
    var aeskey: [32]u8 = undefined;
    var full_pt: ?[]u8 = null;
    if (findRlm13AesKey(data)) |k| {
        have_aes = true;
        aeskey = k;
        const n = data.len - (data.len % 16);
        if (n >= BLOB_SIZE) {
            const buf = try gpa.alloc(u8, n);
            aes.decryptEcb(aeskey, data[0..n], buf);
            full_pt = buf;
        }
    }
    defer if (full_pt) |b| gpa.free(b);

    // Collect all valid RLM 13 encrypted blobs. Fast path: 16-byte aligned.
    var blobs: std.ArrayList(BlobCandidate) = .empty;
    defer blobs.deinit(gpa);
    if (have_aes) {
        if (full_pt) |fp| {
            var off: usize = 0;
            while (off + BLOB_SIZE <= fp.len) : (off += 16) {
                if (validateBlobPlaintext(fp[off .. off + BLOB_SIZE]) != null) {
                    try blobs.append(gpa, .{ .off = off });
                }
            }
        }
        if (blobs.items.len == 0) {
            // Fallback for unaligned blobs.
            var off: usize = 0;
            while (off + BLOB_SIZE <= data.len) : (off += 1) {
                if (off % 16 == 0) continue;
                var block: [16]u8 = undefined;
                aes.decryptEcb(aeskey, data[off .. off + 16], &block);
                if (validateBlobPlaintext(&block) != null) {
                    var pt: [BLOB_SIZE]u8 = undefined;
                    aes.decryptEcb(aeskey, data[off .. off + BLOB_SIZE], &pt);
                    if (validateBlobPlaintext(&pt) != null) {
                        try blobs.append(gpa, .{ .off = off });
                    }
                }
            }
        }
    }

    var target_key: ?[]const u8 = null;
    var target_len: usize = 0;
    var target_isv: ?IsvInfo = null;
    var target_encrypted = false;
    var target_aeskey: [32]u8 = undefined;

    // ---- First pass: plaintext DER keys (RLM 12 style) --------------------
    try out.print("\n=== First Pass: Searching for all keys and identifying target ===\n", .{});
    var i: usize = 0;
    while (i + 5 <= data.len) {
        if (derKeyHeader(data[i..])) |publen| {
            const key = data[i .. i + publen];
            try out.print(
                "Found key at offset {d} (len: {d}, header: {X:0>2} {X:0>2} {X:0>2} {X:0>2} {X:0>2}): ",
                .{ i, publen, data[i], data[i + 1], data[i + 2], data[i + 3], data[i + 4] },
            );
            if (isKnownKey(key)) {
                try out.print("KNOWN KEY - skipping\n", .{});
            } else if (target_key == null) {
                try out.print("UNKNOWN KEY - checking for ISV info...\n", .{});
                if (try resolveIsv(arena, data, isv_arg)) |info| {
                    target_key = try arena.dupe(u8, key);
                    target_len = publen;
                    target_isv = info;
                    target_encrypted = false;
                    try out.print(">>> TARGET KEY FOUND! ISV Name: {s}\n", .{info.name});
                } else {
                    try out.print("    No valid ISV info found for this key.\n", .{});
                }
            } else {
                try out.print("UNKNOWN KEY - IGNORED (target already found)\n", .{});
            }
            i += publen;
        } else {
            i += 1;
        }
    }

    // ---- First pass: RLM 13 encrypted blobs -------------------------------
    if (target_key == null and have_aes and blobs.items.len > 0) {
        for (blobs.items) |b| {
            const pt = getBlobPlaintext(data, full_pt, aeskey, b.off);
            const klen = validateBlobPlaintext(&pt) orelse continue;
            const key = pt[1 .. 1 + klen];
            if (isKnownKey(key)) continue;
            if (try resolveIsv(arena, data, isv_arg)) |info| {
                target_key = try arena.dupe(u8, key);
                target_len = klen;
                target_isv = info;
                target_encrypted = true;
                target_aeskey = aeskey;
                try out.print(
                    "Found RLM 13 encrypted key blob at offset {d} (len: {d}): TARGET KEY\n",
                    .{ b.off, klen },
                );
                try out.print(">>> TARGET KEY FOUND! ISV Name: {s}\n", .{info.name});
                break;
            }
        }
    }

    if (target_key == null) {
        try out.print("No unknown key with ISV info found in this file.\n", .{});
        return;
    }

    // ---- Second pass: collect all instances of the target key -------------
    try out.print("\n=== Second Pass: Searching for all instances of target key ===\n", .{});
    var instance_count: usize = 0;

    i = 0;
    while (i + 5 <= data.len) {
        if (derKeyHeader(data[i..])) |publen| {
            if (publen == target_len and std.mem.eql(u8, data[i .. i + publen], target_key.?)) {
                instance_count += 1;
                try out.print("Instance {d}: Found matching target key at offset {d}\n", .{ instance_count, i });
                try nodes.append(arena, .{
                    .filename = try arena.dupe(u8, path),
                    .filesize = data.len,
                    .offset = i,
                    .pubkey = target_key.?,
                    .pubkeylen = target_len,
                    .isvname = target_isv.?.name,
                    .isvkey = target_isv.?.key,
                });
            }
            i += publen;
        } else {
            i += 1;
        }
    }

    if (have_aes) {
        for (blobs.items) |b| {
            const pt = getBlobPlaintext(data, full_pt, aeskey, b.off);
            const klen = validateBlobPlaintext(&pt) orelse continue;
            if (klen != target_len) continue;
            if (!std.mem.eql(u8, pt[1 .. 1 + klen], target_key.?)) continue;
            instance_count += 1;
            try out.print("Instance {d}: Found matching target key in RLM 13 AES blob at offset {d}\n", .{ instance_count, b.off });
            try nodes.append(arena, .{
                .filename = try arena.dupe(u8, path),
                .filesize = data.len,
                .offset = b.off,
                .pubkey = target_key.?,
                .pubkeylen = target_len,
                .isvname = target_isv.?.name,
                .isvkey = target_isv.?.key,
                .encrypted = true,
                .blob_len = BLOB_SIZE,
                .enckey = aeskey,
            });
        }
    }
    try out.print("Total instances of target key found: {d}\n", .{instance_count});
}

fn walk(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    out: *Io.Writer,
    rel_dir: []const u8,
    isv_arg: []const u8,
    nodes: *std.ArrayList(Node),
) !void {
    const open_path = if (rel_dir.len == 0) "." else rel_dir;
    var dir = Io.Dir.cwd().openDir(io, open_path, .{ .iterate = true }) catch |err| {
        try out.print("Failed to open directory {s}: {s}\n", .{ open_path, @errorName(err) });
        return;
    };
    defer dir.close(io);

    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (std.mem.eql(u8, entry.name, ".") or std.mem.eql(u8, entry.name, "..")) continue;
        const child_path = if (rel_dir.len == 0)
            try arena.dupe(u8, entry.name)
        else
            try std.Io.Dir.path.join(arena, &.{ rel_dir, entry.name });

        switch (entry.kind) {
            .directory => try walk(arena, gpa, io, out, child_path, isv_arg, nodes),
            .file => {
                if (std.mem.endsWith(u8, entry.name, "_bak")) continue;
                const data = Io.Dir.cwd().readFileAlloc(io, child_path, gpa, .unlimited) catch |err| {
                    try out.print("Failed to read file {s}, skipping: {s}\n", .{ child_path, @errorName(err) });
                    continue;
                };
                defer gpa.free(data);
                try analyzeFile(arena, gpa, io, out, child_path, data, isv_arg, nodes);
            },
            else => {},
        }
    }
}

// ---------------------------------------------------------------------------
// Output list / keygen generation / replacement
// ---------------------------------------------------------------------------

fn printNodes(out: *Io.Writer, nodes: []const Node) !void {
    try out.print("\n=== ORIGINAL Public Keys to be Replaced ===\n", .{});
    for (nodes) |node| {
        try out.print("##############################################\n", .{});
        try out.print("Filename = {s}\n", .{node.filename});
        try out.print("ISV Name = {s}\n", .{node.isvname});
        try out.print("ISV flag = {s}\n", .{node.isvkey});
        try out.print("Offset = {d}\n", .{node.offset});
        try out.print("Length = {d}\n", .{node.pubkeylen});
        if (node.encrypted) {
            try out.print("Storage = RLM 13 AES-256-ECB blob ({d} bytes)\n", .{node.blob_len});
        }
        try out.print("ORIGINAL Key Content (to be replaced) = \n", .{});
        for (node.pubkey) |b| {
            try out.print("{X:0>2}:", .{b});
        }
        try out.print("\n", .{});
    }
    try out.print("##############################################\n\n", .{});
}

fn createSign(
    arena: std.mem.Allocator,
    io: Io,
    out: *Io.Writer,
    nodes: []const Node,
) !bool {
    var first_isv: ?Node = null;
    var key_counts: [228]usize = @splat(0);
    var max_count: usize = 0;
    var most_common_len: usize = 0;

    for (nodes) |node| {
        if (node.isvname.len != 0 and first_isv == null) first_isv = node;
        key_counts[node.pubkeylen] += 1;
        if (key_counts[node.pubkeylen] > max_count) {
            max_count = key_counts[node.pubkeylen];
            most_common_len = node.pubkeylen;
        }
    }

    if (first_isv == null) {
        try out.print("Error: No valid ISV information found in files.\n", .{});
        return false;
    }

    const isv = first_isv.?.isvname;
    const isvkey = first_isv.?.isvkey;
    try out.print("\n=== REPLACEMENT Key Information ===\n", .{});
    try out.print("Using ISV information from file {s} and most common key length {d}:\n", .{ first_isv.?.filename, most_common_len });
    try out.print("##############################################\n", .{});
    try out.print("ISV Name = {s}\n", .{isv});
    try out.print("ISV Key = {s}\n", .{isvkey});
    try out.print("Length = {d}\n", .{most_common_len});

    const rep_key = replacementPubkey(most_common_len) orelse {
        try out.print("Error: Unsupported key length {d}\n", .{most_common_len});
        return false;
    };
    const priv_key = replacementPrivkey(most_common_len) orelse {
        try out.print("Error: Unsupported key length {d}\n", .{most_common_len});
        return false;
    };

    try out.print("REPLACEMENT Key Content (what keys will be replaced with) = \n", .{});
    for (rep_key) |b| try out.print("{X:0>2}:", .{b});
    try out.print("\n##############################################\n\n", .{});

    if (rlmsign_template.len != RLMSIGN_SIZE) {
        try out.print("Error: embedded rlmsign.exe has unexpected size {d}\n", .{rlmsign_template.len});
        return false;
    }

    const buf = try arena.dupe(u8, rlmsign_template[0..]);
    @memset(buf[OFFSET_KEY_AREA..OFFSET_KEY_AREA_END], 0);
    @memcpy(buf[OFFSET_KEY_AREA..][0..priv_key.len], priv_key);
    @memcpy(buf[OFFSET_PUBKEY..][0..rep_key.len], rep_key);
    // Four zero bytes separating private and public key stay zeroed.

    @memset(buf[OFFSET_ISV..OFFSET_ISVKEY_END], 0);
    const isv_write = @min(isv.len, OFFSET_ISVKEY - OFFSET_ISV);
    @memcpy(buf[OFFSET_ISV..][0..isv_write], isv[0..isv_write]);

    const isvkey_write = @min(isvkey.len, OFFSET_ISVKEY_END - OFFSET_ISVKEY);
    @memcpy(buf[OFFSET_ISVKEY..][0..isvkey_write], isvkey[0..isvkey_write]);

    const outname = try std.fmt.allocPrint(arena, "rlmsign_{s}.exe", .{isv});
    Io.Dir.cwd().writeFile(io, .{ .sub_path = outname, .data = buf }) catch |err| {
        try out.print("Failed to write {s}: {s}\n", .{ outname, @errorName(err) });
        return false;
    };
    try out.print("Keygen generated as: {s}\n", .{outname});
    return true;
}

fn replaceAll(
    arena: std.mem.Allocator,
    gpa: std.mem.Allocator,
    io: Io,
    out: *Io.Writer,
    nodes: []const Node,
) !void {
    try out.print("\nReplacing files:\n", .{});
    var idx: usize = 0;
    while (idx < nodes.len) {
        const path = nodes[idx].filename;
        var end = idx + 1;
        while (end < nodes.len and std.mem.eql(u8, nodes[end].filename, path)) end += 1;

        const orig = Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |err| {
            try out.print("Failed to read file {s}, skipping: {s}\n", .{ path, @errorName(err) });
            idx = end;
            continue;
        };
        defer gpa.free(orig);

        const bak_path = try std.fmt.allocPrint(arena, "{s}_bak", .{path});
        Io.Dir.cwd().writeFile(io, .{ .sub_path = bak_path, .data = orig }) catch |err| {
            try out.print("Failed to create backup file for {s}: {s}\n", .{ path, @errorName(err) });
            idx = end;
            continue;
        };

        const modified = try gpa.dupe(u8, orig);
        defer gpa.free(modified);

        for (nodes[idx..end]) |node| {
            const rep = replacementPubkey(node.pubkeylen) orelse {
                try out.print("Invalid pubkey length: {d}.\n", .{node.pubkeylen});
                continue;
            };
            if (!node.encrypted) {
                if (node.offset + node.pubkeylen > modified.len) continue;
                @memcpy(modified[node.offset..][0..node.pubkeylen], rep);
                try out.print("File {s} : Replace success at offset {d}!\n", .{ path, node.offset });
            } else {
                if (node.offset + BLOB_SIZE > modified.len) continue;
                var pt: [BLOB_SIZE]u8 = undefined;
                aes.decryptEcb(node.enckey, orig[node.offset..][0..BLOB_SIZE], &pt);
                const klen = validateBlobPlaintext(&pt) orelse continue;
                if (klen != node.pubkeylen or rep.len != klen) continue;
                @memcpy(pt[1..][0..klen], rep);
                var ct: [BLOB_SIZE]u8 = undefined;
                aes.encryptEcb(node.enckey, &pt, &ct);
                @memcpy(modified[node.offset..][0..BLOB_SIZE], &ct);
                try out.print("File {s} : Replace success at offset {d} (RLM 13 AES blob)!\n", .{ path, node.offset });
            }
        }

        Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = modified }) catch |err| {
            try out.print("Failed to write to output file {s}: {s}\n", .{ path, @errorName(err) });
            idx = end;
            continue;
        };
        idx = end;
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);

    var stdout_buf: [8192]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_fw.interface;
    defer out.flush() catch {};

    if (args.len < 2) {
        try out.print("Usage: {s} <ISV_NAME>\n", .{if (args.len > 0) args[0] else "rlmpubkey"});
        try out.print("In RLM 12/13, the ISV name is hidden; provide the ISV name from the license file.\n", .{});
        try out.print("Example: rlmpubkey simerics\n", .{});
        return;
    }
    const isv_arg = args[1];
    if (std.mem.eql(u8, isv_arg, "-h") or std.mem.eql(u8, isv_arg, "--help")) {
        try out.print("Usage: {s} <ISV_NAME>\n", .{if (args.len > 0) args[0] else "rlmpubkey"});
        return;
    }
    try out.print("Using ISV name from command line: {s}\n", .{isv_arg});

    var nodes: std.ArrayList(Node) = .empty;
    try walk(arena, gpa, io, out, "", isv_arg, &nodes);

    if (nodes.items.len == 0) {
        try out.print("\nNo files need to be replaced, program exit.\n", .{});
        return;
    }

    try printNodes(out, nodes.items);

    if (!try createSign(arena, io, out, nodes.items)) {
        try out.print("Failed to create signature.\n", .{});
        return;
    }

    try replaceAll(arena, gpa, io, out, nodes.items);
}
