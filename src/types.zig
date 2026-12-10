const std = @import("std");
const Keccak256 = std.crypto.hash.sha3.Keccak256;

pub const Address = [20]u8;
pub const Hash = [32]u8;

pub const zero_address: Address = @splat(0);
pub const zero_hash: Hash = @splat(0);

pub fn keccak256(data: []const u8) Hash {
    var out: Hash = undefined;
    Keccak256.hash(data, &out, .{});
    return out;
}

pub fn formatHex(bytes: []const u8, out: []u8) []const u8 {
    const hex_chars = "0123456789abcdef";
    std.debug.assert(out.len >= bytes.len * 2 + 2);
    out[0] = '0';
    out[1] = 'x';
    for (bytes, 0..) |b, i| {
        out[2 + i * 2] = hex_chars[b >> 4];
        out[2 + i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out[0 .. 2 + bytes.len * 2];
}

pub fn parseHex(comptime len: usize, hex: []const u8) ![len]u8 {
    const s = if (std.mem.startsWith(u8, hex, "0x") or std.mem.startsWith(u8, hex, "0X"))
        hex[2..]
    else
        hex;
    if (s.len != len * 2) return error.InvalidHexLength;
    var out: [len]u8 = undefined;
    for (0..len) |i| {
        out[i] = try std.fmt.parseInt(u8, s[i * 2 .. i * 2 + 2], 16);
    }
    return out;
}

pub fn addressFromIndex(idx: u64) Address {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, idx, .big);
    const h = keccak256(&buf);
    var addr: Address = undefined;
    @memcpy(&addr, h[12..32]);
    return addr;
}

pub fn resourceId(addr: Address, slot: ?u32) u32 {
    var buf: [24]u8 = undefined;
    @memcpy(buf[0..20], &addr);
    if (slot) |s| {
        std.mem.writeInt(u32, buf[20..24], s, .big);
    } else {
        @memset(buf[20..24], 0);
    }
    const h = keccak256(&buf);
    return std.mem.readInt(u32, h[0..4], .big);
}

pub const Account = struct {
    balance: u128 = 0,
    nonce: u64 = 0,
    storage_val: u64 = 0,
};

pub const Transaction = struct {
    from: Address,
    to: Address,
    amount: u64,
    nonce: u64,
    /// Optional persistent storage slot (creates R/W dependency if present)
    storage_slot: ?u32 = null,
    /// Optional transient storage slot (TLOAD/TSTORE: does NOT create cross-tx dependency)
    transient_slot: ?u32 = null,
    /// Deterministic Keccak-256 hash of transaction fields
    tx_hash: Hash = zero_hash,
    /// Real L2 txs carry a signature; when `signed`, the stateless stage runs Ed25519 verify.
    signed: bool = false,
    pubkey: [32]u8 = @splat(0),
    sig: [64]u8 = @splat(0),

    pub fn computeHash(self: *const Transaction) Hash {
        var buf: [20 + 20 + 8 + 8 + 5 + 5]u8 = undefined;
        @memcpy(buf[0..20], &self.from);
        @memcpy(buf[20..40], &self.to);
        std.mem.writeInt(u64, buf[40..48], self.amount, .big);
        std.mem.writeInt(u64, buf[48..56], self.nonce, .big);
        buf[56] = if (self.storage_slot != null) 1 else 0;
        std.mem.writeInt(u32, buf[57..61], self.storage_slot orelse 0, .big);
        buf[61] = if (self.transient_slot != null) 1 else 0;
        std.mem.writeInt(u32, buf[62..66], self.transient_slot orelse 0, .big);
        return keccak256(&buf);
    }

    pub fn withHash(self: Transaction) Transaction {
        var copy = self;
        copy.tx_hash = copy.computeHash();
        return copy;
    }
};

pub const ExecutionMode = enum {
    sequential,
    batch_wal,
    prefetch_pipeline,
    sealevel_parallel,
    monad_async,

    pub fn label(self: ExecutionMode) []const u8 {
        return switch (self) {
            .sequential => "Sequential (Baseline)",
            .batch_wal => "Batch + WAL + LSM Netting",
            .prefetch_pipeline => "Prefetch + Pipeline",
            .sealevel_parallel => "Sealevel + BAL Parallel",
            .monad_async => "Monad Async Execution",
        };
    }

    pub fn fromString(s: []const u8) ?ExecutionMode {
        if (std.mem.eql(u8, s, "sequential")) return .sequential;
        if (std.mem.eql(u8, s, "batch_wal")) return .batch_wal;
        if (std.mem.eql(u8, s, "prefetch_pipeline")) return .prefetch_pipeline;
        if (std.mem.eql(u8, s, "sealevel_parallel")) return .sealevel_parallel;
        if (std.mem.eql(u8, s, "monad_async")) return .monad_async;
        return null;
    }
};

pub const AccessEntry = struct {
    address: Address,
    storage_slot: ?u32,
    post_balance: u128,
    post_nonce: u64,
    post_storage_val: u64,
    was_written: bool,
};

pub const BlockHeader = struct {
    number: u64,
    parent_hash: Hash,
    state_root: Hash,
    tx_root: Hash,
    difficulty_bits: u8,
    nonce: u64 = 0,
    block_hash: Hash = zero_hash,

    pub fn computeHash(self: *const BlockHeader) Hash {
        var buf: [8 + 32 + 32 + 32 + 1 + 8]u8 = undefined;
        std.mem.writeInt(u64, buf[0..8], self.number, .big);
        @memcpy(buf[8..40], &self.parent_hash);
        @memcpy(buf[40..72], &self.state_root);
        @memcpy(buf[72..104], &self.tx_root);
        buf[104] = self.difficulty_bits;
        std.mem.writeInt(u64, buf[105..113], self.nonce, .big);
        return keccak256(&buf);
    }

    pub fn meetsDifficulty(hash: Hash, difficulty_bits: u8) bool {
        if (difficulty_bits == 0) return true;
        const full_bytes = difficulty_bits / 8;
        const rem_bits: u3 = @intCast(difficulty_bits % 8);
        for (0..full_bytes) |i| {
            if (hash[i] != 0) return false;
        }
        if (rem_bits > 0) {
            const mask: u8 = @as(u8, 0xff) << @intCast(8 - @as(u4, rem_bits));
            if ((hash[full_bytes] & mask) != 0) return false;
        }
        return true;
    }

    /// Seals the block by finding a nonce whose Keccak-256 header hash satisfies difficulty_bits.
    pub fn seal(self: *BlockHeader) void {
        self.nonce = 0;
        while (true) : (self.nonce += 1) {
            const h = self.computeHash();
            if (meetsDifficulty(h, self.difficulty_bits)) {
                self.block_hash = h;
                return;
            }
        }
    }
};

pub const ExecutionStats = struct {
    mode: ExecutionMode,
    tx_count: usize,
    succeeded: usize,
    failed: usize,
    elapsed_ns: u64,
    publish_ns: u64,
    tps: f64,
    state_root: Hash,
    tx_root: Hash,
    parent_hash: Hash,
    block_hash: Hash,
    block_nonce: u64,
    conflicts_detected: usize,
    parallel_waves: usize,
    netted_ops: usize,
    wal_entries_written: usize,
    superblock_commits: usize,
    bal_entries: usize,
    transient_ops_ignored: usize,
};

test "keccak256 and hex roundtrip" {
    const addr = addressFromIndex(1);
    var buf: [42]u8 = undefined;
    const hex = formatHex(&addr, &buf);
    try std.testing.expectEqual(@as(usize, 42), hex.len);
    const parsed = try parseHex(20, hex);
    try std.testing.expectEqualSlices(u8, &addr, &parsed);
}
