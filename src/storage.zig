const std = @import("std");
const types = @import("types.zig");
const Address = types.Address;
const Hash = types.Hash;
const Transaction = types.Transaction;

pub const WalEntry = struct {
    seq: u64,
    tx_hash: Hash,
    from: Address,
    to: Address,
    amount: u64,
    checksum: u32,

    pub fn computeChecksum(self: *const WalEntry) u32 {
        var buf: [8 + 32 + 20 + 20 + 8]u8 = undefined;
        std.mem.writeInt(u64, buf[0..8], self.seq, .big);
        @memcpy(buf[8..40], &self.tx_hash);
        @memcpy(buf[40..60], &self.from);
        @memcpy(buf[60..80], &self.to);
        std.mem.writeInt(u64, buf[80..88], self.amount, .big);
        return std.hash.Crc32.hash(&buf);
    }
};

/// Fixed-capacity circular Ring Buffer for Write-Ahead Logging (WAL).
/// Guarantees deterministic ordering without reallocations during hot batch execution.
pub const WalRingBuffer = struct {
    allocator: std.mem.Allocator,
    buffer: []WalEntry,
    capacity: usize,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    next_seq: u64 = 1,
    total_written: usize = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize) !WalRingBuffer {
        const buf = try allocator.alloc(WalEntry, capacity);
        return .{
            .allocator = allocator,
            .buffer = buf,
            .capacity = capacity,
        };
    }

    pub fn deinit(self: *WalRingBuffer) void {
        self.allocator.free(self.buffer);
    }

    pub fn append(self: *WalRingBuffer, tx: *const Transaction) u64 {
        const seq = self.next_seq;
        self.next_seq += 1;

        var entry = WalEntry{
            .seq = seq,
            .tx_hash = tx.tx_hash,
            .from = tx.from,
            .to = tx.to,
            .amount = tx.amount,
            .checksum = 0,
        };
        entry.checksum = entry.computeChecksum();

        self.buffer[self.head] = entry;
        self.head = (self.head + 1) % self.capacity;
        if (self.count == self.capacity) {
            // Overwrite oldest committed slot in ring
            self.tail = (self.tail + 1) % self.capacity;
        } else {
            self.count += 1;
        }
        self.total_written += 1;
        return seq;
    }

    /// TigerBeetle-style group commit: the whole batch is journaled in one pass with a
    /// single batch-level checksum (CRC32 over all tx hashes) instead of one CRC per entry,
    /// and without a modulo per element. Returns the first sequence number of the batch.
    pub fn appendBatch(self: *WalRingBuffer, txs: []const Transaction) u64 {
        const first_seq = self.next_seq;
        if (txs.len == 0) return first_seq;

        var crc = std.hash.Crc32.init();
        for (txs) |*tx| crc.update(&tx.tx_hash);
        const batch_checksum = crc.final();

        var head = self.head;
        var seq = first_seq;
        for (txs) |*tx| {
            self.buffer[head] = .{
                .seq = seq,
                .tx_hash = tx.tx_hash,
                .from = tx.from,
                .to = tx.to,
                .amount = tx.amount,
                .checksum = batch_checksum,
            };
            seq += 1;
            head += 1;
            if (head == self.capacity) head = 0;
        }
        self.head = head;
        self.next_seq = seq;

        const total = self.count + txs.len;
        if (total > self.capacity) {
            self.tail = (self.tail + (total - self.capacity)) % self.capacity;
            self.count = self.capacity;
        } else {
            self.count = total;
        }
        self.total_written += txs.len;
        return first_seq;
    }

    pub fn recentEntries(self: *const WalRingBuffer, allocator: std.mem.Allocator, max_items: usize) ![]WalEntry {
        const n = @min(max_items, self.count);
        const out = try allocator.alloc(WalEntry, n);
        if (n == 0) return out;
        // Return newest n entries in chronological order
        const start_offset = self.count - n;
        for (0..n) |i| {
            const idx = (self.tail + start_offset + i) % self.capacity;
            out[i] = self.buffer[idx];
        }
        return out;
    }
};

/// Redundant Superblock (A/B alternating) inspired by TigerBeetle's data file layout.
/// Never updated per individual transaction — only on batch/block commit.
pub const Superblock = struct {
    pub const magic_bytes: [4]u8 = .{ 'T', 'B', 'C', '1' };

    magic: [4]u8 = magic_bytes,
    sequence: u64 = 0,
    active_manifest_id: u64 = 0,
    free_block_bitmap: u64 = std.math.maxInt(u64), // 64 logical blocks, 1 = free
    state_root: Hash = types.zero_hash,
    checksum: Hash = types.zero_hash,

    pub fn computeChecksum(self: *const Superblock) Hash {
        var buf: [4 + 8 + 8 + 8 + 32]u8 = undefined;
        @memcpy(buf[0..4], &self.magic);
        std.mem.writeInt(u64, buf[4..12], self.sequence, .big);
        std.mem.writeInt(u64, buf[12..20], self.active_manifest_id, .big);
        std.mem.writeInt(u64, buf[20..28], self.free_block_bitmap, .big);
        @memcpy(buf[28..60], &self.state_root);
        return types.keccak256(&buf);
    }

    pub fn verify(self: *const Superblock) bool {
        if (!std.mem.eql(u8, &self.magic, &magic_bytes)) return false;
        const expected = self.computeChecksum();
        return std.mem.eql(u8, &self.checksum, &expected);
    }
};

pub const Manifest = struct {
    id: u64,
    block_mask: u64, // Bitmask of data blocks referenced by this persistent version
    state_root: Hash,
};

/// LSM MemTable that accumulates per-account net deltas in a batch.
/// If two transactions add and subtract the same amount on an account,
/// the net delta is 0 (coalesced), avoiding intermediate state writes.
pub const LsmMemTable = struct {
    pub const Delta = struct {
        balance_delta: i128 = 0,
        nonce_delta: u64 = 0,
        ops_count: usize = 0,
        last_storage_val: ?u64 = null,
    };

    entries: std.AutoHashMap(Address, Delta),
    raw_ops: usize = 0,

    pub fn init(allocator: std.mem.Allocator) LsmMemTable {
        return .{
            .entries = std.AutoHashMap(Address, Delta).init(allocator),
        };
    }

    pub fn deinit(self: *LsmMemTable) void {
        self.entries.deinit();
    }

    pub fn clear(self: *LsmMemTable) void {
        self.entries.clearRetainingCapacity();
        self.raw_ops = 0;
    }

    pub fn recordTransfer(self: *LsmMemTable, from: Address, to: Address, amount: u64, storage_val: ?u64) !void {
        self.raw_ops += 2;

        const from_res = try self.entries.getOrPut(from);
        if (!from_res.found_existing) from_res.value_ptr.* = .{};
        from_res.value_ptr.balance_delta -= @as(i128, amount);
        from_res.value_ptr.nonce_delta += 1;
        from_res.value_ptr.ops_count += 1;

        const to_res = try self.entries.getOrPut(to);
        if (!to_res.found_existing) to_res.value_ptr.* = .{};
        to_res.value_ptr.balance_delta += @as(i128, amount);
        to_res.value_ptr.ops_count += 1;
        if (storage_val) |sv| to_res.value_ptr.last_storage_val = sv;
    }

    /// Returns number of operations eliminated by net-delta coalescing.
    pub fn nettedOpsCount(self: *const LsmMemTable) usize {
        var zero_net_ops: usize = 0;
        var it = self.entries.valueIterator();
        while (it.next()) |d| {
            if (d.ops_count > 1) {
                // Coalesced multiple ops into 1 write, or 0 balance writes if net == 0
                zero_net_ops += d.ops_count - 1;
                if (d.balance_delta == 0) zero_net_ops += 1;
            }
        }
        return zero_net_ops;
    }
};

/// TigerBeetle-style Data File manager with A/B Superblocks, Manifests, and Garbage Collection.
pub const DataFile = struct {
    superblocks: [2]Superblock,
    active_slot: usize = 0,
    old_manifest: ?Manifest = null,
    new_manifest: ?Manifest = null,
    total_commits: usize = 0,
    gc_reclaimed_blocks: usize = 0,

    pub fn init() DataFile {
        var sb0 = Superblock{};
        sb0.checksum = sb0.computeChecksum();
        return .{
            .superblocks = .{ sb0, sb0 },
        };
    }

    pub fn currentSuperblock(self: *const DataFile) Superblock {
        return self.superblocks[self.active_slot];
    }

    /// Commits a new batch state atomically by rotating Manifests, allocating a block,
    /// running GC on unreachable blocks, and alternating Superblock A <-> B.
    pub fn commitBatch(self: *DataFile, state_root: Hash) void {
        const prev = self.superblocks[self.active_slot];
        const next_slot = 1 - self.active_slot;
        const next_seq = prev.sequence + 1;

        // Allocate a logical block from free_block_bitmap (64-bit rotating ring of blocks)
        const block_bit: u6 = @intCast(next_seq % 64);
        const new_block_mask: u64 = @as(u64, 1) << block_bit;

        // Rotate manifests (functional persistence: old + new)
        self.old_manifest = self.new_manifest;
        self.new_manifest = .{
            .id = next_seq,
            .block_mask = new_block_mask,
            .state_root = state_root,
        };

        // Garbage collect blocks no longer reachable from old/new manifests
        const reachable = (if (self.old_manifest) |m| m.block_mask else 0) |
            (if (self.new_manifest) |m| m.block_mask else 0);
        const new_free_bitmap = ~reachable;
        const previously_used = ~prev.free_block_bitmap;
        const reclaimed = previously_used & ~reachable;
        self.gc_reclaimed_blocks += @popCount(reclaimed);

        var next_sb = Superblock{
            .sequence = next_seq,
            .active_manifest_id = next_seq,
            .free_block_bitmap = new_free_bitmap,
            .state_root = state_root,
        };
        next_sb.checksum = next_sb.computeChecksum();

        self.superblocks[next_slot] = next_sb;
        self.active_slot = next_slot;
        self.total_commits += 1;
    }
};

test "WAL ring buffer and Superblock A/B commit + GC" {
    const gpa = std.testing.allocator;
    var wal = try WalRingBuffer.init(gpa, 4);
    defer wal.deinit();

    const a1 = types.addressFromIndex(1);
    const a2 = types.addressFromIndex(2);
    for (0..6) |i| {
        const tx = (Transaction{
            .from = a1,
            .to = a2,
            .amount = 10,
            .nonce = i,
        }).withHash();
        _ = wal.append(&tx);
    }
    try std.testing.expectEqual(@as(usize, 4), wal.count);
    try std.testing.expectEqual(@as(usize, 6), wal.total_written);

    var df = DataFile.init();
    df.commitBatch(types.keccak256("root1"));
    df.commitBatch(types.keccak256("root2"));
    df.commitBatch(types.keccak256("root3"));
    try std.testing.expect(df.currentSuperblock().verify());
    try std.testing.expectEqual(@as(usize, 3), df.total_commits);
    try std.testing.expect(df.gc_reclaimed_blocks >= 1);
}

/// Real on-disk journal (pwrite + fsync). Used to expose durability cost:
/// a naive sequencer fsyncs per tx, a TigerBeetle-style one fsyncs once per batch.
pub const DurableLog = struct {
    file: std.Io.File,
    io: std.Io,
    path: []const u8,
    offset: u64 = 0,
    pub const record_size = 20 + 20 + 8 + 32;

    pub fn open(io: std.Io, path: []const u8) !DurableLog {
        const f = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
        return .{ .file = f, .io = io, .path = path };
    }

    pub fn close(self: *DurableLog) void {
        self.file.close(self.io);
        std.Io.Dir.cwd().deleteFile(self.io, self.path) catch {};
    }

    fn encode(rec: *[record_size]u8, tx: *const Transaction) void {
        @memcpy(rec[0..20], &tx.from);
        @memcpy(rec[20..40], &tx.to);
        std.mem.writeInt(u64, rec[40..48], tx.amount, .little);
        @memcpy(rec[48..80], &tx.tx_hash);
    }

    /// One record + one fsync (per-tx commit).
    pub fn commitOne(self: *DurableLog, tx: *const Transaction) !void {
        var rec: [record_size]u8 = undefined;
        encode(&rec, tx);
        try self.file.writePositionalAll(self.io, &rec, self.offset);
        self.offset += record_size;
        try self.file.sync(self.io);
    }

    /// Whole batch in a single write + a single fsync (group commit).
    pub fn commitBatch(self: *DurableLog, allocator: std.mem.Allocator, txs: []const Transaction) !void {
        const buf = try allocator.alloc(u8, txs.len * record_size);
        defer allocator.free(buf);
        for (txs, 0..) |*tx, i| encode(buf[i * record_size ..][0..record_size], tx);
        try self.file.writePositionalAll(self.io, buf, self.offset);
        self.offset += buf.len;
        try self.file.sync(self.io);
    }
};
