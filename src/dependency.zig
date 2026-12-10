const std = @import("std");
const types = @import("types.zig");
const Hash = types.Hash;
const Transaction = types.Transaction;
const AccessEntry = types.AccessEntry;

/// Per-transaction Read/Write resource descriptor using 32-bit resource IDs
/// derived from Keccak-256 of 256-bit account/storage keys.
pub const TxAccessDescriptor = struct {
    read_resources: []u32,
    write_resources: []u32,
    tx_index: usize,
};

/// Sorted entry keyed by transaction hash for O(log N) binary search lookup.
pub const SortedTxAccessEntry = struct {
    tx_hash: Hash,
    desc: *TxAccessDescriptor,
};

pub const DependencyTable = struct {
    allocator: std.mem.Allocator,
    entries: []SortedTxAccessEntry,
    descriptors: []TxAccessDescriptor,
    read_slab: []u32,
    write_slab: []u32,
    transient_ignored_count: usize,

    pub fn build(allocator: std.mem.Allocator, txs: []const Transaction) !DependencyTable {
        const descriptors = try allocator.alloc(TxAccessDescriptor, txs.len);
        errdefer allocator.free(descriptors);

        const entries = try allocator.alloc(SortedTxAccessEntry, txs.len);
        errdefer allocator.free(entries);

        const read_slab = try allocator.alloc(u32, txs.len * 2);
        errdefer allocator.free(read_slab);

        const write_slab = try allocator.alloc(u32, txs.len * 3);
        errdefer allocator.free(write_slab);

        var transient_ignored: usize = 0;

        for (txs, 0..) |tx, i| {
            // Read set: sender account (+ storage slot if persistent)
            const read_count: usize = if (tx.storage_slot != null) 2 else 1;
            const reads = read_slab[i * 2 .. i * 2 + read_count];
            reads[0] = types.resourceId(tx.from, null);
            if (tx.storage_slot) |slot| {
                reads[1] = types.resourceId(tx.to, slot);
            }

            // Write set: sender & recipient accounts (+ storage slot if persistent)
            // Note: TLOAD / TSTORE (tx.transient_slot) does NOT create a persistent dependency!
            if (tx.transient_slot != null) {
                transient_ignored += 1;
            }
            const write_count: usize = if (tx.storage_slot != null) 3 else 2;
            const writes = write_slab[i * 3 .. i * 3 + write_count];
            writes[0] = types.resourceId(tx.from, null);
            writes[1] = types.resourceId(tx.to, null);
            if (tx.storage_slot) |slot| {
                writes[2] = types.resourceId(tx.to, slot);
            }

            descriptors[i] = .{
                .read_resources = reads,
                .write_resources = writes,
                .tx_index = i,
            };
            entries[i] = .{
                .tx_hash = tx.tx_hash,
                .desc = &descriptors[i],
            };
        }

        // Sort entries by tx_hash for binary search
        std.mem.sort(SortedTxAccessEntry, entries, {}, struct {
            fn lessThan(_: void, a: SortedTxAccessEntry, b: SortedTxAccessEntry) bool {
                return std.mem.order(u8, &a.tx_hash, &b.tx_hash) == .lt;
            }
        }.lessThan);

        return .{
            .allocator = allocator,
            .entries = entries,
            .descriptors = descriptors,
            .read_slab = read_slab,
            .write_slab = write_slab,
            .transient_ignored_count = transient_ignored,
        };
    }

    pub fn deinit(self: *DependencyTable) void {
        self.allocator.free(self.read_slab);
        self.allocator.free(self.write_slab);
        self.allocator.free(self.descriptors);
        self.allocator.free(self.entries);
    }

    /// Binary search by 256-bit tx_hash in O(log N).
    pub fn findByTxHash(self: *const DependencyTable, tx_hash: Hash) ?*const TxAccessDescriptor {
        var lo: usize = 0;
        var hi: usize = self.entries.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, &self.entries[mid].tx_hash, &tx_hash)) {
                .eq => return self.entries[mid].desc,
                .lt => lo = mid + 1,
                .gt => hi = mid,
            }
        }
        return null;
    }

    /// Checks whether tx A and tx B have a RAW, WAR, or WAW conflict.
    pub fn hasConflict(a: *const TxAccessDescriptor, b: *const TxAccessDescriptor) bool {
        // W(a) intersects R(b) or W(b)
        for (a.write_resources) |wa| {
            for (b.write_resources) |wb| {
                if (wa == wb) return true;
            }
            for (b.read_resources) |rb| {
                if (wa == rb) return true;
            }
        }
        // R(a) intersects W(b)
        for (a.read_resources) |ra| {
            for (b.write_resources) |wb| {
                if (ra == wb) return true;
            }
        }
        return false;
    }
};

/// Partitions ordered transactions into conflict-free parallel waves.
/// Transactions within the same wave have disjoint R/W sets and can execute simultaneously.
pub const ParallelSchedule = struct {
    allocator: std.mem.Allocator,
    waves: [][]usize,
    conflicts_detected: usize,

    pub fn build(allocator: std.mem.Allocator, txs: []const Transaction, dep_table: *const DependencyTable) !ParallelSchedule {
        var wave_lists: std.ArrayList(std.ArrayList(usize)) = .empty;
        errdefer {
            for (wave_lists.items) |*w| w.deinit(allocator);
            wave_lists.deinit(allocator);
        }

        // Track which wave each resource was last written/read in to schedule in O(N * R)
        var last_write_wave = std.AutoHashMap(u32, usize).init(allocator);
        defer last_write_wave.deinit();
        var last_read_wave = std.AutoHashMap(u32, usize).init(allocator);
        defer last_read_wave.deinit();

        var conflicts: usize = 0;

        for (txs, 0..) |_, tx_idx| {
            const desc = &dep_table.descriptors[tx_idx];
            var min_wave: usize = 0;
            var tx_conflicted = false;

            // RAW / WAW: must run after any previous write to our read or write resources
            for (desc.read_resources) |r| {
                if (last_write_wave.get(r)) |w| {
                    min_wave = @max(min_wave, w + 1);
                    tx_conflicted = true;
                }
            }
            for (desc.write_resources) |w_res| {
                if (last_write_wave.get(w_res)) |w| {
                    min_wave = @max(min_wave, w + 1);
                    tx_conflicted = true;
                }
                // WAR: must run after any previous read of a resource we write
                if (last_read_wave.get(w_res)) |r_w| {
                    min_wave = @max(min_wave, r_w + 1);
                    tx_conflicted = true;
                }
            }

            if (tx_conflicted) conflicts += 1; // count each conflicting tx once

            while (wave_lists.items.len <= min_wave) {
                try wave_lists.append(allocator, .empty);
            }
            try wave_lists.items[min_wave].append(allocator, tx_idx);

            for (desc.read_resources) |r| {
                const gop = try last_read_wave.getOrPut(r);
                if (!gop.found_existing or gop.value_ptr.* < min_wave) {
                    gop.value_ptr.* = min_wave;
                }
            }
            for (desc.write_resources) |w_res| {
                const gop = try last_write_wave.getOrPut(w_res);
                if (!gop.found_existing or gop.value_ptr.* < min_wave) {
                    gop.value_ptr.* = min_wave;
                }
            }
        }

        const waves = try allocator.alloc([]usize, wave_lists.items.len);
        for (wave_lists.items, 0..) |*wl, i| {
            waves[i] = try wl.toOwnedSlice(allocator);
        }
        wave_lists.deinit(allocator);

        return .{
            .allocator = allocator,
            .waves = waves,
            .conflicts_detected = conflicts,
        };
    }

    pub fn deinit(self: *ParallelSchedule) void {
        for (self.waves) |w| {
            self.allocator.free(w);
        }
        self.allocator.free(self.waves);
    }
};

/// EIP-7928 Block-Level Access List (BAL) recording post-execution values
/// of all accounts and storage slots touched during the block.
pub const BlockAccessList = struct {
    allocator: std.mem.Allocator,
    entries: std.ArrayList(AccessEntry),

    pub fn init(allocator: std.mem.Allocator) BlockAccessList {
        return .{
            .allocator = allocator,
            .entries = .empty,
        };
    }

    pub fn deinit(self: *BlockAccessList) void {
        self.entries.deinit(self.allocator);
    }

    pub fn record(self: *BlockAccessList, entry: AccessEntry) !void {
        try self.entries.append(self.allocator, entry);
    }
};

test "DependencyTable binary search and TLOAD/TSTORE independence" {
    const gpa = std.testing.allocator;
    const a1 = types.addressFromIndex(1);
    const a2 = types.addressFromIndex(2);
    const a3 = types.addressFromIndex(3);
    const a4 = types.addressFromIndex(4);

    // Two disjoint transfers that share the SAME transient_slot (TSTORE/TLOAD)
    // Must still be scheduled in Wave 0 (no persistent conflict!)
    const txs = [_]Transaction{
        (Transaction{ .from = a1, .to = a2, .amount = 10, .nonce = 0, .transient_slot = 42 }).withHash(),
        (Transaction{ .from = a3, .to = a4, .amount = 20, .nonce = 0, .transient_slot = 42 }).withHash(),
        // Third tx conflicts with tx 0 (same sender a1) -> Wave 1
        (Transaction{ .from = a1, .to = a4, .amount = 5, .nonce = 1, .transient_slot = 42 }).withHash(),
    };

    var table = try DependencyTable.build(gpa, &txs);
    defer table.deinit();

    try std.testing.expectEqual(@as(usize, 3), table.transient_ignored_count);
    const found = table.findByTxHash(txs[1].tx_hash);
    try std.testing.expect(found != null);
    try std.testing.expectEqual(@as(usize, 1), found.?.tx_index);

    var sched = try ParallelSchedule.build(gpa, &txs, &table);
    defer sched.deinit();

    try std.testing.expectEqual(@as(usize, 2), sched.waves.len);
    try std.testing.expectEqual(@as(usize, 2), sched.waves[0].len);
    try std.testing.expectEqual(@as(usize, 1), sched.waves[1].len);
}
