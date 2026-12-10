const std = @import("std");
const types = @import("types.zig");
const mpt = @import("mpt.zig");
const storage = @import("storage.zig");
const dependency = @import("dependency.zig");

const Address = types.Address;
const Hash = types.Hash;
const Account = types.Account;
const Transaction = types.Transaction;
const ExecutionMode = types.ExecutionMode;
const ExecutionStats = types.ExecutionStats;

pub const WorldState = struct {
    allocator: std.mem.Allocator,
    accounts: std.AutoHashMap(Address, Account),

    pub fn init(allocator: std.mem.Allocator) WorldState {
        return .{
            .allocator = allocator,
            .accounts = std.AutoHashMap(Address, Account).init(allocator),
        };
    }

    pub fn deinit(self: *WorldState) void {
        self.accounts.deinit();
    }

    pub fn clone(self: *const WorldState) !WorldState {
        var copy = WorldState.init(self.allocator);
        try copy.accounts.ensureTotalCapacity(self.accounts.count());
        var it = self.accounts.iterator();
        while (it.next()) |entry| {
            copy.accounts.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
        }
        return copy;
    }

    pub fn getOrCreate(self: *WorldState, addr: Address) !*Account {
        const res = try self.accounts.getOrPut(addr);
        if (!res.found_existing) {
            res.value_ptr.* = .{};
        }
        return res.value_ptr;
    }

    pub fn faucet(self: *WorldState, addr: Address, amount: u128) !void {
        const acc = try self.getOrCreate(addr);
        acc.balance += amount;
    }
};

/// Simulates deterministic EVM instruction & signature verification work per transaction.
/// Keeps CPU work proportional to real EVM execution without altering state semantics.
/// Passed to applyTxToAccounts: the stateless stage already ran in the shared ingress stage.
const skip_compute: u32 = std.math.maxInt(u32);

/// Stateless per-tx verification. null = invalid signature (tx must be rejected).
inline fn executeTxCompute(tx: *const Transaction, work_rounds: u32) ?u64 {
    var transient_acc: u64 = tx.transient_slot orelse 0;
    if (tx.signed) {
        const Ed = std.crypto.sign.Ed25519;
        const pk = Ed.PublicKey.fromBytes(tx.pubkey) catch return null;
        Ed.Signature.fromBytes(tx.sig).verify(&tx.tx_hash, pk) catch return null;
        return transient_acc;
    }
    var h = tx.tx_hash;
    for (0..work_rounds) |r| {
        h[0] ^= @truncate(r);
        h = types.keccak256(&h);
        transient_acc +%= std.mem.readInt(u64, h[0..8], .big);
    }
    return transient_acc;
}

/// Shared ingress stage: verifies every tx (threads=1 => serial) and fills `valid`.
/// The caller thread takes the last chunk; falls back to inline if a spawn fails.
fn parallelVerify(allocator: std.mem.Allocator, txs: []const Transaction, valid: []bool, threads: usize, rounds: u32) void {
    const Ctx = struct {
        slice: []const Transaction,
        valid: []bool,
        rounds: u32,
        fn run(c: @This()) void {
            var acc: u64 = 0;
            for (c.slice, c.valid) |*tx, *v| {
                if (executeTxCompute(tx, c.rounds)) |r| {
                    acc +%= r;
                    v.* = true;
                } else v.* = false;
            }
            std.mem.doNotOptimizeAway(acc);
        }
    };
    const n = @min(@max(threads, 1), @max(txs.len, 1));
    const handles = if (n > 1 and txs.len >= n) allocator.alloc(std.Thread, n - 1) catch null else null;
    if (handles == null) return Ctx.run(.{ .slice = txs, .valid = valid, .rounds = rounds });
    defer allocator.free(handles.?);

    const chunk = txs.len / n;
    var spawned: usize = 0;
    for (0..n - 1) |w| {
        const c = Ctx{ .slice = txs[w * chunk .. (w + 1) * chunk], .valid = valid[w * chunk .. (w + 1) * chunk], .rounds = rounds };
        if (std.Thread.spawn(.{}, Ctx.run, .{c})) |t| {
            handles.?[spawned] = t;
            spawned += 1;
        } else |_| Ctx.run(c);
    }
    Ctx.run(.{ .slice = txs[(n - 1) * chunk ..], .valid = valid[(n - 1) * chunk ..], .rounds = rounds });
    for (handles.?[0..spawned]) |t| t.join();
}

/// Applies a single transaction's state transition deterministically.
fn applyTxToAccounts(
    accounts: *std.AutoHashMap(Address, Account),
    tx: *const Transaction,
    work_rounds: u32,
) !bool {
    if (work_rounds != skip_compute) {
        if (executeTxCompute(tx, work_rounds) == null) return false;
    }

    const from_ptr = accounts.getPtr(tx.from) orelse return false;
    if (from_ptr.nonce != tx.nonce) return false;
    if (from_ptr.balance < tx.amount) return false;

    from_ptr.balance -= tx.amount;
    from_ptr.nonce += 1;

    const to_res = try accounts.getOrPut(tx.to);
    if (!to_res.found_existing) {
        to_res.value_ptr.* = .{};
    }
    to_res.value_ptr.balance += tx.amount;
    if (tx.storage_slot) |slot| {
        to_res.value_ptr.storage_val = slot +% tx.amount;
    }
    return true;
}

/// Generates a deterministic synthetic workload with configurable contention (0..100%)
/// and transient storage (TLOAD/TSTORE) usage (0..100%).
pub fn generateWorkload(
    allocator: std.mem.Allocator,
    account_count: usize,
    tx_count: usize,
    contention_pct: u8,
    transient_pct: u8,
    seed: u64,
) !struct { state: WorldState, txs: []Transaction } {
    var prng = std.Random.DefaultPrng.init(seed);
    const rand = prng.random();

    const num_accs = @max(account_count, 4);
    var state = WorldState.init(allocator);
    errdefer state.deinit();

    const addrs = try allocator.alloc(Address, num_accs);
    defer allocator.free(addrs);
    const nonces = try allocator.alloc(u64, num_accs);
    defer allocator.free(nonces);
    @memset(nonces, 0);

    for (0..num_accs) |i| {
        addrs[i] = types.addressFromIndex(i + 1);
        try state.accounts.put(addrs[i], .{ .balance = 1_000_000_000, .nonce = 0, .storage_val = 0 });
    }

    const txs = try allocator.alloc(Transaction, tx_count);
    errdefer allocator.free(txs);

    // Hot accounts for contention (index 0 and 1); disjoint pairs for non-contended
    const pair_count = @max((num_accs - 2) / 2, 1);
    for (0..tx_count) |i| {
        const is_contended = (rand.intRangeAtMost(u8, 0, 99) < contention_pct);
        const pair_idx = i % pair_count;
        const from_idx: usize = if (is_contended)
            0
        else
            2 + pair_idx * 2;

        const to_idx: usize = if (is_contended)
            1
        else
            @min(2 + pair_idx * 2 + 1, num_accs - 1);

        const use_transient = (rand.intRangeAtMost(u8, 0, 99) < transient_pct);
        const slot: ?u32 = if (is_contended) 1 else null;
        const t_slot: ?u32 = if (use_transient) @intCast((i % 8) + 1) else null;

        const nonce = nonces[from_idx];
        nonces[from_idx] += 1;

        txs[i] = (Transaction{
            .from = addrs[from_idx],
            .to = addrs[to_idx],
            .amount = @intCast((i % 50) + 1),
            .nonce = nonce,
            .storage_slot = slot,
            .transient_slot = t_slot,
        }).withHash();
    }

    return .{ .state = state, .txs = txs };
}

pub const ExecuteOptions = struct {
    mode: ExecutionMode,
    threads: usize = 4,
    work_rounds: u32 = 256,
    difficulty_bits: u8 = 12,
    block_number: u64 = 1,
    parent_hash: Hash = types.zero_hash,
    /// Optional durable journal: sequential fsyncs per tx, every other mode once per batch.
    journal: ?*storage.DurableLog = null,
    /// true: sequential fsyncs every tx (naive sequencer). false: ALL modes group-commit once per batch.
    per_tx_sync: bool = true,
};

pub fn executeBatch(
    allocator: std.mem.Allocator,
    io: std.Io,
    state: *WorldState,
    wal: *storage.WalRingBuffer,
    data_file: *storage.DataFile,
    all_txs: []const Transaction,
    opts: ExecuteOptions,
) !ExecutionStats {
    const t_start = std.Io.Timestamp.now(io, .awake);

    var succeeded: usize = 0;
    var failed: usize = 0;
    var conflicts_detected: usize = 0;
    var parallel_waves: usize = 1;
    var netted_ops: usize = 0;
    var wal_written: usize = 0;
    var sb_commits: usize = 0;
    var transient_ignored: usize = 0;

    // Shared ingress stage (same for every mode): verify signatures, drop invalid txs BEFORE they are
    // journaled or executed. `sequential` verifies serially; every other mode uses opts.threads.
    var filtered: ?[]Transaction = null;
    defer if (filtered) |f| allocator.free(f);
    var txs: []const Transaction = all_txs;
    {
        const valid = try allocator.alloc(bool, all_txs.len);
        defer allocator.free(valid);
        const vthreads: usize = if (opts.mode == .sequential) 1 else opts.threads;
        parallelVerify(allocator, all_txs, valid, vthreads, opts.work_rounds);
        var bad: usize = 0;
        for (valid) |v| {
            if (!v) bad += 1;
        }
        if (bad > 0) {
            const f = try allocator.alloc(Transaction, all_txs.len - bad);
            var k: usize = 0;
            for (all_txs, valid) |tx, v| {
                if (v) {
                    f[k] = tx;
                    k += 1;
                }
            }
            filtered = f;
            txs = f;
            failed += bad;
        }
    }

    var bal = dependency.BlockAccessList.init(allocator);
    defer bal.deinit();

    // Write-ahead: the ordered batch is made durable BEFORE it is executed/acked.
    if (opts.journal) |j| {
        if (opts.mode != .sequential or !opts.per_tx_sync) try j.commitBatch(allocator, txs);
    }

    switch (opts.mode) {
        .sequential => {
            // Classic sequential execution: 1 tx at a time, immediate WAL & superblock overhead
            for (txs) |*tx| {
                _ = wal.append(tx);
                wal_written += 1;
                if (opts.journal) |j| if (opts.per_tx_sync) try j.commitOne(tx);
                if (try applyTxToAccounts(&state.accounts, tx, skip_compute)) {
                    succeeded += 1;
                    const from_acc = state.accounts.get(tx.from).?;
                    try bal.record(.{
                        .address = tx.from,
                        .storage_slot = null,
                        .post_balance = from_acc.balance,
                        .post_nonce = from_acc.nonce,
                        .post_storage_val = from_acc.storage_val,
                        .was_written = true,
                    });
                } else {
                    failed += 1;
                }
                if (tx.transient_slot != null) transient_ignored += 1;
            }
            // Sequential baseline updates superblock per small step (simulated) or end of block
            const root = try mpt.computeStateRoot(allocator, &state.accounts);
            data_file.commitBatch(root);
            sb_commits += 1;
        },

        .batch_wal => {
            // TigerBeetle-style batch state machine:
            //  1. (Shared ingress stage already verified signatures and dropped invalid txs.)
            //  2. Group-commit: ONE WAL pass + ONE batch checksum for the whole batch.
            //  3. Prefetch: resolve every Address -> dense u32 slot exactly once (single hash pass);
            //     account data lives in flat arrays, so execution does zero hashing/allocation.
            //  4. Execute: pure array arithmetic against base+delta (LSM-style netting).
            //  5. Flush each touched account once, then ONE superblock commit.

            _ = wal.appendBatch(txs);
            wal_written = txs.len;

            const cap = txs.len * 2;
            const addrs = try allocator.alloc(Address, cap);
            defer allocator.free(addrs);
            const base = try allocator.alloc(Account, cap);
            defer allocator.free(base);
            const exists = try allocator.alloc(bool, cap);
            defer allocator.free(exists);
            const bal_delta = try allocator.alloc(i128, cap);
            defer allocator.free(bal_delta);
            const nonce_delta = try allocator.alloc(u64, cap);
            defer allocator.free(nonce_delta);
            const ops = try allocator.alloc(u32, cap);
            defer allocator.free(ops);
            const last_sv = try allocator.alloc(?u64, cap);
            defer allocator.free(last_sv);
            const from_ids = try allocator.alloc(u32, txs.len);
            defer allocator.free(from_ids);
            const to_ids = try allocator.alloc(u32, txs.len);
            defer allocator.free(to_ids);
            @memset(bal_delta, 0);
            @memset(nonce_delta, 0);
            @memset(ops, 0);
            @memset(last_sv, null);

            var index = std.AutoHashMap(Address, u32).init(allocator);
            defer index.deinit();
            try index.ensureTotalCapacity(@intCast(@min(cap, state.accounts.count() + txs.len)));

            var n: u32 = 0;
            for (txs, 0..) |*tx, i| {
                const pair = [2]Address{ tx.from, tx.to };
                inline for (pair, 0..) |addr, k| {
                    const r = index.getOrPutAssumeCapacity(addr);
                    if (!r.found_existing) {
                        r.value_ptr.* = n;
                        addrs[n] = addr;
                        if (state.accounts.get(addr)) |a| {
                            base[n] = a;
                            exists[n] = true;
                        } else {
                            base[n] = .{};
                            exists[n] = false;
                        }
                        n += 1;
                    }
                    if (k == 0) from_ids[i] = r.value_ptr.* else to_ids[i] = r.value_ptr.*;
                }
            }

            for (txs, from_ids, to_ids) |*tx, f, t| {
                if (!exists[f] or
                    base[f].nonce + nonce_delta[f] != tx.nonce or
                    @as(i128, @intCast(base[f].balance)) + bal_delta[f] < @as(i128, tx.amount))
                {
                    failed += 1;
                    continue;
                }
                bal_delta[f] -= @as(i128, tx.amount);
                nonce_delta[f] += 1;
                ops[f] += 1;
                bal_delta[t] += @as(i128, tx.amount);
                ops[t] += 1;
                if (tx.storage_slot) |s| last_sv[t] = s +% tx.amount;
                succeeded += 1;
                if (tx.transient_slot != null) transient_ignored += 1;
            }

            // Flush: one write per touched account (net delta), BAL entry per write.
            try state.accounts.ensureUnusedCapacity(n);
            for (0..n) |id| {
                if (ops[id] == 0) continue;
                if (ops[id] > 1) {
                    netted_ops += ops[id] - 1;
                    if (bal_delta[id] == 0) netted_ops += 1;
                }
                const acc = try state.getOrCreate(addrs[id]);
                acc.balance = @intCast(@as(i128, @intCast(acc.balance)) + bal_delta[id]);
                acc.nonce += nonce_delta[id];
                if (last_sv[id]) |sv| acc.storage_val = sv;
                try bal.record(.{
                    .address = addrs[id],
                    .storage_slot = null,
                    .post_balance = acc.balance,
                    .post_nonce = acc.nonce,
                    .post_storage_val = acc.storage_val,
                    .was_written = true,
                });
            }

            const root = try mpt.computeStateRoot(allocator, &state.accounts);
            data_file.commitBatch(root);
            sb_commits += 1;
        },

        .prefetch_pipeline => {
            // 3-Stage Pipeline: Stage 1 (Prefetch working set) -> Stage 2 (Parallel Compute + Execute) -> Stage 3 (WAL + Superblock)
            var prefetched = std.AutoHashMap(Address, Account).init(allocator);
            defer prefetched.deinit();

            // Stage 1: Prefetch all touched accounts into contiguous cache
            for (txs) |tx| {
                if (!prefetched.contains(tx.from)) {
                    const acc = state.accounts.get(tx.from) orelse Account{};
                    try prefetched.put(tx.from, acc);
                }
                if (!prefetched.contains(tx.to)) {
                    const acc = state.accounts.get(tx.to) orelse Account{};
                    try prefetched.put(tx.to, acc);
                }
                if (tx.transient_slot != null) transient_ignored += 1;
            }

            // Stage 2: signatures already verified by the shared ingress stage.

            // Apply state transitions on prefetched working set (0 rounds since already computed)
            for (txs) |*tx| {
                _ = wal.append(tx);
                wal_written += 1;
                if (try applyTxToAccounts(&prefetched, tx, skip_compute)) {
                    succeeded += 1;
                } else {
                    failed += 1;
                }
            }

            // Stage 3: Commit prefetched working set back to world state + Superblock
            var pit = prefetched.iterator();
            while (pit.next()) |entry| {
                try state.accounts.put(entry.key_ptr.*, entry.value_ptr.*);
                try bal.record(.{
                    .address = entry.key_ptr.*,
                    .storage_slot = null,
                    .post_balance = entry.value_ptr.balance,
                    .post_nonce = entry.value_ptr.nonce,
                    .post_storage_val = entry.value_ptr.storage_val,
                    .was_written = true,
                });
            }
            const root = try mpt.computeStateRoot(allocator, &state.accounts);
            data_file.commitBatch(root);
            sb_commits += 1;
        },

        .sealevel_parallel => {
            // Solana Sealevel + EIP-7928 BAL: Build sorted R/W DependencyTable, schedule conflict-free waves,
            // execute each wave in parallel across worker threads, ignoring TLOAD/TSTORE transient slots.
            var dep_table = try dependency.DependencyTable.build(allocator, txs);
            defer dep_table.deinit();
            transient_ignored = dep_table.transient_ignored_count;

            var sched = try dependency.ParallelSchedule.build(allocator, txs, &dep_table);
            defer sched.deinit();

            conflicts_detected = sched.conflicts_detected;
            parallel_waves = sched.waves.len;

            for (txs) |*tx| {
                _ = wal.append(tx);
                wal_written += 1;
            }

            // Ensure all touched accounts exist in map before parallel wave execution
            // so worker threads only mutate disjoint Account values in-place (no map resize race!)
            for (txs) |tx| {
                _ = try state.getOrCreate(tx.from);
                _ = try state.getOrCreate(tx.to);
            }

            const num_workers = @max(opts.threads, 1);

            const executeWaveSlice = struct {
                fn run(
                    wave_indices: []const usize,
                    wave_txs: []const Transaction,
                    accounts: *std.AutoHashMap(Address, Account),
                    results: []bool,
                    rounds: u32,
                ) void {
                    for (wave_indices, 0..) |tx_idx, local_i| {
                        const tx = &wave_txs[tx_idx];
                        _ = rounds;
                        const from_ptr = accounts.getPtr(tx.from).?;
                        const to_ptr = accounts.getPtr(tx.to).?;
                        if (from_ptr.nonce != tx.nonce or from_ptr.balance < tx.amount) {
                            results[local_i] = false;
                            continue;
                        }
                        from_ptr.balance -= tx.amount;
                        from_ptr.nonce += 1;
                        if (from_ptr == to_ptr) {
                            from_ptr.balance += tx.amount;
                        } else {
                            to_ptr.balance += tx.amount;
                        }
                        if (tx.storage_slot) |slot| {
                            to_ptr.storage_val = slot +% tx.amount;
                        }
                        results[local_i] = true;
                    }
                }
            }.run;

            // Persistent worker pool across all waves (eliminates per-wave thread spawn/join overhead)
            const PoolState = struct {
                wave_gen: std.atomic.Value(usize) = .init(0),
                done_count: std.atomic.Value(usize) = .init(0),
                stop: std.atomic.Value(bool) = .init(false),
                current_wave: []const usize = &.{},
                current_results: []bool = &.{},
                active_workers: usize = 0,
                all_txs: []const Transaction,
                accounts: *std.AutoHashMap(Address, Account),
                rounds: u32,

                fn workerLoop(pool: *@This(), worker_id: usize) void {
                    var seen_gen: usize = 0;
                    while (true) {
                        var gen = pool.wave_gen.load(.acquire);
                        while (gen == seen_gen) {
                            if (pool.stop.load(.acquire)) return;
                            std.atomic.spinLoopHint();
                            gen = pool.wave_gen.load(.acquire);
                        }
                        seen_gen = gen;
                        if (pool.stop.load(.acquire)) return;

                        const n_workers = pool.active_workers;
                        if (worker_id < n_workers) {
                            const w_len = pool.current_wave.len;
                            const chunk = w_len / n_workers;
                            const s = worker_id * chunk;
                            const e = if (worker_id == n_workers - 1) w_len else s + chunk;
                            if (s < e) {
                                executeWaveSlice(
                                    pool.current_wave[s..e],
                                    pool.all_txs,
                                    pool.accounts,
                                    pool.current_results[s..e],
                                    pool.rounds,
                                );
                            }
                        }
                        _ = pool.done_count.fetchAdd(1, .release);
                    }
                }
            };

            var pool = PoolState{
                .all_txs = txs,
                .accounts = &state.accounts,
                .rounds = opts.work_rounds,
            };

            // Barrier + spin cost only pays off for big waves; small waves run inline on the coordinator.
            const par_wave_min: usize = 512;
            var max_wave: usize = 0;
            for (sched.waves) |w| max_wave = @max(max_wave, w.len);
            const helper_count = if (num_workers > 1 and max_wave >= par_wave_min) num_workers - 1 else 0;
            const helpers = try allocator.alloc(std.Thread, helper_count);
            defer allocator.free(helpers);
            var spawned_helpers: usize = 0;
            errdefer {
                pool.stop.store(true, .release);
                _ = pool.wave_gen.fetchAdd(1, .release);
                for (helpers[0..spawned_helpers]) |t| t.join();
            }

            if (helper_count > 0) {
                for (0..helper_count) |w| {
                    helpers[w] = try std.Thread.spawn(.{}, PoolState.workerLoop, .{ &pool, w + 1 });
                    spawned_helpers += 1;
                }
            }

            const wave_ok = try allocator.alloc(bool, txs.len);
            defer allocator.free(wave_ok);

            for (sched.waves) |wave| {
                const results = wave_ok[0..wave.len];
                @memset(results, false);

                if (helper_count > 0 and wave.len >= par_wave_min) {
                    const actual_workers = @min(num_workers, wave.len);
                    pool.current_wave = wave;
                    pool.current_results = results;
                    pool.active_workers = actual_workers;
                    pool.done_count.store(0, .release);
                    _ = pool.wave_gen.fetchAdd(1, .release);

                    // Worker 0 runs on coordinator thread
                    const chunk = wave.len / actual_workers;
                    const e0 = if (actual_workers == 1) wave.len else chunk;
                    executeWaveSlice(wave[0..e0], txs, &state.accounts, results[0..e0], opts.work_rounds);

                    // Wait for helper threads
                    while (pool.done_count.load(.acquire) < helper_count) {
                        std.atomic.spinLoopHint();
                    }
                } else {
                    executeWaveSlice(wave, txs, &state.accounts, results, opts.work_rounds);
                }

                for (results) |ok| {
                    if (ok) succeeded += 1 else failed += 1;
                }
            }

            if (spawned_helpers > 0) {
                pool.stop.store(true, .release);
                _ = pool.wave_gen.fetchAdd(1, .release);
                for (helpers[0..spawned_helpers]) |t| t.join();
                spawned_helpers = 0;
            }

            // Record EIP-7928 BAL post-execution values
            var it = state.accounts.iterator();
            while (it.next()) |entry| {
                try bal.record(.{
                    .address = entry.key_ptr.*,
                    .storage_slot = null,
                    .post_balance = entry.value_ptr.balance,
                    .post_nonce = entry.value_ptr.nonce,
                    .post_storage_val = entry.value_ptr.storage_val,
                    .was_written = true,
                });
            }

            const root = try mpt.computeStateRoot(allocator, &state.accounts);
            data_file.commitBatch(root);
            sb_commits += 1;
        },

        .monad_async => {
            // Monad Asynchronous Execution:
            // 1) Consensus/WAL ordering runs asynchronously ahead of execution
            // 2) Speculative parallel workers execute all txs optimistically (reading snapshot)
            // 3) Deterministic conflict resolver commits in linear order, re-executing only conflicted txs!
            var dep_table = try dependency.DependencyTable.build(allocator, txs);
            defer dep_table.deinit();
            transient_ignored = dep_table.transient_ignored_count;

            for (txs) |*tx| {
                _ = wal.append(tx);
                wal_written += 1;
            }

            // Stage A: speculative parallel execution against the PRE-batch snapshot (read-only map).
            const Spec = struct { ok: bool = false };
            const spec = try allocator.alloc(Spec, txs.len);
            defer allocator.free(spec);
            @memset(spec, .{});

            const SpecCtx = struct {
                slice: []const Transaction,
                res: []Spec,
                accounts: *const std.AutoHashMap(Address, Account),
                fn run(ctx: @This()) void {
                    for (ctx.slice, ctx.res) |*tx, *r| {
                        r.ok = if (ctx.accounts.get(tx.from)) |a| (a.nonce == tx.nonce and a.balance >= tx.amount) else false;
                    }
                }
            };
            {
                const n = @min(@max(opts.threads, 1), @max(txs.len, 1));
                const handles = try allocator.alloc(std.Thread, n);
                defer allocator.free(handles);
                const chunk = txs.len / n;
                var spawned: usize = 0;
                for (0..n) |w| {
                    const s0 = w * chunk;
                    const e0 = if (w == n - 1) txs.len else s0 + chunk;
                    const c = SpecCtx{ .slice = txs[s0..e0], .res = spec[s0..e0], .accounts = &state.accounts };
                    if (w < n - 1) {
                        if (std.Thread.spawn(.{}, SpecCtx.run, .{c})) |th| {
                            handles[spawned] = th;
                            spawned += 1;
                        } else |_| SpecCtx.run(c);
                    } else SpecCtx.run(c);
                }
                for (handles[0..spawned]) |th| th.join();
            }

            // Stage B: deterministic commit in block order. A speculation is valid iff the tx's read set
            // (its `from` account) was not written by an earlier tx of this batch; otherwise re-execute.
            var dirty = std.AutoHashMap(Address, void).init(allocator);
            defer dirty.deinit();
            try dirty.ensureTotalCapacity(@intCast(txs.len * 2));

            for (txs, spec) |*tx, sp| {
                var ok = false;
                if (dirty.contains(tx.from)) {
                    conflicts_detected += 1;
                    ok = try applyTxToAccounts(&state.accounts, tx, skip_compute);
                } else if (sp.ok) {
                    const fp = state.accounts.getPtr(tx.from).?;
                    fp.balance -= tx.amount;
                    fp.nonce += 1;
                    const tr = try state.accounts.getOrPut(tx.to);
                    if (!tr.found_existing) tr.value_ptr.* = .{};
                    tr.value_ptr.balance += tx.amount;
                    if (tx.storage_slot) |slot| tr.value_ptr.storage_val = slot +% tx.amount;
                    ok = true;
                }
                if (ok) {
                    succeeded += 1;
                    dirty.putAssumeCapacity(tx.from, {});
                    dirty.putAssumeCapacity(tx.to, {});
                } else failed += 1;
            }

            var it = state.accounts.iterator();
            while (it.next()) |entry| {
                try bal.record(.{
                    .address = entry.key_ptr.*,
                    .storage_slot = null,
                    .post_balance = entry.value_ptr.balance,
                    .post_nonce = entry.value_ptr.nonce,
                    .post_storage_val = entry.value_ptr.storage_val,
                    .was_written = true,
                });
            }

            const root = try mpt.computeStateRoot(allocator, &state.accounts);
            data_file.commitBatch(root);
            sb_commits += 1;
        },
    }

    const tx_root = try mpt.computeTxRoot(allocator, txs);
    const state_root = data_file.currentSuperblock().state_root;

    // Block publication difficulty: seal BlockHeader chained to opts.parent_hash
    const t_pub_start = std.Io.Timestamp.now(io, .awake);
    var header = types.BlockHeader{
        .number = opts.block_number,
        .parent_hash = opts.parent_hash,
        .state_root = state_root,
        .tx_root = tx_root,
        .difficulty_bits = opts.difficulty_bits,
    };
    header.seal();
    const t_end = std.Io.Timestamp.now(io, .awake);

    const publish_ns_i96 = t_pub_start.durationTo(t_end).nanoseconds;
    const publish_ns: u64 = if (publish_ns_i96 > 1) @intCast(publish_ns_i96) else 1;
    const elapsed_ns_i96 = t_start.durationTo(t_pub_start).nanoseconds; // excludes PoW lottery (see Pub)
    const elapsed_ns: u64 = if (elapsed_ns_i96 > 1) @intCast(elapsed_ns_i96) else 1;
    const tps = (@as(f64, @floatFromInt(all_txs.len)) * 1_000_000_000.0) / @as(f64, @floatFromInt(elapsed_ns));

    return .{
        .mode = opts.mode,
        .tx_count = all_txs.len,
        .succeeded = succeeded,
        .failed = failed,
        .elapsed_ns = elapsed_ns,
        .publish_ns = publish_ns,
        .tps = tps,
        .state_root = state_root,
        .tx_root = tx_root,
        .parent_hash = header.parent_hash,
        .block_hash = header.block_hash,
        .block_nonce = header.nonce,
        .conflicts_detected = conflicts_detected,
        .parallel_waves = parallel_waves,
        .netted_ops = netted_ops,
        .wal_entries_written = wal_written,
        .superblock_commits = sb_commits,
        .bal_entries = bal.entries.items.len,
        .transient_ops_ignored = transient_ignored,
    };
}

pub const BenchmarkReport = struct {
    tx_count: usize,
    account_count: usize,
    contention_pct: u8,
    transient_pct: u8,
    threads: usize,
    amdahl_parallel_fraction: f64,
    amdahl_theoretical_max_speedup: f64,
    roots_match: bool,
    results: [5]ExecutionStats,
};

pub const Profile = struct {
    /// Sign the workload with Ed25519 and verify in the stateless stage (instead of Keccak loop).
    real_signatures: bool = false,
    /// Real file journal with fsync (sequential: per tx; others: per batch).
    durable: bool = false,
    /// false: every mode group-commits once per batch (isolates the execution architecture).
    per_tx_sync: bool = true,
    /// Repetitions per mode; the median-elapsed run is reported.
    reps: u8 = 1,
};

pub fn runComparisonBenchmark(
    allocator: std.mem.Allocator,
    io: std.Io,
    account_count: usize,
    tx_count: usize,
    contention_pct: u8,
    transient_pct: u8,
    threads: usize,
    work_rounds: u32,
    difficulty_bits: u8,
) !BenchmarkReport {
    return runBenchmarkEx(allocator, io, account_count, tx_count, contention_pct, transient_pct, threads, work_rounds, difficulty_bits, .{});
}

fn signWorkload(txs: []Transaction) !void {
    const Ed = std.crypto.sign.Ed25519;
    const kp = try Ed.KeyPair.generateDeterministic(@as([32]u8, @splat(7)));
    for (txs) |*tx| {
        tx.pubkey = kp.public_key.toBytes();
        tx.sig = (try kp.sign(&tx.tx_hash, null)).toBytes();
        tx.signed = true;
    }
}

pub fn runBenchmarkEx(
    allocator: std.mem.Allocator,
    io: std.Io,
    account_count: usize,
    tx_count: usize,
    contention_pct: u8,
    transient_pct: u8,
    threads: usize,
    work_rounds: u32,
    difficulty_bits: u8,
    profile: Profile,
) !BenchmarkReport {
    var workload = try generateWorkload(allocator, account_count, tx_count, contention_pct, transient_pct, 0xCAFEBABE);
    defer workload.state.deinit();
    defer allocator.free(workload.txs);
    if (profile.real_signatures) try signWorkload(workload.txs);

    // Measured serial fraction: time of the stateless stage run serially (2 passes, keep the warm one).
    var verify_ns: f64 = 1;
    {
        const valid = try allocator.alloc(bool, workload.txs.len);
        defer allocator.free(valid);
        for (0..2) |_| {
            const tv0 = std.Io.Timestamp.now(io, .awake);
            parallelVerify(allocator, workload.txs, valid, 1, work_rounds);
            const tv1 = std.Io.Timestamp.now(io, .awake);
            verify_ns = @floatFromInt(@max(tv0.durationTo(tv1).nanoseconds, 1));
        }
    }

    const genesis_parent = types.keccak256("synthetic-genesis-block-0");
    const modes = [_]ExecutionMode{
        .sequential,
        .batch_wal,
        .prefetch_pipeline,
        .sealevel_parallel,
        .monad_async,
    };

    var results: [5]ExecutionStats = undefined;
    var roots_match = true;

    for (modes, 0..) |mode, i| {
        var runs: [9]ExecutionStats = undefined;
        const reps: usize = @min(@max(profile.reps, 1), 9);
        const warm: usize = if (reps > 1) 1 else 0; // discard first run (cold caches/threads/file)
        for (0..reps + warm) |rep| {
            var state_copy = try workload.state.clone();
            defer state_copy.deinit();

            var wal = try storage.WalRingBuffer.init(allocator, @max(tx_count, 64));
            defer wal.deinit();
            var df = storage.DataFile.init();

            var journal: ?storage.DurableLog = if (profile.durable) try storage.DurableLog.open(io, "l2_bench_journal.bin") else null;
            defer if (journal) |*j| j.close();

            const r = try executeBatch(allocator, io, &state_copy, &wal, &df, workload.txs, .{
                .journal = if (journal) |*j| j else null,
                .per_tx_sync = profile.per_tx_sync,
                .mode = mode,
                .threads = threads,
                .work_rounds = work_rounds,
                .difficulty_bits = difficulty_bits,
                .block_number = 1,
                .parent_hash = genesis_parent,
            });
            if (rep >= warm) runs[rep - warm] = r;
        }
        std.mem.sort(ExecutionStats, runs[0..reps], {}, struct {
            fn lt(_: void, x: ExecutionStats, y: ExecutionStats) bool {
                return x.elapsed_ns < y.elapsed_ns;
            }
        }.lt);
        results[i] = runs[reps / 2];

        if (i > 0 and (!std.mem.eql(u8, &results[i].state_root, &results[0].state_root) or
            !std.mem.eql(u8, &results[i].block_hash, &results[0].block_hash)))
        {
            roots_match = false;
        }
    }

    // Amdahl's Law: S(N) = 1 / ((1 - P) + P / N), with P MEASURED = share of the sequential run spent in
    // the stateless (perfectly parallel) verification stage. State-dependent work is treated as serial.
    const p_raw = @min(1.0, verify_ns / @as(f64, @floatFromInt(@max(results[0].elapsed_ns, 1))));
    const n_f = @as(f64, @floatFromInt(@max(threads, 1)));
    const amdahl_speedup = 1.0 / ((1.0 - p_raw) + (p_raw / n_f));

    return .{
        .tx_count = tx_count,
        .account_count = account_count,
        .contention_pct = contention_pct,
        .transient_pct = transient_pct,
        .threads = threads,
        .amdahl_parallel_fraction = p_raw,
        .amdahl_theoretical_max_speedup = amdahl_speedup,
        .roots_match = roots_match,
        .results = results,
    };
}

test "all 5 execution modes produce identical deterministic stateRoot" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    const report = try runComparisonBenchmark(gpa, io, 20, 40, 25, 30, 4, 2, 4);
    try std.testing.expect(report.roots_match);
    for (report.results) |r| {
        try std.testing.expectEqual(@as(usize, 40), r.succeeded);
        try std.testing.expectEqual(@as(usize, 0), r.failed);
    }
}
