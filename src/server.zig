const std = @import("std");
const bc = @import("blockchain_project");
const types = bc.types;
const mpt = bc.mpt;
const storage = bc.storage;
const engine = bc.engine;

const Address = types.Address;
const Hash = types.Hash;
const Transaction = types.Transaction;
const ExecutionMode = types.ExecutionMode;

pub const NodeState = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    world: engine.WorldState,
    wal: storage.WalRingBuffer,
    data_file: storage.DataFile,
    blocks: std.ArrayList(types.BlockHeader) = .empty,
    difficulty_bits: u8 = 12,
    block_number: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, io: std.Io) !NodeState {
        var world = engine.WorldState.init(allocator);
        // Seed 10 default test accounts with 10,000,000 tokens
        for (1..11) |i| {
            try world.faucet(types.addressFromIndex(i), 10_000_000);
        }
        const wal = try storage.WalRingBuffer.init(allocator, 4096);
        var df = storage.DataFile.init();
        const genesis_root = try mpt.computeStateRoot(allocator, &world.accounts);
        df.commitBatch(genesis_root);

        var blocks: std.ArrayList(types.BlockHeader) = .empty;
        var genesis = types.BlockHeader{
            .number = 0,
            .parent_hash = types.zero_hash,
            .state_root = genesis_root,
            .tx_root = types.zero_hash,
            .difficulty_bits = 4,
        };
        genesis.seal();
        try blocks.append(allocator, genesis);

        return .{
            .allocator = allocator,
            .io = io,
            .world = world,
            .wal = wal,
            .data_file = df,
            .blocks = blocks,
        };
    }

    pub fn tipBlock(self: *const NodeState) types.BlockHeader {
        return self.blocks.items[self.blocks.items.len - 1];
    }

    pub fn deinit(self: *NodeState) void {
        self.blocks.deinit(self.allocator);
        self.world.deinit();
        self.wal.deinit();
    }
};

pub fn serve(allocator: std.mem.Allocator, io: std.Io, port: u16) !void {
    var node = try NodeState.init(allocator, io);
    defer node.deinit();

    const addr: std.Io.net.IpAddress = .{ .ip4 = std.Io.net.Ip4Address.loopback(port) };
    var server = try addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);

    std.debug.print("\n[Synthetic Blockchain Node] Listening on http://127.0.0.1:{d}\n", .{port});
    std.debug.print("  -> Web3 Wallet & Benchmark UI : http://127.0.0.1:{d}/\n", .{port});
    std.debug.print("  -> JSON-RPC 2.0 Endpoint      : http://127.0.0.1:{d}/rpc\n\n", .{port});

    while (true) {
        const stream = server.accept(io) catch |err| {
            std.debug.print("accept error: {}\n", .{err});
            continue;
        };
        handleConnection(&node, stream) catch |err| {
            if (err != error.EndOfStream and err != error.HttpConnectionClosing) {
                std.debug.print("connection error: {}\n", .{err});
            }
        };
    }
}

fn handleConnection(node: *NodeState, stream: std.Io.net.Stream) !void {
    defer stream.close(node.io);

    var r_buf: [65536]u8 = undefined;
    var w_buf: [65536]u8 = undefined;
    var net_reader = stream.reader(node.io, &r_buf);
    var net_writer = stream.writer(node.io, &w_buf);
    var http_server = std.http.Server.init(&net_reader.interface, &net_writer.interface);

    while (true) {
        var req = http_server.receiveHead() catch |err| switch (err) {
            error.HttpConnectionClosing => return,
            else => return err,
        };

        var arena_impl = std.heap.ArenaAllocator.init(node.allocator);
        defer arena_impl.deinit();
        const arena = arena_impl.allocator();

        // Copy target and method before readerExpectContinue invalidates head strings
        const target = try arena.dupe(u8, req.head.target);
        const method = req.head.method;

        var body_buf: [8192]u8 = undefined;
        const body_reader = try req.readerExpectContinue(&body_buf);
        const body = if (method == .POST)
            try body_reader.allocRemaining(arena, .limited(4 * 1024 * 1024))
        else
            "";

        if (method == .OPTIONS) {
            try req.respond("", .{
                .keep_alive = false,
                .status = .no_content,
                .extra_headers = &.{
                    .{ .name = "access-control-allow-origin", .value = "*" },
                    .{ .name = "access-control-allow-methods", .value = "GET, POST, OPTIONS" },
                    .{ .name = "access-control-allow-headers", .value = "content-type" },
                },
            });
            continue;
        }

        if (std.mem.eql(u8, target, "/rpc") and method == .POST) {
            const resp_json = handleRpc(node, arena, body) catch |err| blk: {
                break :blk try std.fmt.allocPrint(arena, "{{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{{\"code\":-32603,\"message\":\"{s}\"}}}}", .{@errorName(err)});
            };
            try req.respond(resp_json, .{
                .keep_alive = false,
                .extra_headers = &.{
                    .{ .name = "content-type", .value = "application/json" },
                    .{ .name = "access-control-allow-origin", .value = "*" },
                },
            });
            continue;
        }

        // Static file serving for wallet/
        const file_path: []const u8, const content_type: []const u8 = if (std.mem.eql(u8, target, "/") or std.mem.eql(u8, target, "/index.html"))
            .{ "wallet/index.html", "text/html; charset=utf-8" }
        else if (std.mem.eql(u8, target, "/style.css"))
            .{ "wallet/style.css", "text/css; charset=utf-8" }
        else if (std.mem.eql(u8, target, "/crypto.js"))
            .{ "wallet/crypto.js", "application/javascript; charset=utf-8" }
        else if (std.mem.eql(u8, target, "/app.js"))
            .{ "wallet/app.js", "application/javascript; charset=utf-8" }
        else {
            try req.respond("Not Found", .{ .keep_alive = false, .status = .not_found });
            continue;
        };

        const file_bytes = std.Io.Dir.cwd().readFileAlloc(node.io, file_path, arena, .limited(2 * 1024 * 1024)) catch {
            try req.respond("File not found", .{ .keep_alive = false, .status = .not_found });
            continue;
        };

        try req.respond(file_bytes, .{
            .keep_alive = false,
            .extra_headers = &.{
                .{ .name = "content-type", .value = content_type },
                .{ .name = "cache-control", .value = "no-store" },
            },
        });
    }
}

fn handleRpc(node: *NodeState, arena: std.mem.Allocator, body: []const u8) ![]const u8 {
    const parsed = try std.json.parseFromSlice(std.json.Value, arena, body, .{});
    const root_obj = parsed.value.object;

    const id_json: []const u8 = if (root_obj.get("id")) |id_val| switch (id_val) {
        .integer => |n| try std.fmt.allocPrint(arena, "{d}", .{n}),
        .string => |s| try std.fmt.allocPrint(arena, "\"{s}\"", .{s}),
        else => "1",
    } else "1";

    const method_name = root_obj.get("method").?.string;
    const params_arr: []const std.json.Value = if (root_obj.get("params")) |p| switch (p) {
        .array => |a| a.items,
        else => &.{},
    } else &.{};

    try node.mutex.lock(node.io);
    defer node.mutex.unlock(node.io);

    if (std.mem.eql(u8, method_name, "eth_chainId")) {
        return std.fmt.allocPrint(arena, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":\"0x539\"}}", .{id_json});
    }

    if (std.mem.eql(u8, method_name, "eth_blockNumber")) {
        return std.fmt.allocPrint(arena, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":\"0x{x}\"}}", .{ id_json, node.block_number });
    }

    if (std.mem.eql(u8, method_name, "eth_getBalance")) {
        const addr = try types.parseHex(20, params_arr[0].string);
        const bal: u128 = if (node.world.accounts.get(addr)) |acc| acc.balance else 0;
        return std.fmt.allocPrint(arena, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":\"0x{x}\"}}", .{ id_json, bal });
    }

    if (std.mem.eql(u8, method_name, "eth_getTransactionCount")) {
        const addr = try types.parseHex(20, params_arr[0].string);
        const nonce: u64 = if (node.world.accounts.get(addr)) |acc| acc.nonce else 0;
        return std.fmt.allocPrint(arena, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":\"0x{x}\"}}", .{ id_json, nonce });
    }

    if (std.mem.eql(u8, method_name, "synth_faucet")) {
        const addr = try types.parseHex(20, params_arr[0].string);
        const amount: u128 = if (params_arr.len > 1) @intCast(params_arr[1].integer) else 1_000_000;
        try node.world.faucet(addr, amount);
        const acc = node.world.accounts.get(addr).?;
        return std.fmt.allocPrint(arena, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"balance\":{d},\"nonce\":{d}}}}}", .{ id_json, acc.balance, acc.nonce });
    }

    if (std.mem.eql(u8, method_name, "synth_sendTransaction")) {
        const obj = params_arr[0].object;
        const from = try types.parseHex(20, obj.get("from").?.string);
        const to = try types.parseHex(20, obj.get("to").?.string);
        const amount: u64 = @intCast(obj.get("amount").?.integer);
        const nonce: u64 = if (obj.get("nonce")) |n| @intCast(n.integer) else (if (node.world.accounts.get(from)) |a| a.nonce else 0);
        const storage_slot: ?u32 = if (obj.get("storageSlot")) |s| (if (s == .integer) @intCast(s.integer) else null) else null;
        const transient_slot: ?u32 = if (obj.get("transientSlot")) |t| (if (t == .integer) @intCast(t.integer) else null) else null;
        const mode: ExecutionMode = if (obj.get("mode")) |m| (ExecutionMode.fromString(m.string) orelse .sealevel_parallel) else .sealevel_parallel;

        const tx = (Transaction{
            .from = from,
            .to = to,
            .amount = amount,
            .nonce = nonce,
            .storage_slot = storage_slot,
            .transient_slot = transient_slot,
        }).withHash();

        const tip = node.tipBlock();
        const next_num = node.block_number + 1;
        const stats = try engine.executeBatch(node.allocator, node.io, &node.world, &node.wal, &node.data_file, &.{tx}, .{
            .mode = mode,
            .threads = 4,
            .work_rounds = 256,
            .difficulty_bits = node.difficulty_bits,
            .block_number = next_num,
            .parent_hash = tip.block_hash,
        });
        node.block_number = next_num;
        try node.blocks.append(node.allocator, .{
            .number = next_num,
            .parent_hash = stats.parent_hash,
            .state_root = stats.state_root,
            .tx_root = stats.tx_root,
            .difficulty_bits = node.difficulty_bits,
            .nonce = stats.block_nonce,
            .block_hash = stats.block_hash,
        });

        var tx_hex: [66]u8 = undefined;
        var root_hex: [66]u8 = undefined;
        var bhash_hex: [66]u8 = undefined;
        var phash_hex: [66]u8 = undefined;
        return std.fmt.allocPrint(
            arena,
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"txHash\":\"{s}\",\"blockNumber\":{d},\"blockHash\":\"{s}\",\"parentHash\":\"{s}\",\"succeeded\":{d},\"stateRoot\":\"{s}\",\"elapsedNs\":{d},\"publishNs\":{d},\"tps\":{d:.2}}}}}",
            .{
                id_json,
                types.formatHex(&tx.tx_hash, &tx_hex),
                node.block_number,
                types.formatHex(&stats.block_hash, &bhash_hex),
                types.formatHex(&stats.parent_hash, &phash_hex),
                stats.succeeded,
                types.formatHex(&stats.state_root, &root_hex),
                stats.elapsed_ns,
                stats.publish_ns,
                stats.tps,
            },
        );
    }

    if (std.mem.eql(u8, method_name, "synth_sendBatch")) {
        const obj = params_arr[0].object;
        const mode_str = if (obj.get("mode")) |m| m.string else "sealevel_parallel";
        const mode = ExecutionMode.fromString(mode_str) orelse .sealevel_parallel;
        const threads: usize = if (obj.get("threads")) |t| @intCast(t.integer) else 4;
        const work_rounds: u32 = if (obj.get("workRounds")) |w| @intCast(w.integer) else 256;
        const difficulty_bits: u8 = if (obj.get("difficultyBits")) |d| @intCast(d.integer) else node.difficulty_bits;
        const tx_items = obj.get("transactions").?.array.items;

        const txs = try arena.alloc(Transaction, tx_items.len);
        for (tx_items, 0..) |item, i| {
            const tx_obj = item.object;
            const from = try types.parseHex(20, tx_obj.get("from").?.string);
            const to = try types.parseHex(20, tx_obj.get("to").?.string);
            const amount: u64 = @intCast(tx_obj.get("amount").?.integer);
            const nonce: u64 = @intCast(tx_obj.get("nonce").?.integer);
            const storage_slot: ?u32 = if (tx_obj.get("storageSlot")) |s| (if (s == .integer) @intCast(s.integer) else null) else null;
            const transient_slot: ?u32 = if (tx_obj.get("transientSlot")) |t| (if (t == .integer) @intCast(t.integer) else null) else null;

            // Ensure sender has enough balance for stress test convenience if auto-funded
            txs[i] = (Transaction{
                .from = from,
                .to = to,
                .amount = amount,
                .nonce = nonce,
                .storage_slot = storage_slot,
                .transient_slot = transient_slot,
            }).withHash();
        }

        const tip = node.tipBlock();
        const next_num = node.block_number + 1;
        const stats = try engine.executeBatch(node.allocator, node.io, &node.world, &node.wal, &node.data_file, txs, .{
            .mode = mode,
            .threads = threads,
            .work_rounds = work_rounds,
            .difficulty_bits = difficulty_bits,
            .block_number = next_num,
            .parent_hash = tip.block_hash,
        });
        node.block_number = next_num;
        try node.blocks.append(node.allocator, .{
            .number = next_num,
            .parent_hash = stats.parent_hash,
            .state_root = stats.state_root,
            .tx_root = stats.tx_root,
            .difficulty_bits = difficulty_bits,
            .nonce = stats.block_nonce,
            .block_hash = stats.block_hash,
        });

        var root_hex: [66]u8 = undefined;
        var bhash_hex: [66]u8 = undefined;
        var phash_hex: [66]u8 = undefined;
        return std.fmt.allocPrint(
            arena,
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"mode\":\"{s}\",\"blockNumber\":{d},\"blockHash\":\"{s}\",\"parentHash\":\"{s}\",\"txCount\":{d},\"succeeded\":{d},\"failed\":{d},\"elapsedMs\":{d:.3},\"publishMs\":{d:.3},\"tps\":{d:.2},\"stateRoot\":\"{s}\",\"conflictsDetected\":{d},\"parallelWaves\":{d},\"nettedOps\":{d},\"balEntries\":{d},\"transientOpsIgnored\":{d}}}}}",
            .{
                id_json,
                @tagName(stats.mode),
                node.block_number,
                types.formatHex(&stats.block_hash, &bhash_hex),
                types.formatHex(&stats.parent_hash, &phash_hex),
                stats.tx_count,
                stats.succeeded,
                stats.failed,
                @as(f64, @floatFromInt(stats.elapsed_ns)) / 1_000_000.0,
                @as(f64, @floatFromInt(stats.publish_ns)) / 1_000_000.0,
                stats.tps,
                types.formatHex(&stats.state_root, &root_hex),
                stats.conflicts_detected,
                stats.parallel_waves,
                stats.netted_ops,
                stats.bal_entries,
                stats.transient_ops_ignored,
            },
        );
    }

    if (std.mem.eql(u8, method_name, "synth_benchmark")) {
        const obj = if (params_arr.len > 0) params_arr[0].object else std.json.ObjectMap.empty;
        const tx_count: usize = if (obj.get("txCount")) |v| @intCast(v.integer) else 1000;
        const account_count: usize = if (obj.get("accountCount")) |v| @intCast(v.integer) else 64;
        const contention_pct: u8 = if (obj.get("contentionPct")) |v| @intCast(v.integer) else 20;
        const transient_pct: u8 = if (obj.get("transientPct")) |v| @intCast(v.integer) else 30;
        const threads: usize = if (obj.get("threads")) |v| @intCast(v.integer) else 4;
        const work_rounds: u32 = if (obj.get("workRounds")) |v| @intCast(v.integer) else 256;
        const difficulty_bits: u8 = if (obj.get("difficultyBits")) |v| @intCast(v.integer) else 12;

        const report = try engine.runComparisonBenchmark(
            node.allocator,
            node.io,
            account_count,
            tx_count,
            contention_pct,
            transient_pct,
            threads,
            work_rounds,
            difficulty_bits,
        );

        var aw: std.Io.Writer.Allocating = .init(arena);
        const w = &aw.writer;
        try w.print(
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"txCount\":{d},\"accountCount\":{d},\"contentionPct\":{d},\"transientPct\":{d},\"threads\":{d},\"amdahlParallelFraction\":{d:.4},\"amdahlMaxSpeedup\":{d:.3},\"rootsMatch\":{},\"results\":[",
            .{
                id_json,
                report.tx_count,
                report.account_count,
                report.contention_pct,
                report.transient_pct,
                report.threads,
                report.amdahl_parallel_fraction,
                report.amdahl_theoretical_max_speedup,
                report.roots_match,
            },
        );

        const base_ns: f64 = @floatFromInt(report.results[0].elapsed_ns);
        for (report.results, 0..) |r, i| {
            var root_hex: [66]u8 = undefined;
            const speedup = base_ns / @as(f64, @floatFromInt(r.elapsed_ns));
            const ms = @as(f64, @floatFromInt(r.elapsed_ns)) / 1_000_000.0;
            if (i > 0) try w.writeByte(',');
            try w.print(
                "{{\"mode\":\"{s}\",\"label\":\"{s}\",\"txCount\":{d},\"succeeded\":{d},\"elapsedMs\":{d:.3},\"tps\":{d:.2},\"speedup\":{d:.2},\"stateRoot\":\"{s}\",\"conflictsDetected\":{d},\"parallelWaves\":{d},\"nettedOps\":{d},\"walEntries\":{d},\"balEntries\":{d},\"transientOpsIgnored\":{d}}}",
                .{
                    @tagName(r.mode),
                    r.mode.label(),
                    r.tx_count,
                    r.succeeded,
                    ms,
                    r.tps,
                    speedup,
                    types.formatHex(&r.state_root, &root_hex),
                    r.conflicts_detected,
                    r.parallel_waves,
                    r.netted_ops,
                    r.wal_entries_written,
                    r.bal_entries,
                    r.transient_ops_ignored,
                },
            );
        }
        try w.writeAll("]}}");
        return aw.toOwnedSlice();
    }

    if (std.mem.eql(u8, method_name, "synth_status")) {
        const sb = node.data_file.currentSuperblock();
        const tip = node.tipBlock();
        var root_hex: [66]u8 = undefined;
        var tip_hex: [66]u8 = undefined;
        var parent_hex: [66]u8 = undefined;
        return std.fmt.allocPrint(
            arena,
            "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"result\":{{\"blockNumber\":{d},\"tipHash\":\"{s}\",\"parentHash\":\"{s}\",\"difficultyBits\":{d},\"blockNonce\":{d},\"chainLength\":{d},\"accountsCount\":{d},\"superblock\":{{\"slot\":\"{s}\",\"sequence\":{d},\"activeManifestId\":{d},\"freeBlocks\":{d},\"gcReclaimedBlocks\":{d},\"verified\":{},\"stateRoot\":\"{s}\"}},\"wal\":{{\"capacity\":{d},\"count\":{d},\"totalWritten\":{d}}}}}}}",
            .{
                id_json,
                node.block_number,
                types.formatHex(&tip.block_hash, &tip_hex),
                types.formatHex(&tip.parent_hash, &parent_hex),
                tip.difficulty_bits,
                tip.nonce,
                node.blocks.items.len,
                node.world.accounts.count(),
                if (node.data_file.active_slot == 0) "A" else "B",
                sb.sequence,
                sb.active_manifest_id,
                @popCount(sb.free_block_bitmap),
                node.data_file.gc_reclaimed_blocks,
                sb.verify(),
                types.formatHex(&sb.state_root, &root_hex),
                node.wal.capacity,
                node.wal.count,
                node.wal.total_written,
            },
        );
    }

    return std.fmt.allocPrint(arena, "{{\"jsonrpc\":\"2.0\",\"id\":{s},\"error\":{{\"code\":-32601,\"message\":\"Method not found\"}}}}", .{id_json});
}
