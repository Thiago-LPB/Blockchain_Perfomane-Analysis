const std = @import("std");
const Io = std.Io;
const bc = @import("blockchain_project");
const server = @import("server.zig");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const io = init.io;

    const args = try init.minimal.args.toSlice(arena);

    var mode_serve = false;
    var port: u16 = 8545;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "serve")) {
            mode_serve = true;
        } else if (std.mem.eql(u8, args[i], "bench")) {
            mode_serve = false;
        } else if (std.mem.eql(u8, args[i], "--port") and i + 1 < args.len) {
            i += 1;
            port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--help") or std.mem.eql(u8, args[i], "-h")) {
            std.debug.print(
                \\Synthetic Blockchain Performance Lab (Zig 0.17)
                \\Usage:
                \\  blockchain_project bench            Run CLI comparison benchmark (Amdahl's Law & 5 engines)
                \\  blockchain_project serve [--port N] Start HTTP + JSON-RPC node & Web3 Wallet UI (default 8545)
                \\
            , .{});
            return;
        }
    }

    if (mode_serve) {
        try server.serve(gpa, io, port);
        return;
    }

    // Default: CLI Benchmark comparing all 5 approaches across contention levels
    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_fw.interface;

    try out.print("\n==========================================================================================\n", .{});
    try out.print("  SYNTHETIC BLOCKCHAIN BENCHMARK: Amdahl's Law, TigerBeetle WAL/LSM, Sealevel & Monad\n", .{});
    try out.print("==========================================================================================\n", .{});

    const scenarios = [_]struct {
        title: []const u8,
        txs: usize,
        accounts: usize,
        contention: u8,
        transient: u8,
        threads: usize,
        rounds: u32,
        difficulty_bits: u8,
        real: bool = false,
        durable: bool = false,
        per_tx: bool = true,
        reps: u8 = 1,
    }{
        .{ .title = "Low Contention (0% hot-account, all-distinct accounts, 40% TLOAD/TSTORE)", .txs = 1000, .accounts = 2048, .contention = 0, .transient = 40, .threads = 12, .rounds = 256, .difficulty_bits = 12 },
        .{ .title = "Medium Contention (35% hot-account, 30% TLOAD/TSTORE)", .txs = 1000, .accounts = 2048, .contention = 35, .transient = 30, .threads = 12, .rounds = 256, .difficulty_bits = 12 },
        .{ .title = "High Contention (85% hot-account, Amdahl bottleneck)", .txs = 1000, .accounts = 2048, .contention = 85, .transient = 20, .threads = 12, .rounds = 256, .difficulty_bits = 12 },
        .{ .title = "L2 Sequencer (Ed25519 verify, 35% contention, no fsync)", .txs = 2000, .accounts = 4096, .contention = 35, .transient = 0, .threads = 12, .rounds = 0, .difficulty_bits = 12, .real = true, .reps = 5 },
        .{ .title = "L2 Sequencer DURABLE, NAIVE BASELINE (sequential = fsync per tx; others per batch)", .txs = 2000, .accounts = 4096, .contention = 35, .transient = 0, .threads = 12, .rounds = 0, .difficulty_bits = 12, .real = true, .durable = true, .reps = 3 },
        .{ .title = "L2 DURABLE, FAIR (all modes: one fsync per batch)", .txs = 2000, .accounts = 4096, .contention = 35, .transient = 0, .threads = 12, .rounds = 0, .difficulty_bits = 12, .real = true, .durable = true, .per_tx = false, .reps = 5 },
    };

    for (scenarios) |sc| {
        const report = try bc.engine.runBenchmarkEx(
            gpa,
            io,
            sc.accounts,
            sc.txs,
            sc.contention,
            sc.transient,
            sc.threads,
            sc.rounds,
            sc.difficulty_bits,
            .{ .real_signatures = sc.real, .durable = sc.durable, .per_tx_sync = sc.per_tx, .reps = sc.reps },
        );

        try out.print("\n--- {s} ---\n", .{sc.title});
        try out.print("Amdahl's Law: P={d:.2}, Threads={d}, Theoretical Max Speedup={d:.2}x | Difficulty={d} bits | Roots & BlockHash Match={}\n", .{
            report.amdahl_parallel_fraction,
            report.threads,
            report.amdahl_theoretical_max_speedup,
            sc.difficulty_bits,
            report.roots_match,
        });
        try out.print("{s:<26} | {s:>10} | {s:>9} | {s:>10} | {s:>8} | {s:>6} | {s:>9}\n", .{
            "Approach", "Exec (ms)", "Pub (ms)", "TPS", "Speedup", "Waves", "Conflicts",
        });
        try out.print("{s:-<26}-+-{s:-<10}-+-{s:-<9}-+-{s:-<10}-+-{s:-<8}-+-{s:-<6}-+-{s:-<9}\n", .{
            "", "", "", "", "", "", "",
        });

        const base_ns: f64 = @floatFromInt(report.results[0].elapsed_ns);
        for (report.results) |r| {
            const ms = @as(f64, @floatFromInt(r.elapsed_ns)) / 1_000_000.0;
            const pub_ms = @as(f64, @floatFromInt(r.publish_ns)) / 1_000_000.0;
            const speedup = base_ns / @as(f64, @floatFromInt(r.elapsed_ns));
            try out.print("{s:<26} | {d:>10.3} | {d:>9.3} | {d:>10.1} | {d:>7.2}x | {d:>6} | {d:>9}\n", .{
                r.mode.label(),
                ms,
                pub_ms,
                r.tps,
                speedup,
                r.parallel_waves,
                r.conflicts_detected,
            });
        }
    }
    try out.print("\n", .{});
    try out.flush();
}
