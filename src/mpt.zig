const std = @import("std");
const types = @import("types.zig");
const Hash = types.Hash;
const Address = types.Address;
const Account = types.Account;
const Transaction = types.Transaction;

/// Hexary (16-branch) Merkle Patricia Trie using Keccak-256.
/// Respects Ethereum MPT structural rules: Branch (17 slots), Extension (shared nibble prefix),
/// and Leaf (remaining nibbles + RLP-like encoded value).
pub const MerklePatriciaTrie = struct {
    const Node = union(enum) {
        empty,
        leaf: struct {
            path: []u8,
            value: []u8,
        },
        extension: struct {
            path: []u8,
            child: *Node,
        },
        branch: struct {
            children: [16]?*Node,
            value: ?[]u8,
        },
    };

    allocator: std.mem.Allocator,
    root: *Node,

    pub fn init(allocator: std.mem.Allocator) !MerklePatriciaTrie {
        const root = try allocator.create(Node);
        root.* = .empty;
        return .{
            .allocator = allocator,
            .root = root,
        };
    }

    pub fn deinit(self: *MerklePatriciaTrie) void {
        self.freeNode(self.root);
    }

    fn freeNode(self: *MerklePatriciaTrie, node: *Node) void {
        switch (node.*) {
            .empty => {},
            .leaf => |l| {
                self.allocator.free(l.path);
                self.allocator.free(l.value);
            },
            .extension => |e| {
                self.allocator.free(e.path);
                self.freeNode(e.child);
            },
            .branch => |b| {
                for (b.children) |maybe_child| {
                    if (maybe_child) |child| {
                        self.freeNode(child);
                    }
                }
                if (b.value) |v| {
                    self.allocator.free(v);
                }
            },
        }
        self.allocator.destroy(node);
    }

    fn bytesToNibbles(allocator: std.mem.Allocator, key: []const u8) ![]u8 {
        const nibbles = try allocator.alloc(u8, key.len * 2);
        for (key, 0..) |b, i| {
            nibbles[i * 2] = b >> 4;
            nibbles[i * 2 + 1] = b & 0x0f;
        }
        return nibbles;
    }

    fn commonPrefixLen(a: []const u8, b: []const u8) usize {
        const limit = @min(a.len, b.len);
        var i: usize = 0;
        while (i < limit and a[i] == b[i]) : (i += 1) {}
        return i;
    }

    pub fn put(self: *MerklePatriciaTrie, key: []const u8, value: []const u8) !void {
        const nibbles = try bytesToNibbles(self.allocator, key);
        defer self.allocator.free(nibbles);
        try self.insertAt(self.root, nibbles, value);
    }

    fn insertAt(self: *MerklePatriciaTrie, node: *Node, path: []const u8, value: []const u8) !void {
        switch (node.*) {
            .empty => {
                node.* = .{ .leaf = .{
                    .path = try self.allocator.dupe(u8, path),
                    .value = try self.allocator.dupe(u8, value),
                } };
            },
            .leaf => |*l| {
                const match = commonPrefixLen(l.path, path);
                if (match == l.path.len and match == path.len) {
                    self.allocator.free(l.value);
                    l.value = try self.allocator.dupe(u8, value);
                    return;
                }

                const old_path = l.path;
                const old_val = l.value;

                // Create a branch node
                var new_branch: Node = .{ .branch = .{
                    .children = @splat(null),
                    .value = null,
                } };

                if (match == old_path.len) {
                    new_branch.branch.value = old_val;
                } else {
                    const old_child = try self.allocator.create(Node);
                    old_child.* = .{ .leaf = .{
                        .path = try self.allocator.dupe(u8, old_path[match + 1 ..]),
                        .value = old_val,
                    } };
                    new_branch.branch.children[old_path[match]] = old_child;
                }

                if (match == path.len) {
                    new_branch.branch.value = try self.allocator.dupe(u8, value);
                } else {
                    const new_child = try self.allocator.create(Node);
                    new_child.* = .{ .leaf = .{
                        .path = try self.allocator.dupe(u8, path[match + 1 ..]),
                        .value = try self.allocator.dupe(u8, value),
                    } };
                    new_branch.branch.children[path[match]] = new_child;
                }

                if (match > 0) {
                    const branch_ptr = try self.allocator.create(Node);
                    branch_ptr.* = new_branch;
                    node.* = .{ .extension = .{
                        .path = try self.allocator.dupe(u8, old_path[0..match]),
                        .child = branch_ptr,
                    } };
                } else {
                    node.* = new_branch;
                }
                self.allocator.free(old_path);
            },
            .extension => |*e| {
                const match = commonPrefixLen(e.path, path);
                if (match == e.path.len) {
                    try self.insertAt(e.child, path[match..], value);
                    return;
                }

                const old_path = e.path;
                const old_child = e.child;

                var new_branch: Node = .{ .branch = .{
                    .children = @splat(null),
                    .value = null,
                } };

                if (old_path.len - match == 1) {
                    new_branch.branch.children[old_path[match]] = old_child;
                } else {
                    const rem_ext = try self.allocator.create(Node);
                    rem_ext.* = .{ .extension = .{
                        .path = try self.allocator.dupe(u8, old_path[match + 1 ..]),
                        .child = old_child,
                    } };
                    new_branch.branch.children[old_path[match]] = rem_ext;
                }

                if (match == path.len) {
                    new_branch.branch.value = try self.allocator.dupe(u8, value);
                } else {
                    const new_leaf = try self.allocator.create(Node);
                    new_leaf.* = .{ .leaf = .{
                        .path = try self.allocator.dupe(u8, path[match + 1 ..]),
                        .value = try self.allocator.dupe(u8, value),
                    } };
                    new_branch.branch.children[path[match]] = new_leaf;
                }

                if (match > 0) {
                    const branch_ptr = try self.allocator.create(Node);
                    branch_ptr.* = new_branch;
                    node.* = .{ .extension = .{
                        .path = try self.allocator.dupe(u8, old_path[0..match]),
                        .child = branch_ptr,
                    } };
                } else {
                    node.* = new_branch;
                }
                self.allocator.free(old_path);
            },
            .branch => |*b| {
                if (path.len == 0) {
                    if (b.value) |v| self.allocator.free(v);
                    b.value = try self.allocator.dupe(u8, value);
                    return;
                }
                const nibble = path[0];
                if (b.children[nibble]) |child| {
                    try self.insertAt(child, path[1..], value);
                } else {
                    const new_leaf = try self.allocator.create(Node);
                    new_leaf.* = .{ .leaf = .{
                        .path = try self.allocator.dupe(u8, path[1..]),
                        .value = try self.allocator.dupe(u8, value),
                    } };
                    b.children[nibble] = new_leaf;
                }
            },
        }
    }

    pub fn rootHash(self: *const MerklePatriciaTrie) !Hash {
        return self.hashNode(self.root);
    }

    fn hashNode(self: *const MerklePatriciaTrie, node: *const Node) !Hash {
        var hasher = std.crypto.hash.sha3.Keccak256.init(.{});
        switch (node.*) {
            .empty => {
                hasher.update(&[_]u8{0x00});
            },
            .leaf => |l| {
                hasher.update(&[_]u8{0x01}); // Leaf tag
                var len_buf: [4]u8 = undefined;
                std.mem.writeInt(u32, &len_buf, @intCast(l.path.len), .big);
                hasher.update(&len_buf);
                hasher.update(l.path);
                std.mem.writeInt(u32, &len_buf, @intCast(l.value.len), .big);
                hasher.update(&len_buf);
                hasher.update(l.value);
            },
            .extension => |e| {
                hasher.update(&[_]u8{0x02}); // Extension tag
                var len_buf: [4]u8 = undefined;
                std.mem.writeInt(u32, &len_buf, @intCast(e.path.len), .big);
                hasher.update(&len_buf);
                hasher.update(e.path);
                const child_hash = try self.hashNode(e.child);
                hasher.update(&child_hash);
            },
            .branch => |b| {
                hasher.update(&[_]u8{0x03}); // Branch tag
                for (b.children) |maybe_child| {
                    if (maybe_child) |child| {
                        hasher.update(&[_]u8{0x01});
                        const ch = try self.hashNode(child);
                        hasher.update(&ch);
                    } else {
                        hasher.update(&[_]u8{0x00});
                    }
                }
                if (b.value) |v| {
                    hasher.update(&[_]u8{0x01});
                    var len_buf: [4]u8 = undefined;
                    std.mem.writeInt(u32, &len_buf, @intCast(v.len), .big);
                    hasher.update(&len_buf);
                    hasher.update(v);
                } else {
                    hasher.update(&[_]u8{0x00});
                }
            },
        }
        var out: Hash = undefined;
        hasher.final(&out);
        return out;
    }
};

pub fn computeStateRoot(allocator: std.mem.Allocator, accounts: *const std.AutoHashMap(Address, Account)) !Hash {
    var trie = try MerklePatriciaTrie.init(allocator);
    defer trie.deinit();

    var it = accounts.iterator();
    while (it.next()) |entry| {
        const key_hash = types.keccak256(&entry.key_ptr.*);
        var val_buf: [16 + 8 + 8]u8 = undefined;
        std.mem.writeInt(u128, val_buf[0..16], entry.value_ptr.balance, .big);
        std.mem.writeInt(u64, val_buf[16..24], entry.value_ptr.nonce, .big);
        std.mem.writeInt(u64, val_buf[24..32], entry.value_ptr.storage_val, .big);
        try trie.put(&key_hash, &val_buf);
    }
    return trie.rootHash();
}

pub fn computeTxRoot(allocator: std.mem.Allocator, txs: []const Transaction) !Hash {
    var trie = try MerklePatriciaTrie.init(allocator);
    defer trie.deinit();

    for (txs, 0..) |tx, i| {
        var idx_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &idx_buf, @intCast(i), .big);
        try trie.put(&idx_buf, &tx.tx_hash);
    }
    return trie.rootHash();
}

test "MPT order independence" {
    const gpa = std.testing.allocator;
    const a1 = types.addressFromIndex(1);
    const a2 = types.addressFromIndex(2);
    const a3 = types.addressFromIndex(3);

    var map1 = std.AutoHashMap(Address, Account).init(gpa);
    defer map1.deinit();
    try map1.put(a1, .{ .balance = 100, .nonce = 1, .storage_val = 7 });
    try map1.put(a2, .{ .balance = 200, .nonce = 2, .storage_val = 0 });
    try map1.put(a3, .{ .balance = 300, .nonce = 0, .storage_val = 9 });

    var map2 = std.AutoHashMap(Address, Account).init(gpa);
    defer map2.deinit();
    try map2.put(a3, .{ .balance = 300, .nonce = 0, .storage_val = 9 });
    try map2.put(a1, .{ .balance = 100, .nonce = 1, .storage_val = 7 });
    try map2.put(a2, .{ .balance = 200, .nonce = 2, .storage_val = 0 });

    const r1 = try computeStateRoot(gpa, &map1);
    const r2 = try computeStateRoot(gpa, &map2);
    try std.testing.expectEqualSlices(u8, &r1, &r2);
}
