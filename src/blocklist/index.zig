const std = @import("std");
const parse = @import("parse.zig");
const Source = @import("source.zig").Source;

/// Each source keeps pointers to canonical names interned by match kind. Each
/// hash table owns one name allocation and a membership count, not one per source.
pub const Index = struct {
    pub const Snapshot = []const []const u8;

    allocator: std.mem.Allocator,
    entries: std.StringHashMapUnmanaged(usize) = .empty,
    suffix_entries: std.StringHashMapUnmanaged(usize) = .empty,

    pub fn init(allocator: std.mem.Allocator) Index {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Index) void {
        var keys = self.entries.keyIterator();
        while (keys.next()) |key| self.allocator.free(key.*);
        self.entries.deinit(self.allocator);
        var suffix_keys = self.suffix_entries.keyIterator();
        while (suffix_keys.next()) |key| self.allocator.free(key.*);
        self.suffix_entries.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn contains(self: *const Index, canonical: []const u8) bool {
        if (self.entries.contains(canonical)) return true;
        if (self.suffix_entries.count() == 0) return false;
        var suffix = canonical;
        while (true) {
            if (self.suffix_entries.contains(suffix)) return true;
            const dot = std.mem.findScalar(u8, suffix, '.') orelse return false;
            suffix = suffix[dot + 1 ..];
        }
    }

    /// The selected snapshot currently contributes to the index. Its
    /// contribution is one per matching key, not one per matching query.
    pub fn containsWithout(
        self: *const Index,
        canonical: []const u8,
        snapshot: Snapshot,
        kind: Source.MatchKind,
    ) bool {
        if (self.entries.get(canonical)) |count| {
            if (count > 1 or kind != .exact or !snapshotContains(snapshot, canonical)) return true;
        }
        if (self.suffix_entries.count() == 0) return false;
        var suffix = canonical;
        while (true) {
            if (self.suffix_entries.get(suffix)) |count| {
                if (count > 1 or kind != .suffix or !snapshotContains(snapshot, suffix)) return true;
            }
            const dot = std.mem.findScalar(u8, suffix, '.') orelse return false;
            suffix = suffix[dot + 1 ..];
        }
    }

    /// All allocations precede mutation. Success consumes names' strings and
    /// empties its map; failure leaves both names and published index unchanged.
    /// names must use this index's allocator.
    pub fn acquire(self: *Index, names: *parse.Names) !Snapshot {
        const snapshot = try prepareSnapshot(self.allocator, names);
        errdefer self.allocator.free(snapshot);
        const count = names.entries.count();
        try self.reserve(
            if (names.match_kind == .exact) count else 0,
            if (names.match_kind == .suffix) count else 0,
        );
        self.acquireReserved(names, snapshot);
        return snapshot;
    }

    /// Reserve a conservative upper bound before publishing any source changes.
    /// Rehashing on failure is permitted; keys and membership counts are not.
    pub fn reserve(self: *Index, additional_exact: u32, additional_suffix: u32) !void {
        if (additional_exact != 0) {
            const total = std.math.add(u32, self.entries.count(), additional_exact) catch return error.OutOfMemory;
            try self.entries.ensureTotalCapacity(self.allocator, total);
        }
        if (additional_suffix != 0) {
            const total = std.math.add(u32, self.suffix_entries.count(), additional_suffix) catch return error.OutOfMemory;
            try self.suffix_entries.ensureTotalCapacity(self.allocator, total);
        }
    }

    /// Build and sort candidate pointers outside the publication guard.
    pub fn prepareSnapshot(allocator: std.mem.Allocator, names: *const parse.Names) ![][]const u8 {
        const snapshot = try allocator.alloc([]const u8, names.entries.count());
        var keys = names.entries.keyIterator();
        var i: usize = 0;
        while (keys.next()) |key| : (i += 1) snapshot[i] = key.*;
        std.mem.sort([]const u8, snapshot, {}, struct {
            fn less(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.lessThan(u8, a, b);
            }
        }.less);
        return snapshot;
    }

    pub fn lowerBound(snapshot: Snapshot, name: []const u8) usize {
        var low: usize = 0;
        var high = snapshot.len;
        while (low < high) {
            const middle = low + (high - low) / 2;
            if (std.mem.lessThan(u8, snapshot[middle], name)) low = middle + 1 else high = middle;
        }
        return low;
    }

    pub fn snapshotContains(snapshot: Snapshot, name: []const u8) bool {
        const i = lowerBound(snapshot, name);
        return i < snapshot.len and std.mem.eql(u8, snapshot[i], name);
    }

    /// Return the nearest matching rule, borrowing its interned canonical name.
    pub fn snapshotMatch(snapshot: Snapshot, canonical: []const u8, kind: Source.MatchKind) ?[]const u8 {
        if (snapshot.len == 0) return null;
        var candidate = canonical;
        while (true) {
            const i = lowerBound(snapshot, candidate);
            if (i < snapshot.len and std.mem.eql(u8, snapshot[i], candidate)) return snapshot[i];
            if (kind == .exact) return null;
            const dot = std.mem.findScalar(u8, candidate, '.') orelse return null;
            candidate = candidate[dot + 1 ..];
        }
    }

    /// Takes ownership of pre-sorted names without allocating. The caller owns
    /// the snapshot buffer and reserves capacity for every acquisition in the batch.
    pub fn acquireReserved(self: *Index, names: *parse.Names, snapshot: [][]const u8) void {
        std.debug.assert(snapshot.len == names.entries.count());
        const entries = if (names.match_kind == .exact) &self.entries else &self.suffix_entries;
        for (snapshot) |*name| {
            const entry = entries.getOrPutAssumeCapacity(name.*);
            if (entry.found_existing) {
                self.allocator.free(name.*);
                entry.value_ptr.* += 1;
            } else {
                entry.value_ptr.* = 1;
            }
            name.* = entry.key_ptr.*;
        }
        names.entries.clearRetainingCapacity();
        // The caller owns snapshot; names now owns only its temporary hash table.
    }

    /// Cannot fail. Release the previous snapshot only after acquiring its
    /// replacement, preserving common domains throughout the commit.
    pub fn release(self: *Index, snapshot: Snapshot, kind: Source.MatchKind) void {
        const entries = if (kind == .exact) &self.entries else &self.suffix_entries;
        for (snapshot) |name| {
            const count = entries.getPtr(name).?;
            if (count.* == 1) {
                _ = entries.remove(name);
                self.allocator.free(name);
            } else {
                count.* -= 1;
            }
        }
        self.allocator.free(snapshot);
    }
};

test "overlapping source snapshots survive replacement and removal" {
    const allocator = std.testing.allocator;
    var index = Index.init(allocator);
    defer index.deinit();
    var first = try parse.parse(allocator, "common.test\nfirst.test\ncommon.test", .domains);
    defer first.deinit();
    const old = try index.acquire(&first);
    var second = try parse.parse(allocator, "common.test\nsecond.test", .domains);
    defer second.deinit();
    const other = try index.acquire(&second);
    var replacement = try parse.parse(allocator, "new.test", .domains);
    defer replacement.deinit();
    const fresh = try index.acquire(&replacement);
    index.release(old, .exact);
    try std.testing.expect(index.contains("common.test"));
    try std.testing.expect(!index.contains("first.test"));
    index.release(other, .exact);
    try std.testing.expect(!index.contains("common.test"));
    try std.testing.expect(index.contains("new.test"));
    index.release(fresh, .exact);
    try std.testing.expectEqual(@as(u32, 0), index.entries.count());
}

test "failed snapshot allocation preserves published and candidate names" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var index = Index.init(allocator);
    defer index.deinit();
    var first = try parse.parse(allocator, "old.test", .domains);
    defer first.deinit();
    const old = try index.acquire(&first);
    defer index.release(old, .exact);
    var replacement = try parse.parse(allocator, "new.test", .domains);
    defer replacement.deinit();
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, index.acquire(&replacement));
    try std.testing.expect(index.contains("old.test"));
    try std.testing.expect(!index.contains("new.test"));
    try std.testing.expect(replacement.entries.contains("new.test"));
}

test "source slices are sorted and binary searches preserve exact semantics" {
    const allocator = std.testing.allocator;
    var index = Index.init(allocator);
    defer index.deinit();
    var names = try parse.parse(allocator, "z.test\nads.example.test\nads.test\na.test\n", .domains);
    defer names.deinit();
    const snapshot = try index.acquire(&names);
    defer index.release(snapshot, .exact);
    try std.testing.expectEqualStrings("a.test", snapshot[0]);
    try std.testing.expectEqualStrings("ads.example.test", snapshot[1]);
    try std.testing.expectEqualStrings("ads.test", snapshot[2]);
    try std.testing.expectEqual(@as(usize, 1), Index.lowerBound(snapshot, "ads."));
    try std.testing.expectEqual(@as(usize, 4), Index.lowerBound(snapshot, "zz"));
    try std.testing.expect(Index.snapshotContains(snapshot, "ads.test"));
    try std.testing.expect(!Index.snapshotContains(snapshot, "example.test"));
    try std.testing.expect(!Index.snapshotContains(snapshot, "ADS.test"));
}

test "suffix rules match apex and label-boundary descendants with nearest snapshot attribution" {
    const allocator = std.testing.allocator;
    var index = Index.init(allocator);
    defer index.deinit();
    var names = try parse.parse(allocator, "example.org\nchild.example.org\n", .wildcard_domains);
    defer names.deinit();
    const snapshot = try index.acquire(&names);
    defer index.release(snapshot, .suffix);
    try std.testing.expectEqual(@as(u32, 0), index.entries.count());
    try std.testing.expectEqual(@as(u32, 2), index.suffix_entries.count());
    for ([_][]const u8{ "example.org", "child.example.org", "deep.child.example.org", "a.b.example.org" }) |name|
        try std.testing.expect(index.contains(name));
    for ([_][]const u8{ "badexample.org", "org", "example.org.evil", "other.org" }) |name|
        try std.testing.expect(!index.contains(name));
    try std.testing.expectEqualStrings("child.example.org", Index.snapshotMatch(snapshot, "deep.child.example.org", .suffix).?);
    try std.testing.expectEqualStrings("example.org", Index.snapshotMatch(snapshot, "a.b.example.org", .suffix).?);
    try std.testing.expectEqualStrings("example.org", Index.snapshotMatch(snapshot, "example.org", .suffix).?);
    try std.testing.expectEqual(@as(?[]const u8, null), Index.snapshotMatch(snapshot, "badexample.org", .suffix));
    try std.testing.expectEqual(@as(?[]const u8, null), Index.snapshotMatch(snapshot, "deep.child.example.org", .exact));
    try std.testing.expect(!Index.snapshotContains(snapshot, "deep.child.example.org"));
}

test "exact and suffix snapshots have independent reference counts through replacement and removal" {
    const allocator = std.testing.allocator;
    var index = Index.init(allocator);
    defer index.deinit();
    var exact_names = try parse.parse(allocator, "example.org", .domains);
    defer exact_names.deinit();
    const exact = try index.acquire(&exact_names);
    var suffix_names = try parse.parse(allocator, "example.org", .wildcard_domains);
    defer suffix_names.deinit();
    const suffix = try index.acquire(&suffix_names);
    var overlap_names = try parse.parse(allocator, "example.org\nother.org", .wildcard_domains);
    defer overlap_names.deinit();
    const overlap = try index.acquire(&overlap_names);
    try std.testing.expectEqual(@as(usize, 1), index.entries.get("example.org").?);
    try std.testing.expectEqual(@as(usize, 2), index.suffix_entries.get("example.org").?);
    index.release(suffix, .suffix);
    try std.testing.expect(index.contains("deep.example.org"));
    index.release(overlap, .suffix);
    try std.testing.expect(index.contains("example.org"));
    try std.testing.expect(!index.contains("deep.example.org"));
    try std.testing.expect(!index.contains("other.org"));
    var replacement_names = try parse.parse(allocator, "example.org", .wildcard_domains);
    defer replacement_names.deinit();
    const replacement = try index.acquire(&replacement_names);
    index.release(exact, .exact);
    try std.testing.expect(index.contains("deep.example.org"));
    try std.testing.expectEqual(@as(u32, 0), index.entries.count());
    index.release(replacement, .suffix);
    try std.testing.expectEqual(@as(u32, 0), index.suffix_entries.count());
}

test "failed suffix reserve preserves published exact data and candidate ownership" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const allocator = failing.allocator();
    var index = Index.init(allocator);
    defer index.deinit();
    var names = try parse.parse(allocator, "old.test", .domains);
    defer names.deinit();
    const old = try index.acquire(&names);
    defer index.release(old, .exact);
    var candidate = try parse.parse(allocator, "new.test", .wildcard_domains);
    defer candidate.deinit();
    const prepared = try Index.prepareSnapshot(allocator, &candidate);
    defer allocator.free(prepared);
    // Growing the exact map may succeed before the suffix map allocation fails.
    failing.fail_index = failing.alloc_index + 1;
    try std.testing.expectError(error.OutOfMemory, index.reserve(32, candidate.entries.count()));
    try std.testing.expect(index.contains("old.test"));
    try std.testing.expect(!index.contains("new.test"));
    try std.testing.expectEqual(@as(usize, 1), index.entries.get("old.test").?);
    try std.testing.expectEqual(@as(u32, 0), index.suffix_entries.count());
    try std.testing.expect(candidate.entries.contains("new.test"));
}

test "empty reservations and exact imports do not allocate a suffix map" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var index = Index.init(failing.allocator());
    defer index.deinit();
    failing.fail_index = failing.alloc_index;
    try index.reserve(0, 0);
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
    failing.fail_index = std.math.maxInt(usize);
    try index.reserve(1, 0);
    const allocations = failing.alloc_index;
    failing.fail_index = allocations;
    try index.reserve(0, 0);
    try std.testing.expectEqual(allocations, failing.alloc_index);
}

test "filter preview removes every matching key of only the selected source" {
    const allocator = std.testing.allocator;
    var index = Index.init(allocator);
    defer index.deinit();
    var selected = try parse.parse(allocator, "example.test\nsub.example.test", .domains);
    defer selected.deinit();
    selected.match_kind = .suffix;
    const selected_snapshot = try index.acquire(&selected);
    defer index.release(selected_snapshot, .suffix);
    try std.testing.expect(index.contains("www.sub.example.test"));
    try std.testing.expect(!index.containsWithout("www.sub.example.test", selected_snapshot, .suffix));

    var other = try parse.parse(allocator, "sub.example.test", .domains);
    defer other.deinit();
    const other_snapshot = try index.acquire(&other);
    defer index.release(other_snapshot, .exact);
    try std.testing.expect(index.containsWithout("sub.example.test", selected_snapshot, .suffix));
    try std.testing.expect(!index.containsWithout("www.sub.example.test", selected_snapshot, .suffix));

    var shared = try parse.parse(allocator, "example.test", .domains);
    defer shared.deinit();
    shared.match_kind = .suffix;
    const shared_snapshot = try index.acquire(&shared);
    defer index.release(shared_snapshot, .suffix);
    try std.testing.expect(index.containsWithout("www.sub.example.test", selected_snapshot, .suffix));
}
