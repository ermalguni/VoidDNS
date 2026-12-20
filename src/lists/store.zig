const std = @import("std");
const sqlite = @import("sqlite");
const Names = @import("../blocklist/parse.zig").Names;
const Source = @import("../blocklist/source.zig").Source;
const Deadline = @import("../storage_deadline.zig").Deadline;

/// Imported snapshots have their own database and schema version. JSON remains
/// authoritative for definitions; these rows describe successful imports only.
/// Each source has one match kind, so exact and suffix snapshots share interned names.
pub const Store = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    db: sqlite.Db,
    reader: sqlite.Db,
    reader_mutex: std.Io.Mutex = .init,
    mutex: std.Io.Mutex = .init,

    pub const Snapshot = struct {
        names: Names,
        last_success_at_ms: i64,
        version: [32]u8,
    };

    pub fn init(allocator: std.mem.Allocator, io: std.Io, path: [:0]const u8) !Store {
        var db = try sqlite.Db.init(.{ .mode = .{ .File = path }, .open_flags = .{ .write = true, .create = true } });
        errdefer db.deinit();
        _ = try db.one(i64, "PRAGMA busy_timeout=2000", .{}, .{});
        const version = (try db.one(i64, "PRAGMA user_version", .{}, .{})).?;
        if (version < 0 or version > 3) return error.UnsupportedListsSchema;
        const journal = (try db.oneAlloc([]const u8, allocator, "PRAGMA journal_mode=WAL", .{}, .{})).?;
        defer allocator.free(journal);
        if (!std.mem.eql(u8, journal, "wal")) return error.WalUnavailable;
        try db.exec("PRAGMA foreign_keys=ON", .{}, .{});
        try db.exec("BEGIN IMMEDIATE", .{}, .{});
        errdefer rollback(&db);
        try db.exec("CREATE TABLE IF NOT EXISTS lists(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind='block'),fingerprint TEXT NOT NULL,last_success_at_ms INTEGER NOT NULL,version TEXT NOT NULL,domain_count INTEGER NOT NULL,match_kind TEXT NOT NULL DEFAULT 'exact' CHECK(match_kind IN ('exact','suffix')))", .{}, .{});
        try db.exec("CREATE TABLE IF NOT EXISTS domains(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE)", .{}, .{});
        try db.exec("CREATE TABLE IF NOT EXISTS list_domains(list_id TEXT NOT NULL REFERENCES lists(id) ON DELETE CASCADE,domain_id INTEGER NOT NULL REFERENCES domains(id),name TEXT NOT NULL,PRIMARY KEY(list_id,domain_id)) WITHOUT ROWID", .{}, .{});
        try db.exec("CREATE INDEX IF NOT EXISTS list_domains_domain ON list_domains(domain_id)", .{}, .{});
        if (version == 1) {
            try db.exec("ALTER TABLE lists ADD COLUMN version TEXT NOT NULL DEFAULT ''", .{}, .{});
            try db.exec("ALTER TABLE lists ADD COLUMN domain_count INTEGER NOT NULL DEFAULT 0", .{}, .{});
            try db.exec("ALTER TABLE list_domains ADD COLUMN name TEXT", .{}, .{});
            try db.exec("UPDATE list_domains SET name=(SELECT name FROM domains WHERE id=domain_id)", .{}, .{});
            try db.exec("UPDATE lists SET version=lower(hex(randomblob(16))),domain_count=(SELECT count(*) FROM list_domains WHERE list_id=lists.id)", .{}, .{});
        }
        if (version == 1 or version == 2) {
            try db.exec("ALTER TABLE lists ADD COLUMN match_kind TEXT NOT NULL DEFAULT 'exact' CHECK(match_kind IN ('exact','suffix'))", .{}, .{});
        }
        try db.exec("CREATE UNIQUE INDEX IF NOT EXISTS list_domains_name ON list_domains(list_id,name)", .{}, .{});
        if ((try db.one(i64, "SELECT count(*) FROM lists WHERE kind<>'block'", .{}, .{})).? != 0) return error.UnsupportedListKind;
        try db.exec("PRAGMA user_version=3", .{}, .{});
        try db.exec("COMMIT", .{}, .{});
        var reader = try sqlite.Db.init(.{ .mode = .{ .File = path } });
        errdefer reader.deinit();
        _ = try reader.one(i64, "PRAGMA busy_timeout=1000", .{}, .{});
        return .{ .allocator = allocator, .io = io, .db = db, .reader = reader };
    }

    pub fn deinit(self: *Store) void {
        self.reader.deinit();
        self.db.deinit();
        self.* = undefined;
    }

    /// One transaction covers every replacement in a prepared refresh-all.
    /// Never call while holding the DNS publication mutex.
    pub fn begin(self: *Store) !Transaction {
        try self.mutex.lock(self.io);
        errdefer self.mutex.unlock(self.io);
        try self.db.exec("BEGIN IMMEDIATE", .{}, .{});
        return .{ .store = self };
    }

    pub fn reconcile(self: *Store, ids: []const []const u8) !void {
        var transaction = try self.begin();
        defer transaction.deinit();
        var keep: std.StringHashMapUnmanaged(void) = .empty;
        defer keep.deinit(self.allocator);
        for (ids) |id| try keep.put(self.allocator, id, {});
        try transaction.retain(&keep);
        try transaction.commit();
    }

    pub const Transaction = struct {
        store: *Store,
        finished: bool = false,
        memberships_changed: bool = false,

        pub fn deinit(self: *Transaction) void {
            if (!self.finished) {
                rollback(&self.store.db);
                self.store.mutex.unlock(self.store.io);
            }
            self.* = undefined;
        }

        pub fn commit(self: *Transaction) !void {
            if (self.memberships_changed)
                try self.store.db.exec("DELETE FROM domains WHERE NOT EXISTS (SELECT 1 FROM list_domains WHERE domain_id=domains.id)", .{}, .{});
            try self.store.db.exec("COMMIT", .{}, .{});
            self.finished = true;
            self.store.mutex.unlock(self.store.io);
        }

        pub fn replace(self: *Transaction, id: []const u8, kind: []const u8, fingerprint: []const u8, names: *const Names, at_ms: i64) !void {
            if (!std.mem.eql(u8, kind, "block")) return error.UnsupportedListKind;
            const db = &self.store.db;
            try db.exec("INSERT INTO lists(id,kind,fingerprint,last_success_at_ms,version,domain_count,match_kind) VALUES(?,?,?,?,lower(hex(randomblob(16))),?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,fingerprint=excluded.fingerprint,last_success_at_ms=excluded.last_success_at_ms,version=excluded.version,domain_count=excluded.domain_count,match_kind=excluded.match_kind", .{}, .{ id, kind, fingerprint, at_ms, names.entries.count(), @tagName(names.match_kind) });
            try db.exec("DELETE FROM list_domains WHERE list_id=?", .{}, .{id});
            self.memberships_changed = true;
            var domain = try db.prepare("INSERT INTO domains(name) VALUES(?) ON CONFLICT(name) DO NOTHING");
            defer domain.deinit();
            var membership = try db.prepare("INSERT INTO list_domains(list_id,domain_id,name) VALUES(?,(SELECT id FROM domains WHERE name=?),?)");
            defer membership.deinit();
            var keys = names.entries.keyIterator();
            while (keys.next()) |key| {
                domain.reset();
                try domain.exec(.{}, .{key.*});
                membership.reset();
                try membership.exec(.{}, .{ id, key.*, key.* });
            }
        }

        pub const SnapshotMeta = struct {
            last_success_at_ms: i64,
            version: [32]u8,
            domain_count: usize,
            match_kind: Source.MatchKind,
        };

        /// Read only list-level snapshot metadata without loading domain rows.
        pub fn loadMeta(self: *Transaction, allocator: std.mem.Allocator, id: []const u8, fingerprint: []const u8) !?SnapshotMeta {
            const db = &self.store.db;
            const Row = struct {
                last_success_at_ms: i64,
                version: []const u8,
                domain_count: usize,
                match_kind: []const u8,
            };
            const row = try db.oneAlloc(
                Row,
                allocator,
                "SELECT last_success_at_ms,version,domain_count,match_kind FROM lists WHERE id=? AND kind='block' AND fingerprint=?",
                .{},
                .{ id, fingerprint },
            ) orelse return null;
            defer allocator.free(row.version);
            defer allocator.free(row.match_kind);
            if (row.version.len != 32) return error.InvalidSnapshotVersion;
            const match_kind = std.meta.stringToEnum(Source.MatchKind, row.match_kind) orelse
                return error.InvalidSnapshotMatchKind;
            var content_version: [32]u8 = undefined;
            @memcpy(&content_version, row.version);
            return .{
                .last_success_at_ms = row.last_success_at_ms,
                .version = content_version,
                .domain_count = row.domain_count,
                .match_kind = match_kind,
            };
        }

        /// Even successful fetches are published from these persisted rows, not
        /// from the parser's temporary object. Empty snapshots are real rows.
        pub fn load(self: *Transaction, allocator: std.mem.Allocator, id: []const u8, fingerprint: []const u8) !?Snapshot {
            const db = &self.store.db;
            const Meta = struct { last_success_at_ms: i64, version: []const u8, match_kind: []const u8 };
            const meta = try db.oneAlloc(Meta, allocator, "SELECT last_success_at_ms,version,match_kind FROM lists WHERE id=? AND kind='block' AND fingerprint=?", .{}, .{ id, fingerprint }) orelse return null;
            defer allocator.free(meta.version);
            defer allocator.free(meta.match_kind);
            if (meta.version.len != 32) return error.InvalidSnapshotVersion;
            const match_kind = std.meta.stringToEnum(Source.MatchKind, meta.match_kind) orelse
                return error.InvalidSnapshotMatchKind;
            var content_version: [32]u8 = undefined;
            @memcpy(&content_version, meta.version);
            var names: Names = .{ .allocator = allocator, .match_kind = match_kind };
            errdefer names.deinit();
            var statement = try db.prepare("SELECT domains.name FROM list_domains JOIN domains ON domains.id=list_domains.domain_id WHERE list_domains.list_id=?");
            defer statement.deinit();
            var rows = try statement.iterator([]const u8, .{id});
            while (try rows.nextAlloc(allocator, .{})) |name| {
                errdefer allocator.free(name);
                try names.entries.putNoClobber(allocator, name, {});
            }
            return .{ .names = names, .last_success_at_ms = meta.last_success_at_ms, .version = content_version };
        }

        pub fn remove(self: *Transaction, id: []const u8) !void {
            try self.store.db.exec("DELETE FROM lists WHERE id=?", .{}, .{id});
            self.memberships_changed = self.memberships_changed or self.store.db.rowsAffected() != 0;
        }

        pub fn retain(self: *Transaction, ids: *const std.StringHashMapUnmanaged(void)) !void {
            const allocator = self.store.allocator;
            // Finish the read before deleting rows from the same connection.
            var obsolete: std.ArrayList([]const u8) = .empty;
            defer {
                for (obsolete.items) |id| allocator.free(id);
                obsolete.deinit(allocator);
            }
            {
                var statement = try self.store.db.prepare("SELECT id FROM lists");
                defer statement.deinit();
                var rows = try statement.iterator([]const u8, .{});
                while (try rows.nextAlloc(allocator, .{})) |id| {
                    if (ids.contains(id)) {
                        allocator.free(id);
                    } else {
                        errdefer allocator.free(id);
                        try obsolete.append(allocator, id);
                    }
                }
            }
            for (obsolete.items) |id| try self.remove(id);
        }
    };

    pub const Page = struct {
        version: [32]u8,
        last_success_at_ms: i64,
        domain_count: usize,
        match_kind: Source.MatchKind,
        items: []const []const u8,
    };

    /// Independent WAL reader: never waits for the long import transaction.
    /// A single read transaction binds metadata and the bounded indexed page.
    pub fn browse(self: *Store, allocator: std.mem.Allocator, id: []const u8, fingerprint: []const u8, exact: ?[]const u8, prefix: ?[]const u8, after: []const u8, limit: usize) !?Page {
        if (limit == 0 or limit > 101) return error.InvalidLimit;
        self.reader_mutex.lockUncancelable(self.io);
        defer self.reader_mutex.unlock(self.io);
        var deadline = Deadline.init(self.io);
        sqlite.c.sqlite3_progress_handler(self.reader.db, 1000, Deadline.check, &deadline);
        defer sqlite.c.sqlite3_progress_handler(self.reader.db, 0, null, null);
        try self.reader.exec("BEGIN", .{}, .{});
        defer self.reader.exec("ROLLBACK", .{}, .{}) catch {};
        const Meta = struct { version: []const u8, last_success_at_ms: i64, domain_count: usize, match_kind: []const u8 };
        const meta = try self.reader.oneAlloc(Meta, allocator, "SELECT version,last_success_at_ms,domain_count,match_kind FROM lists WHERE id=? AND fingerprint=? AND kind='block'", .{}, .{ id, fingerprint }) orelse return null;
        defer allocator.free(meta.version);
        defer allocator.free(meta.match_kind);
        if (meta.version.len != 32) return error.InvalidSnapshotVersion;
        const match_kind = std.meta.stringToEnum(Source.MatchKind, meta.match_kind) orelse
            return error.InvalidSnapshotMatchKind;
        var result: Page = .{ .version = undefined, .last_success_at_ms = meta.last_success_at_ms, .domain_count = meta.domain_count, .match_kind = match_kind, .items = &.{} };
        @memcpy(&result.version, meta.version);
        var items: std.ArrayList([]const u8) = .empty;
        errdefer {
            for (items.items) |item| allocator.free(item);
            items.deinit(allocator);
        }
        // All accepted prefix bytes are below '{'; this forms an indexed range.
        const lower = exact orelse prefix orelse "";
        const upper = try std.fmt.allocPrint(allocator, "{s}{{", .{lower});
        defer allocator.free(upper);
        var statement = try self.reader.prepare("SELECT name FROM list_domains WHERE list_id=? AND name>=? AND name<? AND name>? AND (? IS NULL OR name=?) ORDER BY name LIMIT ?");
        defer statement.deinit();
        var rows = try statement.iterator([]const u8, .{ id, lower, upper, after, exact, exact, limit });
        while (try rows.nextAlloc(allocator, .{})) |name| {
            errdefer allocator.free(name);
            try items.append(allocator, name);
        }
        result.items = try items.toOwnedSlice(allocator);
        return result;
    }

    /// Pin metadata and selected membership probes to one saved WAL snapshot.
    /// The caller retains only one bit per queried name, never a second full list.
    pub fn matchSaved(
        self: *Store,
        allocator: std.mem.Allocator,
        id: []const u8,
        fingerprint: []const u8,
        kind: Source.MatchKind,
        names: []const []const u8,
        matches: []bool,
        deadline: *Deadline,
    ) !?[32]u8 {
        std.debug.assert(names.len == matches.len);
        try deadline.lock(&self.reader_mutex);
        defer self.reader_mutex.unlock(self.io);
        sqlite.c.sqlite3_progress_handler(self.reader.db, 1000, Deadline.check, deadline);
        defer sqlite.c.sqlite3_progress_handler(self.reader.db, 0, null, null);
        try self.reader.exec("BEGIN", .{}, .{});
        defer rollback(&self.reader);
        const version = try self.reader.oneAlloc(
            []const u8,
            allocator,
            "SELECT version FROM lists WHERE id=? AND fingerprint=? AND kind='block' AND match_kind=?",
            .{},
            .{ id, fingerprint, @tagName(kind) },
        ) orelse return null;
        defer allocator.free(version);
        if (version.len != 32) return error.InvalidSnapshotVersion;

        var statement = try self.reader.prepare(
            \\WITH RECURSIVE suffix(name) AS (
            \\  VALUES(?1)
            \\  UNION ALL
            \\  SELECT substr(name,instr(name,'.')+1) FROM suffix WHERE ?2 AND instr(name,'.')>0
            \\)
            \\SELECT EXISTS(SELECT 1 FROM suffix CROSS JOIN list_domains
            \\WHERE list_id=?3 AND list_domains.name=suffix.name)
        );
        defer statement.deinit();
        for (names, matches) |name, *matched| {
            if (deadline.expired()) return error.PreviewTimeout;
            var rows = try statement.iterator(i64, .{ name, @intFromBool(kind == .suffix), id });
            matched.* = (try rows.next(.{})).? != 0;
            statement.reset();
        }
        return version[0..32].*;
    }

    fn rollback(db: *sqlite.Db) void {
        db.exec("ROLLBACK", .{}, .{}) catch |err| {
            std.log.err("list snapshot rollback failed: {s}", .{@errorName(err)});
        };
    }
};

test "snapshot transaction rollback rejects unsupported kinds and reconciliation preserves overlap" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const base = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/lists.db", .{base}, 0);
    defer allocator.free(path);
    var store = try Store.init(allocator, io, path);
    defer store.deinit();
    var names = try @import("../blocklist/parse.zig").parse(allocator, "common.test\nfirst.test\n", .domains);
    defer names.deinit();
    {
        var transaction = try store.begin();
        defer transaction.deinit();
        try transaction.replace("first", "block", "fingerprint", &names, 1234);
        try transaction.replace("second", "block", "fingerprint", &names, 1234);
        try transaction.commit();
    }
    var empty: Names = .{ .allocator = allocator };
    defer empty.deinit();
    {
        var transaction = try store.begin();
        defer transaction.deinit();
        try transaction.replace("first", "block", "replacement", &empty, 9999);
        try std.testing.expectError(error.UnsupportedListKind, transaction.replace("second", "allow", "replacement", &empty, 9999));
        // Abandon the entire batch, including its successful first replacement.
    }
    {
        var transaction = try store.begin();
        defer transaction.deinit();
        var snapshot = (try transaction.load(allocator, "first", "fingerprint")).?;
        defer snapshot.names.deinit();
        try std.testing.expectEqual(@as(i64, 1234), snapshot.last_success_at_ms);
        try std.testing.expectEqual(@as(u32, 2), snapshot.names.entries.count());
        try std.testing.expect((try transaction.load(allocator, "first", "replacement")) == null);
        try transaction.commit();
    }
    try store.reconcile(&.{"second"});
    try std.testing.expectEqual(@as(i64, 1), (try store.db.one(i64, "SELECT count(*) FROM lists", .{}, .{})).?);
    try std.testing.expectEqual(@as(i64, 2), (try store.db.one(i64, "SELECT count(*) FROM domains", .{}, .{})).?);
    try std.testing.expectEqual(@as(i64, 2), (try store.db.one(i64, "SELECT count(*) FROM list_domains", .{}, .{})).?);
    try store.reconcile(&.{});
    try std.testing.expectEqual(@as(i64, 0), (try store.db.one(i64, "SELECT count(*) FROM domains", .{}, .{})).?);
}

test "bounded WAL browsing sees committed snapshots while an import writer is open" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const base = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/lists.db", .{base}, 0);
    defer allocator.free(path);
    var store = try Store.init(allocator, io, path);
    defer store.deinit();
    var old = try @import("../blocklist/parse.zig").parse(allocator, "z.test\ncommon.test\na.test\n", .domains);
    defer old.deinit();
    var fresh = try @import("../blocklist/parse.zig").parse(allocator, "new.test\n", .wildcard_domains);
    defer fresh.deinit();
    {
        var tx = try store.begin();
        defer tx.deinit();
        try tx.replace("source", "block", "compatible", &old, 100);
        try tx.commit();
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const first = (try store.browse(a, "source", "compatible", null, null, "", 2)).?;
    try std.testing.expectEqual(@as(usize, 3), first.domain_count);
    try std.testing.expectEqual(Source.MatchKind.exact, first.match_kind);
    try std.testing.expectEqualStrings("a.test", first.items[0]);
    try std.testing.expectEqualStrings("common.test", first.items[1]);
    const exact = (try store.browse(a, "source", "compatible", "common.test", null, "", 2)).?;
    try std.testing.expectEqual(@as(usize, 1), exact.items.len);
    const prefix = (try store.browse(a, "source", "compatible", null, "com", "", 2)).?;
    try std.testing.expectEqualStrings("common.test", prefix.items[0]);
    const next = (try store.browse(a, "source", "compatible", null, null, "common.test", 2)).?;
    try std.testing.expectEqualStrings("z.test", next.items[0]);
    try std.testing.expect((try store.browse(a, "source", "incompatible", null, null, "", 2)) == null);
    try std.testing.expectError(error.InvalidLimit, store.browse(a, "source", "compatible", null, null, "", 102));
    {
        var tx = try store.begin();
        defer tx.deinit();
        try tx.replace("source", "block", "compatible", &fresh, 100);
        // Neither source I/O nor this uncommitted replacement blocks reads.
        const during = (try store.browse(a, "source", "compatible", null, null, "", 2)).?;
        try std.testing.expectEqualStrings(&first.version, &during.version);
        try std.testing.expectEqual(Source.MatchKind.exact, during.match_kind);
        try std.testing.expectEqualStrings("a.test", during.items[0]);
        try tx.commit();
    }
    const after = (try store.browse(a, "source", "compatible", null, null, "", 2)).?;
    try std.testing.expect(!std.mem.eql(u8, &first.version, &after.version));
    try std.testing.expectEqual(@as(usize, 1), after.domain_count);
    try std.testing.expectEqual(Source.MatchKind.suffix, after.match_kind);
    try std.testing.expectEqualStrings("new.test", after.items[0]);
}

test "version one durable databases migrate retained names and content versions" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const base = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/lists.db", .{base}, 0);
    defer allocator.free(path);
    {
        var db = try sqlite.Db.init(.{ .mode = .{ .File = path }, .open_flags = .{ .write = true, .create = true } });
        defer db.deinit();
        try db.exec("CREATE TABLE lists(id TEXT PRIMARY KEY,kind TEXT NOT NULL,fingerprint TEXT NOT NULL,last_success_at_ms INTEGER NOT NULL)", .{}, .{});
        try db.exec("CREATE TABLE domains(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE)", .{}, .{});
        try db.exec("CREATE TABLE list_domains(list_id TEXT NOT NULL REFERENCES lists(id) ON DELETE CASCADE,domain_id INTEGER NOT NULL REFERENCES domains(id),PRIMARY KEY(list_id,domain_id)) WITHOUT ROWID", .{}, .{});
        try db.exec("INSERT INTO lists VALUES('source','block','compatible',100)", .{}, .{});
        try db.exec("INSERT INTO domains VALUES(1,'retained.test')", .{}, .{});
        try db.exec("INSERT INTO list_domains VALUES('source',1)", .{}, .{});
        try db.exec("PRAGMA user_version=1", .{}, .{});
    }
    var store = try Store.init(allocator, io, path);
    defer store.deinit();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const saved = (try store.browse(arena.allocator(), "source", "compatible", null, null, "", 1)).?;
    try std.testing.expectEqual(@as(usize, 1), saved.domain_count);
    try std.testing.expectEqual(Source.MatchKind.exact, saved.match_kind);
    try std.testing.expectEqualStrings("retained.test", saved.items[0]);
    try std.testing.expectEqual(@as(i64, 3), (try store.db.one(i64, "PRAGMA user_version", .{}, .{})).?);
}

test "version two durable databases preserve exact populated and empty snapshots" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const base = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/lists.db", .{base}, 0);
    defer allocator.free(path);
    const content_version = "0123456789abcdef0123456789abcdef";
    {
        var db = try sqlite.Db.init(.{ .mode = .{ .File = path }, .open_flags = .{ .write = true, .create = true } });
        defer db.deinit();
        try db.exec("CREATE TABLE lists(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind='block'),fingerprint TEXT NOT NULL,last_success_at_ms INTEGER NOT NULL,version TEXT NOT NULL,domain_count INTEGER NOT NULL)", .{}, .{});
        try db.exec("CREATE TABLE domains(id INTEGER PRIMARY KEY,name TEXT NOT NULL UNIQUE)", .{}, .{});
        try db.exec("CREATE TABLE list_domains(list_id TEXT NOT NULL REFERENCES lists(id) ON DELETE CASCADE,domain_id INTEGER NOT NULL REFERENCES domains(id),name TEXT NOT NULL,PRIMARY KEY(list_id,domain_id)) WITHOUT ROWID", .{}, .{});
        try db.exec("INSERT INTO lists VALUES('source','block','compatible',100,?,1)", .{}, .{content_version});
        try db.exec("INSERT INTO lists VALUES('empty','block','compatible',200,?,0)", .{}, .{content_version});
        try db.exec("INSERT INTO domains VALUES(1,'retained.test')", .{}, .{});
        try db.exec("INSERT INTO list_domains VALUES('source',1,'retained.test')", .{}, .{});
        try db.exec("PRAGMA user_version=2", .{}, .{});
    }
    var store = try Store.init(allocator, io, path);
    defer store.deinit();
    try std.testing.expectEqual(@as(i64, 3), (try store.db.one(i64, "PRAGMA user_version", .{}, .{})).?);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    for ([_][]const u8{ "source", "empty" }, 0..) |id, i| {
        const count: usize = if (i == 0) 1 else 0;
        {
            var transaction = try store.begin();
            defer transaction.deinit();
            var snapshot = (try transaction.load(allocator, id, "compatible")).?;
            defer snapshot.names.deinit();
            try std.testing.expectEqual(Source.MatchKind.exact, snapshot.names.match_kind);
            try std.testing.expectEqual(count, snapshot.names.entries.count());
            try std.testing.expectEqualStrings(content_version, &snapshot.version);
            try std.testing.expectEqual(@as(i64, if (i == 0) 100 else 200), snapshot.last_success_at_ms);
            if (count != 0) try std.testing.expect(snapshot.names.entries.contains("retained.test"));
            try transaction.commit();
        }
        const page = (try store.browse(arena.allocator(), id, "compatible", null, null, "", 1)).?;
        try std.testing.expectEqual(Source.MatchKind.exact, page.match_kind);
        try std.testing.expectEqual(count, page.domain_count);
        try std.testing.expectEqual(count, page.items.len);
        try std.testing.expectEqualStrings(content_version, &page.version);
        if (count != 0) try std.testing.expectEqualStrings("retained.test", page.items[0]);
    }
}

test "suffix snapshots and empty imports survive restart with globally interned names" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const base = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/lists.db", .{base}, 0);
    defer allocator.free(path);
    var exact = try @import("../blocklist/parse.zig").parse(allocator, "shared.test\n", .domains);
    defer exact.deinit();
    var suffix = try @import("../blocklist/parse.zig").parse(allocator, "shared.test\n", .wildcard_domains);
    defer suffix.deinit();
    var empty: Names = .{ .allocator = allocator, .match_kind = .suffix };
    defer empty.deinit();
    {
        var store = try Store.init(allocator, io, path);
        defer store.deinit();
        var transaction = try store.begin();
        defer transaction.deinit();
        try transaction.replace("exact", "block", "compatible", &exact, 100);
        try transaction.replace("suffix", "block", "compatible", &exact, 100);
        try transaction.replace("suffix", "block", "compatible", &suffix, 200);
        try transaction.replace("empty", "block", "compatible", &empty, 300);
        try transaction.commit();
        try std.testing.expectEqual(@as(i64, 1), (try store.db.one(i64, "SELECT count(*) FROM domains", .{}, .{})).?);
        try std.testing.expectEqual(@as(i64, 2), (try store.db.one(i64, "SELECT count(*) FROM list_domains", .{}, .{})).?);
    }
    var store = try Store.init(allocator, io, path);
    defer store.deinit();
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    for ([_][]const u8{ "exact", "suffix", "empty" }, 0..) |id, i| {
        const match_kind: Source.MatchKind = if (i == 0) .exact else .suffix;
        const count: usize = if (i == 2) 0 else 1;
        {
            var transaction = try store.begin();
            defer transaction.deinit();
            var snapshot = (try transaction.load(allocator, id, "compatible")).?;
            defer snapshot.names.deinit();
            try std.testing.expectEqual(match_kind, snapshot.names.match_kind);
            try std.testing.expectEqual(count, snapshot.names.entries.count());
            if (count != 0) try std.testing.expect(snapshot.names.entries.contains("shared.test"));
            try transaction.commit();
        }
        const page = (try store.browse(arena.allocator(), id, "compatible", null, null, "", 1)).?;
        try std.testing.expectEqual(match_kind, page.match_kind);
        try std.testing.expectEqual(count, page.domain_count);
        try std.testing.expectEqual(count, page.items.len);
        if (count != 0) try std.testing.expectEqualStrings("shared.test", page.items[0]);
    }
    {
        var transaction = try store.begin();
        defer transaction.deinit();
        try transaction.replace("suffix", "block", "compatible", &empty, 400);
        var snapshot = (try transaction.load(allocator, "suffix", "compatible")).?;
        defer snapshot.names.deinit();
        try std.testing.expectEqual(Source.MatchKind.suffix, snapshot.names.match_kind);
        try std.testing.expectEqual(@as(u32, 0), snapshot.names.entries.count());
        try transaction.commit();
    }
    const page = (try store.browse(arena.allocator(), "suffix", "compatible", null, null, "", 1)).?;
    try std.testing.expectEqual(Source.MatchKind.suffix, page.match_kind);
    try std.testing.expectEqual(@as(usize, 0), page.domain_count);
    try std.testing.expectEqual(@as(usize, 0), page.items.len);
    try std.testing.expectEqual(@as(i64, 400), page.last_success_at_ms);
    try std.testing.expectEqual(@as(i64, 1), (try store.db.one(i64, "SELECT count(*) FROM domains", .{}, .{})).?);
}

test "snapshot loading and browsing reject unknown stored match kinds" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const base = try temporary.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(base);
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/lists.db", .{base}, 0);
    defer allocator.free(path);
    var store = try Store.init(allocator, io, path);
    defer store.deinit();
    var empty: Names = .{ .allocator = allocator };
    defer empty.deinit();
    {
        var transaction = try store.begin();
        defer transaction.deinit();
        try transaction.replace("source", "block", "compatible", &empty, 100);
        try transaction.commit();
    }
    // Simulate externally corrupted metadata rather than bypassing validation in the reader.
    try store.db.exec("PRAGMA ignore_check_constraints=ON", .{}, .{});
    try store.db.exec("UPDATE lists SET match_kind='unknown' WHERE id='source'", .{}, .{});
    try store.db.exec("PRAGMA ignore_check_constraints=OFF", .{}, .{});
    {
        var transaction = try store.begin();
        defer transaction.deinit();
        try std.testing.expectError(error.InvalidSnapshotMatchKind, transaction.load(allocator, "source", "compatible"));
        try transaction.commit();
    }
    try std.testing.expectError(error.InvalidSnapshotMatchKind, store.browse(allocator, "source", "compatible", null, null, "", 1));
}
