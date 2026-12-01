const std = @import("std");
const State = @import("../state/state.zig").State;
const Index = @import("../blocklist/index.zig").Index;
const MatchKind = @import("../blocklist/source.zig").Source.MatchKind;
const ListsStore = @import("../lists/store.zig").Store;
const TelemetryStore = @import("../telemetry/store.zig").Store;
const telemetry = @import("../telemetry/api.zig");
const policy = @import("../policy/policy.zig");
const Deadline = @import("../storage_deadline.zig").Deadline;
const membership = @import("membership.zig");
const bridge = @import("bridge.zig");

const day_ms = 86_400_000;
const batch_size = 32;
const domain_limit = 50;

pub const Revisions = struct {
    context: *anyopaque,
    read: *const fn (*anyopaque, bridge.Request) anyerror!u64,
};

const Target = struct {
    generation: u64,
    kind: MatchKind,
    active_version: ?[32]u8 = null,
    saved_key: ?[64]u8 = null,
    store: ?*ListsStore = null,
};

const Question = packed struct(u64) { name_index: u32, qtype: u16, qclass: u16 };
const Observation = struct { question_index: usize, client_id: i64 };
const DomainClient = struct { name_index: u32, client_id: i64 };

const DomainImpact = struct {
    domain: []const u8,
    newly_blocked_queries: usize = 0,
    newly_unblocked_queries: usize = 0,
    affected_clients: usize = 0,

    fn total(self: DomainImpact) usize {
        return self.newly_blocked_queries + self.newly_unblocked_queries;
    }

    fn less(_: void, left: DomainImpact, right: DomainImpact) bool {
        return if (left.total() == right.total()) std.mem.lessThan(u8, left.domain, right.domain) else left.total() > right.total();
    }
};

pub fn route(path: []const u8) ?[]const u8 {
    const prefix = "/api/v1/blocklists/";
    const suffix = "/preview";
    if (!std.mem.startsWith(u8, path, prefix) or !std.mem.endsWith(u8, path, suffix) or
        path.len <= prefix.len + suffix.len) return null;
    const id = path[prefix.len .. path.len - suffix.len];
    return if (std.mem.indexOfScalar(u8, id, '/') == null) id else null;
}

pub fn handle(
    state: *State,
    store: ?*TelemetryStore,
    io: std.Io,
    gate: *std.Io.Mutex,
    revisions: Revisions,
    out: std.mem.Allocator,
    request: bridge.Request,
    raw_id: []const u8,
) !bridge.Response {
    var deadline = Deadline.init(io);
    return preview(state, store, gate, revisions, out, request, raw_id, &deadline) catch |err| {
        const reported = if (deadline.expired()) error.PreviewTimeout else err;
        const status: u16 = switch (reported) {
            error.SourceNotFound => 404,
            error.MethodNotAllowed => 405,
            error.NoChange, error.SnapshotUnavailable, error.PreviewStale => 409,
            error.PreviewBusy, error.PreviewTimeout, error.TelemetryUnavailable, error.ShuttingDown, error.QueueFull, error.Canceled => 503,
            error.OutOfMemory, error.InvalidSnapshotVersion => 500,
            else => if (std.mem.startsWith(u8, @errorName(reported), "SQLite")) 503 else 400,
        };
        return .{ .status = status, .body = try std.json.Stringify.valueAlloc(out, .{
            .@"error" = .{ .code = @errorName(reported), .message = @errorName(reported) },
        }, .{}) };
    };
}

fn preview(
    state: *State,
    maybe_store: ?*TelemetryStore,
    gate: *std.Io.Mutex,
    revisions: Revisions,
    out: std.mem.Allocator,
    request: bridge.Request,
    raw_id: []const u8,
    deadline: *Deadline,
) !bridge.Response {
    if (!std.mem.eql(u8, request.method, "GET")) return error.MethodNotAllowed;
    if (!gate.tryLock()) return error.PreviewBusy;
    defer gate.unlock(deadline.io);
    const store = maybe_store orelse return error.TelemetryUnavailable;

    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const id = try membership.sourceId(a, raw_id);
    const raw_enabled = (try membership.parameter(a, request.query, "enabled")) orelse
        return error.InvalidEnabled;
    const enabled = if (std.mem.eql(u8, raw_enabled, "true")) true else if (std.mem.eql(u8, raw_enabled, "false")) false else return error.InvalidEnabled;
    const window = (try membership.parameter(a, request.query, "window")) orelse "24h";
    const window_ms: i64 = if (std.mem.eql(u8, window, "24h")) day_ms else if (std.mem.eql(u8, window, "7d")) 7 * day_ms else return error.InvalidWindow;
    const revision = try revisions.read(revisions.context, request);
    const target = try readTarget(state, id, enabled, deadline);
    const to_ms = std.Io.Clock.real.now(deadline.io).toMilliseconds();
    const from_ms = to_ms - window_ms;
    const events = try telemetry.previewEvents(store, a, from_ms, to_ms, deadline);
    const history_limited = events.len > telemetry.preview_limit;
    const evaluated = events[0..@min(events.len, telemetry.preview_limit)];

    var names: std.StringArrayHashMapUnmanaged(void) = .empty;
    var questions: std.AutoArrayHashMapUnmanaged(Question, bool) = .empty;
    const observations = try a.alloc(Observation, evaluated.len);
    for (evaluated, observations) |event, *observation| {
        const name = try names.getOrPut(a, event.domain);
        const question = try questions.getOrPut(a, .{
            .name_index = @intCast(name.index),
            .qtype = event.qtype,
            .qclass = event.qclass,
        });
        observation.* = .{ .question_index = question.index, .client_id = event.client_id };
    }
    const saved_matches: []bool = if (enabled) try a.alloc(bool, names.count()) else &.{};
    const version = if (enabled) (try target.store.?.matchSaved(
        a,
        id,
        &target.saved_key.?,
        target.kind,
        names.keys(),
        saved_matches,
        deadline,
    )) orelse return error.SnapshotUnavailable else target.active_version.?;

    var offset: usize = 0;
    while (offset < questions.count()) : (offset += batch_size) {
        const end = @min(questions.count(), offset + batch_size);
        try evaluateBatch(state, id, enabled, target, .{
            .questions = questions.keys()[offset..end],
            .changed = questions.values()[offset..end],
            .names = names.keys(),
            .saved_matches = saved_matches,
        }, deadline);
    }
    const totals = try summarize(a, names.keys(), &questions, observations, enabled);
    if (deadline.expired()) return error.PreviewTimeout;
    // Main serializes revisions with publication, including changes to local
    // records/rules that don't change the blocklist generation.
    if (try revisions.read(revisions.context, request) != revision) return error.PreviewStale;
    if (deadline.expired()) return error.PreviewTimeout;
    return .{ .revision = revision, .body = try std.json.Stringify.valueAlloc(out, .{
        .source_id = id,
        .enabled = enabled,
        .from_ms = from_ms,
        .to_ms = to_ms,
        .snapshot = .{ .kind = if (enabled) @as([]const u8, "saved") else "active", .version = version[0..] },
        .evaluated_queries = evaluated.len,
        .history_limited = history_limited,
        .newly_blocked_queries = if (enabled) totals.queries else 0,
        .newly_unblocked_queries = if (enabled) 0 else totals.queries,
        .affected_clients = totals.clients,
        .affected_domains = totals.domains.len,
        .domains = totals.domains[0..@min(totals.domains.len, domain_limit)],
    }, .{}) };
}

fn readTarget(state: *State, id: []const u8, enabled: bool, deadline: *Deadline) !Target {
    try deadline.lock(&state.mutex);
    defer state.mutex.unlock(deadline.io);
    const entry = state.lists.sources.getPtr(id) orelse return error.SourceNotFound;
    if (entry.source.enabled == enabled) return error.NoChange;
    var target: Target = .{ .generation = state.lists.generation, .kind = entry.source.matchKind() };
    if (enabled) {
        target.store = state.lists.store orelse return error.SnapshotUnavailable;
        target.saved_key = entry.fingerprint orelse return error.SnapshotUnavailable;
    } else {
        if (!membership.contributes(entry.health)) return error.SnapshotUnavailable;
        target.active_version = entry.version orelse return error.SnapshotUnavailable;
    }
    return target;
}

const Batch = struct {
    questions: []const Question,
    changed: []bool,
    names: []const []const u8,
    saved_matches: []const bool,
};

fn evaluateBatch(
    state: *State,
    id: []const u8,
    enabled: bool,
    target: Target,
    batch: Batch,
    deadline: *Deadline,
) !void {
    try deadline.lock(&state.mutex);
    defer state.mutex.unlock(deadline.io);
    if (state.lists.generation != target.generation) return error.PreviewStale;
    const snapshot = if (enabled) &.{} else state.lists.sources.getPtr(id).?.snapshot;
    for (batch.questions, batch.changed) |question, *changed| {
        const name = batch.names[question.name_index];
        changed.* = false;
        if (enabled) {
            if (!batch.saved_matches[question.name_index]) continue;
        } else if (Index.snapshotMatch(snapshot, name, target.kind) == null) continue;
        const local = policy.localRecord(state, name, @fromBackingInt(question.qtype), @fromBackingInt(question.qclass));
        if (policy.beforeImported(state, name, local != null) != null) continue;
        changed.* = if (enabled) !state.lists.contains(name) else !state.lists.index.containsWithout(name, snapshot, target.kind);
    }
}

const Totals = struct { queries: usize, clients: usize, domains: []DomainImpact };

fn summarize(
    a: std.mem.Allocator,
    names: []const []const u8,
    questions: *const std.AutoArrayHashMapUnmanaged(Question, bool),
    observations: []const Observation,
    enabled: bool,
) !Totals {
    var domains: std.AutoArrayHashMapUnmanaged(u32, DomainImpact) = .empty;
    var clients: std.AutoHashMapUnmanaged(i64, void) = .empty;
    var domain_clients: std.AutoHashMapUnmanaged(DomainClient, void) = .empty;
    var affected: usize = 0;
    for (observations) |observation| {
        if (!questions.values()[observation.question_index]) continue;
        const name_index = questions.keys()[observation.question_index].name_index;
        const domain = try domains.getOrPut(a, name_index);
        if (!domain.found_existing) domain.value_ptr.* = .{ .domain = names[name_index] };
        if (enabled) domain.value_ptr.newly_blocked_queries += 1 else domain.value_ptr.newly_unblocked_queries += 1;
        const seen = try domain_clients.getOrPut(a, .{ .name_index = name_index, .client_id = observation.client_id });
        if (!seen.found_existing) domain.value_ptr.affected_clients += 1;
        try clients.put(a, observation.client_id, {});
        affected += 1;
    }
    const impacts = domains.values();
    std.mem.sort(DomainImpact, impacts, {}, DomainImpact.less);
    return .{ .queries = affected, .clients = clients.count(), .domains = impacts };
}
