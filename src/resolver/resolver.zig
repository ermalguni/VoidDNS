const std = @import("std");
const Record = @import("../domains/record.zig");
const decode = @import("../dns/decode.zig");
const encode = @import("../dns/encode.zig");
const UpstreamPool = @import("upstream.zig").Pool;
const Cache = @import("../cache/cache.zig");
const CacheKey = @import("../cache/key.zig");
const edns = @import("../dns/edns.zig");
const State = @import("../state/state.zig").State;
const domain = @import("../domains/domain.zig");
const policy = @import("../policy/policy.zig");
const message = @import("../dns/message.zig");
const log = std.log.scoped(.resolver);
const telemetry = @import("../telemetry/event.zig");
const Resolution = telemetry.Resolution;
const Endpoint = @import("../config/config.zig").UpstreamEndpoint;

pub const Transport = enum { udp, tcp };

pub fn resolve(
    io: std.Io,
    query: []const u8,
    buffer: []u8,
    cache: *Cache,
    upstreams: *UpstreamPool,
    state: *State,
    transport: Transport,
) ![]const u8 {
    return resolveTracked(io, query, buffer, cache, upstreams, state, transport, null);
}

pub fn resolveTracked(io: std.Io, query: []const u8, buffer: []u8, cache: *Cache, upstreams: *UpstreamPool, state: *State, transport: Transport, event: ?*telemetry.Event) ![]const u8 {
    const outcome = if (event) |tracked| &tracked.resolution else null;
    const normalized = try edns.stripCookies(query, buffer);
    const request = normalized.packet;
    if (normalized.cookies_removed != 0) {
        log.debug("ignored query COOKIE id={d} removed={d}; cookie protection disabled", .{
            decode.id(request), normalized.cookies_removed,
        });
    }
    // Snapshot all request metadata before an aliased response overwrites it.
    const question = try decode.question(request);
    const response_limit = if (transport == .udp) @min(buffer.len, normalized.udp_payload_size) else buffer.len;
    const response_buffer = buffer[0..response_limit];
    {
        try state.mutex.lock(io);
        defer state.mutex.unlock(io);
        if (try managedAnswerTracked(&question, response_buffer, state, outcome)) |response|
            return response;
    }

    if (cache.get(request, std.Io.Clock.awake.now(io).toSeconds(), buffer)) |hit| {
        if (outcome) |value| value.* = .cached;
        return fitResponse(hit, &question, response_buffer);
    }

    var saved: [CacheKey.max_query]u8 = undefined;
    const saved_key: ?[]const u8 = if (CacheKey.fromQuery(request)) |key| blk: {
        @memcpy(saved[0..key.len], key);
        break :blk saved[0..key.len];
    } else null;

    if (outcome) |value| value.* = .forwarded;
    const received = try upstreams.forward(io, request, buffer, if (event) |tracked| &tracked.upstream else null);
    const sanitized = try edns.stripCookies(received, buffer);
    const response = sanitized.packet;
    if (sanitized.cookies_removed != 0) {
        log.debug("removed unsolicited response COOKIE id={d} removed={d}", .{
            decode.id(response), sanitized.cookies_removed,
        });
    }

    if (saved_key) |key| {
        cache.put(
            key,
            response,
            std.Io.Clock.awake.now(io).toSeconds(),
        ) catch |err| {
            std.log.warn("cache insertion failed: {s}", .{@errorName(err)});
        };
    }

    return fitResponse(response, &question, response_buffer);
}

// Cache complete packets before applying the downstream transport limit. A
// question-only TC response has no dangling compression pointers or RR counts.
fn fitResponse(response: []const u8, question: *const message.Question, buffer: []u8) ![]const u8 {
    if (response.len <= buffer.len) return response;
    const flags = decode.flags(response) | message.Flags.truncated;
    const truncated = try encode.nodata(question, buffer);
    std.mem.writeInt(u16, buffer[2..4], flags, .big);
    return truncated;
}

fn managedAnswer(
    question: *const message.Question,
    buffer: []u8,
    state: *const State,
) !?[]const u8 {
    return managedAnswerTracked(question, buffer, state, null);
}

fn managedAnswerTracked(question: *const message.Question, buffer: []u8, state: *const State, outcome: ?*Resolution) !?[]const u8 {
    var canonical_buffer: [253]u8 = undefined;
    const canonical = domain.fromWire(&question.name, &canonical_buffer) orelse return null;

    const local = policy.localRecord(state, canonical, question.qtype, question.qclass);

    const decision = policy.decide(state, canonical, local != null);
    if (outcome) |value| switch (decision) {
        .block => value.* = .blocked,
        .local => value.* = .local,
        .forward => {},
    };
    return switch (decision) {
        .block => try blockedAnswer(question, buffer),
        .local => try encode.rrset(question, local.?, buffer),
        .forward => null,
    };
}

fn blockedAnswer(question: *const message.Question, buffer: []u8) ![]const u8 {
    // Sinkhole RDATA is defined only for IN. Other classes and unsupported
    // types receive NODATA rather than address bytes with incorrect semantics.
    if (question.qclass != .internet) return encode.nodata(question, buffer);
    return switch (question.qtype) {
        .a => encode.address(question, &.{ 0, 0, 0, 0 }, 0, buffer),
        .aaaa => encode.address(question, &@as([16]u8, @splat(0)), 0, buffer),
        else => encode.nodata(question, buffer),
    };
}

const test_query = "\x12\x34\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00" ++
    "\x04HoMe\x04TeSt\x00\x00\x01\x00\x01";

fn importTestNames(state: *State) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "domains.txt", .data = "home.test\nimported.test\n" });
    const path = try tmp.dir.realPathFileAlloc(std.testing.io, "domains.txt", std.testing.allocator);
    defer std.testing.allocator.free(path);
    try state.lists.add(std.testing.io, .{
        .id = "test",
        .source = .{ .kind = .file, .value = path },
        .format = .domains,
    }, ".");
}

test "explicit blocks override allows and local records with zero TTL sinkholes or NODATA" {
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    try state.domains.allow("home.test");
    try state.domains.block("HOME.TEST.");
    var cache = try Cache.init(std.testing.allocator, 16);
    defer cache.deinit();
    const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    const records = [_]Record{
        .{ .name = "home.test", .addresses = .{ .a = &.{.{ 192, 0, 2, 10 }} } },
        .{ .name = "home.test", .addresses = .{ .aaaa = &.{@splat(1)} } },
    };
    state.records = &records;
    const cases = [_]struct { qtype: u16, qclass: u16, data_len: usize }{
        .{ .qtype = 1, .qclass = 1, .data_len = 4 },
        .{ .qtype = 28, .qclass = 1, .data_len = 16 },
        .{ .qtype = 65000, .qclass = 1, .data_len = 0 },
        .{ .qtype = 1, .qclass = 3, .data_len = 0 },
        .{ .qtype = 28, .qclass = 3, .data_len = 0 },
    };
    for (cases, 0..) |case, i| {
        var buffer: [512]u8 = undefined;
        @memcpy(buffer[0..test_query.len], test_query);
        const id: u16 = @intCast(0xab00 + i);
        std.mem.writeInt(u16, buffer[0..2], id, .big);
        std.mem.writeInt(u16, buffer[test_query.len - 4 ..][0..2], case.qtype, .big);
        std.mem.writeInt(u16, buffer[test_query.len - 2 ..][0..2], case.qclass, .big);
        const response = try resolve(std.testing.io, buffer[0..test_query.len], &buffer, &cache, &upstreams, &state, .udp);
        try std.testing.expectEqual(id, decode.id(response));
        try std.testing.expect(state.mutex.tryLock());
        state.mutex.unlock(std.testing.io);
        try std.testing.expectEqual(@as(u16, 0x8190), decode.flags(response));
        try std.testing.expectEqual(case.qtype, std.mem.readInt(u16, response[test_query.len - 4 ..][0..2], .big));
        try std.testing.expectEqual(case.qclass, std.mem.readInt(u16, response[test_query.len - 2 ..][0..2], .big));
        try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, response[8..12]);
        if (case.data_len == 0) {
            try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, response[6..8], .big));
            try std.testing.expectEqual(test_query.len, response.len);
        } else {
            try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, response[6..8], .big));
            try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, response[test_query.len + 6 ..][0..4], .big));
            try std.testing.expectEqual(case.data_len, std.mem.readInt(u16, response[test_query.len + 10 ..][0..2], .big));
            const zeroes: [16]u8 = @splat(0);
            try std.testing.expectEqualSlices(u8, zeroes[0..case.data_len], response[test_query.len + 12 ..]);
        }
    }
    for (cache.slots) |slot| try std.testing.expect(slot == null);
}

test "cached upstream answers cannot bypass a new explicit or imported block" {
    for ([_]bool{ false, true }) |imported| {
        var state = State.init(std.testing.allocator);
        defer state.deinit();
        var cache = try Cache.init(std.testing.allocator, 16);
        defer cache.deinit();
        var buffer: [512]u8 = undefined;
        const question = try decode.question(test_query);
        const upstream_answer = try encode.address(&question, &.{ 192, 0, 2, 20 }, 60, &buffer);
        try cache.put(CacheKey.fromQuery(test_query).?, upstream_answer, std.Io.Clock.awake.now(std.testing.io).toSeconds());
        if (imported) {
            try importTestNames(&state);
        } else {
            try state.domains.block("home.test");
        }
        const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
        var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
        defer upstreams.deinit();
        const response = try resolve(std.testing.io, test_query, &buffer, &cache, &upstreams, &state, .udp);
        try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, response[response.len - 4 ..]);
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, response[test_query.len + 6 ..][0..4], .big));
    }
}

test "allows bypass imported blocks while local answers precede imports and cached upstream answers" {
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    try importTestNames(&state);
    var cache = try Cache.init(std.testing.allocator, 16);
    defer cache.deinit();
    var buffer: [512]u8 = undefined;
    const question = try decode.question(test_query);
    const upstream_answer = try encode.address(&question, &.{ 192, 0, 2, 20 }, 60, &buffer);
    try cache.put(CacheKey.fromQuery(test_query).?, upstream_answer, std.Io.Clock.awake.now(std.testing.io).toSeconds());
    const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    const records = [_]Record{.{ .name = "home.test", .addresses = .{ .a = &.{.{ 192, 0, 2, 10 }} } }};
    state.records = &records;

    // A local answer wins over both an imported block and an upstream cache hit.
    const local = try resolve(std.testing.io, test_query, &buffer, &cache, &upstreams, &state, .udp);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 10 }, local[local.len - 4 ..]);
    try state.domains.allow("HOME.TEST.");
    const allowed_local = try resolve(std.testing.io, test_query, &buffer, &cache, &upstreams, &state, .udp);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 10 }, allowed_local[allowed_local.len - 4 ..]);

    // Without a local record, the allow exposes the original upstream cache
    // entry; the preceding local answers must not have replaced it.
    state.records = &.{};
    const allowed = try resolve(std.testing.io, test_query, &buffer, &cache, &upstreams, &state, .udp);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 20 }, allowed[allowed.len - 4 ..]);
}

test "COOKIE normalization preserves local responses and request IDs without caching them" {
    const prefix = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01" ++
        "\x04home\x04test\x00\x00\x01\x00\x01" ++
        "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x0c\x00\x0a\x00\x08";
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    var cache = try Cache.init(std.testing.allocator, 16);
    defer cache.deinit();
    const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    const records = [_]Record{.{ .name = "home.test", .addresses = .{ .a = &.{.{ 192, 0, 2, 10 }} } }};
    state.records = &records;
    for ([_][]const u8{ "abcdefgh", "12345678" }, 0..) |cookie, i| {
        var buffer: [512]u8 = undefined;
        @memcpy(buffer[0..prefix.len], prefix);
        @memcpy(buffer[prefix.len..][0..cookie.len], cookie);
        const id: u16 = @intCast(0xab34 + i);
        std.mem.writeInt(u16, buffer[0..2], id, .big);
        const response = try resolve(std.testing.io, buffer[0 .. prefix.len + cookie.len], &buffer, &cache, &upstreams, &state, .udp);
        try std.testing.expectEqual(id, decode.id(response));
        try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 10 }, response[response.len - 4 ..]);
        try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, response[10..12], .big));
    }
    for (cache.slots) |slot| try std.testing.expect(slot == null);
}

test "policy does not bypass signed COOKIE and malformed option rejection" {
    const prefix = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01" ++
        "\x04home\x04test\x00\x00\x01\x00\x01" ++
        "\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x0c\x00\x0a\x00\x08";
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    try state.domains.block("home.test");
    var cache = try Cache.init(std.testing.allocator, 0);
    defer cache.deinit();
    const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    var buffer: [512]u8 = undefined;
    const signed = prefix ++ "abcdefgh" ++ "\x00\x00\xfa\x00\xff\x00\x00\x00\x00\x00\x00";
    @memcpy(buffer[0..signed.len], signed);
    buffer[11] = 2;
    try std.testing.expectError(error.AuthenticatedCookie, resolve(std.testing.io, buffer[0..signed.len], &buffer, &cache, &upstreams, &state, .udp));

    @memcpy(buffer[0..prefix.len], prefix);
    @memcpy(buffer[prefix.len..][0..8], "abcdefgh");
    buffer[prefix.len - 1] = 9;
    try std.testing.expectError(error.InvalidOption, resolve(std.testing.io, buffer[0 .. prefix.len + 8], &buffer, &cache, &upstreams, &state, .udp));
    try std.testing.expectError(error.InvalidMessage, resolve(std.testing.io, &.{0}, &buffer, &cache, &upstreams, &state, .udp));
    try std.testing.expectError(error.InvalidQuestion, resolve(std.testing.io, test_query[0 .. test_query.len - 1], &buffer, &cache, &upstreams, &state, .udp));
    @memcpy(buffer[0..test_query.len], test_query);
    buffer[5] = 2;
    try std.testing.expectError(error.UnsupportedQuestion, resolve(std.testing.io, buffer[0..test_query.len], &buffer, &cache, &upstreams, &state, .udp));
    try std.testing.expect(state.mutex.tryLock());
    state.mutex.unlock(std.testing.io);
}

test "local RRsets return every address in order with shared TTL and matching family" {
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    var cache = try Cache.init(std.testing.allocator, 0);
    defer cache.deinit();
    const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    const records = [_]Record{
        .{
            .name = "home.test",
            .ttl_seconds = 0,
            .addresses = .{ .a = &.{ .{ 192, 0, 2, 10 }, .{ 192, 0, 2, 11 }, .{ 192, 0, 2, 12 } } },
        },
        .{
            .name = "home.test",
            .ttl_seconds = 12345,
            .addresses = .{ .aaaa = &.{ @splat(1), @splat(2) } },
        },
    };
    state.records = &records;
    for (&records) |*record| {
        var buffer: [1232]u8 = undefined;
        @memcpy(buffer[0..test_query.len], test_query);
        std.mem.writeInt(u16, buffer[test_query.len - 4 ..][0..2], @backingInt(record.recordType()), .big);
        const response = try resolve(std.testing.io, buffer[0..test_query.len], &buffer, &cache, &upstreams, &state, .udp);
        try std.testing.expectEqual(@as(u16, 0x1234), decode.id(response));
        try std.testing.expectEqual(@as(u16, 0x8190), decode.flags(response));
        try std.testing.expectEqualSlices(u8, &.{ 0, 1 }, response[4..6]);
        try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, response[8..12]);
        try std.testing.expectEqualSlices(u8, test_query[12 .. test_query.len - 4], response[12 .. test_query.len - 4]);
        var cursor: usize = test_query.len;
        switch (record.addresses) {
            inline else => |addresses| {
                try std.testing.expectEqual(addresses.len, std.mem.readInt(u16, response[6..8], .big));
                for (addresses) |*expected| {
                    try std.testing.expectEqual(@as(u16, 0xc00c), std.mem.readInt(u16, response[cursor..][0..2], .big));
                    try std.testing.expectEqual(@backingInt(record.recordType()), std.mem.readInt(u16, response[cursor + 2 ..][0..2], .big));
                    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, response[cursor + 4 ..][0..2], .big));
                    try std.testing.expectEqual(record.ttl_seconds, std.mem.readInt(u32, response[cursor + 6 ..][0..4], .big));
                    try std.testing.expectEqual(expected.len, std.mem.readInt(u16, response[cursor + 10 ..][0..2], .big));
                    try std.testing.expectEqualSlices(u8, expected, response[cursor + 12 ..][0..expected.len]);
                    cursor += 12 + expected.len;
                }
            },
        }
        try std.testing.expectEqual(cursor, response.len);
    }
}

test "local RRsets truncate atomically at legacy EDNS and output buffer limits" {
    const long_name = @as([63]u8, @splat('a')) ++ "." ++ @as([63]u8, @splat('b')) ++ "." ++ @as([63]u8, @splat('c')) ++ "." ++ @as([61]u8, @splat('d'));
    const long_question = "\x12\x34\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00" ++
        "\x3f" ++ @as([63]u8, @splat('a')) ++ "\x3f" ++ @as([63]u8, @splat('b')) ++ "\x3f" ++ @as([63]u8, @splat('c')) ++ "\x3d" ++ @as([61]u8, @splat('d')) ++
        "\x00\x00\x01\x00\x01";
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    var cache = try Cache.init(std.testing.allocator, 0);
    defer cache.deinit();
    const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    var ipv4: [16][4]u8 = undefined;
    var ipv6: [16][16]u8 = undefined;
    for (&ipv4, &ipv6, 0..) |*a, *aaaa, i| {
        a.* = .{ 192, 0, 2, @intCast(i + 1) };
        aaaa.* = @splat(0);
        aaaa[15] = @intCast(i + 1);
    }
    const records = [_]Record{
        .{ .name = long_name, .addresses = .{ .a = &ipv4 } },
        .{ .name = long_name, .addresses = .{ .aaaa = &ipv6 } },
    };
    state.records = &records;
    for (&records) |*record| {
        const address_len: usize = if (record.recordType() == .a) 4 else 16;
        const complete_len = long_question.len + 16 * (12 + address_len);
        const cases = [_]struct { advertised: ?u16, capacity: usize, cookie: bool = false, truncated: bool, transport: Transport = .udp }{
            .{ .advertised = null, .capacity = 1232, .truncated = true },
            .{ .advertised = 128, .capacity = 1232, .truncated = true },
            .{ .advertised = 512, .capacity = 1232, .truncated = true },
            .{ .advertised = @intCast(complete_len - 1), .capacity = 1232, .truncated = true },
            .{ .advertised = @intCast(complete_len), .capacity = 1232, .truncated = false },
            .{ .advertised = 1232, .capacity = 512, .truncated = true },
            .{ .advertised = 1232, .capacity = 1232, .truncated = false },
            .{ .advertised = 1232, .capacity = 1232, .cookie = true, .truncated = false },
            .{ .advertised = null, .capacity = 1232, .truncated = false, .transport = .tcp },
            .{ .advertised = 128, .capacity = 1232, .truncated = false, .transport = .tcp },
            .{ .advertised = 512, .capacity = 1232, .cookie = true, .truncated = false, .transport = .tcp },
        };
        for (cases) |case| {
            var buffer: [1232]u8 = undefined;
            @memcpy(buffer[0..long_question.len], long_question);
            std.mem.writeInt(u16, buffer[long_question.len - 4 ..][0..2], @backingInt(record.recordType()), .big);
            var query_len: usize = long_question.len;
            if (case.advertised) |size| {
                buffer[11] = 1;
                const opt = "\x00\x00\x29\x00\x00\x00\x00\x00\x00\x00\x00";
                @memcpy(buffer[query_len..][0..opt.len], opt);
                std.mem.writeInt(u16, buffer[query_len + 3 ..][0..2], size, .big);
                if (case.cookie) {
                    buffer[query_len + 10] = 12;
                    const cookie = "\x00\x0a\x00\x08abcdefgh";
                    @memcpy(buffer[query_len + opt.len ..][0..cookie.len], cookie);
                    query_len += cookie.len;
                }
                query_len += opt.len;
            }
            const response = try resolve(std.testing.io, buffer[0..query_len], buffer[0..case.capacity], &cache, &upstreams, &state, case.transport);
            try std.testing.expectEqual(@as(u16, 0x1234), decode.id(response));
            try std.testing.expectEqual(@as(u16, if (case.truncated) 0x8390 else 0x8190), decode.flags(response));
            try std.testing.expectEqual(@as(u16, if (case.truncated) 0 else 16), std.mem.readInt(u16, response[6..8], .big));
            try std.testing.expectEqualSlices(u8, &.{ 0, 1 }, response[4..6]);
            try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, response[8..12]);
            try std.testing.expectEqualSlices(u8, long_question[12 .. long_question.len - 4], response[12 .. long_question.len - 4]);
            try std.testing.expectEqual(if (case.truncated) long_question.len else complete_len, response.len);
        }
    }
}

test "missing local address family falls through policy without suppressing blocks" {
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    const records = [_]Record{.{ .name = "home.test", .addresses = .{ .a = &.{.{ 192, 0, 2, 10 }} } }};
    state.records = &records;
    var query: [test_query.len]u8 = undefined;
    @memcpy(&query, test_query);
    std.mem.writeInt(u16, query[test_query.len - 4 ..][0..2], 28, .big);
    const question = try decode.question(&query);
    var buffer: [512]u8 = undefined;
    try std.testing.expectEqual(@as(?[]const u8, null), try managedAnswer(&question, &buffer, &state));
    try importTestNames(&state);
    const blocked = (try managedAnswer(&question, &buffer, &state)).?;
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, blocked[6..8], .big));
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0)), blocked[blocked.len - 16 ..]);
    try state.domains.allow("home.test");
    try std.testing.expectEqual(@as(?[]const u8, null), try managedAnswer(&question, &buffer, &state));
    try state.domains.block("home.test");
    try std.testing.expect((try managedAnswer(&question, &buffer, &state)) != null);
}

test "UDP cached responses truncate at the client limit without replacing the complete answer" {
    const io = std.testing.io;
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    var cache = try Cache.init(std.testing.allocator, 1);
    defer cache.deinit();
    const endpoints = [_]Endpoint{.{ .plain = try std.Io.net.IpAddress.parseIp4("192.0.2.1", 53) }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    // Upstream RRsets are not restricted to the managed-record 16-address cap.
    const ipv4: [32][4]u8 = @splat(.{ 192, 0, 2, 10 });
    const record: Record = .{ .name = "home.test", .addresses = .{ .a = &ipv4 } };
    const complete_len = test_query.len + ipv4.len * 16;
    for ([_]?u16{ null, 128, 512, complete_len - 1, complete_len }) |advertised| {
        var query: [512]u8 = undefined;
        @memcpy(query[0..test_query.len], test_query);
        var query_len: usize = test_query.len;
        if (advertised) |size| {
            query[11] = 1;
            const opt = "\x00\x00\x29\x00\x00\x00\x00\x00\x00\x00\x00";
            @memcpy(query[query_len..][0..opt.len], opt);
            std.mem.writeInt(u16, query[query_len + 3 ..][0..2], size, .big);
            query_len += opt.len;
        }
        const question = try decode.question(query[0..query_len]);
        var buffer: [1232]u8 = undefined;
        const answer = try encode.rrset(&question, &record, &buffer);
        try std.testing.expectEqual(complete_len, answer.len);
        try cache.put(CacheKey.fromQuery(query[0..query_len]).?, answer, std.Io.Clock.awake.now(io).toSeconds());
        try std.testing.expectEqual(@as(usize, 1), cache.occupied());
        for ([_]Transport{ .udp, .tcp }) |transport| {
            @memcpy(buffer[0..query_len], query[0..query_len]);
            const response = try resolve(io, buffer[0..query_len], &buffer, &cache, &upstreams, &state, transport);
            const truncated = transport == .udp and @max(@as(u16, 512), advertised orelse 512) < complete_len;
            try std.testing.expectEqual(if (truncated) test_query.len else complete_len, response.len);
            try std.testing.expectEqual(@as(u16, if (truncated) 0 else 32), std.mem.readInt(u16, response[6..8], .big));
            try std.testing.expectEqual(truncated, decode.flags(response) & message.Flags.truncated != 0);
            try std.testing.expectEqualSlices(u8, test_query[12..], response[12..test_query.len]);
            if (truncated) {
                try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, response[8..12]);
                try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, response[4..6], .big));
            }
        }
    }
}

test "oversized UDP upstream answer is cached in full before downstream truncation" {
    const io = std.testing.io;
    const local = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    const socket = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);
    const Peer = struct {
        fn run(peer_io: std.Io, peer: std.Io.net.Socket, answer: []const u8) !void {
            var query: [512]u8 = undefined;
            const received = try peer.receive(peer_io, &query);
            try std.testing.expectEqualSlices(u8, test_query, received.data);
            try peer.send(peer_io, &received.from, answer);
        }
    };
    const ipv4: [32][4]u8 = @splat(.{ 192, 0, 2, 10 });
    const record: Record = .{ .name = "home.test", .addresses = .{ .a = &ipv4 } };
    const question = try decode.question(test_query);
    var answer_buffer: [1232]u8 = undefined;
    const answer = try encode.rrset(&question, &record, &answer_buffer);
    var task = try io.concurrent(Peer.run, .{ io, socket, answer });
    defer task.cancel(io) catch {};
    var state = State.init(std.testing.allocator);
    defer state.deinit();
    var cache = try Cache.init(std.testing.allocator, 1);
    defer cache.deinit();
    const endpoints = [_]Endpoint{.{ .plain = socket.address }};
    var upstreams = try UpstreamPool.init(std.testing.allocator, &endpoints, 3000);
    defer upstreams.deinit();
    var buffer: [1232]u8 = undefined;
    @memcpy(buffer[0..test_query.len], test_query);
    const truncated = try resolve(io, buffer[0..test_query.len], &buffer, &cache, &upstreams, &state, .udp);
    try std.testing.expectEqual(test_query.len, truncated.len);
    try std.testing.expectEqual(@as(u16, 0x8390), decode.flags(truncated));
    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 0, 0, 0, 0, 0, 0 }, truncated[4..12]);
    try task.await(io);
    try std.testing.expectEqual(@as(usize, 1), cache.occupied());
    @memcpy(buffer[0..test_query.len], test_query);
    const complete = try resolve(io, buffer[0..test_query.len], &buffer, &cache, &upstreams, &state, .tcp);
    try std.testing.expectEqualSlices(u8, answer, complete);
}
