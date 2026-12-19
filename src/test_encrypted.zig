// Test-only executable. Trusts a temporary fixture CA without modifying system roots.
const std = @import("std");
const config = @import("config/config.zig");
const decode = @import("dns/decode.zig");
const message = @import("dns/message.zig");
const Pool = @import("resolver/upstream.zig").Pool;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 4) return error.InvalidArguments;
    var diagnostic: config.Diagnostic = .{};
    var settings = try config.load(allocator, io, args[1], &diagnostic);
    defer settings.deinit();
    var pool = try Pool.init(allocator, settings.upstream_endpoints, settings.upstream_timeout_ms);
    defer pool.deinit();
    if (!std.mem.eql(u8, args[2], "-")) {
        const now = std.Io.Clock.real.now(io);
        for (pool.clients) |*slot| {
            slot.* = .{
                .allocator = allocator,
                .io = io,
                .connection_pool = .{ .free_size = 1 },
                .now = now,
            };
            try slot.*.?.ca_bundle.addCertsFromFilePathAbsolute(allocator, io, now, args[2]);
        }
    }

    const query = "\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" ++
        "\x04home\x04test\x00\x00\x01\x00\x01";
    var packet: [message.packet_capacity]u8 = undefined;
    var out_buffer: [256]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &out_buffer);
    for (args[3..]) |id_text| {
        const id = try std.fmt.parseInt(u16, id_text, 10);
        @memcpy(packet[0..query.len], query);
        std.mem.writeInt(u16, packet[0..2], id, .big);
        const response = pool.forward(io, packet[0..query.len], &packet, null) catch |err| {
            try stdout.interface.print("{s}\n", .{@errorName(err)});
            continue;
        };
        if (response.len != query.len + 16 or decode.id(response) != id or
            !std.mem.eql(u8, response[response.len - 4 ..], &.{ 192, 0, 2, 10 }))
            return error.UnexpectedAnswer;
        try stdout.interface.print("answer:{d}\n", .{id});
    }
    try stdout.interface.flush();
}
