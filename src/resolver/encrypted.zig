const std = @import("std");
const Endpoint = @import("../config/config.zig").UpstreamEndpoint;
const decode = @import("../dns/decode.zig");
const message = @import("../dns/message.zig");
const Name = @import("../dns/name.zig");
const Client = std.http.Client;
const HostName = std.Io.net.HostName;

const dns_media_type = "application/dns-message";

/// The caller races this entire exchange against a single deadline and joins
/// it before releasing either buffer or retiring the endpoint's client.
pub fn exchange(client: *Client, endpoint: Endpoint, query: []const u8, buffer: []u8) ![]const u8 {
    if (query.len > message.packet_capacity) return error.QueryTooLarge;
    const question = try decode.question(query);
    const output = buffer[0..@min(buffer.len, message.packet_capacity)];
    switch (endpoint) {
        .plain => unreachable,
        .dot => |dot| {
            const connection = try connect(client, dot.address, dot.tls_name);
            defer client.connection_pool.release(connection, client.io);
            errdefer connection.closing = true;
            const packet = try exchangeDot(connection, query, output);
            try validateResponse(packet, &question, question.id);
            return packet;
        },
        .doh => |doh| {
            const uri = try std.Uri.parse(doh.url);
            var host_buffer: [HostName.max_len]u8 = undefined;
            const host = try HostName.fromUri(uri, &host_buffer);
            const connection = try connect(client, doh.bootstrap_address, host.bytes);
            var request = client.request(.POST, uri, .{
                .connection = connection,
                .redirect_behavior = .unhandled,
                .headers = .{
                    .content_type = .{ .override = dns_media_type },
                    .accept_encoding = .{ .override = "identity" },
                },
                .extra_headers = &.{.{ .name = "accept", .value = dns_media_type }},
            }) catch |err| {
                connection.closing = true;
                client.connection_pool.release(connection, client.io);
                return err;
            };
            defer request.deinit();
            // Never drain an invalid or oversized body to recycle its socket.
            errdefer connection.closing = true;
            const packet = try exchangeDoh(&request, query, output);
            try validateResponse(packet, &question, 0);
            std.mem.writeInt(u16, packet[0..2], question.id, .big);
            return packet;
        },
    }
}

fn connect(client: *Client, address: std.Io.net.IpAddress, tls_name: []const u8) !*Client.Connection {
    const now = std.Io.Clock.real.now(client.io);
    if (client.now == null) {
        var bundle: std.crypto.Certificate.Bundle = .empty;
        errdefer bundle.deinit(client.allocator);
        try bundle.rescan(client.allocator, client.io, now);
        client.ca_bundle = bundle;
    }
    client.now = now;
    const bytes = address.ip4.bytes;
    var numeric_buffer: [15]u8 = undefined;
    const numeric = try std.fmt.bufPrint(&numeric_buffer, "{d}.{d}.{d}.{d}", .{
        bytes[0], bytes[1], bytes[2], bytes[3],
    });
    return client.connectTcpOptions(.{
        .host = .{ .bytes = numeric },
        .port = address.getPort(),
        .protocol = .tls,
        // Dial only the configured IP. SNI and verification use the DNS name.
        .proxied_host = .{ .bytes = if (std.mem.endsWith(u8, tls_name, ".")) tls_name[0 .. tls_name.len - 1] else tls_name },
    });
}

fn exchangeDot(connection: *Client.Connection, query: []const u8, buffer: []u8) ![]u8 {
    const writer = connection.writer();
    try writer.writeInt(u16, @intCast(query.len), .big);
    try writer.writeAll(query);
    try connection.flush();

    const reader = connection.reader();
    const length = try reader.takeInt(u16, .big);
    if (length < message.Header.len) return error.InvalidResponse;
    if (length > buffer.len) return error.ResponseTooLarge;
    try reader.readSliceAll(buffer[0..length]);
    return buffer[0..length];
}

fn exchangeDoh(request: *Client.Request, query: []const u8, buffer: []u8) ![]u8 {
    request.transfer_encoding = .{ .content_length = query.len };
    var writer_buffer: [1024]u8 = undefined;
    var body_writer = try request.sendBodyUnflushed(&writer_buffer);
    // RFC 8484 recommends ID zero; HTTP already associates request and reply.
    try body_writer.writer.writeInt(u16, 0, .big);
    try body_writer.writer.writeAll(query[2..]);
    try body_writer.end();
    try request.connection.?.flush();

    var response = try request.receiveHead(&.{});
    if (response.head.status != .ok) return error.UpstreamHttpStatus;
    const length = response.head.content_length;
    if (length) |size| {
        if (size > buffer.len) return error.ResponseTooLarge;
        if (size < message.Header.len or response.head.transfer_encoding != .none)
            return error.InvalidResponse;
    } else if (response.head.transfer_encoding != .chunked) {
        // An abrupt TLS close must not be mistaken for a complete DNS message.
        return error.InvalidResponse;
    }
    var headers = response.head.iterateHeaders();
    var found_media_type = false;
    while (headers.next()) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "content-type")) continue;
        if (found_media_type or !std.ascii.eqlIgnoreCase(header.value, dns_media_type))
            return error.InvalidResponseMediaType;
        found_media_type = true;
    }
    if (!found_media_type) return error.InvalidResponseMediaType;
    if (response.head.content_encoding != .identity) return error.InvalidResponseEncoding;

    var transfer_buffer: [4096]u8 = undefined;
    const reader = response.reader(&transfer_buffer);
    const count = try reader.readSliceShort(buffer);
    if (length) |size| {
        if (count != size) return error.InvalidResponse;
    } else if (count == buffer.len) {
        if (reader.peekByte()) |_| return error.ResponseTooLarge else |err| switch (err) {
            error.EndOfStream => {},
            error.ReadFailed => return err,
        }
    }
    return buffer[0..count];
}

fn validateResponse(packet: []const u8, question: *const message.Question, expected_id: u16) !void {
    if (packet.len < message.Header.len or decode.id(packet) != expected_id)
        return error.InvalidResponse;
    const flags = decode.flags(packet);
    if (flags & message.Flags.response == 0 or
        (flags ^ question.flags) & message.Flags.opcode_mask != 0 or
        std.mem.readInt(u16, packet[message.Header.question_count_offset..][0..2], .big) != 1)
        return error.InvalidResponse;

    var offset: usize = message.Header.len;
    const name = Name.read(packet, &offset) catch return error.InvalidResponse;
    if (packet.len - offset < 4 or
        !std.ascii.eqlIgnoreCase(name.wire[0..name.len], question.name.wire[0..question.name.len]) or
        std.mem.readInt(u16, packet[offset..][0..2], .big) != @backingInt(question.qtype) or
        std.mem.readInt(u16, packet[offset + 2 ..][0..2], .big) != @backingInt(question.qclass))
        return error.InvalidResponse;
}
