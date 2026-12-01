const State = @import("../state/state.zig").State;
const std = @import("std");
const Record = @import("../domains/record.zig");
const message = @import("../dns/message.zig");

pub const Decision = enum { block, local, forward };

pub fn localRecord(
    state: *const State,
    canonical: []const u8,
    qtype: message.RecordType,
    qclass: message.Class,
) ?*const Record {
    if (qclass != .internet or (qtype != .a and qtype != .aaaa)) return null;
    for (state.records) |*record| {
        if (record.recordType() == qtype and std.mem.eql(u8, record.name, canonical)) return record;
    }
    return null;
}

// Explicit blocks always win. Allows bypass imported lists, not local answers.
pub fn beforeImported(state: *const State, canonical: []const u8, has_local: bool) ?Decision {
    if (state.domains.isBlocked(canonical)) return .block;
    if (has_local) return .local;
    if (state.domains.isAllowed(canonical)) return .forward;
    return null;
}

pub fn decide(state: *const State, canonical: []const u8, has_local: bool) Decision {
    return beforeImported(state, canonical, has_local) orelse
        if (state.lists.contains(canonical)) .block else .forward;
}
