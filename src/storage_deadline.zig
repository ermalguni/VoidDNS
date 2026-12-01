const std = @import("std");

pub const Deadline = struct {
    io: std.Io,
    started: std.Io.Timestamp,

    pub fn init(io: std.Io) Deadline {
        return .{ .io = io, .started = std.Io.Clock.awake.now(io) };
    }

    pub fn expired(self: *const Deadline) bool {
        return self.started.durationTo(std.Io.Clock.awake.now(self.io)).toMilliseconds() >= 2000;
    }

    pub fn check(context: ?*anyopaque) callconv(.c) c_int {
        const self: *Deadline = @ptrCast(@alignCast(context.?));
        return @intFromBool(self.expired());
    }

    pub fn lock(self: *const Deadline, mutex: *std.Io.Mutex) !void {
        while (!self.expired()) {
            if (mutex.tryLock()) return;
            try self.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.PreviewTimeout;
    }
};
