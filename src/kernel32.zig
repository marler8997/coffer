pub const functions: std.StaticStringMap(*const anyopaque) = .initComptime(.{
    .{ "ExitProcess", &ExitProcess },
    .{ "GetLastError", &GetLastError },
    .{ "WriteFile", &WriteFile },
});

/// `.winapi` is the host's calling convention here, not Windows'.
pub const cc: std.lang.CallingConvention = .{ .x86_64_win = .{} };

pub fn ExitProcess(code: u32) callconv(cc) noreturn {
    // Linux only keeps the low 8 bits, which could turn a failure into 0
    std.process.exit(std.math.cast(u8, code) orelse 255);
}

fn GetLastError() callconv(cc) u32 {
    return @backingInt(main.global.teb.LastErrorValue);
}

fn WriteFile(file: ?windows.HANDLE, bytes: [*]const u8, len: u32, written: ?*u32, overlapped: ?*anyopaque) callconv(cc) i32 {
    if (overlapped != null) main.errExit("WriteFile with an OVERLAPPED isn't implemented", .{});
    if (written) |w| w.* = 0;
    const fd = fdFromHandle(file) orelse return fail(.INVALID_HANDLE);
    var done: u32 = 0;
    while (done < len) {
        const rc = linux.write(fd, bytes + done, len - done);
        switch (linux.errno(rc)) {
            .SUCCESS => done += @intCast(rc),
            .INTR => {},
            .BADF => return fail(.INVALID_HANDLE),
            .NOSPC, .DQUOT => return fail(.DISK_FULL),
            .PIPE => return fail(.BROKEN_PIPE),
            else => |e| std.debug.panic("WriteFile: no Windows error for errno {d}", .{@backingInt(e)}),
        }
        if (written) |w| w.* = done;
    }
    return 1;
}

/// Like on Windows, a handle is a multiple of 4 and never 0.
pub fn handleFromFd(fd: std.posix.fd_t) windows.HANDLE {
    return @ptrFromInt((@as(usize, @intCast(fd)) + 1) * 4);
}

/// Returns null if `handle` is invalid.
fn fdFromHandle(handle: ?windows.HANDLE) ?std.posix.fd_t {
    const int = @intFromPtr(handle);
    if (int == 0 or int % 4 != 0) return null;
    return std.math.cast(std.posix.fd_t, int / 4 - 1);
}

fn fail(err: windows.Win32Error) i32 {
    main.global.teb.LastErrorValue = err;
    return 0;
}

const std = @import("std");
const linux = std.os.linux;
const windows = std.os.windows;
const main = @import("main.zig");
