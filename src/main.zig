//! usage: coffer PROGRAM.exe
//!
//! Runs a Windows program.

pub const global = struct {
    pub var teb: std.os.windows.TEB = undefined;
    pub var peb: std.os.windows.PEB = undefined;
    pub var process_parameters: std.os.windows.RTL_USER_PROCESS_PARAMETERS = undefined;
};

pub fn main(init: std.process.Init.Minimal) void {
    const args = init.args.vector;
    if (args.len < 2) errExit("usage: coffer PROGRAM.exe", .{});
    if (args.len > 2) errExit("passing arguments to the program isn't implemented", .{});
    const path = std.mem.span(args[1]);

    const image: Image = .load(path, readFile(path));

    const stack = std.posix.mmap(
        null,
        @intCast(image.stack_size),
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .NORESERVE = true },
        -1,
        0,
    ) catch |e| errExit("allocate a stack of {} bytes failed with {t}", .{ image.stack_size, e });
    // so that a stack overflow crashes
    Image.protect(stack[0..std.heap.page_size_min], .{});

    @memset(std.mem.asBytes(&global.teb), 0);
    @memset(std.mem.asBytes(&global.peb), 0);
    @memset(std.mem.asBytes(&global.process_parameters), 0);
    global.teb.NtTib.StackBase = stack.ptr + stack.len;
    global.teb.NtTib.StackLimit = stack.ptr + std.heap.page_size_min;
    global.teb.NtTib.Self = &global.teb.NtTib;
    global.teb.ProcessEnvironmentBlock = &global.peb;
    global.peb.ImageBaseAddress = @ptrCast(image.memory.ptr);
    global.peb.ProcessParameters = &global.process_parameters;
    global.process_parameters.hStdInput = kernel32.handleFromFd(0);
    global.process_parameters.hStdOutput = kernel32.handleFromFd(1);
    global.process_parameters.hStdError = kernel32.handleFromFd(2);

    // so that writing to a closed pipe returns an error to the program, like on Windows
    std.posix.sigaction(.PIPE, &.{ .handler = .{ .handler = std.posix.SIG.IGN }, .mask = std.posix.sigemptyset(), .flags = 0 }, null);

    // Windows code finds the TEB through gs. Linux code uses fs, so they don't conflict.
    switch (linux.errno(linux.syscall2(.arch_prctl, linux.ARCH.SET_GS, @intFromPtr(&global.teb)))) {
        .SUCCESS => {},
        else => |e| std.debug.panic("arch_prctl(SET_GS) failed, errno={d}", .{@backingInt(e)}),
    }
    enter(image.entry_point, stack.ptr + stack.len);
}

/// Switches to the program's stack and calls its entry point.
fn enter(entry_point: *const anyopaque, stack_top: [*]u8) noreturn {
    asm volatile (
        \\movq %[stack_top], %%rsp
        \\subq $32, %%rsp
        \\callq *%[entry_point]
        \\movl %%eax, %%ecx
        \\callq *%[exit]
        \\ud2
        :
        : [stack_top] "{rdx}" (stack_top),
          [entry_point] "{rax}" (entry_point),
          [exit] "{rbx}" (&kernel32.ExitProcess),
          [peb] "{rcx}" (&global.peb),
    );
    unreachable;
}

fn readFile(path: []const u8) []const u8 {
    const io = std.Options.debug_io;
    const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch |e| errExit("open '{s}' failed with {t}", .{ path, e });
    defer file.close(io);
    const stat = file.stat(io) catch |e| errExit("get the size of '{s}' failed with {t}", .{ path, e });
    if (stat.size == 0) errExit("'{s}' is empty", .{path});
    return std.posix.mmap(null, @intCast(stat.size), .{ .READ = true }, .{ .TYPE = .PRIVATE }, file.handle, 0) catch |e|
        errExit("map '{s}' failed with {t}", .{ path, e });
}

pub fn errExit(comptime fmt: []const u8, args: anytype) noreturn {
    var buf: [1024]u8 = undefined;
    var stderr = std.Io.File.stderr().writerStreaming(std.Options.debug_io, &buf);
    stderr.interface.print("coffer: " ++ fmt ++ "\n", args) catch std.debug.panic("write to stderr failed with {t}", .{stderr.err.?});
    stderr.flush() catch |e| std.debug.panic("write to stderr failed with {t}", .{e});
    std.process.exit(1);
}

const std = @import("std");
const linux = std.os.linux;
const kernel32 = @import("kernel32.zig");
const Image = @import("Image.zig");
