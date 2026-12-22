// volatile, so that the program reads the addresses in here when it runs and they need relocating
var words: [2][]const u8 = .{ "hello from ", "a Windows program\n" };

pub export fn wWinMainCRTStartup() callconv(.winapi) u32 {
    const stdout = std.os.windows.peb().ProcessParameters.hStdOutput;
    var written: u32 = undefined;
    for (@as(*volatile [2][]const u8, &words)) |word| {
        if (WriteFile(stdout, word.ptr, @intCast(word.len), &written, null) == 0) return 10;
        if (written != word.len) return 11;
    }

    const invalid_handle = 6;
    if (WriteFile(std.os.windows.INVALID_HANDLE_VALUE, "x", 1, &written, null) != 0) return 12;
    if (GetLastError() != invalid_handle) return 13;
    return 3;
}

extern "kernel32" fn GetLastError() callconv(.winapi) u32;
extern "kernel32" fn WriteFile(std.os.windows.HANDLE, [*]const u8, u32, *u32, ?*anyopaque) callconv(.winapi) i32;

const std = @import("std");
