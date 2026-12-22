pub export fn wWinMainCRTStartup() callconv(.winapi) u32 {
    return @intCast(Beep(440, 100));
}

extern "kernel32" fn Beep(frequency: u32, milliseconds: u32) callconv(.winapi) i32;
