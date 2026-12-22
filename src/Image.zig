//! A Windows EXE, loaded into memory.

const Image = @This();

memory: []align(std.heap.page_size_min) u8,
entry_point: *const anyopaque,
stack_size: u64,

pub fn load(path: []const u8, file: []const u8) Image {
    const coff = std.coff.Coff.init(file, false) catch |e| main.errExit("'{s}' isn't a Windows program ({t})", .{ path, e });
    if (!coff.is_image) main.errExit("'{s}' isn't a Windows program", .{path});
    const machine = coff.getHeader().machine;
    if (machine != .AMD64) main.errExit("'{s}' is for machine 0x{x}, coffer only supports x64 (0x8664)", .{ path, @backingInt(machine) });
    if (coff.getOptionalHeader().magic != .@"PE32+") main.errExit("'{s}' is for x64 but isn't a PE32+ file", .{path});
    const header = coff.getOptionalHeader64();
    if (coff.getHeader().flags.DLL) main.errExit("'{s}' is a DLL, loading one isn't implemented", .{path});
    if (directory(&coff, .TLS).size != 0) main.errExit("'{s}' uses thread-local storage, which isn't implemented", .{path});

    const memory = std.posix.mmap(
        @ptrFromInt(header.image_base),
        header.size_of_image,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    ) catch |e| main.errExit("allocate {} bytes for '{s}' failed with {t}", .{ header.size_of_image, path, e });
    @memcpy(memory[0..header.size_of_headers], file[0..header.size_of_headers]);
    for (coff.getSectionHeaders()) |section| {
        const len = @min(section.virtual_size, section.size_of_raw_data);
        @memcpy(memory[section.virtual_address..][0..len], file[section.pointer_to_raw_data..][0..len]);
    }

    const offset = @intFromPtr(memory.ptr) -% header.image_base;
    if (offset != 0) {
        const relocations = directory(&coff, .BASERELOC);
        if (relocations.size == 0) main.errExit("'{s}' can't be relocated, and the address it needs is in use", .{path});
        relocate(memory, relocations, offset);
    }
    const imports = directory(&coff, .IMPORT);
    if (imports.size != 0) bindImports(memory, imports.virtual_address);

    protect(memory[0..std.mem.alignForward(usize, header.size_of_headers, std.heap.page_size_min)], .{ .READ = true });
    for (coff.getSectionHeaders()) |section| {
        const len = std.mem.alignForward(usize, section.virtual_size, std.heap.page_size_min);
        protect(@alignCast(memory[section.virtual_address..][0..len]), .{
            .READ = section.flags.MEM_READ,
            .WRITE = section.flags.MEM_WRITE,
            .EXEC = section.flags.MEM_EXECUTE,
        });
    }
    return .{
        .memory = memory,
        .entry_point = memory[header.standard.address_of_entry_point..].ptr,
        .stack_size = header.size_of_stack_reserve,
    };
}

fn directory(coff: *const std.coff.Coff, entry: std.coff.IMAGE.DIRECTORY_ENTRY) std.coff.ImageDataDirectory {
    const directories = coff.getDataDirectories();
    const index = @backingInt(entry);
    return if (index < directories.len) directories[index] else .{ .virtual_address = 0, .size = 0 };
}

/// Adds `offset`, the distance from where the image expects to be, to every address in it.
fn relocate(memory: []u8, relocations: std.coff.ImageDataDirectory, offset: usize) void {
    var rva = relocations.virtual_address;
    const end = rva + relocations.size;
    while (rva < end) {
        const block = at(std.coff.BaseRelocationDirectoryEntry, memory, rva).*;
        if (block.block_size == 0) main.errExit("the program has an empty relocation block", .{});
        var entry = rva + @sizeOf(std.coff.BaseRelocationDirectoryEntry);
        rva += block.block_size;
        while (entry < rva) : (entry += @sizeOf(std.coff.BaseRelocation)) {
            const relocation = at(std.coff.BaseRelocation, memory, entry).*;
            switch (relocation.type) {
                .ABSOLUTE => {}, // padding
                .DIR64 => at(u64, memory, block.page_rva + relocation.offset).* +%= offset,
                else => |t| main.errExit("relocation type {d} isn't implemented", .{@backingInt(t)}),
            }
        }
    }
}

/// Points each import at our implementation, or at a stub that exits with an error if we don't have
/// one. It's not an error yet, because programs import many functions that they never call.
fn bindImports(memory: []u8, directory_rva: u32) void {
    var rva = directory_rva;
    while (true) : (rva += @sizeOf(std.coff.ImportDirectoryEntry)) {
        const entry = at(std.coff.ImportDirectoryEntry, memory, rva).*;
        if (entry.name_rva == 0) return;
        const dll = string(memory, entry.name_rva);
        if (entry.import_lookup_table_rva == 0) main.errExit("the program has no import lookup table for {s}", .{dll});
        const symbols: [*]align(1) const u64 = @ptrCast(memory[entry.import_lookup_table_rva..].ptr);
        const addresses: [*]align(1) u64 = @ptrCast(memory[entry.import_address_table_rva..].ptr);
        var count: usize = 0;
        while (symbols[count] != 0) count += 1;
        if (count == 0) continue;

        const stubs_memory = std.posix.mmap(
            null,
            count * @sizeOf(Stub),
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
            -1,
            0,
        ) catch |e| main.errExit("allocate {} import stubs failed with {t}", .{ count, e });
        const stubs: []Stub = @ptrCast(stubs_memory);
        const is_kernel32 = std.ascii.eqlIgnoreCase(std.mem.span(dll), "kernel32.dll");
        for (symbols, addresses, stubs[0..count]) |symbol, *address, *stub| {
            const is_ordinal = symbol >> 63 != 0;
            const maybe_name = if (is_ordinal) null else string(memory, @intCast(symbol + @offsetOf(std.coff.ImportHintNameEntry, "name")));
            stub.* = .{ .dll = dll, .name = maybe_name, .ordinal = @as(u16, @truncate(symbol)) };
            address.* = @intFromPtr(stub);
            if (is_kernel32) if (maybe_name) |name| if (kernel32.functions.get(std.mem.span(name))) |function| {
                address.* = @intFromPtr(function);
            };
        }
        protect(stubs_memory, .{ .READ = true, .EXEC = true });
    }
}

/// Machine code that calls `unimplemented` with these arguments.
const Stub = extern struct {
    mov_rcx: [2]u8 = .{ 0x48, 0xb9 },
    dll: [*:0]const u8 align(1),
    mov_rdx: [2]u8 = .{ 0x48, 0xba },
    name: ?[*:0]const u8 align(1),
    mov_r8d: [2]u8 = .{ 0x41, 0xb8 },
    ordinal: u32 align(1),
    mov_rax: [2]u8 = .{ 0x48, 0xb8 },
    function: *const anyopaque align(1) = &unimplemented,
    jmp_rax: [2]u8 = .{ 0xff, 0xe0 },
};

fn unimplemented(dll: [*:0]const u8, maybe_name: ?[*:0]const u8, ordinal: u32) callconv(kernel32.cc) noreturn {
    if (maybe_name) |name| main.errExit("the program called {s}!{s}, which coffer doesn't implement", .{ dll, name });
    main.errExit("the program called {s}!#{d}, which coffer doesn't implement", .{ dll, ordinal });
}

fn at(comptime T: type, memory: []u8, rva: u32) *align(1) T {
    return @ptrCast(memory[rva..][0..@sizeOf(T)]);
}

fn string(memory: []const u8, rva: u32) [*:0]const u8 {
    return @ptrCast(memory[rva..].ptr);
}

pub fn protect(memory: []align(std.heap.page_size_min) const u8, protection: std.posix.PROT) void {
    switch (linux.errno(linux.mprotect(memory.ptr, memory.len, protection))) {
        .SUCCESS => {},
        else => |e| std.debug.panic("mprotect of {} bytes failed, errno={d}", .{ memory.len, @backingInt(e) }),
    }
}

const std = @import("std");
const linux = std.os.linux;
const main = @import("main.zig");
const kernel32 = @import("kernel32.zig");
