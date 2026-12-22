pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const test_step = b.step("test", "Run the tests");

    const supported = target.result.os.tag == .linux and target.result.cpu.arch == .x86_64;
    const coffer = b.addExecutable(.{
        .name = "coffer",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .single_threaded = true,
        }),
    });
    if (supported) {
        b.installArtifact(coffer);
    } else {
        b.getInstallStep().dependOn(&b.addFail("coffer only supports x86_64 Linux").step);
    }

    const hello = addTestProgram(b, "hello");
    // coffer itself is at this address, so this one has to be relocated
    const hello_relocated = addTestProgram(b, "hello");
    hello_relocated.image_base = 0x1000000;

    for ([_]*std.Build.Step.Compile{ hello, hello_relocated }) |program| {
        const run = addRun(b, if (supported) coffer else null, program);
        run.expectStdOutEqual("hello from a Windows program\n");
        run.expectExitCode(3);
        test_step.dependOn(&run.step);
    }
    if (supported) {
        const run = addRun(b, coffer, addTestProgram(b, "unimplemented"));
        run.addCheck(.{ .expect_stderr_match = "called KERNEL32.dll!Beep, which coffer doesn't implement" });
        run.expectExitCode(1);
        test_step.dependOn(&run.step);
    }
}

fn addTestProgram(b: *std.Build, name: []const u8) *std.Build.Step.Compile {
    const exe = b.addExecutable(.{
        .name = name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(b.fmt("test/{s}.zig", .{name})),
            .target = b.resolveTargetQuery(.{ .cpu_arch = .x86_64, .os_tag = .windows }),
            .optimize = .ReleaseSmall,
            .single_threaded = true,
        }),
    });
    exe.subsystem = .console;
    exe.entry = .{ .symbol_name = "wWinMainCRTStartup" };
    return exe;
}

/// Without coffer, runs the program directly. On Windows, this checks that the tests expect what
/// Windows does.
fn addRun(b: *std.Build, maybe_coffer: ?*std.Build.Step.Compile, program: *std.Build.Step.Compile) *std.Build.Step.Run {
    const coffer = maybe_coffer orelse return b.addRunArtifact(program);
    const run = b.addRunArtifact(coffer);
    run.addArtifactArg(program);
    return run;
}

const std = @import("std");
