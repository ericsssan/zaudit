const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    // The schemas live in schema/ for reviewers; they are embedded in the binary.
    mod.addAnonymousImport("osv_schema", .{ .root_source_file = b.path("schema/osv-1.9.3+zig.schema.json") });
    mod.addAnonymousImport("zaudit_schema", .{ .root_source_file = b.path("schema/zaudit.schema.json") });

    const exe = b.addExecutable(.{ .name = "zaudit", .root_module = mod });
    b.installArtifact(exe);

    const run = b.addRunArtifact(exe);
    run.step.dependOn(b.getInstallStep());
    run.addPassthruArgs();
    b.step("run", "Run zaudit").dependOn(&run.step);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_mod.addAnonymousImport("osv_schema", .{ .root_source_file = b.path("schema/osv-1.9.3+zig.schema.json") });
    test_mod.addAnonymousImport("zaudit_schema", .{ .root_source_file = b.path("schema/zaudit.schema.json") });

    const tests = b.addTest(.{ .root_module = test_mod });
    const run_tests = b.addRunArtifact(tests);
    // Tests read fixtures from testdata/, relative to the repository root.
    run_tests.setCwd(b.path("."));
    b.step("test", "Run unit tests").dependOn(&run_tests.step);
}
