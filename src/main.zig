const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const regex = @import("regex.zig");
pub const url = @import("url.zig");
pub const schema = @import("schema.zig");
pub const advisory = @import("advisory.zig");

const usage =
    \\Usage:
    \\  zaudit advisory validate PATH...   check advisories against the schemas and policy
    \\
    \\PATH is an advisory file, or a directory searched recursively for *.json.
    \\Exit status: 0 all valid, 1 some advisory is invalid, 2 usage or I/O error.
    \\
;

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var out_buf: [4096]u8 = undefined;
    var out_w = Io.File.stdout().writer(io, &out_buf);
    const out = &out_w.interface;
    defer out.flush() catch {};
    var err_buf: [1024]u8 = undefined;
    var err_w = Io.File.stderr().writer(io, &err_buf);
    const err = &err_w.interface;
    defer err.flush() catch {};

    if (args.len >= 2 and (eql(args[1], "-h") or eql(args[1], "--help") or eql(args[1], "help"))) {
        try out.writeAll(usage);
        return 0;
    }
    if (args.len < 3 or !eql(args[1], "advisory") or !eql(args[2], "validate")) {
        try err.writeAll(usage);
        return 2;
    }
    if (args.len == 3) {
        try err.writeAll("zaudit advisory validate: no PATH given\n");
        return 2;
    }
    return validateCommand(gpa, io, args[3..], out, err);
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn validateCommand(gpa: Allocator, io: Io, paths: []const [:0]const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Expand directories, then sort, so output and the "already used by"
    // file in duplicate-id messages do not depend on directory order.
    var files: std.ArrayList([]const u8) = .empty;
    const cwd = Io.Dir.cwd();
    for (paths) |p| {
        const st = cwd.statFile(io, p, .{}) catch |e| {
            try err.print("{s}: cannot open ({t})\n", .{ p, e });
            return 2;
        };
        if (st.kind != .directory) {
            try files.append(arena, p);
            continue;
        }
        var dir = cwd.openDir(io, p, .{ .iterate = true }) catch |e| {
            try err.print("{s}: cannot open directory ({t})\n", .{ p, e });
            return 2;
        };
        defer dir.close(io);
        var walker = try dir.walk(gpa);
        defer walker.deinit();
        var found: std.ArrayList([]const u8) = .empty;
        while (walker.next(io) catch |e| {
            try err.print("{s}: cannot read directory ({t})\n", .{ p, e });
            return 2;
        }) |entry| {
            if (entry.kind != .file or !std.mem.endsWith(u8, entry.basename, ".json")) continue;
            try found.append(arena, try std.fs.path.join(arena, &.{ p, entry.path }));
        }
        std.mem.sort([]const u8, found.items, {}, lessThan);
        try files.appendSlice(arena, found.items);
    }

    var v = try advisory.Validator.init(gpa);
    defer v.deinit();

    var invalid: usize = 0;
    for (files.items) |path| {
        const bytes = cwd.readFileAlloc(io, path, arena, .limited(advisory.max_file_size + 1)) catch |e| switch (e) {
            error.StreamTooLong => {
                try out.print("{f}: error[json]: file is larger than {d} bytes\n", .{ Escaped{ .s = path }, advisory.max_file_size });
                invalid += 1;
                continue;
            },
            else => {
                try err.print("{s}: cannot read ({t})\n", .{ path, e });
                return 2;
            },
        };
        var findings: std.ArrayList(advisory.Finding) = .empty;
        try v.checkAdvisory(arena, path, bytes, &findings);
        if (findings.items.len > 0) invalid += 1;
        for (findings.items) |f| try out.print("{f}: error[{s}]: {f}\n", .{ Escaped{ .s = path }, f.check.label(), Escaped{ .s = f.message } });
    }

    try out.print("{d} advisor{s} checked, {d} invalid\n", .{
        files.items.len, if (files.items.len == 1) "y" else "ies", invalid,
    });
    return if (invalid == 0) 0 else 1;
}

/// Prints a string with control characters and non-ASCII bytes as `\xNN`.
/// Messages quote advisory contents and file names, which are untrusted: a
/// raw newline could forge a line (or a CI workflow command such as
/// `::error::`), and escape sequences could rewrite the terminal.
const Escaped = struct {
    s: []const u8,

    pub fn format(self: Escaped, w: *Io.Writer) Io.Writer.Error!void {
        for (self.s) |c| {
            if (c < 0x20 or c >= 0x7f or c == '\\') {
                try w.print("\\x{x:0>2}", .{c});
            } else try w.writeByte(c);
        }
    }
};

test Escaped {
    var buf: [64]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try w.print("{f}", .{Escaped{ .s = "a\n::error::x\x1b[2J\xc2\x9b\\" }});
    try std.testing.expectEqualStrings("a\\x0a::error::x\\x1b[2J\\xc2\\x9b\\x5c", w.buffered());
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

test {
    std.testing.refAllDecls(@This());
}
