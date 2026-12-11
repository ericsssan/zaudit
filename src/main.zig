const std = @import("std");
const builtin = @import("builtin");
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
        try err.writeAll("zaudit: advisory validate: no PATH given\n");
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
    var not_regular: usize = 0;
    const cwd = Io.Dir.cwd();
    for (paths) |p| {
        // Not following a link here: a symlink argument is refused like a
        // symlink in a tree, and a fifo or device is refused before an open
        // that could block on it.
        const st = cwd.statFile(io, p, .{ .follow_symlinks = false }) catch |e| {
            try err.print("zaudit: {f}: cannot open ({t})\n", .{ Escaped{ .s = p }, e });
            return 2;
        };
        if (st.kind != .directory and st.kind != .file) {
            try out.print("zaudit: {f}: error[file]: not a regular file or directory ({t})\n", .{ Escaped{ .s = p }, st.kind });
            not_regular += 1;
            continue;
        }
        if (st.kind == .file) {
            try files.append(arena, p);
            continue;
        }
        var dir = cwd.openDir(io, p, .{ .iterate = true }) catch |e| {
            try err.print("zaudit: {f}: cannot open directory ({t})\n", .{ Escaped{ .s = p }, e });
            return 2;
        };
        defer dir.close(io);
        var walker = try dir.walk(gpa);
        defer walker.deinit();
        var found: std.ArrayList([]const u8) = .empty;
        while (walker.next(io) catch |e| {
            try err.print("zaudit: {f}: cannot read directory ({t})\n", .{ Escaped{ .s = p }, e });
            return 2;
        }) |entry| {
            switch (entry.kind) {
                .file => if (std.mem.endsWith(u8, entry.basename, ".json")) {
                    try found.append(arena, try std.fs.path.join(arena, &.{ p, entry.path }));
                },
                .directory => {},
                // Reported whatever the name: a symlink (to a file or a
                // directory) could point outside the tree or at something
                // that changes, and skipping it silently would hide advisories.
                else => {
                    const full = try std.fs.path.join(arena, &.{ p, entry.path });
                    try out.print("zaudit: {f}: error[file]: not a regular file or directory ({t})\n", .{ Escaped{ .s = full }, entry.kind });
                    not_regular += 1;
                },
            }
        }
        std.mem.sort([]const u8, found.items, {}, lessThan);
        try files.appendSlice(arena, found.items);
    }

    var v = try advisory.Validator.init(gpa);
    defer v.deinit();

    var invalid: usize = 0;
    for (files.items) |path| {
        const bytes = readNoFollow(io, cwd, path, arena) catch |e| switch (e) {
            error.SymLinkLoop, error.NotRegularFile => {
                // Swapped for a link (or a fifo, device...) after the walk.
                try out.print("zaudit: {f}: error[file]: not a regular file\n", .{Escaped{ .s = path }});
                invalid += 1;
                continue;
            },
            error.StreamTooLong => {
                try out.print("zaudit: {f}: error[json]: file is larger than {d} bytes\n", .{ Escaped{ .s = path }, advisory.max_file_size });
                invalid += 1;
                continue;
            },
            else => {
                try err.print("zaudit: {f}: cannot read ({t})\n", .{ Escaped{ .s = path }, e });
                return 2;
            },
        };
        var findings: std.ArrayList(advisory.Finding) = .empty;
        try v.checkAdvisory(arena, path, bytes, &findings);
        if (findings.items.len > 0) invalid += 1;
        for (findings.items) |f| try out.print("zaudit: {f}: error[{s}]: {f}\n", .{ Escaped{ .s = path }, f.check.label(), Escaped{ .s = f.message } });
    }

    const checked = files.items.len;
    if (checked == 0 and not_regular == 0) {
        try err.writeAll("zaudit: no advisories found (no .json files under the given paths)\n");
        return 2;
    }
    try out.print("zaudit: {d} advisor{s} checked, {d} invalid", .{
        checked, if (checked == 1) "y" else "ies", invalid,
    });
    if (not_regular > 0) try out.print(", {d} not a regular file", .{not_regular});
    try out.writeByte('\n');
    return if (invalid == 0 and not_regular == 0) 0 else 1;
}

/// Reads `path` without following a symlink in its last component, so a file
/// replaced by a link between the walk and the read is refused. The open is
/// non-blocking so a file replaced by a fifo cannot hang it; the flag is
/// cleared once fstat shows a regular file.
fn readNoFollow(io: Io, dir: Io.Dir, path: []const u8, arena: Allocator) ![]u8 {
    var file = try openNoFollow(io, dir, path);
    defer file.close(io);
    if ((try file.stat(io)).kind != .file) return error.NotRegularFile;
    if (file.flags.nonblocking) {
        const posix = std.posix;
        const fl = posix.system.fcntl(file.handle, posix.F.GETFL, @as(usize, 0));
        if (posix.errno(fl) != .SUCCESS) return error.Unexpected;
        const nonblock: u32 = @bitCast(posix.O{ .NONBLOCK = true });
        const cleared: usize = @as(u32, @intCast(fl)) & ~nonblock;
        if (posix.errno(posix.system.fcntl(file.handle, posix.F.SETFL, cleared)) != .SUCCESS) return error.Unexpected;
        file.flags.nonblocking = false;
    }
    var r = file.reader(io, &.{});
    return r.interface.allocRemaining(arena, .limited(advisory.max_file_size + 1)) catch |e| switch (e) {
        error.ReadFailed => return r.err.?,
        else => |x| return x,
    };
}

fn openNoFollow(io: Io, dir: Io.Dir, path: []const u8) !Io.File {
    if (builtin.os.tag == .windows) return dir.openFile(io, path, .{ .follow_symlinks = false });
    const fd = try std.posix.openat(dir.handle, path, .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .NONBLOCK = true,
        .CLOEXEC = true,
        .NOCTTY = true,
    }, 0);
    return .{ .handle = fd, .flags = .{ .nonblocking = true } };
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

test "output cannot forge lines or workflow commands" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "::error title=pwn::forged.json", .data = "{" });
    try tmp.dir.writeFile(io, .{ .sub_path = "a\n::error::b.json", .data = "{" });
    try tmp.dir.symLink(io, "::error title=pwn::forged.json", "link.json", .{});
    const dir = try std.fs.path.joinZ(gpa, &.{ ".zig-cache", "tmp", &tmp.sub_path });
    defer gpa.free(dir);
    const missing = try std.fs.path.joinZ(gpa, &.{ dir, "\n::error::missing" });
    defer gpa.free(missing);

    var out_a: Io.Writer.Allocating = .init(gpa);
    defer out_a.deinit();
    var err_a: Io.Writer.Allocating = .init(gpa);
    defer err_a.deinit();
    try std.testing.expectEqual(1, try validateCommand(gpa, io, &.{dir}, &out_a.writer, &err_a.writer));
    try std.testing.expectEqual(2, try validateCommand(gpa, io, &.{missing}, &out_a.writer, &err_a.writer));
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "link.json: error[file]: not a regular file") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "2 advisories checked, 2 invalid, 1 not a regular file") != null);
    for ([_][]const u8{ out_a.written(), err_a.written() }) |text| {
        try std.testing.expect(text.len > 0);
        var lines = std.mem.splitScalar(u8, std.mem.trimEnd(u8, text, "\n"), '\n');
        while (lines.next()) |line| {
            if (!std.mem.startsWith(u8, line, "zaudit: ")) {
                std.debug.print("unprefixed line: {s}\n", .{line});
                return error.TestUnexpectedResult;
            }
        }
    }
}

test "symlinked directories are reported and empty runs fail" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "real");
    try tmp.dir.createDirPath(io, "tree");
    try tmp.dir.createDirPath(io, "empty");
    try tmp.dir.writeFile(io, .{ .sub_path = "real/a.json", .data = "{" });
    try tmp.dir.symLink(io, "../real", "tree/linkdir", .{ .is_directory = true });
    try tmp.dir.symLink(io, "../real/a.json", "tree/notjson", .{});
    const base = try std.fs.path.join(gpa, &.{ ".zig-cache", "tmp", &tmp.sub_path });
    defer gpa.free(base);
    const tree = try std.fs.path.joinZ(gpa, &.{ base, "tree" });
    defer gpa.free(tree);
    const empty = try std.fs.path.joinZ(gpa, &.{ base, "empty" });
    defer gpa.free(empty);
    const link = try std.fs.path.join(gpa, &.{ base, "tree", "notjson" });
    defer gpa.free(link);

    var out_a: Io.Writer.Allocating = .init(gpa);
    defer out_a.deinit();
    var err_a: Io.Writer.Allocating = .init(gpa);
    defer err_a.deinit();
    try std.testing.expectEqual(1, try validateCommand(gpa, io, &.{tree}, &out_a.writer, &err_a.writer));
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "linkdir: error[file]: not a regular file") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "notjson: error[file]: not a regular file") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "0 advisories checked, 0 invalid, 2 not a regular file") != null);
    try std.testing.expectEqual(2, try validateCommand(gpa, io, &.{empty}, &out_a.writer, &err_a.writer));
    try std.testing.expect(std.mem.indexOf(u8, err_a.written(), "zaudit: no advisories found") != null);

    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    try std.testing.expectError(error.SymLinkLoop, readNoFollow(io, Io.Dir.cwd(), link, arena.allocator()));
}

test "fifos and symlink arguments are refused without blocking" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "a.json", .data = "{" });
    try tmp.dir.symLink(io, "a.json", "link.json", .{});
    const base = try std.fs.path.joinZ(gpa, &.{ ".zig-cache", "tmp", &tmp.sub_path });
    defer gpa.free(base);
    const fifo = try std.fs.path.joinZ(gpa, &.{ base, "p.json" });
    defer gpa.free(fifo);
    try mkfifo(fifo);
    const link = try std.fs.path.joinZ(gpa, &.{ base, "link.json" });
    defer gpa.free(link);

    var out_a: Io.Writer.Allocating = .init(gpa);
    defer out_a.deinit();
    var err_a: Io.Writer.Allocating = .init(gpa);
    defer err_a.deinit();
    // Top-level fifo and symlink arguments.
    try std.testing.expectEqual(1, try validateCommand(gpa, io, &.{ fifo, link }, &out_a.writer, &err_a.writer));
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "p.json: error[file]: not a regular file or directory (named_pipe)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "link.json: error[file]: not a regular file or directory (sym_link)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out_a.written(), "0 advisories checked, 0 invalid, 2 not a regular file") != null);
    // A fifo in a walked tree.
    try std.testing.expectEqual(1, try validateCommand(gpa, io, &.{base}, &out_a.writer, &err_a.writer));
    // A file swapped for a fifo after the walk: the open must not block.
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    try std.testing.expectError(error.NotRegularFile, readNoFollow(io, Io.Dir.cwd(), fifo, arena.allocator()));
}

fn mkfifo(path: [*:0]const u8) !void {
    const rc = if (builtin.os.tag == .linux and !builtin.link_libc)
        std.os.linux.mknodat(std.posix.AT.FDCWD, path, std.os.linux.S.IFIFO | 0o600, 0)
    else
        struct {
            extern "c" fn mkfifo(path: [*:0]const u8, mode: std.c.mode_t) c_int;
        }.mkfifo(path, 0o600);
    if (std.posix.errno(rc) != .SUCCESS) return error.SkipZigTest;
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

test {
    std.testing.refAllDecls(@This());
}
