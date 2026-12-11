//! URL normalization (docs/DESIGN.md, "URL normalization").
//!
//! `normalize(url)` returns the repository as `host/path`, or null for
//! "repository unknown". It never guesses. The audit applies it to dependency
//! URLs; the validator uses it for the fixed-point check on `package.name`
//! and `sources`.

const std = @import("std");
const Allocator = std.mem.Allocator;

const Scheme = enum { https, http, git_https, git_http, git_ssh, ssh };

fn parseScheme(s: []const u8) ?Scheme {
    const map = [_]struct { []const u8, Scheme }{
        .{ "https", .https },         .{ "http", .http },
        .{ "git+https", .git_https }, .{ "git+http", .git_http },
        .{ "git+ssh", .git_ssh },     .{ "ssh", .ssh },
    };
    for (map) |m| if (std.ascii.eqlIgnoreCase(s, m[0])) return m[1];
    return null;
}

fn defaultPort(s: Scheme) []const u8 {
    return switch (s) {
        .https, .git_https => "443",
        .http, .git_http => "80",
        .ssh, .git_ssh => "22",
    };
}

fn isGitScheme(s: Scheme) bool {
    return switch (s) {
        .git_https, .git_http, .git_ssh, .ssh => true,
        .https, .http => false,
    };
}

const archive_suffixes = [_][]const u8{ ".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tar.zst", ".tzst", ".tbz2", ".tar.lz", ".tar", ".zip" };

fn isArchiveName(name: []const u8) bool {
    for (archive_suffixes) |s| if (std.ascii.endsWithIgnoreCase(name, s)) return true;
    return false;
}

fn endsWithAny(name: []const u8, suffixes: []const []const u8) bool {
    for (suffixes) |s| if (std.mem.endsWith(u8, name, s)) return true;
    return false;
}

/// Percent-decodes `seg` once. Returns null if the encoding is invalid or the
/// decoded segment is empty, `.`, `..`, or contains `/`, `\`, NUL or a
/// control character.
fn decodeSegment(arena: Allocator, seg: []const u8) Allocator.Error!?[]u8 {
    if (seg.len == 0) return null;
    var out = try arena.alloc(u8, seg.len);
    var n: usize = 0;
    var i: usize = 0;
    while (i < seg.len) : (n += 1) {
        if (seg[i] == '%') {
            if (i + 2 >= seg.len) return null;
            const hi = std.fmt.charToDigit(seg[i + 1], 16) catch return null;
            const lo = std.fmt.charToDigit(seg[i + 2], 16) catch return null;
            out[n] = hi * 16 + lo;
            i += 3;
        } else {
            out[n] = seg[i];
            i += 1;
        }
    }
    const d = out[0..n];
    if (std.mem.eql(u8, d, ".") or std.mem.eql(u8, d, "..")) return null;
    for (d) |c| if (c == '/' or c == '\\' or c < 0x20 or c == 0x7f) return null;
    return d;
}

/// Returns the normalized repository for `url`, or null if unknown. The
/// result is allocated with `gpa`.
pub fn normalize(gpa: Allocator, url: []const u8) Allocator.Error!?[]u8 {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const sep = std.mem.indexOf(u8, url, "://") orelse return null;
    const scheme = parseScheme(url[0..sep]) orelse return null;
    var rest = url[sep + 3 ..];
    if (std.mem.indexOfScalar(u8, rest, '#')) |i| rest = rest[0..i];
    if (std.mem.indexOfScalar(u8, rest, '?')) |i| rest = rest[0..i];

    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
    var authority = rest[0..slash];
    const path = rest[slash..];
    if (std.mem.lastIndexOfScalar(u8, authority, '@')) |i| authority = authority[i + 1 ..];
    if (std.mem.indexOfScalar(u8, authority, '[') != null) return null; // IP literals
    if (std.mem.indexOfScalar(u8, authority, ':')) |i| {
        if (!std.mem.eql(u8, authority[i + 1 ..], defaultPort(scheme))) return null;
        authority = authority[0..i];
    }

    // Host.
    var host: []const u8 = try std.ascii.allocLowerString(arena, authority);
    if (std.mem.endsWith(u8, host, ".")) host = host[0 .. host.len - 1];
    if (std.mem.startsWith(u8, host, "www.")) host = host[4..];
    if (host.len == 0) return null;
    if (!isDnsName(host)) return null;
    const orig_host = host;
    if (std.mem.eql(u8, host, "codeload.github.com") or std.mem.eql(u8, host, "api.github.com")) host = "github.com";

    // Path segments.
    if (path.len == 0) return null;
    var raw = path[1..];
    if (std.mem.endsWith(u8, raw, "/")) raw = raw[0 .. raw.len - 1];
    var segs: std.ArrayList([]u8) = .empty;
    var it = std.mem.splitScalar(u8, raw, '/');
    while (it.next()) |s| {
        if (std.mem.eql(u8, s, ".") or std.mem.eql(u8, s, "..")) return null;
        try segs.append(arena, (try decodeSegment(arena, s)) orelse return null);
    }
    const p = segs.items;

    // Host rules: pick the repository segments.
    var repo: [][]u8 = undefined;
    var lower = false;
    if (std.mem.eql(u8, orig_host, "codeload.github.com")) {
        // /o/r/{tar.gz,zip,legacy.tar.gz}/<ref...>
        if (p.len < 4) return null;
        const kinds = [_][]const u8{ "tar.gz", "zip", "legacy.tar.gz" };
        if (!eqlAny(p[2], &kinds)) return null;
        repo = p[0..2];
        lower = true;
    } else if (std.mem.eql(u8, orig_host, "api.github.com")) {
        // /repos/o/r/{tarball,zipball}[/<ref>]
        if (p.len != 4 and p.len != 5) return null;
        if (!std.mem.eql(u8, p[0], "repos")) return null;
        if (!eqlAny(p[3], &.{ "tarball", "zipball" })) return null;
        repo = p[1..3];
        lower = true;
    } else if (std.mem.eql(u8, host, "github.com") or std.mem.eql(u8, host, "codeberg.org")) {
        const gh = std.mem.eql(u8, host, "github.com");
        const ok = switch (p.len) {
            2 => true,
            4 => (std.mem.eql(u8, p[2], "archive") and endsWithAny(p[3], &.{ ".tar.gz", ".zip" })) or
                (gh and std.mem.eql(u8, p[2], "tarball")),
            6 => (gh and std.mem.eql(u8, p[2], "archive") and std.mem.eql(u8, p[3], "refs") and
                eqlAny(p[4], &.{ "tags", "heads" }) and endsWithAny(p[5], &.{ ".tar.gz", ".zip" })) or
                (std.mem.eql(u8, p[2], "releases") and std.mem.eql(u8, p[3], "download")),
            else => false,
        };
        if (!ok) return null;
        repo = p[0..2];
        lower = true;
    } else if (std.mem.eql(u8, host, "gitlab.com")) {
        // /g[/sub…]/r or /g[/sub…]/r/-/archive/<ref>/<file>
        var end = p.len;
        for (p, 0..) |s, i| if (std.mem.eql(u8, s, "-")) {
            end = i;
            break;
        };
        if (end < 2) return null;
        if (end != p.len) {
            if (p.len - end != 4 or !std.mem.eql(u8, p[end + 1], "archive")) return null;
        }
        repo = p[0..end];
        lower = true;
    } else if (std.mem.eql(u8, host, "git.sr.ht")) {
        const ok = switch (p.len) {
            2 => true,
            4 => std.mem.eql(u8, p[2], "archive") and std.mem.endsWith(u8, p[3], ".tar.gz"),
            else => false,
        };
        if (!ok or p[0].len < 2 or p[0][0] != '~') return null;
        repo = p[0..2];
    } else {
        if (p.len == 0) return null;
        if (!isGitScheme(scheme) and isArchiveName(p[p.len - 1])) return null;
        repo = p;
    }

    // Strip a trailing `.git` from the repository segment.
    const last = &repo[repo.len - 1];
    if (std.mem.endsWith(u8, last.*, ".git")) last.* = last.*[0 .. last.len - 4];
    if (last.len == 0) return null;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, host);
    for (repo) |s| {
        try out.append(gpa, '/');
        if (lower) {
            for (s) |c| try out.append(gpa, std.ascii.toLower(c));
        } else try out.appendSlice(gpa, s);
    }
    return try out.toOwnedSlice(gpa);
}

/// A DNS name of at least two labels, each non-empty, of letters, digits and
/// '-', not starting or ending with '-', and at most 253 bytes in all. A
/// last label that is a number (all decimal digits, or "0x" followed only by
/// hex digits, as WHATWG's "ends in a number") is rejected: such a host is an
/// IPv4 literal (1.2.3.4, 0x7f.0x1, 1.0x1), and no top-level domain is numeric.
fn isDnsName(host: []const u8) bool {
    if (host.len > 253) return false;
    var labels: usize = 0;
    var last: []const u8 = "";
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |l| : (labels += 1) {
        if (l.len == 0 or l.len > 63 or l[0] == '-' or l[l.len - 1] == '-') return false;
        for (l) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-')) return false;
        last = l;
    }
    if (labels < 2) return false;
    return !endsInNumber(last);
}

fn endsInNumber(label: []const u8) bool {
    if (label.len >= 2 and label[0] == '0' and (label[1] == 'x' or label[1] == 'X')) {
        for (label[2..]) |c| if (!std.ascii.isHex(c)) return false;
        return true;
    }
    for (label) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

fn eqlAny(s: []const u8, options: []const []const u8) bool {
    for (options) |o| if (std.mem.eql(u8, s, o)) return true;
    return false;
}

/// Reports whether `name` is a fixed point: normalize("https://" + name) == name.
/// Only printable ASCII other than space, '%', '?', '#' and '"' is allowed.
pub fn isFixedPoint(gpa: Allocator, name: []const u8) Allocator.Error!bool {
    for (name) |c| if (c <= ' ' or c >= 0x7f or c == '%' or c == '?' or c == '#' or c == '"') return false;
    const url = try std.mem.concat(gpa, u8, &.{ "https://", name });
    defer gpa.free(url);
    const n = (try normalize(gpa, url)) orelse return false;
    defer gpa.free(n);
    return std.mem.eql(u8, n, name);
}

test "normalize: design test vectors" {
    const gpa = std.testing.allocator;
    const vectors = [_]struct { []const u8, ?[]const u8 }{
        .{ "https://github.com/Acme/ZHttp/archive/refs/tags/v0.3.1.tar.gz", "github.com/acme/zhttp" },
        .{ "https://www.github.com/acme/zhttp/", "github.com/acme/zhttp" },
        .{ "git+https://github.com/acme/zhttp.git#9b2d6c41f0e3a5b7", "github.com/acme/zhttp" },
        .{ "git+ssh://git@github.com/acme/zhttp.git", "github.com/acme/zhttp" },
        .{ "ssh://git@github.com:22/acme/zhttp", "github.com/acme/zhttp" },
        .{ "https://user:tok@github.com/acme/zhttp/archive/main.tar.gz?x=1", "github.com/acme/zhttp" },
        .{ "https://codeload.github.com/acme/zhttp/tar.gz/refs/tags/v0.3.1", "github.com/acme/zhttp" },
        .{ "https://api.github.com/repos/acme/zhttp/tarball/v0.3.1", "github.com/acme/zhttp" },
        .{ "https://github.com/acme/zhttp/releases/download/v0.3.1/zhttp.tar.gz", "github.com/acme/zhttp" },
        .{ "https://gitlab.com/Grp/Sub/zhttp/-/archive/v1/zhttp-v1.tar.gz", "gitlab.com/grp/sub/zhttp" },
        .{ "https://codeberg.org/Acme/zhttp/archive/v0.3.1.tar.gz", "codeberg.org/acme/zhttp" },
        .{ "https://git.sr.ht/~Acme/zhttp/archive/v0.3.1.tar.gz", "git.sr.ht/~Acme/zhttp" },
        .{ "https://github.com/acme/%7A%68ttp", "github.com/acme/zhttp" },
        .{ "https://github.com/acme/zhttp%2F..%2Fother", null },
        .{ "https://github.com/acme/../evil/zhttp", null },
        .{ "https://github.com:8443/acme/zhttp", null },
        .{ "https://GitHub.com./acme/zhttp", "github.com/acme/zhttp" },
        .{ "https://example.com/downloads/zhttp-0.3.1.tar.gz", null },
        .{ "git+https://example.com/Acme/zhttp.git#v1", "example.com/Acme/zhttp" },
        .{ "git@github.com:acme/zhttp.git", null },
        .{ "file:///home/me/zhttp", null },
    };
    for (vectors) |v| {
        const got = try normalize(gpa, v[0]);
        defer if (got) |g| gpa.free(g);
        const ok = if (v[1]) |want| got != null and std.mem.eql(u8, got.?, want) else got == null;
        if (!ok) {
            std.debug.print("normalize({s}) = {?s}, want {?s}\n", .{ v[0], got, v[1] });
            return error.TestUnexpectedResult;
        }
    }
}

test "normalize: more rejections" {
    const gpa = std.testing.allocator;
    const bad = [_][]const u8{
        "https://github.com/acme//zhttp", // empty segment in the middle
        "https://github.com/acme/zh%00ttp", // NUL
        "https://github.com/acme/zh%5Cttp", // backslash
        "https://github.com/acme/zh%2", // truncated escape
        "https://github.com/acme/zh%zzttp", // bad escape
        "https://github.com/acme", // too short
        "https://github.com/acme/zhttp/issues/1", // unknown shape
        "ftp://github.com/acme/zhttp",
        "https://[::1]/acme/zhttp",
        "https:///acme/zhttp", // no host
        "https://github.com/acme/.git",
        "https://1.2.3.4/acme/zhttp", // IPv4 literal
        "https://localhost/a", // single label
        "https://-/x",
        "https://.a/acme/zhttp",
        "https://a..b/x/y",
        "https://-a.com/x/y",
        "https://a-.com/x/y",
        "https://example.com/dl/zhttp-1.tar.lz",
        "https://example.com/dl/zhttp-1.tbz2",
        "https://example.com/dl/zhttp-1.tzst",
    };
    for (bad) |b| {
        if (try normalize(gpa, b)) |g| {
            defer gpa.free(g);
            std.debug.print("normalize({s}) = {s}, want unknown\n", .{ b, g });
            return error.TestUnexpectedResult;
        }
    }
}

test "hosts that end in a number or are too long" {
    const gpa = std.testing.allocator;
    // 255-byte host: labels of 63, 63, 63 and 59 bytes, then "com".
    var buf: [255 + "/acme/zhttp".len]u8 = undefined;
    @memset(buf[0..255], 'a');
    for ([_]usize{ 63, 127, 191, 251 }) |dot| buf[dot] = '.';
    @memcpy(buf[252..255], "com");
    @memcpy(buf[255..], "/acme/zhttp");
    const long: []const u8 = &buf;
    const bad = [_][]const u8{
        "0x7f.0x1/acme/zhttp", "1.0x1/acme/zhttp", "a.0X1F/acme/zhttp", "a.0x/acme/zhttp",
        "a.0777/acme/zhttp",   long,
    };
    for (bad) |b| if (try isFixedPoint(gpa, b)) {
        std.debug.print("isFixedPoint({s}) = true, want false\n", .{b});
        return error.TestUnexpectedResult;
    };
    const ok = [_][]const u8{ "a.0xg/acme/zhttp", "0x7f.com/acme/zhttp", "a.1a/acme/zhttp", long[2..] };
    for (ok) |g| if (!try isFixedPoint(gpa, g)) {
        std.debug.print("isFixedPoint({s}) = false, want true\n", .{g});
        return error.TestUnexpectedResult;
    };
}

test "fixed points" {
    const gpa = std.testing.allocator;
    try std.testing.expect(try isFixedPoint(gpa, "github.com/acme/zhttp"));
    try std.testing.expect(try isFixedPoint(gpa, "example.com/acme/zhttp"));
    try std.testing.expect(try isFixedPoint(gpa, "gitlab.com/grp/sub/zhttp"));
    try std.testing.expect(try isFixedPoint(gpa, "git.sr.ht/~Acme/zhttp"));
    try std.testing.expect(!try isFixedPoint(gpa, "github.com/Acme/zhttp"));
    try std.testing.expect(!try isFixedPoint(gpa, "github.com/acme/zhttp.git"));
    try std.testing.expect(!try isFixedPoint(gpa, "www.example.com/acme/zhttp"));
    try std.testing.expect(!try isFixedPoint(gpa, "example.com/acme/../zhttp"));
    try std.testing.expect(!try isFixedPoint(gpa, "github.com/acme/zhttp/"));
    try std.testing.expect(!try isFixedPoint(gpa, "https://github.com/acme/zhttp"));
    try std.testing.expect(!try isFixedPoint(gpa, "example.com/acme/zhttp-1.0.tar.gz"));
    try std.testing.expect(!try isFixedPoint(gpa, "github.com/acme/zh%74tp"));
    try std.testing.expect(try isFixedPoint(gpa, "my-host.example.com/a-b/c_d~e"));
    const bad = [_][]const u8{
        "1.2.3.4/acme/zhttp",    "localhost/a",            "-/x",
        ".a/acme/zhttp",         "a..b/x/y",               "example.com/acme/z http",
        "example.com/acme/zé",
        "example.com/acme/z\"q", "example.com/acme/z%20q", "example.com/acme/z\x7fq",
    };
    for (bad) |b| if (try isFixedPoint(gpa, b)) {
        std.debug.print("isFixedPoint({s}) = true\n", .{b});
        return error.TestUnexpectedResult;
    };
}
