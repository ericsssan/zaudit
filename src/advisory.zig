//! `zaudit advisory validate`: the per-advisory checks from docs/DESIGN.md
//! ("Contributing and reviewing advisories"):
//!
//! - size and nesting limits, and strict JSON (no duplicate keys);
//! - the vendored OSV 1.9.3 schema with `Zig` and `ZSA`;
//! - zaudit's own schema for `ecosystem_specific` and `database_specific`;
//! - ZSA id uniqueness across every file checked in one run;
//! - `package.name` and every `sources` entry are fixed points of URL
//!   normalization;
//! - every `fixed_hashes` entry is backed by a reference of type `FIX`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Schema = @import("schema.zig").Schema;
const url = @import("url.zig");

pub const osv_schema_text = @embedFile("osv_schema");
pub const zaudit_schema_text = @embedFile("zaudit_schema");

/// Parsed JSON limits (DESIGN.md: at most 1 MiB per file, 64 levels of nesting).
pub const max_file_size = 1024 * 1024;
pub const max_depth = 64;

/// New advisories are submitted with this id; a maintainer assigns the
/// number at merge, so it is exempt from the uniqueness check.
pub const placeholder_id = "ZSA-0000-0000";

pub const Check = enum {
    json,
    osv_schema,
    zaudit_schema,
    duplicate_id,
    url_fixed_point,
    fixed_hash_reference,

    pub fn label(c: Check) []const u8 {
        return switch (c) {
            .json => "json",
            .osv_schema => "osv-schema",
            .zaudit_schema => "zaudit-schema",
            .duplicate_id => "duplicate-id",
            .url_fixed_point => "url-fixed-point",
            .fixed_hash_reference => "fixed-hash-reference",
        };
    }
};

pub const Finding = struct {
    check: Check,
    message: []const u8,
};

pub const Validator = struct {
    gpa: Allocator,
    osv: Schema,
    zaudit: Schema,
    /// ZSA id -> first file that used it. Keys and values are owned.
    ids: std.StringHashMapUnmanaged([]const u8) = .empty,

    pub fn init(gpa: Allocator) !Validator {
        var osv = try Schema.load(gpa, osv_schema_text, null);
        errdefer osv.deinit(gpa);
        const zs = try Schema.load(gpa, zaudit_schema_text, null);
        return .{ .gpa = gpa, .osv = osv, .zaudit = zs };
    }

    pub fn deinit(self: *Validator) void {
        var it = self.ids.iterator();
        while (it.next()) |e| {
            self.gpa.free(e.key_ptr.*);
            self.gpa.free(e.value_ptr.*);
        }
        self.ids.deinit(self.gpa);
        self.osv.deinit(self.gpa);
        self.zaudit.deinit(self.gpa);
    }

    /// Checks one advisory. Findings (allocated with `arena`) are appended
    /// to `out`; an advisory is valid if none were added. `path` is used for
    /// the uniqueness check and in messages.
    pub fn checkAdvisory(self: *Validator, arena: Allocator, path: []const u8, bytes: []const u8, out: *std.ArrayList(Finding)) !void {
        if (bytes.len > max_file_size) {
            return add(arena, out, .json, "file is larger than {d} bytes", .{max_file_size});
        }
        if (nestingDepth(bytes) > max_depth) {
            return add(arena, out, .json, "JSON is nested more than {d} levels deep", .{max_depth});
        }
        const doc = std.json.parseFromSliceLeaky(Value, arena, bytes, .{
            .duplicate_field_behavior = .@"error",
        }) catch |err| {
            return add(arena, out, .json, "not valid JSON ({t})", .{err});
        };

        var errs: std.ArrayList([]const u8) = .empty;
        try self.osv.validate(arena, doc, &errs);
        for (errs.items) |e| try add(arena, out, .osv_schema, "{s}", .{e});
        errs.clearRetainingCapacity();
        try self.zaudit.validate(arena, doc, &errs);
        for (errs.items) |e| try add(arena, out, .zaudit_schema, "{s}", .{e});

        // The policy checks below read fields defensively, so they still run
        // (and report what they can) when the schema checks failed.
        if (doc != .object) return;
        const root = doc.object;

        if (root.get("id")) |id| if (id == .string and !std.mem.eql(u8, id.string, placeholder_id)) {
            const gop = try self.ids.getOrPut(self.gpa, id.string);
            if (gop.found_existing) {
                try add(arena, out, .duplicate_id, "id {s} is already used by {s}", .{ id.string, gop.value_ptr.* });
            } else {
                gop.key_ptr.* = self.gpa.dupe(u8, id.string) catch |err| {
                    _ = self.ids.remove(id.string);
                    return err;
                };
                gop.value_ptr.* = self.gpa.dupe(u8, path) catch |err| {
                    const k = gop.key_ptr.*;
                    _ = self.ids.remove(id.string);
                    self.gpa.free(k);
                    return err;
                };
            }
        };

        var has_fixed_hashes = false;
        if (root.get("affected")) |affected| if (affected == .array) for (affected.array.items, 0..) |entry, i| {
            if (entry != .object) continue;
            if (entry.object.get("package")) |pkg| if (pkg == .object) {
                if (pkg.object.get("name")) |name| if (name == .string) {
                    try self.checkFixedPoint(arena, out, try std.fmt.allocPrint(arena, "/affected/{d}/package/name", .{i}), name.string);
                };
            };
            const es = entry.object.get("ecosystem_specific") orelse continue;
            if (es != .object) continue;
            if (es.object.get("sources")) |sources| if (sources == .array) for (sources.array.items, 0..) |src, j| {
                if (src != .string) continue;
                try self.checkFixedPoint(arena, out, try std.fmt.allocPrint(arena, "/affected/{d}/ecosystem_specific/sources/{d}", .{ i, j }), src.string);
            };
            if (es.object.get("fixed_hashes")) |fh| if (fh == .array and fh.array.items.len > 0) {
                has_fixed_hashes = true;
            };
        };

        if (has_fixed_hashes and !hasFixReference(root)) {
            try add(arena, out, .fixed_hash_reference, "fixed_hashes is set, but no reference has type FIX", .{});
        }
    }

    fn checkFixedPoint(self: *Validator, arena: Allocator, out: *std.ArrayList(Finding), where: []const u8, name: []const u8) !void {
        _ = self;
        if (try url.isFixedPoint(arena, name)) return;
        const full = try std.mem.concat(arena, u8, &.{ "https://", name });
        if (try url.normalize(arena, full)) |n| {
            try add(arena, out, .url_fixed_point, "{s}: \"{s}\" is not normalized; use \"{s}\"", .{ where, name, n });
        } else {
            try add(arena, out, .url_fixed_point, "{s}: \"{s}\" is not a repository that URL normalization accepts", .{ where, name });
        }
    }
};

fn hasFixReference(root: std.json.ObjectMap) bool {
    const refs = root.get("references") orelse return false;
    if (refs != .array) return false;
    for (refs.array.items) |r| {
        if (r != .object) continue;
        const t = r.object.get("type") orelse continue;
        if (t == .string and std.mem.eql(u8, t.string, "FIX")) return true;
    }
    return false;
}

fn add(arena: Allocator, out: *std.ArrayList(Finding), check: Check, comptime fmt: []const u8, args: anytype) !void {
    try out.append(arena, .{ .check = check, .message = try std.fmt.allocPrint(arena, fmt, args) });
}

/// Maximum nesting depth of arrays and objects, ignoring brackets inside
/// strings. Runs before parsing, so deep input never reaches the parser.
pub fn nestingDepth(bytes: []const u8) usize {
    var depth: usize = 0;
    var max: usize = 0;
    var in_string = false;
    var escaped = false;
    for (bytes) |c| {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') in_string = false;
            continue;
        }
        switch (c) {
            '"' => in_string = true,
            '[', '{' => {
                depth += 1;
                max = @max(max, depth);
            },
            ']', '}' => depth -|= 1,
            else => {},
        }
    }
    return max;
}

// ---------------------------------------------------------------------------
// Tests. Fixtures live in testdata/advisories/; every package in them is
// fictional (example.com, example.org and made-up names).

const testing = std.testing;
const fixtures = "testdata/advisories/";

fn readFixture(arena: Allocator, name: []const u8) ![]u8 {
    const io = testing.io;
    const path = try std.mem.concat(arena, u8, &.{ fixtures, name });
    return std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(max_file_size + 1));
}

/// Runs the validator over `names` in order and returns the findings for
/// the last one.
fn findingsFor(arena: Allocator, names: []const []const u8) ![]Finding {
    var v = try Validator.init(testing.allocator);
    defer v.deinit();
    var out: std.ArrayList(Finding) = .empty;
    for (names) |n| {
        out.clearRetainingCapacity();
        try v.checkAdvisory(arena, n, try readFixture(arena, n), &out);
    }
    return out.items;
}

fn expectOnly(names: []const []const u8, check: ?Check) !void {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const found = try findingsFor(arena_state.allocator(), names);
    const ok = if (check) |c| blk: {
        if (found.len == 0) break :blk false;
        for (found) |f| if (f.check != c) break :blk false;
        break :blk true;
    } else found.len == 0;
    if (!ok) {
        std.debug.print("{s}: want {s}, got:\n", .{ names[names.len - 1], if (check) |c| c.label() else "no findings" });
        for (found) |f| std.debug.print("  [{s}] {s}\n", .{ f.check.label(), f.message });
        return error.TestUnexpectedResult;
    }
}

test "valid fixtures pass every check" {
    try expectOnly(&.{"valid/example.com/acme/zhttp/ZSA-2027-0001.json"}, null);
    try expectOnly(&.{"valid/example.org/demo/zlog/ZSA-0000-0000.json"}, null);
    try expectOnly(&.{"valid/example.org/demo/zcsv/ZSA-2027-0002.json"}, null);
}

test "two placeholder ids are not duplicates" {
    try expectOnly(&.{ "valid/example.org/demo/zlog/ZSA-0000-0000.json", "valid/example.org/demo/zlog/ZSA-0000-0000.json" }, null);
}

test "invalid: OSV schema" {
    try expectOnly(&.{"invalid/osv-missing-modified.json"}, .osv_schema);
    try expectOnly(&.{"invalid/osv-bad-timestamp.json"}, .osv_schema);
    try expectOnly(&.{"invalid/osv-bad-git-event.json"}, .osv_schema);
    try expectOnly(&.{"invalid/osv-bad-reference-type.json"}, .osv_schema);
}

test "invalid: OSV and zaudit schema both reject an unregistered ecosystem" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const found = try findingsFor(arena_state.allocator(), &.{"invalid/both-wrong-ecosystem.json"});
    var osv = false;
    var zs = false;
    for (found) |f| switch (f.check) {
        .osv_schema => osv = true,
        .zaudit_schema => zs = true,
        else => return error.TestUnexpectedResult,
    };
    try testing.expect(osv and zs);
}

test "invalid: zaudit schema" {
    try expectOnly(&.{"invalid/zaudit-non-zsa-id.json"}, .zaudit_schema);
    try expectOnly(&.{"invalid/zaudit-unknown-ecosystem-field.json"}, .zaudit_schema);
    try expectOnly(&.{"invalid/zaudit-bad-fingerprint.json"}, .zaudit_schema);
    try expectOnly(&.{"invalid/zaudit-bad-hash.json"}, .zaudit_schema);
    try expectOnly(&.{"invalid/zaudit-bad-informational.json"}, .zaudit_schema);
    try expectOnly(&.{"invalid/zaudit-missing-ecosystem-specific.json"}, .zaudit_schema);
}

test "invalid: duplicate ZSA id" {
    try expectOnly(&.{ "valid/example.com/acme/zhttp/ZSA-2027-0001.json", "invalid/duplicate-id.json" }, .duplicate_id);
    // The same file checked alone is valid: the duplicate is the problem.
    try expectOnly(&.{"invalid/duplicate-id.json"}, null);
}

test "invalid: URL fixed point" {
    try expectOnly(&.{"invalid/url-uppercase-name.json"}, .url_fixed_point);
    try expectOnly(&.{"invalid/url-scheme-in-name.json"}, .url_fixed_point);
    try expectOnly(&.{"invalid/url-dot-segment-source.json"}, .url_fixed_point);
    try expectOnly(&.{"invalid/url-git-suffix-source.json"}, .url_fixed_point);
}

test "invalid: fixed_hashes without a FIX reference" {
    try expectOnly(&.{"invalid/fixed-hashes-no-fix-reference.json"}, .fixed_hash_reference);
}

test "invalid: JSON limits" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var v = try Validator.init(testing.allocator);
    defer v.deinit();
    var out: std.ArrayList(Finding) = .empty;

    try v.checkAdvisory(arena, "dup-key", "{\"id\":\"ZSA-2027-0009\",\"id\":\"ZSA-2027-0010\"}", &out);
    try testing.expectEqual(1, out.items.len);
    try testing.expectEqual(Check.json, out.items[0].check);

    out.clearRetainingCapacity();
    var deep: [130]u8 = undefined;
    @memset(deep[0..65], '[');
    @memset(deep[65..], ']');
    try v.checkAdvisory(arena, "deep", &deep, &out);
    try testing.expectEqual(1, out.items.len);
    try testing.expectEqual(Check.json, out.items[0].check);

    out.clearRetainingCapacity();
    const big = try arena.alloc(u8, max_file_size + 1);
    @memset(big, ' ');
    try v.checkAdvisory(arena, "big", big, &out);
    try testing.expectEqual(1, out.items.len);
    try testing.expectEqual(Check.json, out.items[0].check);
}

test "nesting depth ignores brackets in strings" {
    try testing.expectEqual(2, nestingDepth("{\"a\":[\"[[[{{{\\\"\"]}"));
}
