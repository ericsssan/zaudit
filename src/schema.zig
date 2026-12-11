//! A small JSON Schema (2020-12) validator for the schemas in `schema/`.
//!
//! It implements only the keywords listed in `known_keywords`. Loading a
//! schema that uses any other keyword fails, so a schema change can never be
//! silently ignored. `$ref` must be a local JSON pointer (`#` or `#/...`).
//! `format` is asserted for `uri` and `date-time`; any other format fails to
//! load.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const regex = @import("regex.zig");

const known_keywords = [_][]const u8{
    "$schema",    "$id",         "$defs",                "$ref",    "$comment",
    "title",      "description", "type",                 "enum",    "const",
    "properties", "required",    "additionalProperties", "items",   "minItems",
    "maxItems",   "uniqueItems", "contains",             "pattern", "format",
    "minLength",  "maxLength",   "allOf",                "anyOf",   "oneOf",
    "not",        "if",          "then",                 "else",
};

const known_formats = [_][]const u8{ "uri", "date-time" };

pub const LoadError = error{ InvalidSchema, OutOfMemory } || std.json.ParseError(std.json.Scanner);

pub const Schema = struct {
    arena: std.heap.ArenaAllocator,
    root: Value,
    patterns: std.StringHashMapUnmanaged(regex.Regex) = .empty,
    /// Why loading failed, for error messages.
    load_error: ?[]const u8 = null,

    pub fn deinit(self: *Schema, gpa: Allocator) void {
        var it = self.patterns.valueIterator();
        while (it.next()) |r| r.deinit(gpa);
        self.patterns.deinit(gpa);
        self.arena.deinit();
    }

    /// Loads and checks a schema. On `error.InvalidSchema`, `diag` (if given)
    /// receives a description allocated with `gpa`.
    pub fn load(gpa: Allocator, text: []const u8, diag: ?*[]u8) LoadError!Schema {
        var s = Schema{ .arena = .init(gpa), .root = undefined };
        errdefer s.deinit(gpa);
        s.root = try std.json.parseFromSliceLeaky(Value, s.arena.allocator(), text, .{
            .duplicate_field_behavior = .@"error",
        });
        s.check(gpa, s.root, "#") catch |err| {
            if (err == error.InvalidSchema) if (diag) |d| {
                d.* = try gpa.dupe(u8, s.load_error orelse "invalid schema");
            };
            return err;
        };
        return s;
    }

    fn fail(s: *Schema, comptime fmt: []const u8, args: anytype) error{ InvalidSchema, OutOfMemory } {
        s.load_error = try std.fmt.allocPrint(s.arena.allocator(), fmt, args);
        return error.InvalidSchema;
    }

    /// Walks a subschema: rejects unknown keywords, checks `$ref`s resolve,
    /// and compiles patterns.
    fn check(s: *Schema, gpa: Allocator, node: Value, where: []const u8) error{ InvalidSchema, OutOfMemory }!void {
        const obj = switch (node) {
            .bool => return,
            .object => |o| o,
            else => return s.fail("{s}: a schema must be an object or a boolean", .{where}),
        };
        var it = obj.iterator();
        while (it.next()) |e| {
            const k = e.key_ptr.*;
            const v = e.value_ptr.*;
            const known = for (known_keywords) |kw| {
                if (std.mem.eql(u8, kw, k)) break true;
            } else false;
            if (!known) return s.fail("{s}: unsupported keyword \"{s}\"", .{ where, k });
            const sub = try std.fmt.allocPrint(s.arena.allocator(), "{s}/{s}", .{ where, k });
            if (eqlAny(k, &.{ "properties", "$defs" })) {
                if (v != .object) return s.fail("{s}: must be an object", .{sub});
                var pit = v.object.iterator();
                while (pit.next()) |p| try s.check(gpa, p.value_ptr.*, try std.fmt.allocPrint(s.arena.allocator(), "{s}/{s}", .{ sub, p.key_ptr.* }));
            } else if (eqlAny(k, &.{ "allOf", "anyOf", "oneOf" })) {
                if (v != .array or v.array.items.len == 0) return s.fail("{s}: must be a non-empty array", .{sub});
                for (v.array.items) |item| try s.check(gpa, item, sub);
            } else if (eqlAny(k, &.{ "items", "additionalProperties", "contains", "not", "if", "then", "else" })) {
                try s.check(gpa, v, sub);
            } else if (std.mem.eql(u8, k, "$ref")) {
                if (v != .string or s.resolve(v.string) == null) return s.fail("{s}: unresolvable $ref", .{sub});
            } else if (std.mem.eql(u8, k, "pattern")) {
                if (v != .string) return s.fail("{s}: must be a string", .{sub});
                const gop = try s.patterns.getOrPut(gpa, v.string);
                if (!gop.found_existing) {
                    gop.value_ptr.* = regex.compile(gpa, v.string) catch |err| {
                        _ = s.patterns.remove(v.string);
                        return s.fail("{s}: cannot compile pattern ({t})", .{ sub, err });
                    };
                }
            } else if (std.mem.eql(u8, k, "format")) {
                if (v != .string or !eqlAny(v.string, &known_formats)) return s.fail("{s}: unsupported format", .{sub});
            } else if (eqlAny(k, &.{ "minItems", "maxItems", "minLength", "maxLength" })) {
                if (v != .integer or v.integer < 0) return s.fail("{s}: must be a non-negative integer", .{sub});
            } else if (std.mem.eql(u8, k, "required")) {
                if (v != .array) return s.fail("{s}: must be an array", .{sub});
                for (v.array.items) |r| if (r != .string) return s.fail("{s}: must list strings", .{sub});
            } else if (std.mem.eql(u8, k, "enum")) {
                if (v != .array) return s.fail("{s}: must be an array", .{sub});
            } else if (std.mem.eql(u8, k, "type")) {
                const names: []const Value = switch (v) {
                    .string => &.{v},
                    .array => |a| a.items,
                    else => return s.fail("{s}: unsupported type", .{sub}),
                };
                if (names.len == 0) return s.fail("{s}: unsupported type", .{sub});
                for (names) |n| if (n != .string or typeFromName(n.string) == null) return s.fail("{s}: unsupported type", .{sub});
            } else if (std.mem.eql(u8, k, "uniqueItems")) {
                if (v != .bool) return s.fail("{s}: must be a boolean", .{sub});
            }
        }
    }

    /// Resolves a local JSON pointer such as `#/$defs/prefix`.
    fn resolve(s: *const Schema, ref: []const u8) ?Value {
        if (!std.mem.startsWith(u8, ref, "#")) return null;
        var node = s.root;
        if (ref.len == 1) return node;
        if (ref[1] != '/') return null;
        var it = std.mem.splitScalar(u8, ref[2..], '/');
        while (it.next()) |seg| {
            // `~` escapes are not used by our schemas; refuse them.
            if (std.mem.indexOfScalar(u8, seg, '~') != null or std.mem.indexOfScalar(u8, seg, '%') != null) return null;
            switch (node) {
                .object => |o| node = o.get(seg) orelse return null,
                else => return null,
            }
        }
        return node;
    }

    /// Validates `instance`. Each problem is appended to `errors` as
    /// "<instance path>: <message>", allocated with `arena`.
    pub fn validate(s: *const Schema, arena: Allocator, instance: Value, errors: *std.ArrayList([]const u8)) Allocator.Error!void {
        var v = Validator{ .s = s, .arena = arena, .errors = errors };
        _ = try v.run(s.root, instance, "", 0);
    }
};

const JsonType = enum { object, array, string, number, integer, boolean, null };

fn typeFromName(name: []const u8) ?JsonType {
    return std.meta.stringToEnum(JsonType, name);
}

fn eqlAny(s: []const u8, options: []const []const u8) bool {
    for (options) |o| if (std.mem.eql(u8, s, o)) return true;
    return false;
}

const Validator = struct {
    s: *const Schema,
    arena: Allocator,
    /// null while probing (inside anyOf/oneOf/not/if/contains).
    errors: ?*std.ArrayList([]const u8),

    fn report(v: *Validator, path: []const u8, comptime fmt: []const u8, args: anytype) Allocator.Error!void {
        if (v.errors) |errs| {
            const msg = try std.fmt.allocPrint(v.arena, fmt, args);
            try errs.append(v.arena, try std.fmt.allocPrint(v.arena, "{s}: {s}", .{ if (path.len == 0) "/" else path, msg }));
        }
    }

    fn probe(v: *Validator, schema: Value, inst: Value, path: []const u8, depth: u32) Allocator.Error!bool {
        var p = Validator{ .s = v.s, .arena = v.arena, .errors = null };
        return p.run(schema, inst, path, depth);
    }

    /// Returns true if valid. While probing, returns at the first failure.
    fn run(v: *Validator, schema: Value, inst: Value, path: []const u8, depth: u32) Allocator.Error!bool {
        if (depth > 128) {
            try v.report(path, "schema recursion too deep", .{});
            return false;
        }
        const obj = switch (schema) {
            .bool => |b| {
                if (!b) try v.report(path, "not allowed here", .{});
                return b;
            },
            .object => |o| o,
            else => unreachable, // checked at load
        };
        var ok = true;
        const probing = v.errors == null;

        if (obj.get("$ref")) |r| {
            if (!try v.run(v.s.resolve(r.string).?, inst, path, depth + 1)) {
                ok = false;
                if (probing) return false;
            }
        }
        if (obj.get("type")) |t| {
            const names: []const Value = if (t == .array) t.array.items else &.{t};
            const match = for (names) |n| {
                if (hasType(inst, typeFromName(n.string).?)) break true;
            } else false;
            if (!match) {
                try v.report(path, "expected type {f}, got {s}", .{ std.json.fmt(t, .{}), typeName(inst) });
                // Other keywords would only add noise about the same value.
                return false;
            }
        }
        if (obj.get("const")) |c| {
            if (!jsonEql(c, inst)) {
                try v.report(path, "must equal {f}", .{std.json.fmt(c, .{})});
                if (probing) return false;
                ok = false;
            }
        }
        if (obj.get("enum")) |e| {
            const found = for (e.array.items) |item| {
                if (jsonEql(item, inst)) break true;
            } else false;
            if (!found) {
                try v.report(path, "{f} is not one of the allowed values", .{std.json.fmt(inst, .{})});
                if (probing) return false;
                ok = false;
            }
        }

        switch (inst) {
            .string => |str| {
                if (obj.get("pattern")) |p| {
                    const re = v.s.patterns.getPtr(p.string).?;
                    if (!try re.isMatch(v.arena, str)) {
                        try v.report(path, "\"{s}\" does not match pattern {s}", .{ str, p.string });
                        if (probing) return false;
                        ok = false;
                    }
                }
                const len: i64 = @intCast(std.unicode.utf8CountCodepoints(str) catch str.len);
                if (obj.get("minLength")) |m| if (len < m.integer) {
                    try v.report(path, "shorter than {d} characters", .{m.integer});
                    if (probing) return false;
                    ok = false;
                };
                if (obj.get("maxLength")) |m| if (len > m.integer) {
                    try v.report(path, "longer than {d} characters", .{m.integer});
                    if (probing) return false;
                    ok = false;
                };
                if (obj.get("format")) |f| {
                    const good = if (std.mem.eql(u8, f.string, "uri")) isUri(str) else isDateTime(str);
                    if (!good) {
                        try v.report(path, "\"{s}\" is not a valid {s}", .{ str, f.string });
                        if (probing) return false;
                        ok = false;
                    }
                }
            },
            .array => |arr| {
                const items = arr.items;
                if (obj.get("minItems")) |m| if (@as(i64, @intCast(items.len)) < m.integer) {
                    try v.report(path, "needs at least {d} items", .{m.integer});
                    if (probing) return false;
                    ok = false;
                };
                if (obj.get("maxItems")) |m| if (@as(i64, @intCast(items.len)) > m.integer) {
                    try v.report(path, "allows at most {d} items", .{m.integer});
                    if (probing) return false;
                    ok = false;
                };
                if (obj.get("uniqueItems")) |u| if (u.bool) {
                    // Hash a canonical form of each item: comparing every
                    // pair would be quadratic in untrusted input.
                    var seen: std.StringHashMapUnmanaged(usize) = .empty;
                    for (items, 0..) |item, j| {
                        var aw: std.Io.Writer.Allocating = .init(v.arena);
                        canonical(&aw.writer, item, v.arena) catch return error.OutOfMemory;
                        const gop = try seen.getOrPut(v.arena, aw.written());
                        if (gop.found_existing) {
                            try v.report(path, "items {d} and {d} are equal", .{ gop.value_ptr.*, j });
                            if (probing) return false;
                            ok = false;
                            break;
                        }
                        gop.value_ptr.* = j;
                    }
                };
                if (obj.get("items")) |sub| for (items, 0..) |item, i| {
                    const p = try std.fmt.allocPrint(v.arena, "{s}/{d}", .{ path, i });
                    if (!try v.run(sub, item, p, depth + 1)) {
                        if (probing) return false;
                        ok = false;
                    }
                };
                if (obj.get("contains")) |sub| {
                    const found = for (items) |item| {
                        if (try v.probe(sub, item, path, depth + 1)) break true;
                    } else false;
                    if (!found) {
                        try v.report(path, "no item matches the required shape", .{});
                        if (probing) return false;
                        ok = false;
                    }
                }
            },
            .object => |o| {
                if (obj.get("required")) |req| for (req.array.items) |r| {
                    if (o.get(r.string) == null) {
                        try v.report(path, "missing required field \"{s}\"", .{r.string});
                        if (probing) return false;
                        ok = false;
                    }
                };
                const props = if (obj.get("properties")) |p| p.object else null;
                var it = o.iterator();
                while (it.next()) |e| {
                    const p = try std.fmt.allocPrint(v.arena, "{s}/{s}", .{ path, e.key_ptr.* });
                    const sub = if (props) |ps| ps.get(e.key_ptr.*) else null;
                    if (sub) |ss| {
                        if (!try v.run(ss, e.value_ptr.*, p, depth + 1)) {
                            if (probing) return false;
                            ok = false;
                        }
                    } else if (obj.get("additionalProperties")) |ap| {
                        if (ap == .bool and !ap.bool) {
                            try v.report(path, "unknown field \"{s}\"", .{e.key_ptr.*});
                            if (probing) return false;
                            ok = false;
                        } else if (!try v.run(ap, e.value_ptr.*, p, depth + 1)) {
                            if (probing) return false;
                            ok = false;
                        }
                    }
                }
            },
            else => {},
        }

        if (obj.get("allOf")) |all| for (all.array.items) |sub| {
            if (!try v.run(sub, inst, path, depth + 1)) {
                if (probing) return false;
                ok = false;
            }
        };
        if (obj.get("anyOf")) |any| {
            const found = for (any.array.items) |sub| {
                if (try v.probe(sub, inst, path, depth + 1)) break true;
            } else false;
            if (!found) {
                try v.report(path, "matches none of the allowed shapes (anyOf)", .{});
                if (probing) return false;
                ok = false;
            }
        }
        if (obj.get("oneOf")) |one| {
            var n: usize = 0;
            for (one.array.items) |sub| {
                if (try v.probe(sub, inst, path, depth + 1)) n += 1;
            }
            if (n != 1) {
                if (n == 0)
                    try v.report(path, "matches none of the allowed shapes (oneOf)", .{})
                else
                    try v.report(path, "matches {d} shapes, but exactly one is allowed (oneOf)", .{n});
                if (probing) return false;
                ok = false;
            }
        }
        if (obj.get("not")) |sub| {
            if (try v.probe(sub, inst, path, depth + 1)) {
                try v.report(path, "matches a forbidden shape (not)", .{});
                if (probing) return false;
                ok = false;
            }
        }
        if (obj.get("if")) |cond| {
            const branch = if (try v.probe(cond, inst, path, depth + 1)) obj.get("then") else obj.get("else");
            if (branch) |b| if (!try v.run(b, inst, path, depth + 1)) {
                if (probing) return false;
                ok = false;
            };
        }
        return ok;
    }
};

fn hasType(inst: Value, t: JsonType) bool {
    return switch (t) {
        .object => inst == .object,
        .array => inst == .array,
        .string => inst == .string,
        .boolean => inst == .bool,
        .null => inst == .null,
        .number => inst == .integer or inst == .float or inst == .number_string,
        .integer => inst == .integer or (inst == .float and std.math.isFinite(inst.float) and @floor(inst.float) == inst.float),
    };
}

fn typeName(inst: Value) []const u8 {
    return switch (inst) {
        .object => "object",
        .array => "array",
        .string => "string",
        .bool => "boolean",
        .null => "null",
        .integer, .float, .number_string => "number",
    };
}

/// JSON equality as JSON Schema defines it (numbers by value, objects
/// regardless of key order).
pub fn jsonEql(a: Value, b: Value) bool {
    switch (a) {
        .null => return b == .null,
        .bool => |x| return b == .bool and b.bool == x,
        .string => |x| return b == .string and std.mem.eql(u8, x, b.string),
        .integer, .float, .number_string => {
            const fa = toF64(a) orelse return false;
            const fb = toF64(b) orelse return false;
            return fa == fb;
        },
        .array => |x| {
            if (b != .array or b.array.items.len != x.items.len) return false;
            for (x.items, b.array.items) |p, q| if (!jsonEql(p, q)) return false;
            return true;
        },
        .object => |x| {
            if (b != .object or b.object.count() != x.count()) return false;
            var it = x.iterator();
            while (it.next()) |e| {
                const other = b.object.get(e.key_ptr.*) orelse return false;
                if (!jsonEql(e.value_ptr.*, other)) return false;
            }
            return true;
        },
    }
}

/// Writes a serialisation of `v` such that two values are `jsonEql` exactly
/// when their serialisations are equal: numbers by their f64 value, object
/// keys sorted.
fn canonical(w: *std.Io.Writer, v: Value, arena: Allocator) (std.Io.Writer.Error || Allocator.Error)!void {
    switch (v) {
        .null => try w.writeAll("n"),
        .bool => |b| try w.writeAll(if (b) "t" else "f"),
        .string => |s| try w.print("{f}", .{std.json.fmt(s, .{})}),
        .integer, .float, .number_string => {
            // JSON numbers always parse (overflow gives inf), so toF64 never
            // fails here; jsonEql relies on the same.
            var f = toF64(v) orelse unreachable;
            if (f == 0) f = 0; // -0 equals 0
            try w.print("#{x}", .{@as(u64, @bitCast(f))});
        },
        .array => |a| {
            try w.writeByte('[');
            for (a.items) |item| {
                try canonical(w, item, arena);
                try w.writeByte(',');
            }
            try w.writeByte(']');
        },
        .object => |o| {
            const keys = try arena.dupe([]const u8, o.keys());
            std.mem.sort([]const u8, keys, {}, struct {
                fn lt(_: void, a: []const u8, b: []const u8) bool {
                    return std.mem.lessThan(u8, a, b);
                }
            }.lt);
            try w.writeByte('{');
            for (keys) |k| {
                try w.print("{f}:", .{std.json.fmt(k, .{})});
                try canonical(w, o.get(k).?, arena);
                try w.writeByte(',');
            }
            try w.writeByte('}');
        },
    }
}

fn toF64(v: Value) ?f64 {
    return switch (v) {
        .integer => |i| @floatFromInt(i),
        .float => |f| f,
        .number_string => |s| std.fmt.parseFloat(f64, s) catch null,
        else => null,
    };
}

/// RFC 3986 absolute URI: a scheme, then no whitespace, controls or
/// characters that are never allowed in a URI.
pub fn isUri(s: []const u8) bool {
    const colon = std.mem.indexOfScalar(u8, s, ':') orelse return false;
    if (colon == 0 or !std.ascii.isAlphabetic(s[0])) return false;
    for (s[0..colon]) |c| if (!(std.ascii.isAlphanumeric(c) or c == '+' or c == '-' or c == '.')) return false;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c <= 0x20 or c >= 0x7f) return false;
        if (std.mem.indexOfScalar(u8, "\"<>\\^`{|}", c) != null) return false;
        if (c == '%') {
            if (i + 2 >= s.len or !std.ascii.isHex(s[i + 1]) or !std.ascii.isHex(s[i + 2])) return false;
        }
    }
    _ = std.Uri.parse(s) catch return false;
    return true;
}

/// RFC 3339 date-time, e.g. 2027-01-20T00:00:00Z or 2027-01-20T00:00:00.5+01:00.
pub fn isDateTime(s: []const u8) bool {
    if (s.len < 20) return false;
    const year = num(s, 0, 4) orelse return false;
    if (s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != 't') or s[13] != ':' or s[16] != ':') return false;
    const month = num(s, 5, 2) orelse return false;
    const day = num(s, 8, 2) orelse return false;
    const hour = num(s, 11, 2) orelse return false;
    const minute = num(s, 14, 2) orelse return false;
    const second = num(s, 17, 2) orelse return false;
    if (month < 1 or month > 12 or day < 1) return false;
    const leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0;
    const days = [_]u32{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (day > days[month - 1] or hour > 23 or minute > 59 or second > 60) return false;
    var i: usize = 19;
    if (s[i] == '.') {
        i += 1;
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == start) return false;
    }
    if (i >= s.len) return false;
    if (s[i] == 'Z' or s[i] == 'z') return i + 1 == s.len;
    if (s[i] != '+' and s[i] != '-') return false;
    if (s.len != i + 6 or s[i + 3] != ':') return false;
    const oh = num(s, i + 1, 2) orelse return false;
    const om = num(s, i + 4, 2) orelse return false;
    return oh <= 23 and om <= 59;
}

fn num(s: []const u8, start: usize, len: usize) ?u32 {
    if (start + len > s.len) return null;
    for (s[start .. start + len]) |c| if (!std.ascii.isDigit(c)) return null;
    return std.fmt.parseInt(u32, s[start .. start + len], 10) catch null;
}

// ---------------------------------------------------------------------------

fn expectErrors(schema_text: []const u8, instance_text: []const u8, want: usize) !void {
    const gpa = std.testing.allocator;
    var s = try Schema.load(gpa, schema_text, null);
    defer s.deinit(gpa);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const inst = try std.json.parseFromSliceLeaky(Value, arena.allocator(), instance_text, .{});
    var errs: std.ArrayList([]const u8) = .empty;
    try s.validate(arena.allocator(), inst, &errs);
    if (errs.items.len != want) {
        for (errs.items) |e| std.debug.print("  {s}\n", .{e});
        std.debug.print("want {d} errors, got {d}\n", .{ want, errs.items.len });
        return error.TestUnexpectedResult;
    }
}

test "schema keywords" {
    const s =
        \\{"type":"object","required":["a"],"additionalProperties":false,
        \\ "properties":{"a":{"type":"string","pattern":"^x","minLength":2},
        \\   "b":{"type":"array","items":{"enum":[1,"two"]},"uniqueItems":true,"minItems":1},
        \\   "c":{"oneOf":[{"type":"string"},{"const":3}]},
        \\   "d":{"$ref":"#/$defs/t"},
        \\   "e":{"if":{"const":1},"then":false,"else":{"type":"integer"}},
        \\   "f":{"type":"array","contains":{"const":"z"}},
        \\   "g":{"not":{"type":"null"}, "anyOf":[{"type":"string"},{"type":"integer"}]}},
        \\ "$defs":{"t":{"type":"string","format":"date-time"}}}
    ;
    try expectErrors(s, "{\"a\":\"xy\"}", 0);
    try expectErrors(s, "{}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"z\":1}", 1);
    try expectErrors(s, "{\"a\":\"yy\"}", 1);
    try expectErrors(s, "{\"a\":\"x\"}", 1);
    try expectErrors(s, "{\"a\":7}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"b\":[1,\"two\"]}", 0);
    try expectErrors(s, "{\"a\":\"xy\",\"b\":[1,1.0]}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"b\":[3]}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"b\":[]}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"c\":3}", 0);
    try expectErrors(s, "{\"a\":\"xy\",\"c\":4}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"d\":\"2027-01-20T00:00:00Z\"}", 0);
    try expectErrors(s, "{\"a\":\"xy\",\"d\":\"2027-02-30T00:00:00Z\"}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"e\":1}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"e\":2}", 0);
    try expectErrors(s, "{\"a\":\"xy\",\"e\":\"s\"}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"e\":1e400}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"e\":2.0}", 0);
    try expectErrors(s, "{\"a\":\"xy\",\"f\":[\"y\",\"z\"]}", 0);
    try expectErrors(s, "{\"a\":\"xy\",\"f\":[\"y\"]}", 1);
    try expectErrors(s, "{\"a\":\"xy\",\"g\":null}", 2);
    try expectErrors(s, "{\"a\":\"xy\",\"g\":true}", 1);
}

test "uniqueItems is not quadratic" {
    const gpa = std.testing.allocator;
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    try text.writer.writeAll("[");
    const n = 100_000;
    for (0..n) |i| try text.writer.print("{s}\"m{d}\"", .{ if (i == 0) "" else ",", i });
    try text.writer.writeAll(",\"m7\"]");
    try expectErrors("{\"uniqueItems\":true}", "[{\"p\":1,\"q\":[0]},{\"q\":[-0.0],\"p\":1.0}]", 1);
    try expectErrors("{\"uniqueItems\":true}", "[{\"p\":1},{\"p\":\"1\"},[1],1,\"1\",null,false]", 0);
    const io = std.testing.io;
    const start = std.Io.Timestamp.now(io, .awake);
    try expectErrors("{\"type\":\"array\",\"uniqueItems\":true}", text.written(), 1);
    // Pairwise comparison took minutes at this size; the generous bound keeps
    // slow or loaded CI machines (and debug builds) from failing spuriously.
    try std.testing.expect(start.durationTo(.now(io, .awake)).nanoseconds < 30 * std.time.ns_per_s);
}

test "schema load rejects unknown keywords and bad refs" {
    const gpa = std.testing.allocator;
    const bad = [_][]const u8{
        "{\"minimum\":1}",
        "{\"properties\":{\"a\":{\"patternProperties\":{}}}}",
        "{\"$ref\":\"#/$defs/missing\"}",
        "{\"$ref\":\"https://example.com/s.json\"}",
        "{\"format\":\"email\"}",
        "{\"pattern\":\"(?=x)\"}",
        "{\"type\":\"float\"}",
        "{\"allOf\":[]}",
        "[]",
    };
    for (bad) |b| {
        var msg: []u8 = &.{};
        if (Schema.load(gpa, b, &msg)) |ok| {
            var s = ok;
            s.deinit(gpa);
            std.debug.print("accepted {s}\n", .{b});
            return error.TestUnexpectedResult;
        } else |err| {
            try std.testing.expectEqual(error.InvalidSchema, err);
            gpa.free(msg);
        }
    }
}

test "formats" {
    try std.testing.expect(isUri("https://example.com/a?b=c#d"));
    try std.testing.expect(isUri("mailto:someone@example.com"));
    try std.testing.expect(!isUri("example.com/a"));
    try std.testing.expect(!isUri("https://example.com/a b"));
    try std.testing.expect(!isUri("https://example.com/%zz"));
    try std.testing.expect(isDateTime("2027-01-20T00:00:00Z"));
    try std.testing.expect(isDateTime("2024-02-29T23:59:59.123+05:30"));
    try std.testing.expect(!isDateTime("2023-02-29T00:00:00Z"));
    try std.testing.expect(!isDateTime("2027-01-20 00:00:00Z"));
    try std.testing.expect(!isDateTime("2027-01-20T00:00:00"));
    try std.testing.expect(!isDateTime("2027-01-20T24:00:00Z"));
}

test "embedded schemas load" {
    const gpa = std.testing.allocator;
    inline for (.{ @embedFile("osv_schema"), @embedFile("zaudit_schema") }) |text| {
        var msg: []u8 = &.{};
        var s = Schema.load(gpa, text, &msg) catch |err| {
            std.debug.print("schema failed to load: {s}\n", .{msg});
            gpa.free(msg);
            return err;
        };
        s.deinit(gpa);
    }
}
