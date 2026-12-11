//! A small regular expression engine for JSON Schema `pattern`.
//!
//! It supports the ECMA-262 subset that the schemas in `schema/` use:
//! literals, `.`, classes (`[a-z]`, `[^...]`), `\d \D \w \W \s \S`, escaped
//! punctuation, groups (`(...)`, `(?:...)`), alternation, the quantifiers
//! `? * + {n} {n,} {n,m}` (a trailing lazy `?` is accepted and has no effect
//! on whether a string matches), and the anchors `^` and `$`. Anything else
//! is a compile error, so an unsupported pattern is never silently ignored.
//!
//! Patterns are compiled to an NFA program and run as a Thompson simulation,
//! so matching is linear in the input and cannot blow up. As in JSON Schema,
//! a pattern matches if it matches anywhere in the string (search, not full
//! match). Matching works on bytes: `.` and negated classes match one byte.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = error{ InvalidPattern, PatternTooLarge, OutOfMemory };

/// Limit on compiled program size, to bound memory for `{n,m}` expansion.
const max_program_len = 20_000;

const Class = struct {
    set: std.StaticBitSet(256),
};

const Inst = union(enum) {
    byte: u8,
    class: u32, // index into classes
    any, // any byte except '\n' and '\r'
    split: struct { a: u32, b: u32 },
    jmp: u32,
    bol,
    eol,
    match,
};

pub const Regex = struct {
    prog: []Inst,
    classes: []Class,

    pub fn deinit(self: *Regex, gpa: Allocator) void {
        gpa.free(self.prog);
        gpa.free(self.classes);
        self.* = undefined;
    }

    /// Reports whether the pattern matches anywhere in `input`.
    pub fn isMatch(self: *const Regex, gpa: Allocator, input: []const u8) Allocator.Error!bool {
        const n = self.prog.len;
        const buf = try gpa.alloc(u32, 4 * n);
        defer gpa.free(buf);
        var cur = ThreadList{ .dense = buf[0..n], .sparse = buf[n .. 2 * n] };
        var next = ThreadList{ .dense = buf[2 * n .. 3 * n], .sparse = buf[3 * n .. 4 * n] };
        const stack = try gpa.alloc(u32, 2 * n + 1);
        defer gpa.free(stack);

        var pos: usize = 0;
        while (true) : (pos += 1) {
            // Unanchored search: start a new thread at every position.
            if (self.addThread(&cur, stack, 0, input, pos)) return true;
            if (pos == input.len) return false;
            const c = input[pos];
            next.clear();
            for (cur.dense[0..cur.len]) |pc| {
                const ok = switch (self.prog[pc]) {
                    .byte => |b| b == c,
                    .class => |ci| self.classes[ci].set.isSet(c),
                    .any => c != '\n' and c != '\r',
                    else => false,
                };
                if (ok and self.addThread(&next, stack, pc + 1, input, pos + 1)) return true;
            }
            std.mem.swap(ThreadList, &cur, &next);
        }
    }

    /// Follows empty transitions from `start`, adding consuming instructions
    /// to `list`. Returns true if a `match` is reachable.
    fn addThread(self: *const Regex, list: *ThreadList, stack: []u32, start: u32, input: []const u8, pos: usize) bool {
        var sp: usize = 0;
        stack[sp] = start;
        sp += 1;
        while (sp > 0) {
            sp -= 1;
            const pc = stack[sp];
            if (list.contains(pc)) continue;
            list.insert(pc);
            switch (self.prog[pc]) {
                .match => return true,
                .jmp => |t| {
                    stack[sp] = t;
                    sp += 1;
                },
                .split => |s| {
                    stack[sp] = s.b;
                    stack[sp + 1] = s.a;
                    sp += 2;
                },
                .bol => if (pos == 0) {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .eol => if (pos == input.len) {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                else => {},
            }
        }
        return false;
    }
};

const ThreadList = struct {
    dense: []u32,
    sparse: []u32,
    len: u32 = 0,

    fn clear(self: *ThreadList) void {
        self.len = 0;
    }
    fn contains(self: *const ThreadList, pc: u32) bool {
        const i = self.sparse[pc];
        return i < self.len and self.dense[i] == pc;
    }
    fn insert(self: *ThreadList, pc: u32) void {
        self.sparse[pc] = self.len;
        self.dense[self.len] = pc;
        self.len += 1;
    }
};

// ---------------------------------------------------------------------------
// Parser: pattern -> AST

const Node = union(enum) {
    empty,
    byte: u8,
    class: u32,
    any,
    bol,
    eol,
    concat: []u32,
    alt: []u32,
    repeat: struct { sub: u32, min: u32, max: ?u32 },
};

const Parser = struct {
    arena: Allocator,
    src: []const u8,
    i: usize = 0,
    nodes: std.ArrayList(Node) = .empty,
    classes: std.ArrayList(Class) = .empty,
    depth: u32 = 0,

    fn add(p: *Parser, n: Node) Error!u32 {
        try p.nodes.append(p.arena, n);
        return @intCast(p.nodes.items.len - 1);
    }

    fn peek(p: *Parser) ?u8 {
        return if (p.i < p.src.len) p.src[p.i] else null;
    }

    fn parseAlt(p: *Parser) Error!u32 {
        p.depth += 1;
        defer p.depth -= 1;
        if (p.depth > 64) return error.InvalidPattern;
        var branches: std.ArrayList(u32) = .empty;
        try branches.append(p.arena, try p.parseConcat());
        while (p.peek() == '|') {
            p.i += 1;
            try branches.append(p.arena, try p.parseConcat());
        }
        if (branches.items.len == 1) return branches.items[0];
        return p.add(.{ .alt = branches.items });
    }

    fn parseConcat(p: *Parser) Error!u32 {
        var items: std.ArrayList(u32) = .empty;
        while (p.peek()) |c| {
            if (c == '|' or c == ')') break;
            const atom = try p.parseAtom();
            try items.append(p.arena, try p.parseQuant(atom));
        }
        if (items.items.len == 0) return p.add(.empty);
        if (items.items.len == 1) return items.items[0];
        return p.add(.{ .concat = items.items });
    }

    fn parseQuant(p: *Parser, atom: u32) Error!u32 {
        var node = atom;
        while (p.peek()) |c| {
            var min: u32 = undefined;
            var max: ?u32 = undefined;
            switch (c) {
                '*' => {
                    min = 0;
                    max = null;
                    p.i += 1;
                },
                '+' => {
                    min = 1;
                    max = null;
                    p.i += 1;
                },
                '?' => {
                    min = 0;
                    max = 1;
                    p.i += 1;
                },
                '{' => {
                    p.i += 1;
                    min = try p.parseInt();
                    if (p.peek() == ',') {
                        p.i += 1;
                        max = if (p.peek() == '}') null else try p.parseInt();
                    } else max = min;
                    if (p.peek() != '}') return error.InvalidPattern;
                    p.i += 1;
                    if (max) |m| if (m < min) return error.InvalidPattern;
                },
                else => return node,
            }
            switch (p.nodes.items[node]) {
                .bol, .eol, .empty => return error.InvalidPattern,
                else => {},
            }
            if (p.peek() == '?') p.i += 1; // lazy: same language
            node = try p.add(.{ .repeat = .{ .sub = node, .min = min, .max = max } });
            // A directly stacked quantifier (`a**`) is a syntax error in ECMA.
            if (p.peek()) |n| switch (n) {
                '*', '+', '?', '{' => return error.InvalidPattern,
                else => {},
            };
        }
        return node;
    }

    fn parseInt(p: *Parser) Error!u32 {
        const start = p.i;
        while (p.peek()) |c| {
            if (c < '0' or c > '9') break;
            p.i += 1;
        }
        if (p.i == start or p.i - start > 4) return error.InvalidPattern;
        return std.fmt.parseInt(u32, p.src[start..p.i], 10) catch error.InvalidPattern;
    }

    fn parseAtom(p: *Parser) Error!u32 {
        const c = p.src[p.i];
        p.i += 1;
        switch (c) {
            '(' => {
                if (p.peek() == '?') {
                    if (p.i + 1 < p.src.len and p.src[p.i + 1] == ':') {
                        p.i += 2;
                    } else return error.InvalidPattern; // lookaround, named groups
                }
                const inner = try p.parseAlt();
                if (p.peek() != ')') return error.InvalidPattern;
                p.i += 1;
                return inner;
            },
            '[' => return p.parseClass(),
            '.' => return p.add(.any),
            '^' => return p.add(.bol),
            '$' => return p.add(.eol),
            '\\' => {
                var set = std.StaticBitSet(256).empty;
                if (try p.parseEscape(&set)) |b| return p.add(.{ .byte = b });
                return p.addClass(set);
            },
            '*', '+', '?', '{', '}', ']', ')' => return error.InvalidPattern,
            else => return p.add(.{ .byte = c }),
        }
    }

    fn addClass(p: *Parser, set: std.StaticBitSet(256)) Error!u32 {
        try p.classes.append(p.arena, .{ .set = set });
        return p.add(.{ .class = @intCast(p.classes.items.len - 1) });
    }

    /// Parses the escape after `\`. Returns the literal byte, or null after
    /// adding a shorthand class (`\d` etc.) to `set`.
    fn parseEscape(p: *Parser, set: *std.StaticBitSet(256)) Error!?u8 {
        const e = p.peek() orelse return error.InvalidPattern;
        p.i += 1;
        switch (e) {
            'd', 'D', 'w', 'W', 's', 'S' => {
                var s = std.StaticBitSet(256).empty;
                for (0..256) |b| {
                    const ch: u8 = @intCast(b);
                    const in = switch (std.ascii.toLower(e)) {
                        'd' => std.ascii.isDigit(ch),
                        'w' => std.ascii.isAlphanumeric(ch) or ch == '_',
                        's' => ch == ' ' or (ch >= 0x09 and ch <= 0x0d),
                        else => unreachable,
                    };
                    if (in) s.set(b);
                }
                if (std.ascii.isUpper(e)) s.toggleAll();
                set.setUnion(s);
                return null;
            },
            'n' => return '\n',
            't' => return '\t',
            'r' => return '\r',
            'f' => return 0x0c,
            'v' => return 0x0b,
            else => {
                // Only punctuation may be escaped; `\b`, `\1`, `\u` etc. are not supported.
                if (std.ascii.isAlphanumeric(e)) return error.InvalidPattern;
                return e;
            },
        }
    }

    fn parseClass(p: *Parser) Error!u32 {
        var set = std.StaticBitSet(256).empty;
        var negate = false;
        if (p.peek() == '^') {
            negate = true;
            p.i += 1;
        }
        var first = true;
        while (true) {
            const c = p.peek() orelse return error.InvalidPattern;
            if (c == ']' and !first) {
                p.i += 1;
                break;
            }
            if (c == ']') return error.InvalidPattern; // `[]` matches nothing in ECMA; refuse it
            first = false;
            p.i += 1;
            var lo: u8 = c;
            if (c == '\\') {
                lo = (try p.parseEscape(&set)) orelse continue;
            } else if (c == '[') return error.InvalidPattern; // no POSIX classes / set ops
            // Range?
            if (p.peek() == '-' and p.i + 1 < p.src.len and p.src[p.i + 1] != ']') {
                p.i += 1;
                var hi = p.src[p.i];
                p.i += 1;
                if (hi == '\\') {
                    var dummy = std.StaticBitSet(256).empty;
                    hi = (try p.parseEscape(&dummy)) orelse return error.InvalidPattern;
                }
                if (hi < lo) return error.InvalidPattern;
                set.setRangeValue(.{ .start = lo, .end = @as(usize, hi) + 1 }, true);
            } else set.set(lo);
        }
        if (negate) set.toggleAll();
        return p.addClass(set);
    }
};

// ---------------------------------------------------------------------------
// Compiler: AST -> program

const Compiler = struct {
    gpa: Allocator,
    nodes: []const Node,
    prog: std.ArrayList(Inst) = .empty,

    fn emit(c: *Compiler, inst: Inst) Error!u32 {
        if (c.prog.items.len >= max_program_len) return error.PatternTooLarge;
        try c.prog.append(c.gpa, inst);
        return @intCast(c.prog.items.len - 1);
    }

    fn pc(c: *Compiler) u32 {
        return @intCast(c.prog.items.len);
    }

    fn compile(c: *Compiler, n: u32) Error!void {
        switch (c.nodes[n]) {
            .empty => {},
            .byte => |b| _ = try c.emit(.{ .byte = b }),
            .class => |ci| _ = try c.emit(.{ .class = ci }),
            .any => _ = try c.emit(.any),
            .bol => _ = try c.emit(.bol),
            .eol => _ = try c.emit(.eol),
            .concat => |items| for (items) |it| try c.compile(it),
            .alt => |branches| {
                // split L1, next; L1: b0; jmp end; next: split L2, next2; ...
                var jumps: std.ArrayList(u32) = .empty;
                defer jumps.deinit(c.gpa);
                for (branches, 0..) |br, idx| {
                    if (idx + 1 < branches.len) {
                        const sp = try c.emit(.{ .split = .{ .a = 0, .b = 0 } });
                        c.prog.items[sp].split.a = c.pc();
                        try c.compile(br);
                        try jumps.append(c.gpa, try c.emit(.{ .jmp = 0 }));
                        c.prog.items[sp].split.b = c.pc();
                    } else try c.compile(br);
                }
                for (jumps.items) |j| c.prog.items[j].jmp = c.pc();
            },
            .repeat => |r| {
                var k: u32 = 0;
                while (k < r.min) : (k += 1) try c.compile(r.sub);
                if (r.max) |max| {
                    // (sub)? repeated max-min times
                    var splits: std.ArrayList(u32) = .empty;
                    defer splits.deinit(c.gpa);
                    while (k < max) : (k += 1) {
                        const sp = try c.emit(.{ .split = .{ .a = 0, .b = 0 } });
                        c.prog.items[sp].split.a = c.pc();
                        try splits.append(c.gpa, sp);
                        try c.compile(r.sub);
                    }
                    for (splits.items) |sp| c.prog.items[sp].split.b = c.pc();
                } else {
                    // L: split body, end; body; jmp L; end:
                    const sp = try c.emit(.{ .split = .{ .a = 0, .b = 0 } });
                    c.prog.items[sp].split.a = c.pc();
                    try c.compile(r.sub);
                    _ = try c.emit(.{ .jmp = sp });
                    c.prog.items[sp].split.b = c.pc();
                }
            },
        }
    }
};

pub fn compile(gpa: Allocator, pattern: []const u8) Error!Regex {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    var p = Parser{ .arena = arena_state.allocator(), .src = pattern };
    const root = if (pattern.len == 0) try p.add(.empty) else try p.parseAlt();
    if (p.i != pattern.len) return error.InvalidPattern; // unbalanced ')'

    var c = Compiler{ .gpa = gpa, .nodes = p.nodes.items };
    errdefer c.prog.deinit(gpa);
    try c.compile(root);
    _ = try c.emit(.match);
    const classes = try gpa.dupe(Class, p.classes.items);
    errdefer gpa.free(classes);
    return .{ .prog = try c.prog.toOwnedSlice(gpa), .classes = classes };
}

fn expectMatch(pattern: []const u8, input: []const u8, want: bool) !void {
    const gpa = std.testing.allocator;
    var re = try compile(gpa, pattern);
    defer re.deinit(gpa);
    const got = try re.isMatch(gpa, input);
    if (got != want) {
        std.debug.print("pattern {s} on {s}: want {}, got {}\n", .{ pattern, input, want, got });
        return error.TestUnexpectedResult;
    }
}

test "regex basics" {
    try expectMatch("abc", "xxabcxx", true);
    try expectMatch("^abc$", "xxabcxx", false);
    try expectMatch("^abc$", "abc", true);
    try expectMatch("", "anything", true);
    try expectMatch("^$", "", true);
    try expectMatch("a|b", "b", true);
    try expectMatch("^(a|bc)+$", "abcbca", true);
    try expectMatch("^(a|bc)+$", "abcb", false);
    try expectMatch("^[a-f0-9]{4}$", "0a9f", true);
    try expectMatch("^[a-f0-9]{4}$", "0a9", false);
    try expectMatch("^[a-f0-9]{4}$", "0a9fa", false);
    try expectMatch("^a{2,}$", "a", false);
    try expectMatch("^a{2,}$", "aaaa", true);
    try expectMatch("^a{1,2}b$", "aaab", false);
    try expectMatch("^[^x]+$", "abc", true);
    try expectMatch("^[^x]+$", "axc", false);
    try expectMatch("^\\d+\\.\\d+$", "3.14", true);
    try expectMatch("^\\d+\\.\\d+$", "3x14", false);
    try expectMatch("^[\\w-]+$", "a_b-c", true);
    try expectMatch("^(?:x_|ZSA)-", "ZSA-2027-0001", true);
    try expectMatch("CVSS:3[.][01]/", "CVSS:3.1/AV:N", true);
    try expectMatch(":.+", "Debian:12", true);
    try expectMatch(":.+", "Debian:", false);
    try expectMatch("^a.c$", "a\nc", false);
    try expectMatch("^a.c$", "a\rc", false);
    try expectMatch("^ab??c$", "ac", true);
}

test "regex backtracking-shaped pattern is linear" {
    // name-version-hashplus: version may contain dashes.
    const p = "^([A-Za-z0-9_]{1,32}-[0-9A-Za-z.+-]{1,32}-[A-Za-z0-9_-]{44})$";
    try expectMatch(p, "pulseaudio-16.1.1-9-mk_62MZkNwBaFwiZ7ZVrYRIf_3dTqqJR5PbMRCJzSuLw", true);
    try expectMatch(p, "pulseaudio-16.1.1-9-mk_62MZkNwBaFwiZ7ZVrYRIf_3dTqqJR5PbMRCJzSuL", false);
    var buf: [201]u8 = undefined;
    @memset(buf[0..200], 'a');
    buf[200] = 'b';
    try expectMatch("^(a+)+$", &buf, false);
}

test "regex rejects unsupported syntax" {
    const gpa = std.testing.allocator;
    const bad = [_][]const u8{ "(?=a)", "a**", "\\1", "\\b", "[a", "(a", "a)", "*a", "[z-a]", "a{3,1}", "^*", "[[:alpha:]]", "\\" };
    for (bad) |b| {
        if (compile(gpa, b)) |re| {
            var r = re;
            r.deinit(gpa);
            std.debug.print("accepted {s}\n", .{b});
            return error.TestUnexpectedResult;
        } else |_| {}
    }
    try std.testing.expectError(error.PatternTooLarge, compile(gpa, "(a{1000}){1000}"));
}
