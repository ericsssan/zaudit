# zaudit design

Status: draft, design stage. Nothing here is implemented yet. Last checked against
Zig 0.17.1 and 0.18.0-dev.1708 (December 2026).

zaudit is two things:

1. **An advisory database** for Zig packages, in the spirit of
   [RustSec/advisory-db](https://github.com/rustsec/advisory-db) and Go's
   [vulndb](https://go.googlesource.com/vulndb). Advisories live in this
   repository as [OSV](https://ossf.github.io/osv-schema/) JSON files.
2. **An audit command**, `zaudit`, that reads a project's `build.zig.zon`, walks
   the dependency graph (direct and transitive) by package hash, and reports
   every dependency that matches an advisory. It never runs `build.zig`.

Later work adds a GitHub Action with SARIF output, seeds the database with
findings from [zbc](https://github.com/ericsssan/zbc) scans of popular packages
(after private disclosure, see [Disclosure policy](#disclosure-policy)), and
exports the database so OSV.dev, and through it other scanners, can consume it.

## Contents

- [Prior art](#prior-art)
- [How Zig identifies and stores packages](#how-zig-identifies-and-stores-packages)
- [Identity of a package in zaudit](#identity-of-a-package-in-zaudit)
- [Advisory format](#advisory-format)
- [Database layout and distribution](#database-layout-and-distribution)
- [Audit algorithm](#audit-algorithm)
- [CLI](#cli)
- [GitHub Action](#github-action)
- [Contributing and reviewing advisories](#contributing-and-reviewing-advisories)
- [Disclosure policy](#disclosure-policy)
- [Limitations](#limitations)
- [Milestones](#milestones)

## Prior art

As of December 2026 there is no advisory database for Zig packages, and no
scanner reads `build.zig.zon`:

- **OSV** has no `Zig` ecosystem in its
  [ecosystem list](https://github.com/ossf/osv-schema/blob/main/ecosystems.json)
  (schema 1.9.3), and the [purl spec](https://github.com/package-url/purl-spec/tree/main/types)
  has no `zig` type. OSV's `GIT` range type can describe commits in any
  repository, so a Zig package that is a git repository can already get a
  commit-range record. In practice nothing produces such records for Zig
  packages, and no scanner maps a `build.zig.zon` entry to one.
- **GitHub Advisory Database** accepts only these ecosystems: `rubygems`, `npm`,
  `pip`, `maven`, `nuget`, `composer`, `go`, `rust`, `erlang`, `actions`, `pub`,
  `swift`, `other` (the REST API rejects `zig`). Dependabot and the dependency
  graph do not read `build.zig.zon`.
- **osv-scanner** does not parse `build.zig.zon`. One workaround people use is
  a hand-written custom lockfile that lists commit hashes, checked against OSV's
  `GIT` data. It only catches CVEs filed against the upstream git repository,
  for example a C library that a Zig package wraps.
- **ZAT (Zig Audit Tool)**, [announced on Ziggit in September 2025](https://ziggit.dev/t/zig-audit-tool-zat/12050),
  resolves `build.zig.zon` dependencies transitively. It also injects code into
  `build.zig` to extract the build graph. It produces CycloneDX SBOMs, Mermaid
  graphs, and GitHub dependency-submission data. Vulnerability discovery is
  listed as a distant goal, and it has no advisory data. zaudit differs in
  three ways: it is a database first, it never executes `build.zig`, and its
  output is advisories rather than an SBOM. If ZAT gains advisory support, the
  two should share the same database. Publishing ours in OSV format makes that
  easy.
- **Other ecosystems:** RustSec (Markdown + TOML advisories, `cargo audit` reads
  `Cargo.lock`, IDs assigned at merge, exports to OSV), Go vulndb (YAML reports
  converted to OSV JSON, served at vuln.go.dev, and `govulncheck` filters by
  reachable symbols), and the GitHub Advisory Database (OSV-like JSON, a
  curated "reviewed" tier on top of unreviewed imports). zaudit borrows from
  each: OSV as the stored format, RustSec's review flow and "informational"
  advisories, and Go's idea of listing affected symbols, used here only for
  display.

## How Zig identifies and stores packages

zaudit relies on the following facts, read from the Zig 0.17.1 source
(`lib/compiler/Maker/Package.zig`, `lib/compiler/Maker/Package/Manifest.zig`,
`lib/compiler/Maker/Fetch.zig`, `lib/compiler/Maker.zig`) and the
0.18.0-dev.1708 source (`lib/std/Build/Package.zig`,
`lib/compiler/Maker/{Manifest,Fetch}.zig`, `lib/compiler/Maker.zig`).

### build.zig.zon

```zig
.{
    .name = .myapp,
    .version = "1.4.0",
    .fingerprint = 0x8c736521490b23df,
    .minimum_zig_version = "0.16.0",
    .paths = .{ "build.zig", "build.zig.zon", "src" },
    .dependencies = .{
        .zhttp = .{
            .url = "https://example.com/acme/zhttp/archive/v0.3.1.tar.gz",
            .hash = "zhttp-0.3.1-0QAfWgDQAgBUE7HcIfnTvsTeKdcCFS51WxfYNWlTc7Zq",
        },
        .tls = .{
            .url = "git+https://example.com/acme/ztls#3f1c0e5d8a...",
            .hash = "ztls-0.9.0-...",
            .lazy = true,
        },
        .shared = .{ .path = "../shared" },
    },
}
```

- A dependency is either **remote** (`url` + `hash`) or **local** (`path`). A
  local dependency has no hash in the manifest. Zig derives an internal one
  from the path (`Hash.initPath`). In 0.17.1 that is the path itself (or a
  digest of it, if it is too long). In 0.18-dev it is a normal-looking hash
  with name and version `P`. Neither ever appears in a manifest.
- `url` may be an archive (`.tar.gz`, `.tgz`, `.tar.xz`, `.tar.zst`, `.zip`) or
  `git+http(s)://…#<ref>`. `zig fetch --save` resolves a git ref to a commit and
  stores it after `#`.
- `lazy = true` means the package is fetched only when `build.zig` calls
  `b.lazyDependency`. The manifest still holds its `url` and `hash`, so zaudit
  can match a lazy dependency without fetching it.
- `paths` filters which files are part of the package and its hash.
- 0.18-dev adds two optional fields to a dependency entry. `version` gives the
  version of a dependency that has **no** `build.zig.zon` of its own; its hash
  then uses the dependency's name and that version, still with no fingerprint.
  `unversioned` lists dotted package paths below that dependency (for example
  `"web.zhttp"`). In the 0.18.0-dev.1708 source, Zig (`validateInstances` in
  `Maker.zig`) only looks at listed paths that were fetched and selected: it
  checks those against the resolved tree and silently skips any listed path
  that was not fetched or not selected. It does **not** exempt the package from selection or from the version
  check. zaudit records the field and does not interpret it further.
- `fingerprint` is a `u64`. The low 32 bits are a random **id** chosen when the
  package is created. The high 32 bits are the CRC32 of `name`. A fork is
  expected to regenerate it, so the fingerprint identifies a lineage, not a
  location. In the 0.17.1 and 0.18-dev source, a `build.zig.zon` without a
  valid `fingerprint` is an error. The 0.16 change that added `zig-pkg/`
  ([#31121](https://codeberg.org/ziglang/zig/issues/31121)) says the same, but
  I did not check the 0.16 source. A dependency with **no** `build.zig.zon` at
  all is still allowed. Its hash gets name `N` and version `V` (or, in
  0.18-dev, the dependency's name and its `version` field), and fingerprint id
  `0xffff`, which Zig's `ProjectId.no_fingerprint` treats as "no fingerprint".
  zaudit treats `0xffff` the same way, so only exact-hash or URL matching works
  for such a package.

### The package hash

Zig 0.14 replaced the old multihash (`1220` + 64 hex digits of SHA-256) with a
readable format:

```
$name-$version-$hashplus          e.g. zhttp-0.3.1-0QAfWgDQAgBUE7HcIfnTvsTeKdcCFS51WxfYNWlTc7Zq
```

`hashplus` is 33 bytes, base64url without padding (44 characters):

| bytes | content |
|-------|---------|
| 0..4  | fingerprint id (little-endian `u32`) |
| 4..8  | total decompressed size, saturated `u32` |
| 8..33 | first 25 bytes (200 bits) of the SHA-256 over the package's included files |

This means the hash alone gives us, without any network access:

- the package **name** and the **version** it declares,
- the **fingerprint id**, so we know the project identity (`name` + id, called
  `ProjectId` in Zig), and
- a **content address**: two identical file trees give the same hash wherever
  they were downloaded from.

The legacy multihash is still found in old manifests (Zig 0.11 to 0.13). Zig
0.17 no longer accepts it. zaudit parses it, but can only match it by exact hash
or by URL.

#### Strict hash parsing

Hashes come from untrusted manifests and later become file names (in
`zig-pkg/<hash>/` and `p/<hash>.tar.gz`). zaudit validates every hash before
it uses it in a path or a lookup, and rejects anything that does not match:

- **Legacy:** exactly `1220` followed by 64 lowercase hex digits.
- **Current:** total length at most `Hash.max_len` (32 + 1 + 32 + 1 + 44 =
  110). Split it like this:
  - `hashplus` = the **last 44 characters**, each in `[A-Za-z0-9_-]`, decoding
    to exactly 33 bytes. The character before it must be `-`.
  - `name` = everything **before the first `-`**: 1 to 32 characters of
    `[A-Za-z0-9_]`.
  - `version` = everything between, 1 to 32 characters of SemVer characters
    `[0-9A-Za-z.+-]`. The version may itself contain dashes. Zig's own test
    vector is `pulseaudio-16.1.1-9-mk_62MZkNwBaFwiZ7ZVrYRIf_3dTqqJR5PbMRCJzSuLw`:
    name `pulseaudio`, version `16.1.1-9`.
- No `/`, `\`, `..`, NUL, or other bytes anywhere. Anything else is reported
  as an **invalid hash**, never used as a path, and never silently skipped.
- If `version` does not parse as SemVer 2.0 (Zig's `std.SemanticVersion`
  would reject it, and it appears in the `N`/`V` placeholder hashes, and in
  the `P`/`P` path hashes of 0.18-dev), that dependency gets only exact-hash
  and URL matching. It is never compared against SEMVER ranges.
- A legacy `1220…` hash has no name, version or fingerprint. It gets only
  exact-hash matching, plus `url` matching against advisories that enumerate
  `versions` or commits, since there is no version to compare with a range.

### Where fetched packages live

| Zig | location |
|-----|----------|
| 0.11 to 0.15 | extracted tree in `$GLOBAL_CACHE/p/<hash>/` |
| 0.16+ | extracted tree in `<project>/zig-pkg/<hash>/` (override: `--pkg-dir`), plus a canonical recompressed `$GLOBAL_CACHE/p/<hash>.tar.gz` whose entries are prefixed with `<hash>/` |

`$GLOBAL_CACHE` is `ZIG_GLOBAL_CACHE_DIR`, or the `global_cache_dir` that
`zig env` reports. `zig build --fetch` downloads dependencies without building
(see [GitHub Action](#github-action) for the per-version flags). `zig fetch
<url>` downloads one package and prints its hash.

When `zig-pkg/<hash>/` already exists, Zig (0.18-dev `Fetch.zig`) uses it
as-is. It loads the manifest and does **not** re-hash the tree. A modified
`zig-pkg/` directory therefore goes unnoticed by Zig. That is the reason for
zaudit's `--verify`.

There is no lockfile. Each package's `build.zig.zon` pins its own direct
dependencies by hash, so the hashes form a Merkle DAG. Up to 0.17, the root
manifest plus the cached manifests of each dependency give the transitive
graph Zig actually uses. **From 0.18 that is no longer true**, see the next
section.

### Version selection (Zig 0.18)

0.18-dev tries to use one instance per project. When Zig queues a package's
dependencies (`Fetch.zig`: `queueJobsForDeps` and `selectPackageOptional`), it
walks up that package's chain of ancestors. If an ancestor already pins a
package with the **same project id** (name + fingerprint id), Zig uses the
ancestor's hash instead of the deeper pin. Packages without a fingerprint are
never replaced. After fetching, `validateVersionSelections` (`Maker.zig`) fails
the build only if a replacement is **older** than the pin it replaces. 0.17.1
has no selection: every pinned hash is used.

**Selection is not deterministic.** The fetch table is keyed by hash, so a
package reached through two parents is queued once, by whichever parent gets
there first. Its `.parent` is that parent, and only that parent's ancestors
are consulted. Parents are processed concurrently. So the outcome can differ
between runs, and both versions of a project can end up built. A reviewer
showed this on 0.18.0-dev.1708. The graph was `root → apkg, bpkg`,
`apkg → xpkg, dpkg 2.0.0`, `bpkg → xpkg`, and `xpkg → dpkg 1.0.0`. `dpkg`
1.0.0 was still built in 10 of 10 runs with one dependency order, and in 2 of
10 with the other.

So zaudit **never drops a pin from matching**:

- It matches **every pinned hash** in every manifest, and **every selected
  hash**.
- A pin that zaudit's model of selection would replace is reported, but
  labeled **"replaced by version selection, may not be built"**, together with
  the hash that would replace it. It is never silently skipped. It counts as a
  real finding for the exit code, because it may well be built.
- Whether a replaced pin's tree is on disk depends on which pin won in the
  run that fetched it, so zaudit does not rely on it. With `--fetch`, zaudit
  also fetches every replaced pin that is missing (with the same `zig fetch`
  safeguards as any other fetch), so the replaced pin's subtree is always
  walked and matched. Without `--fetch`, the pin itself is still matched from
  its hash, and a missing replaced-pin subtree **always** counts as unchecked
  (exit 3), never as clean.

## Identity of a package in zaudit

Zig has no central registry, so a package has no name that any authority
assigns. zaudit identifies an **affected package** by three things, all
recorded in the advisory:

1. **Repository** (the OSV `package.name`): the canonical source location,
   normalized to `host/owner/repo` by the rules in
   [URL normalization](#url-normalization). Example: `github.com/acme/zhttp`.
   Mirrors and renamed repositories are listed as extra `sources`.
2. **Project id**: the Zig `name` plus fingerprint. This survives URL changes
   and mirrors, and it is readable from any dependency hash. A fork that
   regenerates its fingerprint, as Zig asks forks to do, is a new project. It
   matches no advisory for the original by project id (see Limitations).
3. **Versions**: SemVer ranges over the declared `version`, plus, where known,
   the exact package hashes and git commits that are affected.

When zaudit sees a dependency, it computes a **match** against each advisory and
reports how strong it is:

| confidence | rule |
|------------|------|
| `exact` | the dependency hash appears in the advisory's `affected_hashes` |
| `project` | the project id (name + fingerprint id from the hash) matches, and the declared version is in an affected range |
| `commit` | the URL is `git+…#<commit>`, the repository matches, and the commit is in the advisory's enumerated `affected_commits` (or in a `GIT` range when `--git` allows a clone) |
| `url` | the normalized repository matches (`package.name` or `sources`) and the version from the hash is in range. This tier applies only when the dependency has no fingerprint (id `0xffff`). For a legacy multihash, which has no version, it applies only through enumerated `versions` or commits. If the dependency has a fingerprint and the advisory's fingerprint differs, the `url` tier does **not** apply: a different fingerprint at the same repository is treated as a different project, for example after a hard fork in place. zaudit prints a note naming the advisory, so a human can check |

Hashes listed with `fixed_hashes` are never reported, even if a range would
match. That covers backported fixes that kept the old version string.

**Project matches can be spoofed, in both directions.** The name, version and
fingerprint are whatever the package's author wrote. A malicious or careless
package can copy another project's name and fingerprint, which causes a false
positive. It can also change its fingerprint or version string, which causes a
false negative. Only an `exact` match says anything about the content. So
every finding shows its confidence, in every output format, and the docs say
plainly that "no findings" is not a guarantee.

Why not use the hash alone? Every new release, and every change to `paths`,
gives a new hash, so a hash-only database could not cover versions it had never
seen. Why not the URL alone? URLs differ for the same code (tag tarball, commit
tarball, git URL, mirror), and a URL can serve different content over time. The
project id plus version covers the common case. Exact hashes make the record
precise. The repository gives humans and OSV a stable name.

### URL normalization

`normalize(url)` returns either a repository `host/path` or **repository
unknown**. It never guesses. The function is shared: the audit applies it to
dependency URLs, and the validator applies it to `package.name` and every entry
of `sources`. The validator requires each of those to be a fixed point:
`normalize("https://" + name) == name`.

1. Parse it as an RFC 3986 URI. Accepted schemes: `https`, `http`,
   `git+https`, `git+http`, `git+ssh`, `ssh`. Anything else, including
   scp-style `git@host:o/r` and `file:`, gives repository unknown.
2. Drop the scheme, userinfo (`git@`, `user:pass@`), query and fragment (`#ref`).
3. Port: drop it if it is the scheme default (443, 80, 22). Any other port
   gives repository unknown.
4. Host: lowercase it, strip one trailing `.` (`github.com.` is
   `github.com`), and strip one leading `www.`. It must be a DNS name of at
   least two labels, each non-empty, of letters, digits and `-`, not starting
   or ending with `-`, with a non-numeric last label. IP literals
   (`1.2.3.4`, `[::1]`) and single-label hosts (`localhost`) give repository
   unknown. Map `codeload.github.com` and `api.github.com` to `github.com`.
5. Path: split it on `/` and percent-decode each segment once. A segment that is
   empty in the middle, `.` or `..`, or that decodes to something containing
   `/`, `\`, NUL or a control character gives repository unknown. Strip a
   trailing `/` and a trailing `.git` from the repository segment.
6. Host rules. Owner and repository are lowercased on hosts where they are
   case-insensitive: `github.com`, `gitlab.com`, `codeberg.org`.

| host | accepted path shapes → repository |
|------|-----------------------------------|
| `github.com` | `/o/r`, `/o/r/archive/<ref>.{tar.gz,zip}`, `/o/r/archive/refs/{tags,heads}/<ref>.{tar.gz,zip}`, `/o/r/releases/download/<tag>/<asset>`, `/o/r/tarball/<ref>` → `github.com/o/r` |
| `codeload.github.com` | `/o/r/{tar.gz,zip,legacy.tar.gz}/<ref>` → `github.com/o/r` |
| `api.github.com` | `/repos/o/r/{tarball,zipball}[/<ref>]` → `github.com/o/r` |
| `gitlab.com` | `/g[/sub…]/r`, `/g[/sub…]/r/-/archive/<ref>/<file>` → `gitlab.com/g[/sub…]/r` (the path stops at `/-/`) |
| `codeberg.org` | `/o/r`, `/o/r/archive/<ref>.{tar.gz,zip}`, `/o/r/releases/download/<tag>/<asset>` → `codeberg.org/o/r` |
| `git.sr.ht` | `/~u/r`, `/~u/r/archive/<ref>.tar.gz` → `git.sr.ht/~u/r` (case kept) |
| any other host, `git+…` or `ssh` scheme | the whole path is the repository → `host/path` (case kept) |
| any other host, archive URL | repository unknown |

Test vectors (the M1 unit tests start from this list):

| input | output |
|-------|--------|
| `https://github.com/Acme/ZHttp/archive/refs/tags/v0.3.1.tar.gz` | `github.com/acme/zhttp` |
| `https://www.github.com/acme/zhttp/` | `github.com/acme/zhttp` |
| `git+https://github.com/acme/zhttp.git#9b2d6c41f0e3a5b7` | `github.com/acme/zhttp` |
| `git+ssh://git@github.com/acme/zhttp.git` | `github.com/acme/zhttp` |
| `ssh://git@github.com:22/acme/zhttp` | `github.com/acme/zhttp` |
| `https://user:tok@github.com/acme/zhttp/archive/main.tar.gz?x=1` | `github.com/acme/zhttp` |
| `https://codeload.github.com/acme/zhttp/tar.gz/refs/tags/v0.3.1` | `github.com/acme/zhttp` |
| `https://api.github.com/repos/acme/zhttp/tarball/v0.3.1` | `github.com/acme/zhttp` |
| `https://github.com/acme/zhttp/releases/download/v0.3.1/zhttp.tar.gz` | `github.com/acme/zhttp` |
| `https://gitlab.com/Grp/Sub/zhttp/-/archive/v1/zhttp-v1.tar.gz` | `gitlab.com/grp/sub/zhttp` |
| `https://codeberg.org/Acme/zhttp/archive/v0.3.1.tar.gz` | `codeberg.org/acme/zhttp` |
| `https://git.sr.ht/~Acme/zhttp/archive/v0.3.1.tar.gz` | `git.sr.ht/~Acme/zhttp` |
| `https://github.com/acme/%7A%68ttp` | `github.com/acme/zhttp` |
| `https://github.com/acme/zhttp%2F..%2Fother` | repository unknown (decoded `/`) |
| `https://github.com/acme/../evil/zhttp` | repository unknown (dot segment) |
| `https://github.com:8443/acme/zhttp` | repository unknown (port) |
| `https://GitHub.com./acme/zhttp` | `github.com/acme/zhttp` |
| `https://example.com/downloads/zhttp-0.3.1.tar.gz` | repository unknown (unknown archive shape) |
| `git+https://example.com/Acme/zhttp.git#v1` | `example.com/Acme/zhttp` |
| `git@github.com:acme/zhttp.git` | repository unknown (not a URL) |
| `file:///home/me/zhttp` | repository unknown |

For a fixed point (`package.name`, `sources`), every character must also be
printable ASCII other than space, `%`, `?`, `#` and `"`.

The rule for other hosts is a heuristic. A plain `https` URL on an unknown host
that does not end in a known archive suffix (`.tar.gz`, `.tgz`, `.tar.xz`,
`.txz`, `.tar.bz2`, `.tbz2`, `.tar.zst`, `.tzst`, `.tar.lz`, `.tar`, `.zip`)
is taken as the repository identity, path and all. So a download URL with
another suffix, or none, gives a repository that names one release rather
than the project. Two consequences:

- The audit marks a `url` match whose repository came from this heuristic (a
  non-`git` URL on a host without its own rule) as lower confidence than one
  from a known host or a `git+…` URL.
- Advisory reviewers must not accept a `package.name` or `sources` entry whose
  path carries a version or file name (for example
  `example.com/dl/zhttp-0.3.1`). The validator cannot tell those apart from a
  repository path, so this is a review rule.

A dependency with repository unknown can still match by `exact` hash or by
`project`. It cannot match by `url`, and its report says the repository is
unknown.

## Advisory format

Advisories use the **OSV 1.9 JSON** layout, stored as-is (see below for why
they do not yet pass upstream OSV validation). We do not invent a format and
then convert it, so the files we review are the files we publish. Zig-specific
data lives in the fields OSV reserves for that: `ecosystem_specific` and
`database_specific`.

- `id`: `ZSA-YYYY-NNNN` (Zig Security Advisory). A new advisory is submitted as
  `ZSA-0000-0000`, and a maintainer assigns the number at merge (as RustSec
  does).
- `affected[].package.ecosystem`: `Zig`.
- `affected[].package.name`: the normalized repository, `host/owner/repo`.
- `affected[].ranges`: `SEMVER` over the declared `version`. A `GIT` range is
  added as a separate `affected` entry with no `package` field, as the OSV spec
  recommends for git data.
- `affected[].ecosystem_specific` (zaudit's own fields, checked by the
  validator):
  - `zig_name`: the manifest `name`
  - `fingerprint`: the manifest `fingerprint` as written, a hex string
  - `sources`: other repository locations (mirrors, old names)
  - `affected_hashes` and `fixed_hashes`: exact package hashes
  - `affected_commits`: full commit SHAs, enumerated, so no clone is needed to
    match
  - `modules`, `functions`: affected modules (`b.dependency(...).module("x")`)
    and declarations, shown to users. They are not used to filter results yet
    (see Limitations)
- `database_specific.informational`: optional, one of `unmaintained`,
  `unsound`, `notice`. These are shown as warnings, not vulnerabilities, as in
  RustSec.
- `database_specific.zig_versions`: optional. Set it when the bug only shows on
  some Zig compiler or std versions.
- `severity`: CVSS v3.1 or v4 vector when one is assessed. It may be omitted.
- `aliases`: CVE or GHSA IDs. `upstream`: the CVE of a wrapped C library, when
  the Zig package only ships it.
- `credits`, `references`: standard OSV. A reference of type `REPORT` must not
  point at a public issue opened before the private report (see
  [Disclosure policy](#disclosure-policy)).

**These records are OSV-shaped, but they are not valid OSV 1.9.3 yet.** The
upstream JSON schema requires `id` to match one of the registered database
prefixes (or `x_` for local databases), and `ecosystem` to be one of the
registered ecosystems. Neither `ZSA` nor `Zig` is registered. Until they are:

- M1 will add a vendored copy of the OSV 1.9.3 schema,
  `schema/osv-1.9.3+zig.schema.json`, with `ZSA` added to the prefix pattern and
  `Zig` added to the ecosystem enum, plus a note saying exactly what was
  changed. The M1 validator will check against that file.
- upstream OSV tools will reject the records, and OSV.dev does not aggregate
  them.
- the proposal to register `Zig` and `ZSA` in ossf/osv-schema is opened in
  **M1**, as soon as the format is settled. It does not wait for M5.

### Example

This advisory is **fictional**. `example.com/acme/zhttp` does not exist, and the
hashes were computed for illustration.

`advisories/example.com/acme/zhttp/ZSA-2027-0001.json`:

```json
{
  "schema_version": "1.9.3",
  "id": "ZSA-2027-0001",
  "modified": "2027-01-20T00:00:00Z",
  "published": "2027-01-20T00:00:00Z",
  "aliases": [],
  "summary": "Heap buffer overflow in zhttp chunked transfer decoding",
  "details": "`zhttp.Request.readChunked` trusts the chunk-size line and copies that many bytes into a fixed buffer. A server that sends a chunk size larger than the buffer can write past the end of a heap allocation. Code that only uses `Content-Length` bodies is not affected.\n\nThe bug was reported privately to the maintainers on 2026-11-02 and fixed in 0.3.2.",
  "severity": [
    { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }
  ],
  "affected": [
    {
      "package": {
        "ecosystem": "Zig",
        "name": "example.com/acme/zhttp"
      },
      "ranges": [
        {
          "type": "SEMVER",
          "events": [
            { "introduced": "0.2.0" },
            { "fixed": "0.3.2" }
          ]
        }
      ],
      "ecosystem_specific": {
        "zig_name": "zhttp",
        "fingerprint": "0xc37cdddd5a1f00d1",
        "sources": ["codeberg.org/acme/zhttp"],
        "affected_hashes": [
          "zhttp-0.3.1-0QAfWgDQAgBUE7HcIfnTvsTeKdcCFS51WxfYNWlTc7Zq"
        ],
        "fixed_hashes": [
          "zhttp-0.3.2-0QAfWg7TAgAhI9Poe9yurkcSitEH4dHxG-cRExRoV3I_"
        ],
        "affected_commits": [],
        "modules": ["zhttp"],
        "functions": ["zhttp.Request.readChunked"]
      }
    },
    {
      "ranges": [
        {
          "type": "GIT",
          "repo": "https://example.com/acme/zhttp",
          "events": [
            { "introduced": "0" },
            { "fixed": "9b2d6c41f0e3a5b7c8d9e0f1a2b3c4d5e6f70812" }
          ]
        }
      ]
    }
  ],
  "references": [
    { "type": "ADVISORY", "url": "https://example.com/acme/zhttp/security/advisories/1" },
    { "type": "FIX", "url": "https://example.com/acme/zhttp/commit/9b2d6c41f0e3a5b7c8d9e0f1a2b3c4d5e6f70812" },
    { "type": "PACKAGE", "url": "https://example.com/acme/zhttp" }
  ],
  "credits": [
    { "name": "Example Reporter", "type": "FINDER" }
  ],
  "database_specific": {
    "review": "accepted",
    "disclosure": {
      "reported_privately": "2026-11-02",
      "maintainer_ack": "2026-11-04",
      "public": "2027-01-20"
    }
  }
}
```

## Database layout and distribution

Planned layout. None of these files exist yet. M1 adds them.

```
advisories/<host>/<owner>/<repo>/ZSA-YYYY-NNNN.json
schema/osv-1.9.3+zig.schema.json     # vendored OSV schema, Zig + ZSA added
schema/zaudit.schema.json            # zaudit's ecosystem_specific constraints
docs/                                # this file, CONTRIBUTING, policy
```

- One file per advisory, under the normalized repository of its first affected
  package. Advisories covering several packages are rare, but are allowed.
- On every merge to `main`, CI builds a single `index.json`: every advisory
  plus lookup tables keyed by project id, repository, and exact hash. **Only
  CI, building from `main`, produces the published index.** Nobody uploads one
  by hand, and pull requests never publish.
- The tool and the data are released separately. A new advisory needs no new
  binary.

### Index integrity (M1)

The database download must fail safe. A stale, replayed or forged index would
silently hide vulnerabilities, so these rules ship in M1, not later:

- **Signed.** CI signs `index.json` with minisign (Ed25519). The private key
  is held only in the repository's protected release environment. The public
  key is compiled into the `zaudit` binary, plus the public half of a standby
  key whose private half is kept offline (see key compromise below).
  zaudit verifies the signature before it parses anything, and rejects an
  unsigned or badly signed index. Sigstore keyless signing can be added later
  alongside it. It does not replace the embedded key.
- **Monotonic.** The signed index includes `generated` (an RFC 3339 UTC time)
  and `serial` (an integer that grows by one on each publish). An index whose
  `generated` is more than **5 minutes** in the future by the client's clock
  (the allowed clock skew) is rejected (exit 2). Otherwise an index dated far
  ahead, for example one signed with a leaked key, would stay "fresh" and
  would raise the stored `generated` past every honest index. The client stores
  the last accepted `serial` and `generated` **per signing key id**. It
  **refuses** any index with a lower serial or an earlier time than the one it
  has for that key, and reports a rollback error. The same serial with
  different content is also refused.
- **Freshness.** Age is always measured from the signed `generated` time,
  never from the file's mtime or the download time. A fresh CI runner has no
  stored serial, so there the age limit is the only protection against a
  replayed old index. **A fresh runner accepts a replayed, correctly signed
  index up to `--max-db-age` (7 days) old.** Advisories published in that
  window can be hidden from it. The client refreshes when its copy is older
  than 24 hours. If a refresh fails (network, signature, rollback), it uses
  the cached index and prints a warning that says how old it is. When the
  cached index is older than `--max-db-age` (default **7 days**), the audit **exits 2** instead of
  reporting results. A stale database is an error, not a clean result. With
  `--offline` the same age limit applies, and the user has to pass a larger
  `--max-db-age` on purpose to go past it.
- **Key compromise and recovery.** If the signing key leaks, an attacker
  could publish an index with a huge serial, and clients would then refuse
  every honest index signed with that key. Recovery:
  The **standby key stays offline** at all times: never in CI, never in the
  release environment. It signs exactly two kinds of record, and nothing
  else: a **revocation** of an online key, and a **certification** of a new
  online key's public key. It never signs an index.
  1. A maintainer generates a new online key, and on an offline machine signs
     with the standby key (a) a revocation of the compromised key id and
     (b) a certification of the new online public key. The new key goes into
     the protected release environment, and CI signs from then on with it.
     Serial state is stored per key id, so the new key's indexes start from
     their own state and are accepted.
  2. **Every client run checks revocations.** A fresh CI runner has no stored
     state, so a revocation it saw before cannot be relied on. On every run,
     zaudit fetches a small **revocation list** (`revocations.json` and its
     minisign signature, signed by the standby key) from a second location
     that is hosted separately from the index (a different host and account),
     and verifies it against the embedded standby public key. The list holds
     the revoked key ids and the certified online keys. zaudit refuses any
     index signed by a revoked key, whatever its serial, and accepts an index
     signed by a key that is either embedded or certified in the list. **If
     the list cannot be fetched or verified, zaudit fails closed (exit 2).**
     The list carries its own `serial` and `generated`, with the same
     rollback and future-time checks. With `--offline`, zaudit uses the last
     verified list it has stored.

     **Failing closed makes the second host a lever.** An outage or takedown
     of that host fails every run that has no stored list, which is every
     fresh CI run. That is accepted: running without the revocation check
     would let a revoked key's indexes through, which is worse than a failed
     run. What users do then: restore a stored list (for example from their
     CI cache) and run with `--offline`, which uses the last verified list and
     index they have; or run with `--db` on a checkout they trust. zaudit does
     not fall back to an unchecked index on its own, and the error message
     names both options. The `--offline` path relaxes nothing else: a
     restored list is still checked against the minimum serial embedded in
     the binary (below), `--max-db-age` still applies to the stored index,
     and a stored index is refused if its signing key is revoked in the
     stored list or in any list zaudit has seen before.

     `--db` on a signed `index.json` is verified like a download, including
     fetching the revocation list, so it is not an outage fallback. `--db` on
     a checkout is: it uses a different trust root (GitHub and git, unsigned,
     see below), and does not need the list.

     Because the list is signed offline and rarely, it has no short expiry: a
     network attacker who also holds the leaked key could replay an older,
     pre-revocation list to a fresh runner. **Each release embeds a minimum
     revocation-list serial**: the serial of the newest list at release time.
     A list with a lower serial is refused, even on a fresh runner with no
     stored state. That only stops lists older than the binary. After a
     release, a list newer than the binary but older than the latest is
     stopped only by HTTPS to the separate host, which is why the advisory
     also tells users to upgrade. (A bounded expiry, with the standby key
     re-signing the list on a schedule, was considered and not chosen: it
     would take the offline key out on a timer and add a new way for every
     client to fail when a re-signing is late.) The operator never publishes
     a list with a serial lower than the latest one; the publishing
     repository keeps the latest serial.

     Clients that already fetch the revocation list (M1 and later) recover
     without an upgrade. A client older than that does not check
     revocations at all and must upgrade. Either way, a leaked online key
     cannot lock out the standby: an index signed by an online key can never
     revoke or certify anything.
  3. The next zaudit release embeds the new online key, drops the compromised
     one, and keeps the standby key. If the standby key is also compromised,
     none of this helps: every client must upgrade to a release with a new
     standby key, and the advisory says so.
  4. The incident is announced in a published advisory in this repository and
     in the release notes, together with the compromised key id.
- **`--db <path>`** is for development and air-gapped use. If the path is a
  signed `index.json`, it is verified like a download, including the
  revocation-list fetch. If it is a checkout of this repository, zaudit builds
  the index locally, unsigned, and every report says "unsigned local
  database". A checkout is a different trust root: it rests on GitHub and git,
  not on the signing keys. The age check still applies. For a checkout,
  the age is the commit time of its `HEAD`.
- `zaudit db info` prints the index path, `generated` time, `serial`, age,
  signing key id, and the number of advisories. Every audit report (text, JSON,
  SARIF) includes the `generated` time and `serial` it used.

## Audit algorithm

Input: a project directory (default `.`). Output: a list of findings, plus the
dependencies that could not be resolved.

1. **Load the database.** Load and verify the index as described in
   [Index integrity](#index-integrity-m1). Fail closed: no database, a bad
   signature with no usable cache, a rollback, or a cache older than
   `--max-db-age` all exit 2. None of them produce "no findings".
2. **Parse the root manifest.** Parse `build.zig.zon` as ZON data with a ZON
   parser. Never compile or run `build.zig`. Record each dependency's name, url
   or path, hash, lazy flag, and the source span (for SARIF). Validate every
   hash with the [strict hash parsing](#strict-hash-parsing) rules before
   using it in any path or lookup.
3. **Build the graph** (M1 stops at depth 1, M2 goes further). Work queue keyed
   by package hash, so each package is visited once. **On Zig 0.18 and later,
   zaudit models [version selection](#version-selection-zig-018) but never
   drops a pin because of it.** It walks every pinned edge. For each pin that
   an ancestor's choice would replace, it walks and matches the replacement
   too, and it labels the original pin "replaced by version selection, may
   not be built". `zaudit tree` shows both. The Zig version comes from
   `--zig-version` if given (it overrides everything), else from
   `zig version` if Zig is on `PATH`, else from `minimum_zig_version`.
   With `--zig-tree`, zaudit also runs `zig build --print-tree` (argv only, in
   the project directory) and adds what Zig printed to the report. That output
   is **one sample run**: selection can differ between runs, and the command
   fetches in "needed" mode, so lazy subtrees are missing from it. It is never
   used to drop pins, only to confirm which ones Zig used in that run. Its
   output format is for humans and may change.
   - Remote dependency: locate its tree, in this order:
     1. `<root>/zig-pkg/<hash>/` (or `--pkg-dir`)
     2. `$GLOBAL_CACHE/p/<hash>.tar.gz`, reading only the member
        `<hash>/build.zig.zon` without extracting
     3. `$GLOBAL_CACHE/p/<hash>/` (Zig ≤ 0.15)
     4. if `--fetch`: run `zig fetch <url>`, then retry 2. `zig fetch` downloads
        and unpacks, and runs no package code. zaudit's own rules:
        - it spawns the process with an argv array, never through a shell;
        - it runs it with an empty temporary directory as its working
          directory, because `zig fetch` treats its argument as a local path
          first if such a path exists;
        - it passes the URL only if it starts with `https://`, `http://`,
          `git+https://` or `git+http://`, so it can never begin with `-` and
          be read as an option;
        - it compares the hash `zig fetch` prints with the manifest's hash. On
          a mismatch, the dependency is reported as **hash mismatch**, which is
          an error, and the tree is not used.
     5. otherwise mark it **unresolved**. Its own match is still computed from
        the hash, but its children are unknown.

     Then parse that package's `build.zig.zon` and enqueue its dependencies.
   - Path dependency: resolve it relative to the declaring package, then parse
     and enqueue. Path nodes are keyed by their **canonical real path**
     (symlinks resolved), so a cycle or two spellings of one directory are
     visited once. A path dependency declared **inside a remote package** must
     resolve inside that package's root. If it does not (`..`, an absolute
     path, a symlink out), it is rejected and reported, as Zig itself does.
     A path dependency has no package hash, so it can never match by `exact`.
     But it is often a vendored copy of another project, with that project's
     own `build.zig.zon`. So zaudit reads its manifest's `name`, `fingerprint`
     and `version` and matches it at the **`project`** tier, as it would a
     remote package. Its dependencies are walked as usual.
   - Lazy dependency: included and matched like any other. If its tree is not
     present (not yet fetched), it is reported as unresolved, labeled lazy.
4. **Match.** For each remote node, decode the hash (name, version, fingerprint
   id). Normalize the URL. Look up candidate advisories by hash, then by
   project id, then by repository. Evaluate them with the rules in
   [Identity](#identity-of-a-package-in-zaudit). Evaluate SEMVER ranges with
   the OSV algorithm. An advisory whose `withdrawn` is set never matches.
5. **Report.** For each finding: advisory ID, summary, severity, confidence,
   the dependency path from the root (`myapp → web → zhttp`), the manifest
   location that pins it, and the fixed version or versions. Apply ignores from
   the config. Sort by severity, then advisory ID, then package hash, then
   dependency path, so the output is stable from run to run.
6. **Exit code.**
   - 0: no unignored vulnerabilities, and every non-lazy dependency was
     resolved.
   - 1: vulnerabilities found.
   - 2: usage, parse or database error (including a stale database), an
     invalid hash, or a hash mismatch.
   - 3: no vulnerabilities, but **N non-lazy dependencies were not checked**
     because their trees were missing. zaudit never exits 0 in that case, so a
     CI job cannot pass after checking only direct dependencies. Unfetched lazy
     dependencies are listed as a warning. `--strict-unresolved` makes them
     count as unchecked (exit 3) too. `--strict` does that, and also makes
     informational advisories exit 1. Findings on pins labeled "replaced by
     version selection" count like any other finding, and a replaced pin whose
     tree is missing counts as unchecked like any other missing non-lazy
     tree. `--allow-unresolved`
     turns exit 3 back into 0, for local use only.

zaudit trusts the hash in the manifest. It does not re-hash package trees by
default, because Zig verifies the hash when it fetches. Zig does not re-hash a
`zig-pkg/<hash>/` that already exists, though. `--verify` re-computes the hashes
of the trees found in `zig-pkg/`, to catch a tampered local directory. That needs a reimplementation of Zig's hashing, which is planned for
M2.

## CLI

```
zaudit [audit] [DIR]           audit DIR (default .)
    --format text|json|sarif   output format (default text)
    --output FILE              write the report to FILE
    --fetch                    run `zig fetch` for dependencies missing from caches
    --pkg-dir PATH             where to look for fetched packages (default DIR/zig-pkg)
    --db PATH                  use a local signed index.json or a database checkout
    --offline                  never use the network
    --max-db-age DURATION      refuse a database older than this (default 7d)
    --depth N                  limit graph depth (1 = direct dependencies only)
    --ignore ID                ignore an advisory (repeatable)
    --strict-unresolved        unfetched lazy deps count as unchecked (exit 3)
    --strict                   --strict-unresolved, and informational advisories fail too
    --zig-version VER          Zig version to model; overrides `zig version` and minimum_zig_version
    --zig-tree                 also report the tree from one `zig build --print-tree` run (0.18+)
    --allow-unresolved         exit 0 instead of 3 when dependencies were not checked
    --git                      allow cloning repositories to evaluate GIT ranges
zaudit db update               refresh and verify the cached database
zaudit db info                 path, generated time, serial, age, key id, number of advisories
zaudit advisory validate FILE...   check advisories against the schema and policy
zaudit advisory new            scaffold an advisory from a URL or hash
zaudit tree [DIR]              print the resolved dependency graph with hashes
```

Example output:

```
$ zaudit
Database: generated 2027-01-21T04:10:00Z, serial 412 (signed, 6 h old)
Scanned 14 packages (3 direct, 11 transitive, 1 unresolved lazy)

error[ZSA-2027-0001]: Heap buffer overflow in zhttp chunked transfer decoding
  severity:   critical (CVSS 9.8)
  package:    zhttp 0.3.1 (example.com/acme/zhttp)
  match:      exact hash
  via:        myapp -> web -> zhttp
  pinned at:  zig-pkg/web-1.2.0-.../build.zig.zon:14
  fix:        upgrade to >= 0.3.2
  more:       https://github.com/ericsssan/zaudit/blob/main/advisories/example.com/acme/zhttp/ZSA-2027-0001.json

warning: 1 dependency not resolved: tls (lazy, not fetched). Run `zig build --fetch` or `zaudit --fetch`.

1 vulnerability found.
```

Project configuration is in an optional `.zaudit.zon` file next to
`build.zig.zon`:

```zig
.{
    .ignore = .{
        .{ .id = "ZSA-2027-0001", .reason = "we never use chunked bodies", .until = "2027-06-01" },
    },
}
```

An ignore needs a `reason`. After its `until` date it stops applying and zaudit
prints a warning. An ignore can hide a real finding, so a change to
`.zaudit.zon` should get the same review as a change to the code. The Action
lists in its summary every ignore that the audited pull request adds or
extends, and recommends adding `.zaudit.zon` to the project's `CODEOWNERS`.

zaudit is written in Zig and released as static binaries for Linux, macOS and
Windows (x86_64, aarch64). It is also available as a package you can run from
`build.zig`. The binary does not depend on the Zig version a project uses. It
reads every manifest format from 0.11 onwards.

## GitHub Action

`action.yml` lives in this repository (`uses: ericsssan/zaudit@<sha>`). It is a
composite action that:

1. downloads the release binary for the runner, pinned by version and verified
   against a SHA-256 checksum that is **written into `action.yml`** for each
   release and platform, not downloaded next to the binary,
2. by default (`fetch: true`) runs `zig build --fetch` first, so transitive and
   lazy dependencies resolve. This needs Zig on the runner, for example from
   `mlugg/setup-zig`. The action reads `zig version` and picks the flag:
   - **0.18-dev**: exactly `--fetch`, which already fetches everything. Any
     `--fetch=…` form is an unrecognized argument and an error there
     (`Maker.zig`).
   - **0.17**: `--fetch=all`, because a plain `--fetch` there fetches only
     what is needed and skips lazy dependencies.
   - **0.14 to 0.16**: I did not check these in source. The action passes
     `--fetch`. Anything it leaves unfetched shows up as unchecked, because
     the audit step runs with `--strict-unresolved` (next item).
3. runs `zaudit audit --strict-unresolved --format sarif --output zaudit.sarif`.
   With `--strict-unresolved`, a lazy dependency that was not fetched counts as
   unchecked. So a project whose dependencies are all lazy cannot pass with
   `fetch: false`.
4. uploads the result with `github/codeql-action/upload-sarif` so findings
   show in the Security tab and as PR annotations, located at the
   `build.zig.zon` line that pins the dependency (for transitive dependencies,
   at the direct dependency that pulls them in),
5. fails the job on findings (`fail-on: vulnerability`, the default), and also
   whenever zaudit exits 2 (stale or invalid database, hash mismatch) or 3
   (dependencies not checked). Only `fail-on: none` lets those pass, and
   even then the SARIF results stay.

**The Action never passes silently after checking only direct dependencies.**
With `fetch: false`, or when fetching fails for some packages (lazy ones
included), zaudit adds a
SARIF result (rule `zaudit/unresolved`, level `error`) for each dependency it
could not check, plus a summary annotation that reads "N dependencies not
checked". The job fails with exit 3 unless `fail-on: none` is set.

**What `zig build --fetch` runs.** In the Zig 0.17.1 and 0.18.0-dev.1708
source (`lib/compiler/Maker.zig`), `--fetch` puts the build runner in an early
exit mode. It downloads, unpacks and hashes every package, and then exits
before it generates `@dependencies` or compiles `build.zig`. No `build.zig`
from the project or from any dependency is compiled or run. Fetching still
means unpacking archives an attacker may control, and the job holds a
`security-events: write` token. So the fetch runs in its own step. That step
explicitly clears the secrets it could otherwise inherit (`env: GITHUB_TOKEN: ""`,
`ACTIONS_RUNTIME_TOKEN: ""`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN: ""`,
`ACTIONS_ID_TOKEN_REQUEST_URL: ""`). The docs warn that anything the caller
puts in job-level `env` still reaches that step, and that this is the
caller's risk. zaudit and the SARIF upload run in separate steps.

The Action never passes `--depth` or `--allow-unresolved` to zaudit. Exit 3
for unchecked dependencies therefore always applies in CI.

```yaml
on:
  push:
  pull_request:
  schedule: [{ cron: "17 6 * * *" }]   # new advisories show up without a code change
permissions:
  contents: read
  security-events: write
jobs:
  zaudit:
    runs-on: ubuntu-latest
    steps:
      # Pin every action to a full commit SHA. The tag is a comment for humans.
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: mlugg/setup-zig@d1434d08867e3ee9daa34448df10607b98908d29 # v2.2.1
      - uses: ericsssan/zaudit@<commit-sha> # v1.x.y, once released
        with:
          fetch: true              # default
          fail-on: vulnerability   # vulnerability | any | none
```

Inside `action.yml`, the action pins its own dependencies the same way (for
example `github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6`).

SARIF mapping: each advisory becomes a `rule` (id `ZSA-…`, help text from
`details`, `security-severity` from CVSS). Each finding is a `result` whose
`partialFingerprints` combine advisory ID and package hash, so code scanning
deduplicates it across runs. Each result's properties include the match
confidence and the database `serial`.

## Contributing and reviewing advisories

**Who can submit:** anyone, by pull request, but only for vulnerabilities that
are already public or that the maintainer has agreed to publish (see the next
section). Private reports go through the repository's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability).

**Pull request flow:**

1. Run `zaudit advisory new <url-or-hash>`. It fills in repository, name,
   fingerprint, and the known hashes it can see.
2. Write `summary` and `details`, and set ranges and references. Keep the ID
   `ZSA-0000-0000`.
3. CI runs `zaudit advisory validate`, which checks:
   - the vendored OSV schema (with `Zig` and `ZSA`) and the zaudit constraints,
   - that every `id` is unique across the repository (a second file with the
     same ZSA id fails), and that ids are never reused,
   - that hashes parse and their name and fingerprint id agree with
     `zig_name` and `fingerprint`,
   - SemVer syntax, and that ranges are ordered,
   - that referenced URLs are well-formed, and that the commits in a `GIT`
     range exist (a network check, run in CI only),
   - that `package.name` and every `sources` entry are fixed points of
     [URL normalization](#url-normalization), with no `.` or `..` components,
   - that every `fixed_hashes` entry is backed by at least one reference of
     type `FIX`,
   - that the file path matches the package,
   - that the PR template's disclosure checklist is filled in.
4. A maintainer reviews it: is it a real vulnerability (not just a bug)? Is
   the affected range right? Has disclosure been done? Then the maintainer
   assigns the next `ZSA-YYYY-NNNN` and merges. Every merge needs one
   maintainer approval. Advisories found by our own tools need a second
   person.
5. Corrections are ordinary PRs that update `modified`. An advisory that turns
   out to be invalid gets `withdrawn` set. It is never deleted, so its ID stays
   valid.

**Edits that weaken coverage get extra review.** An attacker who wants a
vulnerable version to pass would rather narrow an advisory than delete it. So:

- `advisories/`, `schema/`, the validator, and the CI workflows that build and
  sign the index are covered by `CODEOWNERS`. `main` is protected: changes
  only through PRs, code-owner review required, no force pushes, and status
  checks must pass.
- The coverage check compares each existing advisory in the PR with its
  version on `main`. It uses an **allow-list**: only these changes are free:
  - `modified`, `summary`, `details`, `references` (adding entries),
    `credits`, `aliases`, `related`, `upstream`, `severity`,
  - additions that widen coverage: new entries in `affected_hashes`,
    `affected_commits` or `versions`, an earlier `introduced` or a later
    `fixed` in a `SEMVER` range, removing `informational`,
  - a new `affected[]` entry, **only if** it has no `fixed_hashes`. A new
    entry that carries `fixed_hashes` is weakening, since it could suppress
    matches.
  - `database_specific.disclosure` and `database_specific.review`.

  **Any other change counts as weakening.** That includes, among others:
  `fixed_hashes` added (which applies only to the `affected[]` entry it sits
  in, never to the whole advisory), any change to a `GIT` range's events or
  `repo`, `withdrawn` set, `database_specific.informational`
  added (it turns a vulnerability into a warning), `zig_versions` added or
  narrowed, a range narrowed, an `affected[]` entry removed, entries removed
  from `affected_hashes`, `affected_commits` or `versions`, any change to
  `fingerprint`, `zig_name`, `package.name` or `sources`, and an advisory file
  deleted, moved, or given a new id.
- A weakening PR needs **two approvals by distinct maintainers on the
  current head commit**. Branch protection dismisses stale approvals when new
  commits are pushed. The gate is the **check's pass or fail status**, which
  is a required status check. A label is only a hint for humans.
  - A **maintainer approval** of a PR is defined once, here, and used the
    same way by the PR check and the re-check: a review read from that PR's
    own `pulls/{n}/reviews`, by a reviewer who is in `CODEOWNERS` or has
    write permission on the repository, taking only the latest review per
    reviewer, whose state is `APPROVED` and which is not dismissed. "Latest
    review per reviewer" is taken over reviews in state `APPROVED`,
    `CHANGES_REQUESTED` or `DISMISSED` only; `COMMENTED` and `PENDING`
    reviews are ignored, so a later comment does not hide an approval or a
    change request. The gate
    counts maintainer approvals whose `commit_id` equals the current
    `head.sha`, from distinct reviewers.
- **While the owner is the only maintainer, two approvals are impossible.**
  Until a second maintainer joins, a weakening PR is not merged, unless the
  repository has an explicit, written admin-bypass policy: the owner may
  bypass the check only for a weakening change, must say so in the PR, and
  the bypass is recorded in the merge commit message. There is no silent
  path. **Admins are not exempt by default.** Branch protection on `main`
  has "Do not allow bypassing the above settings" turned on (the setting
  that applies the rules to administrators too). With it on, the owner
  cannot merge a PR whose required check has not passed. Without it, an
  admin could merge any PR without the check, and nothing would record it.
  - **Preferred bypass: a repository ruleset** on `main` with the owner as a
    bypass actor for pull requests only. Each bypass is then one merge,
    and GitHub logs it. Whether a user-owned repository can name the owner
    as a pull-request-only bypass actor is **not verified**; it is an M1
    task to confirm from GitHub's documentation.
  - **Fallback: switching enforcement off for one merge.** Before turning
    the setting off, the owner turns auto-merge off for the repository (or
    confirms that no open PR has it enabled), merges only the one PR, and
    turns the setting back on right after. The PR and merge commit message
    say so.
  - Either way, a scheduled job reads the branch-protection (or ruleset)
    settings and fails, which alerts the owner, when enforcement is off, so
    a bypass window cannot stay open unnoticed.
    - Its credential is not `GITHUB_TOKEN`, which cannot read
      branch-protection or ruleset settings (that needs the
      `Administration: read` permission). It uses the installation token of
      a **second, separate GitHub App** (the monitor App), owned by the
      owner's user account, installed only on this repository, with
      `Administration: read` and nothing else, so the gate App below stays
      minimal. The monitor App's private key is a secret of its own
      environment that only the default branch may use, and only the
      scheduled job uses it. Like the gate App's key, it is rotated, or
      revoked in the App's settings, if it may have leaked.
    - It runs once a day. GitHub disables scheduled workflows in a public
      repository after 60 days without repository activity, and a disabled
      job cannot fail. GitHub e-mails the owner before disabling it; the
      owner re-enables it then, and confirms it is enabled before any
      bypass.
    - It detects a window left open, not a short one: a bypass opened and
      closed between two runs is not seen. Short windows are covered by the
      rules above and by GitHub's log of the bypass or settings change.
- **The gate cannot be forged by name.** A required status check that only
  names a context could be satisfied by anything that can post statuses,
  such as a same-repository PR branch's workflow with `statuses: write` or a
  fork's job with the same name. Ruleset required workflows would avoid
  this, but they are only available to organizations and enterprises, and
  this repository is owned by a user account. They also run only on
  `opened`, `synchronize` and `reopened`, so a status posted after an
  approval would never satisfy them. So the **only** mechanism is an
  App-bound status:
  - A GitHub App owned by the owner's user account, installed only on this
    repository, with `checks: write`, `contents: read`
    and `pull_requests: read`, and nothing else.
  - The App posts a **check run** (Checks API), not a commit status.
    Branch protection on `main` requires that check, with the App selected
    as its only allowed source. A check run or commit status with the same
    name from any other actor does not count.
  - Wherever this document says "the App's check run" (for the gate or the
    re-check), it is found the same way: list `commits/{sha}/check-runs`,
    keep only runs whose `app.id` is the gate App's `app_id` and whose name
    is the check's name, and take the latest one. A run with the same name
    from `GITHUB_TOKEN` (GitHub Actions) or another App never counts.
  - The App's private key is stored as a secret of an environment that only
    the default branch may use. Only jobs that run from `main` (the PR
    check, triggered with `pull_request_target` so it runs `main`'s copy,
    and the `workflow_run` re-check below) can read it. No PR code runs in
    those jobs. The scheduled branch-protection job does not use this key;
    it uses the monitor App above. If the key may have leaked, the owner
    rotates it, or revokes it in the App's settings.
  - Other workflows may still be given `statuses: write`, and a
    same-repository PR branch can always add a workflow that asks for it.
    That cannot be prevented, and it does not matter: such a status does not
    come from the App, so it does not satisfy the required check.
- **What merges is what was checked.** Branch protection requires branches
  to be up to date with `main` before merging, so the validated head is
  rebased or merged on the current `main` and checked again before it can
  merge. The check also compares against the current `main` (below), so a
  change already on `main` cannot hide a weakening one.
- **The check never runs code or workflow definitions from the PR.** It runs
  the validator from `main`. It reads the PR only through the API, as data:
  - It takes `head.sha` from the triggering event. It lists the changed files
    with `compare/{base}...{head.sha}`, and fetches each file's contents at
    that exact commit, never at a branch name.
  - It fails closed if the listing is incomplete. The compare listing is the
    authoritative one, because it is pinned to the exact commits.
    `changed_files` from `pulls/{n}` is checked against it: if the counts
    differ, the check fails. `pulls/{n}/files` is capped at 3000 files and is
    used only as a cross-check. The compare API's own file limit is not yet
    verified (it is believed to be 300 files per page, with paging), and
    verifying it is an M1 task; until it is, any listing that might be
    truncated fails the check and asks for a smaller PR.
  - Before it posts the check run, it re-reads `pulls/{n}` and checks that
    `head.sha` still equals the commit it validated. If not, it posts nothing,
    and the run for the new head decides.
  - It never puts `github.event.pull_request.*` or `github.event.workflow_run.*`
    values, or PR file names, into a shell command or a `${{ }}` expression
    inside `run:`. They are passed as environment variables, or read inside
    the validator process.
  - Parsed JSON has limits: at most 1 MiB per file and at most 64 levels of
    nesting. Anything larger fails the check.
  - It does not use `actions/cache`, does not use artifacts from other runs,
    and has no access to the release environment or the signing keys. Its
    `GITHUB_TOKEN` can read contents and pull requests, and nothing else. The
    App, through its own short-lived installation token, posts the check run.
- **Re-checking after a review.** A `pull_request_review` workflow runs from
  the PR's merge ref (`refs/pull/N/merge`), so the PR controls its contents,
  and from forks it gets only a read-only token. It is therefore used only as
  a trigger. It does nothing, and the PR may change it freely. A
  `workflow_run` re-check job on the default branch reacts to it:
  - It trusts nothing in the event payload except the triggering run's id.
    It does not use `workflow_run.pull_requests` (it is empty for runs from
    forks) or `workflow_run.head_branch` (the PR's author chooses it). It
    finds PRs through the API by listing the pull requests for the run's
    head commit (`commits/{sha}/pulls`). That can return zero, one or
    several PRs. It re-checks every **open** PR in that list whose current
    `head.sha` (read from `pulls/{n}`) equals the commit, each on its own.
    If there is none, it posts nothing; a maintainer re-runs the check by
    hand. Whether `commits/{sha}/pulls` lists PRs for a commit that exists
    only in a fork is **not verified**; until it is, a fork PR may need that
    manual re-run.
  - It applies the gate with **maintainer approvals** as defined above,
    counting only those whose `commit_id` equals that current `head.sha`,
    from distinct maintainers: the latest non-dismissed `APPROVED` review
    per maintainer. Older approvals do not count, even if GitHub has not
    dismissed them yet.
  - The re-check is split in two jobs. A first job (`find`) finds the PR
    numbers (above) and exposes them as a JSON list in the job output
    `prs`. Before applying any limit, it keeps a PR only if, read from that
    PR's own `pulls/{n}/reviews`, it has a review of **any state**
    (approved, changes requested, commented or dismissed) by a maintainer
    (as defined above) whose `commit_id` equals the commit. This filter is
    broader than the gate on purpose: when approvals are withdrawn
    (dismissed, or replaced by changes requested), the dismissed or new
    review still has that `commit_id`, so the PR is still re-checked and the
    old success is replaced by a failure; dropping it would leave the PR
    mergeable. Anyone can open many PRs whose head is a public commit, but
    only maintainers can create reviews, so a PR passes the filter only if a
    maintainer reviewed it at that commit, and an attacker cannot fill the
    list. The filter does not look at check runs: a success is per commit,
    not per PR, so it would keep every PR on a commit that already has one.
    If more than a matrix allows (256) remain, `find` fails closed: the App
    posts a failure check run on that commit, which, since the gate is per
    commit, fails the check for every PR on that commit until a maintainer
    handles it, and the job fails visibly, with the count and commit in the
    job summary.
    The re-check job declares `needs: find`, is skipped with
    `if: needs.find.outputs.prs != '[]'` (zero PRs posts nothing instead of
    failing on an empty matrix), and runs once per PR with
    `matrix.pr` taken from that list. Its concurrency group is
    `recheck-pr-${{ matrix.pr }}`, since the `needs` output is the whole
    list. The number is an integer read from the API, never from the event
    payload.
  - The `pull_request_target` check and the re-check for the same PR share
    that concurrency group (the PR check uses
    `recheck-pr-${{ github.event.pull_request.number }}`), with
    `cancel-in-progress: false`, so they never
    post at the same time. Each also re-reads `head.sha` and the approvals
    just before posting, so an older pass cannot overwrite a newer fail.
  - GitHub keeps at most one pending run per concurrency group: a newer
    pending run replaces an older pending one. So not every event produces
    its own post. A dropped pending run is harmless, because each run
    re-reads the PR's head, approvals and files when it starts, and the
    run that is kept sees state at least as new as the dropped one would
    have.
  - It reads the PR's files through the API under the same rules as above,
    never artifacts or outputs from the triggering run, and posts the check
    run through the App.
  - Where `workflow_run` is not available, a maintainer re-runs the check by
    hand after approving.
- The published index is built and signed only by CI from `main` (see
  [Index integrity](#index-integrity-m1)). A merged PR is the only way to
  change it.

**Notifying the package maintainer:** before merging, the package maintainer is
told about the advisory and given a chance to correct ranges, unless they
published the advisory themselves.

**Informational advisories** (for example `unmaintained`) need evidence: an
archived repository, a statement from the maintainer, or no response to two
contact attempts over 90 days.

## Disclosure policy

This database must never be the first public place where a security bug in
someone else's package is named.

- An advisory for a vulnerability that is **not yet public** is accepted only
  after the maintainer has been told **privately**: through GitHub private
  vulnerability reporting, the address in the project's `SECURITY.md`, or the
  maintainer's email. A public issue or a Ziggit post does not count.
- It is published when the first of these happens:
  - the maintainer releases a fix or a public advisory,
  - the maintainer agrees to publication,
  - 90 days have passed since the private report, the maintainer has been
    told the date, and they have not asked for an extension. We grant
    reasonable extensions.
- An advisory is staged in private until then, as a draft security advisory in
  this repository, not in a public branch or PR.
- **Findings from scanners, zbc included, are leads, not advisories.** A
  person confirms each one by hand and reproduces it, and only then reports it
  privately. Then it follows the same timeline. Batch scans of popular
  packages (M4) report only counts publicly ("N packages scanned, M reported
  privately"), never package names, until the individual advisories are
  published.
- `database_specific.disclosure` records the dates (reported privately,
  maintainer acknowledged, made public). The validator requires
  `reported_privately` unless a reference shows the maintainer published it
  first.

## Limitations

- **No registry means identity is partly heuristic.** The URL, name and
  version are what the maintainer declared. A package can be republished under
  a new URL, or a fork can keep the original fingerprint. Exact hashes are the
  only fully reliable match, which is why advisories list them where they can.
- **Forks with a new fingerprint match nothing.** Zig asks forks to generate
  a new fingerprint, so a fork that still contains the vulnerable code has a
  new project id. It does not match the original's advisory by project. It
  does not match by `url` either, because it has a fingerprint that differs.
  Only `exact` hashes catch it, and only when the fork's files are
  byte-identical. Each known fork needs its own `affected[]` entry.
- **`zig build --fork=<dir>` is invisible.** `--fork` (present in 0.17.1 and
  0.18-dev; reportedly added in 0.16, which I did not check) replaces a
  package across the whole tree with a local directory, as a command-line
  argument only. zaudit cannot see it, so it audits the pinned package, not the
  fork that is actually built.
- **Versions are self-declared.** Many Zig packages never bump `version`
  (`0.0.0` everywhere), or depend on a commit tarball. For those, only exact
  hashes and commits work, and an advisory has to enumerate them.
- **Different `paths` give different hashes.** The same source with a
  different `paths` filter hashes differently. Version and project-id matching
  covers that case, but exact-hash matching does not.
- **Transitive resolution needs the packages locally.** zaudit reads cached or
  fetched trees. Without `zig build --fetch` or `zaudit --fetch`, it can only
  see direct dependencies and the lazy ones that were already fetched. It says
  so, and exits 3 rather than 0.
- **`build.zig` can do anything.** zaudit only sees dependencies declared in
  manifests. A `build.zig` that downloads code itself, uses system libraries
  (`linkSystemLibrary`), or vendors sources is invisible to it. A Zig package
  that wraps a C library needs its own advisory, with the C library's CVE in
  `upstream` or `aliases`. A CVE in the C library does not flow through
  automatically.
- **No reachability analysis.** Unlike govulncheck, zaudit does not check
  whether the affected function is called. `modules` and `functions` are
  displayed, not used to filter results. Filtering is possible later, using the
  compiler or zbc's call graph.
- **The Zig toolchain and std are out of scope** at first. Vulnerabilities in
  the compiler or standard library would need an advisory type keyed by Zig
  version, which `database_specific.zig_versions` leaves room for.
- **Not valid OSV, not ingested elsewhere yet.** Until OSV registers the
  `Zig` ecosystem and the `ZSA` prefix, the records fail upstream OSV
  validation and OSV.dev does not aggregate them. The GitHub Advisory
  Database has no Zig ecosystem, so GitHub would have to add one. Neither is
  under our control.
- **Format churn.** The manifest, hash and cache layout changed in 0.11, 0.14
  and 0.16. zaudit has to track Zig releases, and reading data (not running
  Zig) means it can fall behind the compiler.
- **It starts empty.** The database is only useful once it has advisories, and
  seeding has to follow the disclosure policy, so it will be slow.

## Milestones

Each one is tracked as a GitHub issue under the "Roadmap" issue.

- **M1: advisory format, validator, audit of direct dependencies.** Vendored
  OSV schema with `Zig` and `ZSA` added, zaudit schema, `zaudit advisory
  validate` (including id uniqueness and the allow-list coverage check), the
  user-owned GitHub App whose status is the required check, the
  `workflow_run` re-check after reviews, the offline standby key and one-way
  revocation with a minimum revocation-list serial embedded in the binary,
  verifying the compare API's file limit and whether `commits/{sha}/pulls`
  lists PRs for a commit that exists only in a fork, whether a user-owned
  repository's ruleset can name the owner as a pull-request-only bypass
  actor, the scheduled branch-protection check, the ossf/osv-schema proposal
  to register `Zig` and `ZSA`, CODEOWNERS and branch protection, CI for this
  repository, a signed `index.json` with `generated` and `serial`, rollback
  refusal and the `--max-db-age` limit in the client, `db info`, `zaudit
  audit` with text and JSON output, strict hash parsing and decoding, URL
  normalization with the test vectors above, and fictional fixture
  advisories and tests. M1 does not walk transitive dependencies. It still
  prints "transitive dependencies not checked" and exits 3 when the project
  has remote dependencies, unless `--allow-unresolved` or an explicit
  `--depth 1` is given.
- **M2: transitive dependencies.** Graph walk through `zig-pkg/`, global-cache
  tarballs and the pre-0.16 cache. Zig 0.18 version selection, modeled but
  never used to drop pins ("replaced by version selection, may not be
  built"), and `--zig-tree` as a one-run sample. `--fetch` with argv-only spawning, an empty working
  directory, a URL scheme allow-list, and a hash check. Path dependencies
  keyed by real path, with the package-root containment check. Unresolved and lazy reporting, exit
  code 3, dependency paths in output, `zaudit tree`, `--verify`.
- **M3: GitHub Action + SARIF.** `--format sarif` (including
  `zaudit/unresolved` results), `action.yml` with `fetch: true` by default,
  Zig-version-aware fetch flags, `--strict-unresolved`, binary checksums
  pinned in `action.yml`, all actions pinned by commit SHA, release binaries
  with checksums, and scheduled-run documentation.
- **M4: seed advisories with zbc scans.** Pick popular packages, run zbc,
  triage by hand, report privately, publish after the policy's timeline. In
  public, only aggregate numbers until each advisory is published.
- **M5: OSV export so others can ingest.** Follow the M1 proposal through to
  registration of `Zig` and `ZSA`, then publish an OSV-compatible feed
  (all.zip plus per-ID JSON, like RustSec's) for OSV.dev to import. The
  feed is signed with the M1 key, and Sigstore signing is optional. Ask
  GitHub to add a Zig ecosystem to the Advisory Database. Only GitHub can
  do that. Until it does, the advisories can reach GitHub users only through
  the zaudit Action's SARIF results, not through Dependabot.
