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

zaudit relies on the following facts, read from the Zig 0.17.1 and
0.18.0-dev source (`lib/std/Build/Package.zig`,
`lib/compiler/Maker/{Manifest,Fetch}.zig`).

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
  local dependency has no hash in the manifest. Zig derives one from the path
  (`Hash.initPath`, name and version `P`).
- `url` may be an archive (`.tar.gz`, `.tgz`, `.tar.xz`, `.tar.zst`, `.zip`) or
  `git+http(s)://…#<ref>`. `zig fetch --save` resolves a git ref to a commit and
  stores it after `#`.
- `lazy = true` means the package is fetched only when `build.zig` calls
  `b.lazyDependency`. The manifest still holds its `url` and `hash`, so zaudit
  can match a lazy dependency without fetching it.
- `paths` filters which files are part of the package and its hash.
- `fingerprint` is a `u64`. The low 32 bits are a random **id** chosen when the
  package is created. The high 32 bits are the CRC32 of `name`. A fork is
  expected to regenerate it, so the fingerprint identifies a lineage, not a
  location. Since 0.16, `zig build` refuses dependencies without a fingerprint.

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

### Where fetched packages live

| Zig | location |
|-----|----------|
| 0.11 to 0.15 | extracted tree in `$GLOBAL_CACHE/p/<hash>/` |
| 0.16+ | extracted tree in `<project>/zig-pkg/<hash>/` (override: `--pkg-dir`), plus a canonical recompressed `$GLOBAL_CACHE/p/<hash>.tar.gz` whose entries are prefixed with `<hash>/` |

`$GLOBAL_CACHE` is `ZIG_GLOBAL_CACHE_DIR`, or the `global_cache_dir` that
`zig env` reports. `zig build --fetch` downloads every dependency, lazy ones
included, without building. `zig fetch <url>` downloads one package and prints
its hash.

There is no lockfile. Each package's `build.zig.zon` pins its own direct
dependencies by hash, so the hashes form a Merkle DAG: the root manifest plus
the cached manifests of each dependency give the full transitive graph.

## Identity of a package in zaudit

Zig has no central registry, so a package has no name that any authority
assigns. zaudit identifies an **affected package** by three things, all
recorded in the advisory:

1. **Repository** (the OSV `package.name`): the canonical source location,
   normalized to `host/owner/repo` with no scheme, no `.git`, no ref, lowercase
   host. Example: `github.com/acme/zhttp`. Known archive URL shapes are mapped
   back to the repository: GitHub `/archive/…`, Codeberg/Forgejo
   `/archive/…`, GitLab `/-/archive/…`, SourceHut `/archive/…`, and
   `git+https://…#ref`. Mirrors and renamed repositories are listed as extra
   `sources`.
2. **Project id**: the Zig `name` plus fingerprint. This survives URL changes
   and mirrors, and it is readable from any dependency hash.
3. **Versions**: SemVer ranges over the declared `version`, plus, where known,
   the exact package hashes and git commits that are affected.

When zaudit sees a dependency, it computes a **match** against each advisory and
reports how strong it is:

| confidence | rule |
|------------|------|
| `exact` | the dependency hash appears in the advisory's `affected_hashes` |
| `project` | the project id (name + fingerprint id from the hash) matches, and the declared version is in an affected range |
| `commit` | the URL is `git+…#<commit>`, the repository matches, and the commit is in the advisory's enumerated `affected_commits` (or in a `GIT` range when `--git` allows a clone) |
| `url` | only the normalized repository matches, and the version from the hash is in range. This applies to packages without a fingerprint or with a legacy multihash |

Hashes listed with `fixed_hashes` are never reported, even if a range would
match. That covers backported fixes that kept the old version string.

Why not use the hash alone? Every new release, and every change to `paths`,
gives a new hash, so a hash-only database could not cover versions it had never
seen. Why not the URL alone? URLs differ for the same code (tag tarball, commit
tarball, git URL, mirror), and a URL can serve different content over time. The
project id plus version covers the common case. Exact hashes make the record
precise. The repository gives humans and OSV a stable name.

## Advisory format

Advisories are **OSV 1.9 JSON**, stored as-is. We do not invent a format and
then convert it, so the files we review are the files we publish. Zig-specific
data lives in the fields OSV reserves for that: `ecosystem_specific` and
`database_specific`.

- `id`: `ZSA-YYYY-NNNN` (Zig Security Advisory). A new advisory is submitted as
  `ZSA-0000-0000`, and a maintainer assigns the number at merge (as RustSec
  does). `ZSA` is not yet a registered OSV prefix (see M5). Until it is, the
  records are valid OSV but are not aggregated by OSV.dev.
- `affected[].package.ecosystem`: `Zig` (proposed to OSV in M5).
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
            { "introduced": "0000000000000000000000000000000000000000" },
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

```
advisories/<host>/<owner>/<repo>/ZSA-YYYY-NNNN.json
schema/zaudit-osv.schema.json        # OSV schema + zaudit constraints
docs/                                # this file, CONTRIBUTING, policy
```

- One file per advisory, under the normalized repository of its first affected
  package. Advisories covering several packages are rare, but are allowed.
- On every merge to `main`, CI builds a single `index.json`: every advisory
  plus lookup tables keyed by project id, repository, and exact hash. It
  publishes the index as a release asset and on GitHub Pages, together with a
  SHA-256 checksum. M5 adds a minisign or Sigstore signature.
- `zaudit` downloads the index into `$XDG_CACHE_HOME/zaudit/` (or the
  platform equivalent) and refreshes it when it is older than 24 hours.
  `--db <path>` points at a local checkout or index, for offline use and
  for testing. `--offline` never touches the network.
- The tool and the data are released separately. A new advisory needs no new
  binary.

## Audit algorithm

Input: a project directory (default `.`). Output: a list of findings, plus the
dependencies that could not be resolved.

1. **Load the database.** Read the cached index (refresh it unless
   `--offline`). Fail closed: if there is no database, exit with an error, not
   "no findings".
2. **Parse the root manifest.** Parse `build.zig.zon` as ZON data with a ZON
   parser. Never compile or run `build.zig`. Record each dependency's name, url
   or path, hash, lazy flag, and the source span (for SARIF).
3. **Build the graph** (M1 stops at depth 1, M2 goes further). Work queue keyed
   by package hash, so each package is visited once:
   - Remote dependency: locate its tree, in this order:
     1. `<root>/zig-pkg/<hash>/` (or `--pkg-dir`)
     2. `$GLOBAL_CACHE/p/<hash>.tar.gz`, reading only the member
        `<hash>/build.zig.zon` without extracting
     3. `$GLOBAL_CACHE/p/<hash>/` (Zig ≤ 0.15)
     4. if `--fetch`: run `zig fetch <url>` (it downloads and verifies the hash,
        and runs no package code), then retry 2
     5. otherwise mark it **unresolved**. Its own match is still computed from
        the hash, but its children are unknown.

     Then parse that package's `build.zig.zon` and enqueue its dependencies.
   - Path dependency: resolve it relative to the declaring package, then parse
     and enqueue. A path dependency is part of the project, so it is never
     matched against advisories by itself, but its dependencies are.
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
   the config. Sort by severity, then ID.
6. **Exit code.** 0: no unignored vulnerabilities. 1: vulnerabilities found. 2:
   usage, parse or database error. With `--strict`, unresolved dependencies and
   informational advisories also give 1.

zaudit trusts the hash in the manifest. It does not re-hash package trees by
default, because Zig already verifies the hash when fetching. `--verify`
re-computes hashes of the trees found in `zig-pkg/`, to catch a tampered local
directory. That needs a reimplementation of Zig's hashing, which is planned for
M2.

## CLI

```
zaudit [audit] [DIR]           audit DIR (default .)
    --format text|json|sarif   output format (default text)
    --fetch                    run `zig fetch` for dependencies missing from caches
    --pkg-dir PATH             where to look for fetched packages (default DIR/zig-pkg)
    --db PATH                  use a local database checkout or index.json
    --offline                  never use the network
    --depth N                  limit graph depth (1 = direct dependencies only)
    --ignore ID                ignore an advisory (repeatable)
    --strict                   unresolved deps and informational advisories fail too
    --git                      allow cloning repositories to evaluate GIT ranges
zaudit db update               refresh the cached database
zaudit db info                 path, age, number of advisories, checksum
zaudit advisory validate FILE...   check advisories against the schema and policy
zaudit advisory new            scaffold an advisory from a URL or hash
zaudit tree [DIR]              print the resolved dependency graph with hashes
```

Example output:

```
$ zaudit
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
prints a warning.

zaudit is written in Zig and released as static binaries for Linux, macOS and
Windows (x86_64, aarch64). It is also available as a package you can run from
`build.zig`. The binary does not depend on the Zig version a project uses. It
reads every manifest format from 0.11 onwards.

## GitHub Action

`action.yml` lives in this repository (`uses: ericsssan/zaudit@v1`). It is a
composite action that:

1. downloads the release binary for the runner, pinned by version and verified
   against the published SHA-256 checksum,
2. optionally runs `zig build --fetch` first (`fetch: true`; this needs Zig on
   the runner, for example from `mlugg/setup-zig`), so transitive and lazy
   dependencies resolve,
3. runs `zaudit audit --format sarif --output zaudit.sarif`,
4. uploads the result with `github/codeql-action/upload-sarif` so findings
   show in the Security tab and as PR annotations, located at the
   `build.zig.zon` line that pins the dependency (for transitive dependencies,
   at the direct dependency that pulls them in),
5. fails the job when there are findings, unless `fail-on: none`.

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
      - uses: actions/checkout@v4
      - uses: ericsssan/zaudit@v1
        with:
          fetch: false
          fail-on: vulnerability   # vulnerability | any | none
```

SARIF mapping: each advisory becomes a `rule` (id `ZSA-…`, help text from
`details`, `security-severity` from CVSS). Each finding is a `result` whose
`partialFingerprints` combine advisory ID and package hash, so code scanning
deduplicates it across runs.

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
   - the OSV schema and the zaudit constraints,
   - that hashes parse and their name and fingerprint id agree with
     `zig_name` and `fingerprint`,
   - SemVer syntax, and that ranges are ordered,
   - that referenced URLs are well-formed, and that the commits in a `GIT`
     range exist (a network check, run in CI only),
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
- **Versions are self-declared.** Many Zig packages never bump `version`
  (`0.0.0` everywhere), or depend on a commit tarball. For those, only exact
  hashes and commits work, and an advisory has to enumerate them.
- **Different `paths` give different hashes.** The same source with a
  different `paths` filter hashes differently. Version and project-id matching
  covers that case, but exact-hash matching does not.
- **Transitive resolution needs the packages locally.** zaudit reads cached or
  fetched trees. Without `zig build --fetch` or `zaudit --fetch`, it can only
  see direct dependencies and the lazy ones that were already fetched.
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
- **Not ingested elsewhere yet.** Until OSV accepts a `Zig` ecosystem and the
  `ZSA` prefix, OSV.dev does not aggregate these records. The GitHub Advisory
  Database has no Zig ecosystem, so GitHub would have to add one. Neither is
  under our control.
- **Format churn.** The manifest, hash and cache layout changed in 0.11, 0.14
  and 0.16. zaudit has to track Zig releases, and reading data (not running
  Zig) means it can fall behind the compiler.
- **It starts empty.** The database is only useful once it has advisories, and
  seeding has to follow the disclosure policy, so it will be slow.

## Milestones

Each one is tracked as a GitHub issue under the "Roadmap" issue.

- **M1: advisory format, validator, audit of direct dependencies.** zaudit-OSV
  schema, `zaudit advisory validate`, CI for this repository, `index.json`
  build, `zaudit audit --depth 1` with text and JSON output, hash decoding, URL
  normalization, fictional fixture advisories and tests.
- **M2: transitive dependencies.** Graph walk through `zig-pkg/`, global-cache
  tarballs and the pre-0.16 cache, `--fetch`, unresolved and lazy reporting,
  dependency paths in output, `zaudit tree`, `--verify`.
- **M3: GitHub Action + SARIF.** `--format sarif`, `action.yml`, release
  binaries with checksums, scheduled-run documentation.
- **M4: seed advisories with zbc scans.** Pick popular packages, run zbc,
  triage by hand, report privately, publish after the policy's timeline. In
  public, only aggregate numbers until each advisory is published.
- **M5: OSV export so others can ingest.** Propose the `Zig` ecosystem and
  the `ZSA` prefix to ossf/osv-schema, then publish an OSV-compatible feed
  (all.zip plus per-ID JSON, like RustSec's) for OSV.dev to import, and
  sign the index. Ask GitHub to add a Zig ecosystem to the Advisory Database.
  Only GitHub can do that. Until it does, the advisories can reach GitHub
  users only through the zaudit Action's SARIF results, not through
  Dependabot.
