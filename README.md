# zaudit

Security advisories and a dependency audit for Zig packages (`build.zig.zon`).

> **Status: pre-alpha.** There are no advisories yet. The advisory format
> ([schema/](schema/)) and `zaudit advisory validate` exist; `zaudit audit` does
> not yet. This repository holds the design ([docs/DESIGN.md](docs/DESIGN.md))
> and the [roadmap](https://github.com/ericsssan/zaudit/issues?q=is%3Aissue+Roadmap).

## Goal

Zig has a package manager (`build.zig.zon`, `zig fetch`) but no advisory
database and no audit tool. OSV and the GitHub Advisory Database have no Zig
ecosystem, and Dependabot does not read `build.zig.zon`. zaudit aims to fill
that gap with two things:

- **An advisory database**: OSV-format JSON files in this repository, one per
  advisory (`ZSA-YYYY-NNNN`), covering Zig packages identified by repository,
  Zig name and fingerprint, version ranges, and exact package hashes.
- **`zaudit`, a command** that reads your `build.zig.zon`, follows dependency
  hashes transitively through `zig-pkg/` and the Zig global cache, and reports
  dependencies with known advisories. It never runs `build.zig`.

Planned after that: a GitHub Action with SARIF output, advisories seeded from
[zbc](https://github.com/ericsssan/zbc) scans of popular packages, and an OSV
export so OSV.dev and other scanners can ingest the database.

## Planned usage

```sh
zaudit                     # audit the project in the current directory
zaudit --format sarif      # for code scanning
zaudit advisory validate advisories/**/*.json
```

## Building

zaudit needs Zig 0.17.1.

```sh
zig build                  # builds zig-out/bin/zaudit
zig build test             # unit tests
zig-out/bin/zaudit advisory validate testdata/advisories/valid
```

`zaudit advisory validate` takes advisory files and directories. It never
follows symlinks: a symlink given directly as an argument is refused ("not a
regular file"), and advisory trees must not contain symlinks (to files or to
directories), since each one is reported as an error. FIFOs and other special
files are refused the same way. The summary counts these separately from the
advisories checked, and any of them makes the exit status 1.

## Disclosure

This database is never the first public place a vulnerability in someone else's
package is named. Vulnerabilities that are not yet public are reported privately
to the package maintainer first, and published only after a fix, the
maintainer's agreement, or a 90-day deadline the maintainer was told about. To
report something to us, use this repository's private vulnerability reporting
(Security tab), not a public issue. See
[Disclosure policy](docs/DESIGN.md#disclosure-policy).

## License

MIT
