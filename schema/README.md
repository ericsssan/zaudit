# Schemas

`zaudit advisory validate` checks every advisory against both files here. Both
are embedded in the zaudit binary at build time.

## osv-1.9.3+zig.schema.json

A vendored copy of the OSV 1.9.3 JSON schema, from
<https://github.com/ossf/osv-schema/blob/v1.9.3/validation/schema.json>
(SHA-256 of the upstream file: `4b5ab684f113172a8f3fc0e16a967d7e391ab0910a01e2413d6c3c922484a901`).

Exactly three changes were made, and nothing else:

1. `$defs.prefix.pattern`: `ZSA` added to the list of database prefixes.
2. `$defs.ecosystemName.enum`: `Zig` added.
3. `$defs.ecosystemWithSuffix.pattern`: `Zig` added to the list of ecosystems.

Until `Zig` and `ZSA` are registered upstream, upstream OSV tools reject
zaudit advisories. See "Advisory format" in [docs/DESIGN.md](../docs/DESIGN.md).

To check the changes, download the upstream file and diff it against this one.

## zaudit.schema.json

zaudit's own constraints, applied to the whole advisory on top of the OSV
schema: the `ZSA-YYYY-NNNN` id, the `Zig` ecosystem, and the
`ecosystem_specific` and `database_specific` fields described in
docs/DESIGN.md. Unknown `ecosystem_specific` fields are rejected.

## Supported JSON Schema keywords

zaudit has its own small JSON Schema (2020-12) validator. It supports the
keywords these two files use, and refuses to load a schema that uses any other
keyword, so a schema change can never be silently ignored. `format` is
asserted for `uri` and `date-time`. `pattern` uses an ECMA-262 subset
(classes, groups, alternation, `? * + {n,m}`, `^ $`, `\d \w \s`),
matched in linear time.
