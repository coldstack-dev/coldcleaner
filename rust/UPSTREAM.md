# Rust dependency sources

The [CLI](Cargo.toml) is part of Coldcleaner and uses the project's
[MIT license](../LICENSE). The source export contains no dependency archives
or compiled binaries. Cargo fetches 67 external packages from [crates.io](https://crates.io/)
for the locked graph, including 12 direct dependencies.

The [lockfile](Cargo.lock) pins versions and archive checksums. Its SHA-256 is
`2eb5511f9e0213a0cd2b7d7271a9fa717816e69497fb19c4756f947ac4c98be5`.
The `dependency_licenses` entries in [release-check.json](../release-check.json)
record each crate's declared license by name and version. Legacy Cargo
license alternatives separated by a slash are recorded as `OR`.

For a binary distribution, check the packages built for the target and
include their applicable license texts and notices. In particular,
`unicode-ident` includes `LICENSE-UNICODE` in addition to its MIT or Apache
terms. The bundled SQLite source is inside `libsqlite3-sys`.
