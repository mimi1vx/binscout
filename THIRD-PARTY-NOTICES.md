# Third-party notices

binscout is dual-licensed MIT OR Apache-2.0 (see `LICENSE-MIT` and
`LICENSE-APACHE`). Files listed below are exceptions: they are ported from
an Apache-2.0-only upstream and remain under Apache-2.0 only. They are not
relicensed under MIT, and no MIT claim applies to them. The `Cargo.toml`
package license field stays `MIT OR Apache-2.0` for binscout as a whole.

## zword

- Project: zword (`sai2fast/zword`)
- Repository: https://github.com/sai2fast/zword
- Pinned commit: `677004211c47316c364cd8c55f1bbac34f1e187e` (2026-12-11)
- License: Apache-2.0 only — full text in that commit's `LICENSE` file

Ported files appear in this crate under Apache-2.0 terms with attribution
to the pinned zword commit above. At the time this notice was added the
ports below were planned but not yet landed; the steps that land them
must update this list to reflect the files actually present.

| binscout file | zword source | Status / issue |
|---|---|---|
| `src/decode/ident.rs` | `src/ident.rs` | Landed — rsdbg-zword-reuse-epic-bdrn.4 (S3) |
| `src/format/demangle_swift.rs` | `src/demangle_swift.rs` | Landed — rsdbg-zword-reuse-epic-bdrn.5 (S4) |
