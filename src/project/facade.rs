//! Project facade: the opened-project wrapper and its loader-only open.

use std::collections::BTreeMap;
use std::path::Path;

use crate::engine::analysis::{AnalysisSummary, Xref};
use crate::error::Result;
use crate::format::loader::RawOptions;
use crate::project::annotate::Annotate;
use crate::project::open::{DebugOptions, OpenInputs, read_open_inputs, reload_binary};
use crate::project::query::Query;
use crate::project::snapshot::{LoaderSnapshot, Snapshot, Source};
use crate::project::store;
use crate::scan::strings::StringHit;

/// Outcome counts from stored snapshot rows, without decoding.
///
/// `functions` is the layout count, `blocks`/`insns` sum the stored block
/// and boundary rows, and `xrefs`/`strings` are the stored row counts: the
/// rebuild replays each boundary to exactly one instruction and carries the
/// row vectors over unchanged, so this equals a full open's
/// [`Analysis::summary`](crate::engine::analysis::Analysis::summary).
fn summary_of_hit(
    functions: &[crate::engine::analysis::FunctionLayout],
    xrefs: &[Xref],
    strings: &[StringHit],
) -> AnalysisSummary {
    AnalysisSummary {
        functions: functions.len(),
        blocks: functions.iter().map(|f| f.blocks.len()).sum(),
        insns: functions
            .iter()
            .map(|f| f.blocks.iter().map(|b| b.insns.len()).sum::<usize>())
            .sum(),
        xrefs: xrefs.len(),
        strings: strings.len(),
    }
}

/// Outcome of [`Project::open_loader_only`]: either a decode-free
/// cache-hit view or a fully analyzed project.
///
/// Loader-only commands (`sections`, `symbols`, `search-bytes`, `bytes`,
/// `headers`, `strings`, `annotations-export`, `stats`, and the
/// `load`/`project_info` summaries) serve from either variant with
/// byte-identical JSON: a hit skips instruction re-decode entirely, while a
/// stale or missing snapshot falls back to the full open. Both sides are
/// boxed: each holds the mapped binary bytes, so an inline enum would carry
/// hundreds of bytes per value.
#[derive(Debug)]
pub enum LoaderOpened {
    /// Cache hit: serving needs no instruction decode (see [`LoaderSnapshot`]).
    Cached(Box<LoaderSnapshot>),
    /// Stale or missing snapshot: fully analyzed, same as [`Project::open`].
    Fresh(Box<Project>),
}

impl LoaderOpened {
    /// Borrow the read-only query view over either variant.
    ///
    /// Cache hits and fresh opens serve byte-identical JSON through the
    /// shared [`Source`] implementation.
    #[must_use]
    pub fn query(&self) -> Query<'_, dyn Source> {
        match self {
            LoaderOpened::Cached(p) => Query::new(p.as_ref()),
            LoaderOpened::Fresh(p) => Query::new(&p.snapshot),
        }
    }
}

/// Opened analysis project: binary plus its cached analysis and annotations.
///
/// Thin wrapper over one [`Snapshot`]: the open constructors live here;
/// reads go through [`Project::query`], writes through
/// [`Project::annotate`], and identity/persistence stays on the snapshot.
/// The binary file is only ever read; all persistence (analysis snapshot,
/// renames, comments, function seeds) goes to the `redb` sidecar at
/// [`Snapshot::db_path`], written solely by [`Snapshot::save`] and the
/// annotation/seed setters.
///
/// Former `Project` methods moved, mostly unchanged, to one view each.
/// `p.`-prefixed call sites become `p.query().`, `p.annotate().`, or
/// `p.snapshot().`:
///
/// | Old | New |
/// |---|---|
/// | `p.project_info()`, `p.stats_json()`, `p.headers_json()`, … (all reads) | `p.query().…` |
/// | `p.query_strings*()` | `p.query().strings*()` |
/// | `p.query_xrefs*()` | `p.query().xrefs*()` |
/// | `p.query_diagnostics()` | `p.query().diagnostics()` |
/// | `p.query_flirt_hints*()` | `p.query().flirt_hints*()` |
/// | `p.rename_function()`, `p.set_comment()`, `p.define_func()`, … (all writers) | `p.annotate().…` |
/// | `p.annotate(addr, rename, comment)` | `p.annotate().set(addr, rename, comment)` |
/// | `p.save()`, `p.path()`, `p.binary()`, … (identity/persistence) | `p.snapshot().…` |
/// | `p.snapshot_fresh()` | `p.snapshot().is_fresh()` |
/// | `binscout::Page`, `binscout::StringsFilter`, row types, `MAX_*` caps | `binscout::protocol::Page`, `binscout::protocol::StringsRequest`, `binscout::project::query::…` |
#[derive(Debug)]
pub struct Project {
    pub(crate) snapshot: Snapshot,
}

impl Project {
    /// Borrow the underlying snapshot: every read and write lives there.
    #[must_use]
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Borrow the read-only query view over this project's snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, Snapshot> {
        self.snapshot.query()
    }

    /// Borrow the write view over this project's snapshot: renames,
    /// comments, seeds, and imports.
    #[must_use]
    pub fn annotate(&mut self) -> Annotate<'_> {
        Annotate::new(&mut self.snapshot)
    }

    /// [`Snapshot::open`] with an optional explicit DB path (`None` = sidecar).
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_any(binary: &Path, db: Option<&Path>) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_any(binary, db)?,
        })
    }

    /// Open a supported container binary (ELF/PE/Mach-O/COFF/LE) with the default
    /// sidecar DB. See [`Snapshot::open`] for the cache and error contract.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open(path)?,
        })
    }

    /// [`Snapshot::open_with_db`]: explicit DB path (keeps fixture dirs clean).
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_with_db(binary: &Path, db_path: &Path) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_with_db(binary, db_path)?,
        })
    }

    /// [`Snapshot::open_with_db_and_debug`]: explicit DB path plus debug inputs.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_with_db_and_debug(
        binary: &Path,
        db_path: &Path,
        debug: &DebugOptions,
    ) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_with_db_and_debug(binary, db_path, debug)?,
        })
    }

    /// [`Snapshot::open_raw`]: raw blob with explicit mapping plus explicit DB path.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`].
    pub fn open_raw(binary: &Path, db_path: &Path, opts: RawOptions) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_raw(binary, db_path, opts)?,
        })
    }

    /// [`Snapshot::open_fat`]: the selected slice of a fat Mach-O binary plus
    /// explicit DB path.
    ///
    /// # Errors
    /// Same as [`Snapshot::open`], plus [`crate::error::Error::Invalid`] when fat input
    /// has no usable selection (missing, unknown, or ambiguous).
    pub fn open_fat(binary: &Path, db_path: &Path, fat_arch: &str) -> Result<Self> {
        Ok(Self {
            snapshot: Snapshot::open_fat(binary, db_path, fat_arch)?,
        })
    }

    /// Open for loader-only commands, skipping instruction re-decode on a
    /// cache hit.
    ///
    /// Shares the [`Project::open_with_db`] cache identity (content hash
    /// plus SHA-256 and size, loader mapping, explicit debug inputs,
    /// analysis revision) over an
    /// explicit DB path. A matching snapshot returns
    /// [`LoaderOpened::Cached`]: the binary plus stored counts, strings,
    /// annotations, and seeds, with outcome counts derived from the stored
    /// layouts instead of a rebuilt analysis. A stale or missing snapshot
    /// returns [`LoaderOpened::Fresh`]: a fully analyzed project identical
    /// to [`Project::open_with_db`]. Reads never save or create the sidecar;
    /// only [`Snapshot::save`] and the annotation/seed setters write, and
    /// only the sidecar.
    ///
    /// # Errors
    /// Same as [`Project::open_with_db`].
    pub fn open_loader_only(
        binary: &Path,
        db_path: &Path,
        raw: Option<RawOptions>,
        fat_arch: Option<&str>,
        debug: &DebugOptions,
    ) -> Result<LoaderOpened> {
        let inputs = read_open_inputs(binary, db_path, raw, fat_arch, debug)?;
        let OpenInputs {
            bytes,
            hash,
            sha256,
            size,
            mapping,
            cached,
            debug,
        } = inputs;
        match cached {
            Some(store::Snapshot::Hit(hit)) => {
                // A hit always confirms SHA-256 up front; recompute
                // defensively if it ever arrives empty rather than caching a
                // wrong identity.
                let sha256 = if sha256.is_empty() {
                    crate::protocol::sha256_hex(&bytes)
                } else {
                    sha256
                };
                let loaded = reload_binary(bytes, raw, fat_arch, &debug.inputs)?;
                let store::Loaded {
                    functions,
                    xrefs,
                    strings,
                    diagnostics,
                    annotations,
                    seeds,
                    meta,
                    ..
                } = *hit;
                let summary = summary_of_hit(&functions, &xrefs, &strings);
                Ok(LoaderOpened::Cached(Box::new(LoaderSnapshot {
                    path: binary.to_path_buf(),
                    db_path: db_path.to_path_buf(),
                    content_hash: hash,
                    content_sha256: sha256,
                    size,
                    binary: loaded,
                    summary,
                    diagnostics: diagnostics.len(),
                    diagnostics_truncated: meta.diagnostics_truncated,
                    diagnostics_omitted: meta.diagnostics_omitted,
                    inferred_truncated: meta.inferred_truncated,
                    inferred_omitted: meta.inferred_omitted,
                    strings,
                    annotations,
                    func_seeds: seeds,
                    mapping,
                })))
            }
            Some(store::Snapshot::Stale {
                meta: stale_meta,
                annotations,
                seeds,
            }) => Ok(LoaderOpened::Fresh(Box::new(Self {
                snapshot: Snapshot::reanalyze(
                    binary,
                    db_path,
                    bytes,
                    raw,
                    fat_arch,
                    debug,
                    hash,
                    sha256,
                    size,
                    Some(stale_meta),
                    annotations,
                    seeds,
                )?,
            }))),
            Some(store::Snapshot::Miss) | None => Ok(LoaderOpened::Fresh(Box::new(Self {
                snapshot: Snapshot::reanalyze(
                    binary,
                    db_path,
                    bytes,
                    raw,
                    fat_arch,
                    debug,
                    hash,
                    sha256,
                    size,
                    None,
                    BTreeMap::new(),
                    BTreeMap::new(),
                )?,
            }))),
        }
    }
}

/// Machine-readable lift coverage for `arch`, without opening a binary.
///
/// Families publish the same mnemonic slices the [`crate::decode::ir`] dispatch
/// predicates consult, with explicit implemented/partial/unmapped status
/// plus the engine-wide limitations; unknown mnemonics stay fallback NOP
/// with a warning. With a range, use [`Query::ir_coverage_at`], which
/// adds per-range `decoded`/`lifted`/`unlifted` counts from actual lifts.
#[must_use]
pub fn ir_coverage(arch: crate::arch::Arch) -> serde_json::Value {
    serde_json::to_value(crate::decode::ir::coverage(arch)).expect("coverage serializes")
}
