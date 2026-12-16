//! Row types, byte helpers, and read caps for paged queries.
//!
//! [`FuncMeta`], [`CallNode`], [`SliceNode`], [`XrefRow`], [`StringXref`],
//! [`StringRow`], [`BytesAs`], [`BytesEndian`], and [`BytesView`] are the
//! serializable rows every list endpoint serves; the `bytes_*` helpers and
//! the `MAX_*` caps bound the raw-byte views they decode.

use std::collections::BTreeMap;
use std::path::Path;

use crate::decode::disasm::{Disassembler, Insn, PartialDisasm, resolve_const_pair};
use crate::engine::analysis::{
    Analysis, BlockSummary, StringsFilter, Xref, XrefKind, import_index, import_slots,
};
use crate::error::{Error, Result};
use crate::format::loader::{BinaryFormat, LoadedBinary};
use crate::project::open::read_input_bytes;
use crate::project::snapshot::{LoaderSnapshot, Snapshot, Source};
use crate::project::store;
use crate::project::store::Annotation;
use crate::protocol::ProjectInfo;
use crate::protocol::addr_pair;
use crate::protocol::{
    Page, WIRE_PROTOCOL, clip_limit, mint_page_token, page_envelope, resolve_page_offset,
};
use crate::scan::search::{ByteMatch, BytePattern};
use crate::scan::strings::{Encoding, StringHit};
use crate::version;

pub mod rows;

mod bytes;
mod scanners;

pub use rows::{
    BytesAs, BytesEndian, BytesView, CallNode, FuncMeta, MAX_COVERAGE_MNEMONICS, MAX_RANGE_BYTES,
    MAX_STRING_XREFS, SliceNode, StringRow, StringXref, XrefRow,
};

/// Filters for [`crate::project::query::Query::functions_filtered`]: every present field must match.
///
/// `query` is a case-insensitive substring over the rename-resolved display
/// name (functions with no name never match a query). `caller` keeps the
/// functions that call the function containing that address; `callee` keeps
/// the functions called by the function containing that address. `range`
/// keeps functions whose entry lies in the inclusive bounds (normalized so
/// `lo <= hi`). An anchor address lying in no function matches nothing.
#[derive(Debug, Clone, Default)]
pub struct FunctionFilter {
    /// Case-insensitive name substring; `None` disables the filter.
    pub query: Option<String>,
    /// Keep callers of the function containing this address.
    pub caller: Option<u64>,
    /// Keep callees of the function containing this address.
    pub callee: Option<u64>,
    /// Keep functions with `entry` in `lo..=hi`.
    pub range: Option<(u64, u64)>,
}

/// Render-time listing context: name and string indexes built once per
/// read so per-row enrichment stays cheap.
///
/// A pure derived view over the project: building it writes nothing, and
/// the rows it annotates are never persisted.
/// Owned cache-key inputs for one entry (see
/// [`crate::engine::decompile::KeyInputs`], which borrows these).
struct DecompileKeyInputs {
    callee_names: Vec<(u64, Option<String>)>,
    protos: Vec<(u64, String)>,
}

struct EnrichCtx<'a> {
    /// First symbol-table name per code address.
    symbols: BTreeMap<u64, &'a str>,
    /// First import name per resolved call-pointer address.
    imports: BTreeMap<u64, &'a str>,
    /// Import slot map (see [`import_slots`](crate::engine::analysis::import_slots)).
    slots: BTreeMap<u64, usize>,
    /// Recovered string spans as `(start, end, value)`, in address order.
    spans: Vec<(u64, u64, &'a str)>,
}

/// Read-only view over one data source: every list/render query lives here.
///
/// Borrowed from [`Snapshot`], [`crate::project::snapshot::LoaderSnapshot`], or
/// [`crate::LoaderOpened`] via their `query()` constructors; the generic impl serves both backends
/// from the sealed [`Source`] trait, while the [`Snapshot`] impl holds the
/// analysis-level reads a cache hit cannot serve.
#[derive(Debug)]
pub struct Query<'a, S: ?Sized + Source = Snapshot> {
    source: &'a S,
}

// `Clone`/`Copy` stay unconditional: derive would bound `S: Clone`, but the
// view is cheaply copyable for every source.
impl<S: Source + ?Sized> Clone for Query<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S: Source + ?Sized> Copy for Query<'_, S> {}

impl<'a, S: Source + ?Sized> Query<'a, S> {
    pub(crate) fn new(source: &'a S) -> Self {
        Self { source }
    }

    /// Extracted strings, filtered then paged (the `strings` command query).
    ///
    /// Same rows on both backends: the stored snapshot rows through the
    /// shared filter, no decoded analysis involved.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings(&self, filter: &StringsFilter) -> Result<Vec<StringHit>> {
        crate::engine::analysis::filter_string_hits(self.source.strings(), filter)
    }

    /// Stamp `page` with the pinned-pagination token continuing it on
    /// this snapshot (see [`crate::protocol::Page::page_token`]).
    fn stamp_page_token<T>(&self, page: &mut Page<T>) {
        let offset = page.next_offset.unwrap_or(page.offset);
        page.page_token = Some(mint_page_token(
            self.source.content_hash(),
            crate::engine::analysis::ANALYSIS_REVISION,
            offset,
        ));
    }

    /// Effective strings filter for a possibly pinned request: with a
    /// token, the token's offset wins (validated against this
    /// snapshot and `requested_start`); without one, the requested
    /// start (or the filter's own) applies as before.
    fn pinned_filter<'f>(
        &self,
        filter: &'f StringsFilter,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<std::borrow::Cow<'f, StringsFilter>> {
        let effective = match page_token {
            Some(token) => resolve_page_offset(
                Some(token),
                requested_start,
                self.source.content_hash(),
                crate::engine::analysis::ANALYSIS_REVISION,
            )?,
            None => requested_start.unwrap_or(filter.start),
        };
        Ok(if effective == filter.start {
            std::borrow::Cow::Borrowed(filter)
        } else {
            let mut owned = filter.clone();
            owned.start = effective;
            std::borrow::Cow::Owned(owned)
        })
    }

    /// Extracted strings, filtered then paged under the protocol-1 envelope.
    ///
    /// Default `strings` output on the CLI and MCP surfaces: `total` is
    /// the exact filtered count and `items` holds the requested page.
    /// The page carries a pinned-pagination token for its next page.
    ///
    /// # Errors
    /// Same as [`Query::strings`].
    pub fn strings_envelope(&self, filter: &StringsFilter) -> Result<Page<StringHit>> {
        self.strings_envelope_pinned(filter, None, None)
    }

    /// [`Query::strings_envelope`] with an optional pinned-pagination
    /// token: when `page_token` is present it must bind this snapshot
    /// (else typed [`Error::Invalid`] "stale page token"), and it
    /// determines the page offset unless `requested_start` repeats it.
    ///
    /// # Errors
    /// Same as [`Query::strings`], plus [`Error::Invalid`] for a
    /// malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_envelope_pinned(
        &self,
        filter: &StringsFilter,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringHit>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let total = crate::engine::analysis::count_string_hits(self.source.strings(), &filter)?;
        let items = crate::engine::analysis::filter_string_hits(self.source.strings(), &filter)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }

    /// Decoded-view strings: `strings --decode` over an in-memory transform.
    ///
    /// Same rows on both backends: re-extracted over a per-segment decoded
    /// copy, strictly read-only.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_decoded(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
    ) -> Result<Vec<StringHit>> {
        let hits = crate::engine::analysis::decoded_string_hits(self.source.binary(), decode);
        crate::engine::analysis::filter_string_hits(&hits, filter)
    }

    /// Decoded-view strings under the protocol-1 envelope.
    ///
    /// Same page on both backends; see [`Query::strings_decoded`].
    /// The page carries a pinned-pagination token for its next page.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`].
    pub fn strings_decoded_envelope(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
    ) -> Result<Page<StringHit>> {
        self.strings_decoded_envelope_pinned(filter, decode, None, None)
    }

    /// [`Query::strings_decoded_envelope`] with an optional
    /// pinned-pagination token; see [`Query::strings_envelope_pinned`]
    /// for the token semantics.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`], plus [`Error::Invalid`] for
    /// a malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_decoded_envelope_pinned(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringHit>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let hits = crate::engine::analysis::decoded_string_hits(self.source.binary(), decode);
        let total = crate::engine::analysis::count_string_hits(&hits, &filter)?;
        let items = crate::engine::analysis::filter_string_hits(&hits, &filter)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }

    /// Agent-facing summary; always JSON-serializable.
    #[must_use]
    pub fn project_info(&self) -> ProjectInfo {
        let s = self.source.summary();
        let (mode, base) = match self.source.mapping() {
            store::StoredMapping::Auto => ("auto".to_string(), None),
            store::StoredMapping::Explicit { base, .. } => ("raw".to_string(), Some(*base)),
            store::StoredMapping::Fat { .. } => ("fat".to_string(), None),
        };
        ProjectInfo {
            binary: self.source.path().display().to_string(),
            db_path: self.source.db_path().display().to_string(),
            version: version().to_string(),
            protocol: WIRE_PROTOCOL,
            mode,
            base,
            arch: crate::arch::arch_name(self.source.binary().arch).to_string(),
            format: store::format_name(self.source.binary().format).to_string(),
            entry: self.source.binary().entry,
            content_hash: self.source.content_hash(),
            size: self.source.size(),
            supported: true,
            reason: None,
            functions: s.functions,
            blocks: s.blocks,
            insns: s.insns,
            xrefs: s.xrefs,
            strings: s.strings,
            annotations: self
                .source
                .annotations()
                .values()
                .filter(|a| !a.is_empty())
                .count(),
            diagnostics: self.source.diagnostics_count(),
            diagnostics_truncated: self.source.diagnostics_truncated(),
            diagnostics_omitted: self.source.diagnostics_omitted(),
            inferred_truncated: self.source.inferred_truncated(),
            inferred_omitted: self.source.inferred_omitted(),
            analysis_revision: crate::engine::analysis::ANALYSIS_REVISION,
            debug_funcs: self.source.binary().debug_funcs.len(),
        }
    }
    /// Storage stats for the project: binary size plus sidecar DB size
    /// and the same analysis counts as [`Query::project_info`].
    ///
    /// Opens without saving like the other read paths; `db_size` is `0`
    /// when no sidecar exists yet. The `stats` CLI/MCP surface reports
    /// this verbatim so operators see the cost of a cached snapshot.
    /// Includes the SHA-256 content identity plus the stale-annotation
    /// drop count and warning (see [`Snapshot::stale_warning`]).
    ///
    /// # Errors
    /// [`Error::Storage`] when the sidecar exists but cannot be statted.
    pub fn stats_json(&self) -> Result<serde_json::Value> {
        let s = self.source.summary();
        let db_size = store::db_file_size(self.source.db_path())?;
        let (mode, (base, base_hex)) = match self.source.mapping() {
            store::StoredMapping::Auto => {
                ("auto".to_string(), crate::protocol::opt_addr_pair(None))
            }
            store::StoredMapping::Explicit { base, .. } => (
                "raw".to_string(),
                crate::protocol::opt_addr_pair(Some(*base)),
            ),
            store::StoredMapping::Fat { .. } => {
                ("fat".to_string(), crate::protocol::opt_addr_pair(None))
            }
        };
        let (entry, entry_hex) = crate::protocol::opt_addr_pair(self.source.binary().entry);
        Ok(serde_json::json!({
            "binary": self.source.path().display().to_string(),
            "db_path": self.source.db_path().display().to_string(),
            "version": version(),
            "protocol": WIRE_PROTOCOL,
            "mode": mode,
            "base": base,
            "base_hex": base_hex,
            "arch": crate::arch::arch_name(self.source.binary().arch),
            "format": store::format_name(self.source.binary().format),
            "entry": entry,
            "entry_hex": entry_hex,
            "content_hash": self.source.content_hash(),
            "content_hash_hex": crate::protocol::addr_hex(self.source.content_hash()),
            "content_sha256": self.source.ensure_sha256()?,
            "size": self.source.size(),
            "db_size": db_size,
            "functions": s.functions,
            "blocks": s.blocks,
            "insns": s.insns,
            "xrefs": s.xrefs,
            "strings": s.strings,
            "annotations": self.source.annotations().values().filter(|a| !a.is_empty()).count(),
            "annotations_dropped": self.source.stale_annotations_dropped(),
            "stale_warning": self.source.stale_warning(),
            "diagnostics": self.source.diagnostics_count(),
            "diagnostics_truncated": self.source.diagnostics_truncated(),
            "diagnostics_omitted": self.source.diagnostics_omitted(),
            "inferred_truncated": self.source.inferred_truncated(),
            "inferred_omitted": self.source.inferred_omitted(),
            "analysis_revision": crate::engine::analysis::ANALYSIS_REVISION,
            "debug_funcs": self.source.binary().debug_funcs.len(),
        }))
    }
    /// On-demand header metadata: triage staples plus file hashes.
    ///
    /// Re-reads the binary file and parses its container headers via
    /// [`crate::format::headers::headers_of`] (PE mitigations/Rich/imphash/PDB,
    /// ELF interpreter/needed/RELRO/NX/PIE, Mach-O load commands/codesign,
    /// plus `sha256` and `md5`). Computed on demand, never persisted:
    /// reads never save or create the sidecar, and unparseable inputs
    /// degrade to `null` fields rather than errors. See
    /// `docs/book/src/json-protocol.md` for the shape.
    ///
    /// # Errors
    /// [`Error::Storage`] when the binary cannot be re-read, [`Error::Limit`]
    /// past the input budget (see [`crate::format::loader::MAX_INPUT_BYTES`]).
    pub fn headers_json(&self) -> Result<serde_json::Value> {
        let bytes = read_input_bytes(self.source.path())?;
        let sha256 = self.source.sha256_for(&bytes)?;
        Ok(crate::format::headers::headers_of(
            &bytes,
            self.source.binary(),
            sha256,
        ))
    }
    /// Imports plus exports plus symbol-table code addresses for symbol views.
    ///
    /// Ordinal-only imports carry `ordinal` plus `unresolved: true`;
    /// C++ imports/exports/symbols carry `demangled` when [`crate::format::loader::demangle_cpp`]
    /// recognizes the mangling. Resolved imports carry the call pointer in
    /// `address`/`address_hex`: the `__stubs`/`__auth_stubs` entry on
    /// Mach-O, the IAT slot on PE, the GOT slot on ELF; every other import
    /// row carries null on both sides. `symbols` holds
    /// one `{name, address, address_hex}` row per defined text symbol
    /// (locals included), deduplicated by address; empty for raw blobs
    /// and LE images, which have no symbol tables.
    #[must_use]
    pub fn symbols_json(&self) -> serde_json::Value {
        serde_json::json!({ "imports": self.source.binary().imports, "exports": self.source.binary().exports, "symbols": self.source.binary().symbols })
    }
    /// Section table in file order: name, virtual address, in-memory size,
    /// file offset/size of the raw bytes, Shannon entropy, and permissions.
    ///
    /// `vaddr` is the flat virtual address the loader mapped the section at
    /// (PE: `IMAGE_BASE + RVA`, so `.text` at RVA `0x1000` in a
    /// `0x400000`-based image lives at `0x401000`); `file_off` locates the
    /// section's raw bytes in the file. `entropy` is the Shannon entropy of
    /// the file-backed bytes in bits per byte (0–8; `0.0` for virtual-only
    /// sections): values over ~7.2 with a tiny import table mark a
    /// possibly-packed section. Raw blobs have no table and report
    /// an empty array.
    #[must_use]
    pub fn sections_json(&self) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = self
            .source
            .binary()
            .sections
            .iter()
            .map(|s| {
                let (vaddr, vaddr_hex) = addr_pair(s.vaddr);
                serde_json::json!({
                    "name": s.name, "vaddr": vaddr, "vaddr_hex": vaddr_hex, "size": s.size,
                    "file_off": s.file_off, "file_size": s.file_size,
                    "entropy": s.entropy(),
                    "readable": s.readable, "writable": s.writable,
                    "executable": s.executable,
                })
            })
            .collect();
        serde_json::Value::Array(rows)
    }
    /// Search mapped file bytes for a literal/wildcard pattern, paged.
    ///
    /// `pattern` is whitespace-separated full-byte tokens, each two hex
    /// digits or a `??` wildcard (see [`BytePattern::parse`]). `section`
    /// keeps matches fully inside a file-backed section of that exact name;
    /// `range` is half-open `[lo, hi)` over match VAs. Rows order by virtual
    /// address with overlapping matches included, under the protocol-1
    /// [`Page`] envelope; `total` is exact and may require a full bounded
    /// scan. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on malformed/overlong patterns and empty ranges,
    /// [`Error::NotFound`] when `section` names no section,
    /// [`Error::Limit`] past the per-request scan budget.
    pub fn search_bytes(
        &self,
        pattern: &str,
        section: Option<&str>,
        range: Option<(u64, u64)>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<ByteMatch>> {
        let parsed = BytePattern::parse(pattern)?;
        let (total, items) = crate::scan::search::run(
            self.source.binary(),
            &parsed,
            section,
            range,
            offset,
            clip_limit(limit),
        )?;
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Export renames, comments, and function seeds as a portable JSON
    /// interchange document.
    ///
    /// The document carries the format revision, the binary's SHA-256 plus
    /// size, the effective loader mapping, the sorted non-empty annotation
    /// rows, and the sorted seed rows (excluded rows included);
    /// host paths and analysis snapshots are excluded. Strictly read-only:
    /// no sidecar is created or modified. Fails explicitly past the
    /// interchange size cap instead of emitting an unimportable document.
    ///
    /// # Errors
    /// [`Error::Limit`] past annotation, seed, or document budgets,
    /// [`Error::Storage`] on encoding failure.
    pub fn export_annotations(&self) -> Result<String> {
        crate::project::annotations::build_document(
            self.source.ensure_sha256()?,
            self.source.size(),
            self.source.mapping(),
            self.source.annotations(),
            self.source.func_seeds(),
        )
    }
}

impl Snapshot {
    /// Borrow the read-only query view over this snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, Snapshot> {
        Query::new(self)
    }
}

impl LoaderSnapshot {
    /// Borrow the read-only query view over this cache-hit snapshot.
    #[must_use]
    pub fn query(&self) -> Query<'_, LoaderSnapshot> {
        Query::new(self)
    }
}

impl Query<'_, Snapshot> {
    /// Borrow the cached analysis backing every analysis-level query.
    ///
    /// [`crate::project::diff`] pairs whole analyses through this; transports use
    /// the serialized rows instead.
    #[must_use]
    pub fn analysis(&self) -> &Analysis {
        self.source.analysis()
    }

    /// Path of the analyzed binary.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.source.path()
    }

    /// Parsed binary headers, segments, and symbols.
    #[must_use]
    pub fn binary(&self) -> &LoadedBinary {
        self.source.binary()
    }

    /// All annotations keyed by address.
    #[must_use]
    pub fn annotations(&self) -> &BTreeMap<u64, Annotation> {
        self.source.annotations()
    }

    /// Rename-resolved display name of a known function entry, if any.
    #[must_use]
    pub fn function_name(&self, entry: u64) -> Option<String> {
        self.source.function_name(entry)
    }

    /// Hex SHA-256 of the binary bytes, computing it on first use.
    ///
    /// # Errors
    /// [`Error::Storage`] when the binary cannot be re-read or no longer
    /// matches the opened identity.
    pub fn ensure_sha256(&self) -> Result<&str> {
        self.source.ensure_sha256()
    }

    /// Binary size in bytes the analysis was taken over.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.source.size()
    }

    /// Loader mapping this source was opened with.
    #[must_use]
    pub fn mapping(&self) -> &store::StoredMapping {
        self.source.mapping()
    }

    /// Seed row at `addr` as JSON (`mode`/`excluded`, with `addr` twins).
    ///
    /// Absent rows report `mode: null, excluded: false`, mirroring
    /// [`Query::annotation_json`].
    #[must_use]
    pub fn seed_json(&self, addr: u64) -> serde_json::Value {
        let (addr_json, addr_hex) = addr_pair(addr);
        match self.source.func_seeds().get(&addr) {
            Some(s) => serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "mode": s.mode.map(|m| m.as_str()),
                "excluded": s.excluded,
            }),
            None => serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "mode": null,
                "excluded": false,
            }),
        }
    }
    /// Disassemble `len` bytes at `va` with the binary's architecture.
    ///
    /// Returns the valid prefix plus `error_at` for the first bad opcode
    /// (`None` when the whole range decodes); cap overruns are still
    /// errors. Rows carry the resolved import name when the instruction
    /// calls through an import slot or stub (see
    /// [`crate::engine::analysis::XrefKind::Import`]), plus the render-time
    /// `target_name`/`comment`/`string` listing annotations (see
    /// [`Insn`]). Serializes as
    /// `{"insns": [...], "error_at": null|{...}}`.
    ///
    /// # Errors
    /// Same as [`Query::bytes_at`], plus [`Error::Limit`] on cap overrun.
    pub fn disasm_at(&self, addr: u64, len: usize) -> Result<PartialDisasm> {
        let bytes = self.bytes_at(addr, len)?;
        let mut partial = self
            .source
            .binary()
            .arch
            .disassembler()
            .disasm_range_partial(&bytes, addr)?;
        let ctx = self.enrich_ctx();
        let mut prev: Option<Insn> = None;
        for insn in &mut partial.insns {
            self.enrich_insn(&ctx, insn, prev.as_ref());
            prev = Some(insn.clone());
        }
        Ok(partial)
    }
    /// Function rows with annotation renames resolved, ordered by entry.
    #[must_use]
    pub fn functions_resolved(&self, offset: usize, limit: usize) -> Vec<serde_json::Value> {
        self.functions_filtered(&FunctionFilter::default(), offset, limit)
    }
    /// Function rows with annotation renames resolved, filtered then paged.
    ///
    /// Every present [`FunctionFilter`] field must match; filtering happens
    /// before paging so `offset`/`limit` apply to the matching rows. Rows
    /// carry the full `calls` target array (unbounded for large callers);
    /// the CLI/MCP `functions` default output is
    /// [`Query::functions_envelope`], which wraps the same matches in
    /// the protocol-1 [`Page`] envelope with compact `calls_count` rows
    /// instead.
    #[must_use]
    pub fn functions_filtered(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Vec<serde_json::Value> {
        self.matching_function_entries(filter)
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|entry| {
                let (entry_json, entry_hex) = addr_pair(entry);
                let f = &self.source.analysis().functions[&entry];
                serde_json::json!({
                    "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
                    "name": self.source.function_name(entry),
                    "blocks": f.blocks.len(), "insns": f.insn_count(), "calls": self.source.analysis().calls_of(entry),
                    "noreturn": f.noreturn,
                })
            })
            .collect()
    }
    /// Exact count of [`Query::functions_filtered`] matches, before paging.
    ///
    /// Lets agents learn the function count without paging to the end;
    /// [`Query::functions_envelope`] reports this as `total`.
    #[must_use]
    pub fn count_functions_filtered(&self, filter: &FunctionFilter) -> usize {
        self.matching_function_entries(filter).len()
    }
    /// Filtered function matches under the protocol-1 [`Page`] envelope.
    ///
    /// Default `functions` output on the CLI and MCP surfaces: `total` is
    /// the exact match count and rows are compact — `calls_count` replaces
    /// the unbounded `calls` target array, so the page stays bounded for
    /// arbitrarily large callers. Direct callees remain one `callees`
    /// query away (`depth` 1). The [`Query::functions_filtered`] bare
    /// array keeps the `calls` array unchanged. The page carries a
    /// pinned-pagination token for its next page.
    #[must_use]
    pub fn functions_envelope(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Page<serde_json::Value> {
        let mut page = self.functions_envelope_at(filter, offset, limit);
        self.stamp_page_token(&mut page);
        page
    }

    /// [`Query::functions_envelope`] with an optional
    /// pinned-pagination token: when `page_token` is present it must
    /// bind this snapshot (else typed [`Error::Invalid`] "stale page
    /// token"), and it determines the offset unless `offset` repeats
    /// it.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a malformed, stale, or
    /// offset-mismatched `page_token`.
    pub fn functions_envelope_pinned(
        &self,
        filter: &FunctionFilter,
        offset: Option<usize>,
        limit: usize,
        page_token: Option<&str>,
    ) -> Result<Page<serde_json::Value>> {
        let offset = resolve_page_offset(
            page_token,
            offset,
            self.source.content_hash(),
            crate::engine::analysis::ANALYSIS_REVISION,
        )?;
        let mut page = self.functions_envelope_at(filter, offset, limit);
        self.stamp_page_token(&mut page);
        Ok(page)
    }

    fn functions_envelope_at(
        &self,
        filter: &FunctionFilter,
        offset: usize,
        limit: usize,
    ) -> Page<serde_json::Value> {
        let matched = self.matching_function_entries(filter);
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|entry| {
                let (entry_json, entry_hex) = addr_pair(entry);
                let f = &self.source.analysis().functions[&entry];
                serde_json::json!({
                    "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
                    "name": self.source.function_name(entry),
                    "blocks": f.blocks.len(), "insns": f.insn_count(),
                    "calls_count": self.source.analysis().calls_count(entry),
                    "noreturn": f.noreturn,
                })
            })
            .collect();
        page_envelope(total, offset, limit, items)
    }
    /// Full function detail: blocks with instructions in address order.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry. The result carries both `entry` (the canonical
    /// function entry) and `containing_entry` (the entry containing `addr`),
    /// plus `query_addr` echoing the address the caller passed.
    /// Instruction rows carry the render-time `target_name`/`comment`/
    /// `string` listing annotations (see [`Insn`]).
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_detail(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let ctx = self.enrich_ctx();
        let blocks: Vec<serde_json::Value> = f
            .blocks
            .values()
            .map(|b| {
                let (start, start_hex) = addr_pair(b.start);
                let (end, end_hex) = addr_pair(b.end());
                let mut prev: Option<Insn> = None;
                let mut insns = b.insns.clone();
                for insn in &mut insns {
                    self.enrich_insn(&ctx, insn, prev.as_ref());
                    prev = Some(insn.clone());
                }
                serde_json::json!({
                    "id": b.id(entry), "start": start, "start_hex": start_hex,
                    "end": end, "end_hex": end_hex,
                    "insns": insns, "succs": f.successors(b.start),
                })
            })
            .collect();
        let (entry_json, entry_hex) = addr_pair(f.entry);
        let (_, containing_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "id": f.id(), "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": containing_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "name": self.source.function_name(entry),
            "blocks": blocks, "edges": f.edges(),
            "inferred_edges": f.inferred_edges(),
            "calls": self.source.analysis().calls_of(entry),
            "noreturn": f.noreturn,
        }))
    }
    /// Compact function metadata: entry, rename-resolved name, and counts.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. `calls` is
    /// the direct-callee count, never the target array, so metadata stays
    /// bounded for arbitrarily large functions.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_meta(&self, addr: u64) -> Result<FuncMeta> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        Ok(FuncMeta {
            id: f.id(),
            entry,
            name: self.source.function_name(entry),
            blocks: f.blocks.len(),
            insns: f.insn_count(),
            calls: self.source.analysis().calls_count(entry),
            reasons: f.reason_list(),
            inferred_edges: f.inferred_len(),
            noreturn: f.noreturn,
        })
    }
    /// Block summaries of one function ordered by block start, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. Rows come
    /// from [`Analysis::blocks_page`](crate::engine::analysis::Analysis::blocks_page),
    /// so only the selected page is materialized; `total` is the block
    /// count read without building rows.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn func_blocks_page(
        &self,
        addr: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Page<BlockSummary>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let total = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?
            .blocks
            .len();
        let items = self
            .source
            .analysis()
            .blocks_page(entry, offset, limit)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Instructions of one function-owned block in address order, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. `block`
    /// must be a block start belonging to that function: a foreign block
    /// (or any non-start address) is [`Error::NotFound`], never a silent
    /// cross-function read. Rows come from
    /// [`Analysis::block_insns`](crate::engine::analysis::Analysis::block_insns),
    /// so only the selected page is cloned; `total` is the instruction
    /// count read without cloning rows. Each row carries the render-time
    /// `target_name`/`comment`/`string` listing annotations (see
    /// [`Insn`]); `adrp` pairs split by a page boundary resolve from the
    /// page's own rows only.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function, or when
    /// `block` is not a block of that function.
    pub fn func_block_insns_page(
        &self,
        addr: u64,
        block: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Page<Insn>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let total = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?
            .blocks
            .get(&block)
            .ok_or_else(|| Error::NotFound(format!("block {block:#x} in function {entry:#x}")))?
            .insns
            .len();
        let mut items = self
            .source
            .analysis()
            .block_insns(entry, block, offset, limit)
            .ok_or_else(|| Error::NotFound(format!("block {block:#x} in function {entry:#x}")))?;
        let ctx = self.enrich_ctx();
        let mut prev: Option<Insn> = None;
        for insn in &mut items {
            self.enrich_insn(&ctx, insn, prev.as_ref());
            prev = Some(insn.clone());
        }
        Ok(page_envelope(total, offset, limit, items))
    }
    /// CFG of one function: block nodes plus `(from, to)` block edges.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry. The result carries both `entry` (the canonical
    /// function entry) and `containing_entry` (the entry containing `addr`),
    /// plus `query_addr` echoing the address the caller passed.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn cfg_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let f = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let nodes: Vec<serde_json::Value> = f
            .blocks
            .values()
            .map(|b| {
                let (start, start_hex) = addr_pair(b.start);
                let (end, end_hex) = addr_pair(b.end());
                serde_json::json!({
                    "start": start, "start_hex": start_hex,
                    "end": end, "end_hex": end_hex,
                    "insns": b.insns.len(), "succs": f.successors(b.start),
                })
            })
            .collect();
        let (_, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(
            serde_json::json!({ "entry": entry, "entry_hex": entry_hex, "containing_entry": entry, "containing_entry_hex": entry_hex, "query_addr": query_json, "query_addr_hex": query_hex, "nodes": nodes, "edges": f.edges(), "inferred_edges": f.inferred_edges() }),
        )
    }
    /// Approximate control-flow structure of one function: syntactic loops
    /// and ifs over the direct CFG plus the M3 lift, with the approximation
    /// warning.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::cfg_of`]. The result
    /// carries `entry` (the canonical function entry) plus `structure`
    /// (`loops`/`ifs` rows with `0x`-hex twins and the top-level
    /// `warning`), and `query_addr` echoing the address the caller
    /// passed. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn structure_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let structure = self
            .source
            .analysis()
            .structure_of(entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let structure = serde_json::to_value(structure).expect("structure serializes");
        let (entry_json, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": entry_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "structure": structure,
        }))
    }
    /// Approximate pseudo-C of one function: one lossy C-like line per IR
    /// row plus the assembled text, with the approximation warning.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::cfg_of`]. The top-level
    /// object carries `query_addr` echoing the address the caller passed.
    /// Each line propagates its source IR warning (`None` for mapped rows) and the
    /// resolved import name when the source instruction calls through an
    /// import slot or stub; direct call/branch targets render under their
    /// display name (rename wins over symbol-table and import names, with
    /// a `func@0x...` fallback), data references append their string
    /// preview as `// "..."`, and annotations append as `// ...`. The
    /// preview is escaped by [`crate::decode::disasm::string_preview`] and hidden
    /// characters in the annotation suffix by
    /// [`crate::decode::ident::display_text`], so neither survives raw into line
    /// text; plain text renders byte-identical. Lines
    /// also carry the additive `target_name`/`comment`/`string` fields
    /// (`comment` is the raw annotation copy).
    /// The top-level `warning` is always
    /// [`PSEUDO_WARNING`](crate::engine::pseudo::PSEUDO_WARNING). Read-only: never
    /// writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn pseudo_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let func = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let mut pseudo = crate::engine::pseudo::render_function(self.source.binary().arch, func);
        let by_addr: BTreeMap<u64, &String> = func
            .blocks
            .values()
            .flat_map(|b| &b.insns)
            .filter_map(|i| i.import.as_ref().map(|name| (i.addr, name)))
            .collect();
        for line in &mut pseudo.lines {
            if let Some(name) = by_addr.get(&line.addr) {
                line.import = Some(crate::decode::ident::display(name.as_str()).into_owned());
            }
        }
        let ctx = self.enrich_ctx();
        let mut rows: BTreeMap<u64, (&Insn, Option<&Insn>)> = BTreeMap::new();
        for block in func.blocks.values() {
            let mut prev: Option<&Insn> = None;
            for insn in &block.insns {
                rows.insert(insn.addr, (insn, prev));
                prev = Some(insn);
            }
        }
        for line in &mut pseudo.lines {
            let Some((insn, prev)) = rows.get(&line.addr) else {
                continue;
            };
            let resolved_mem = prev
                .and_then(|p| resolve_const_pair(p, insn))
                .or(insn.mem_target);
            let ctrl = crate::decode::ir::lift(self.source.binary().arch, insn)
                .into_iter()
                .find(|r| r.op.is_control())
                .map(|r| (r.op, r.target));
            match ctrl {
                Some((crate::decode::ir::IrOp::Call, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        line.text = format!("call {name}();");
                        line.target_name = Some(name);
                    }
                }
                Some((crate::decode::ir::IrOp::Call, None)) => {
                    if let Some(name) = line.import.clone() {
                        line.text = format!("call {name}();");
                    }
                }
                Some((crate::decode::ir::IrOp::Branch, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        line.text = format!("goto {name};");
                        line.target_name = Some(name);
                    }
                }
                Some((crate::decode::ir::IrOp::CBranch, Some(t))) => {
                    if let Some(name) = self.target_name_in(&ctx, t, true) {
                        if let Some(pos) = line.text.find("goto 0x")
                            && let Some(rel) = line.text[pos + 5..].find(';')
                        {
                            line.text.replace_range(pos + 5..pos + 5 + rel, &name);
                        }
                        line.target_name = Some(name);
                    }
                }
                _ => {}
            }
            if line.string.is_none()
                && let Some(m) = resolved_mem
            {
                line.string = self.string_preview_in(&ctx, m);
            }
            if line.comment.is_none() {
                line.comment = self
                    .source
                    .annotation(line.addr)
                    .and_then(|a| a.comment.clone());
            }
            if let Some(preview) = line.string.clone() {
                line.text.push_str(&format!(" // \"{preview}\""));
            }
            if let Some(comment) = line.comment.clone() {
                let flat: String = comment
                    .chars()
                    .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
                    .collect();
                // Render-only: the `comment` field above stays raw; bidi,
                // format and other hidden characters are escaped only in
                // the free-text suffix. Plain comments pass through.
                let shown = crate::decode::ident::display_text(&flat);
                line.text.push_str(&format!(" // {shown}"));
            }
        }
        let pseudo = serde_json::to_value(pseudo).expect("pseudo serializes");
        let (entry_json, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": entry_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "pseudo": pseudo,
        }))
    }
    /// Key inputs for `entry`: direct-callee display names and raw `proto:`
    /// texts at the entry and callees, both sorted by address.
    ///
    /// The entry itself is excluded from the callee names: its own name
    /// resolves at render time, so renaming it must not invalidate a row.
    fn key_inputs(&self, ctx: &EnrichCtx<'_>, entry: u64) -> DecompileKeyInputs {
        use crate::engine::decompile::protos::PROTO_PREFIX;
        let callees = self.source.analysis().calls_of(entry);
        let callee_names = callees
            .iter()
            .filter(|&&target| target != entry)
            .map(|&target| {
                let name = self.source.function_name(target).or_else(|| {
                    ctx.symbols
                        .get(&target)
                        .map(|symbol| (*symbol).to_owned())
                        .or_else(|| ctx.imports.get(&target).map(|import| (*import).to_owned()))
                });
                (target, name)
            })
            .collect::<Vec<_>>();
        let mut targets = callees;
        targets.push(entry);
        targets.sort_unstable();
        targets.dedup();
        let protos = targets
            .into_iter()
            .filter_map(|target| {
                let comment = self
                    .source
                    .annotation(target)
                    .and_then(|annotation| annotation.comment.as_deref())?;
                let text = comment.strip_prefix(PROTO_PREFIX)?;
                Some((target, text.to_owned()))
            })
            .collect::<Vec<_>>();
        DecompileKeyInputs {
            callee_names,
            protos,
        }
    }

    /// Run the decompiler for `entry`, unresolved (name tokens intact).
    fn decompile_entry(
        &self,
        ctx: &EnrichCtx<'_>,
        entry: u64,
    ) -> Option<crate::engine::decompile::emit::Decompiled> {
        let format = match self.source.binary().format {
            BinaryFormat::Raw => BinaryFormat::Elf,
            format => format,
        };
        // Unsupported arches return before any prototype lookup, and
        // `default_conv` debug-asserts on them, so only ask it when supported.
        let conv = match self.source.binary().arch {
            crate::arch::Arch::X86_64 | crate::arch::Arch::X86_32 | crate::arch::Arch::Aarch64 => {
                crate::engine::decompile::abi::default_conv(self.source.binary().arch, format)
            }
            _ => crate::engine::decompile::abi::CallConv::SysV64,
        };
        // A `proto:` comment overrides the built-in table by display name.
        let protos = |target: u64| {
            use crate::engine::decompile::protos::{PROTO_PREFIX, Proto, builtin, parse_proto};
            if let Some(comment) = self
                .source
                .annotation(target)
                .and_then(|annotation| annotation.comment.as_deref())
                && let Some(text) = comment.strip_prefix(PROTO_PREFIX)
            {
                return Some(parse_proto(text));
            }
            let name = self.source.function_name(target).or_else(|| {
                ctx.symbols
                    .get(&target)
                    .map(|symbol| (*symbol).to_owned())
                    .or_else(|| ctx.imports.get(&target).map(|import| (*import).to_owned()))
            });
            name.as_deref()
                .and_then(|name| builtin(name, conv))
                .map(Ok::<Proto, String>)
        };
        crate::engine::decompile::decompile_function(
            self.source.binary().arch,
            format,
            self.source.analysis(),
            entry,
            crate::engine::decompile::Limits::default(),
            &protos,
        )
    }

    /// Unresolved decompiled rows for every function, in entry order.
    pub(crate) fn decompiled_rows(&self) -> BTreeMap<u64, store::DecompiledRow> {
        let ctx = self.enrich_ctx();
        let mut rows = BTreeMap::new();
        let entries: Vec<u64> = self.source.analysis().functions.keys().copied().collect();
        for entry in entries {
            let key_inputs = self.key_inputs(&ctx, entry);
            let inputs = crate::engine::decompile::KeyInputs {
                callee_names: &key_inputs.callee_names,
                protos: &key_inputs.protos,
                limits: crate::engine::decompile::Limits::default(),
            };
            let key = crate::engine::decompile::cache_key(
                self.source.content_hash(),
                self.source.analysis(),
                entry,
                &inputs,
            );
            if let Some(body) = self.decompile_entry(&ctx, entry) {
                rows.insert(entry, store::DecompiledRow { key, body });
            }
        }
        rows
    }

    /// Decompile the function containing `addr` (snaps to its entry).
    ///
    /// Serves the cached row when its key still matches; otherwise computes
    /// fresh. Read-only either way: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn decompile_of(&self, addr: u64) -> Result<serde_json::Value> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let _func = self
            .source
            .analysis()
            .functions
            .get(&entry)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        let ctx = self.enrich_ctx();
        let key_inputs = self.key_inputs(&ctx, entry);
        let inputs = crate::engine::decompile::KeyInputs {
            callee_names: &key_inputs.callee_names,
            protos: &key_inputs.protos,
            limits: crate::engine::decompile::Limits::default(),
        };
        let key = crate::engine::decompile::cache_key(
            self.source.content_hash(),
            self.source.analysis(),
            entry,
            &inputs,
        );
        let mut cache_warning = None;
        let (mut d, cached) = match store::load_decompiled(self.source.db_path(), entry) {
            Ok(Some(row)) if row.key == key => (row.body, true),
            Ok(_) => (
                self.decompile_entry(&ctx, entry)
                    .ok_or_else(|| Error::NotFound(format!("function {entry:#x}")))?,
                false,
            ),
            Err(e) => {
                cache_warning = Some(format!("decompile cache unreadable: {e}"));
                (
                    self.decompile_entry(&ctx, entry)
                        .ok_or_else(|| Error::NotFound(format!("function {entry:#x}")))?,
                    false,
                )
            }
        };
        if let Some(warning) = cache_warning {
            d.warnings.push(warning);
        }
        // `target_name_in`'s `func@...` fallback is not a C identifier;
        // dropping it lets `resolve_names` supply the `sub_<hex>` default.
        d.resolve_names(&|a| {
            self.target_name_in(&ctx, a, true)
                .filter(|name| !name.starts_with("func@"))
        });
        let text = d.text();
        let mut d_json = serde_json::to_value(&d).expect("decompiled serializes");
        d_json["text"] = serde_json::Value::String(text);
        let (entry_json, entry_hex) = addr_pair(entry);
        let (query_json, query_hex) = addr_pair(addr);
        Ok(serde_json::json!({
            "entry": entry_json, "entry_hex": entry_hex,
            "containing_entry": entry, "containing_entry_hex": entry_hex,
            "query_addr": query_json, "query_addr_hex": query_hex,
            "decompile": d_json, "cached": cached,
        }))
    }
    /// Lift `len` bytes at `va` to IR.
    ///
    /// Lifts the valid prefix (see [`Query::disasm_at`]) and reports the
    /// first bad opcode in `error_at` (`None` on a clean range).
    ///
    /// # Errors
    /// Same as [`Query::disasm_at`].
    pub fn ir_at(&self, addr: u64, len: usize) -> Result<serde_json::Value> {
        let partial = self.disasm_at(addr, len)?;
        let lifted = crate::decode::ir::lift_range(self.source.binary().arch, &partial.insns);
        let (addr_json, addr_hex) = addr_pair(addr);
        Ok(
            serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "insns": partial.insns.len(), "ir": lifted, "error_at": partial.error_at }),
        )
    }
    /// Transitive callees of the function containing `addr`, paged.
    ///
    /// `addr` may be any address inside the function; it snaps to the
    /// containing entry exactly like [`Query::func_detail`]. `depth`
    /// bounds the walk to that many call edges (direct callees are depth
    /// 1, zero yields an empty page); values past
    /// [`crate::engine::analysis::MAX_CALL_DEPTH`] are [`Error::Invalid`]. Rows
    /// order by entry with the shortest distance in `depth`, and only
    /// the selected page resolves names, so per-page work scales with
    /// the page. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function,
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    pub fn callees_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<CallNode>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        if depth > crate::engine::analysis::MAX_CALL_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::engine::analysis::MAX_CALL_DEPTH
            )));
        }
        let reached = self.source.analysis().callees_transitive(entry, depth);
        let total = reached.len();
        let items: Vec<CallNode> = reached
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(target, d)| CallNode {
                entry: target,
                depth: d,
                name: self.source.function_name(target),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Transitive callers of the function containing `addr`, paged.
    ///
    /// Mirror of [`Query::callees_page`] over incoming callgraph
    /// edges: `addr` snaps to its containing entry, `depth` bounds the
    /// reverse walk (direct callers are depth 1), rows order by entry
    /// with the shortest distance, and only the selected page resolves
    /// names. Read-only: never writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function,
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    pub fn callers_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<CallNode>> {
        let entry = self
            .source
            .analysis()
            .containing_function(addr)
            .ok_or_else(|| Error::NotFound(format!("function {addr:#x}")))?;
        if depth > crate::engine::analysis::MAX_CALL_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::engine::analysis::MAX_CALL_DEPTH
            )));
        }
        let reached = self.source.analysis().callers_transitive(entry, depth);
        let total = reached.len();
        let items: Vec<CallNode> = reached
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(target, d)| CallNode {
                entry: target,
                depth: d,
                name: self.source.function_name(target),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Backward slice of `addr`: every instruction that can reach it, paged.
    ///
    /// Bounded reverse walk over xref edges of every kind plus
    /// intra-function CFG predecessors (see
    /// [`Analysis::slice_to`](crate::engine::analysis::Analysis::slice_to)):
    /// `depth` bounds the walk to that many reverse hops (direct
    /// predecessors are depth 1, zero yields an empty page); values
    /// past [`crate::engine::analysis::MAX_SLICE_DEPTH`] are [`Error::Invalid`].
    /// Any mapped address is a valid root (data/string targets lie in no
    /// function); unmapped roots are [`Error::NotFound`]; rows order by
    /// address with the shortest distance in `depth`, and only the
    /// selected page resolves containing functions and names, so per-page
    /// work scales with the page. Read-only: never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] when `depth` exceeds the hop cap.
    /// [`Error::NotFound`] when `addr` is not mapped.
    pub fn slice_page(
        &self,
        addr: u64,
        depth: usize,
        offset: usize,
        limit: usize,
    ) -> Result<Page<SliceNode>> {
        if depth > crate::engine::analysis::MAX_SLICE_DEPTH {
            return Err(Error::Invalid(format!(
                "depth {depth} exceeds {}",
                crate::engine::analysis::MAX_SLICE_DEPTH
            )));
        }
        if self.bytes_at(addr, 1).is_err() {
            return Err(Error::NotFound(format!(
                "slice root {addr:#x} is not mapped"
            )));
        }
        let reached = self.source.analysis().slice_to(addr, depth);
        let total = reached.len();
        let items: Vec<SliceNode> = reached
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(addr, d)| {
                let func = self.source.analysis().containing_function(addr);
                SliceNode {
                    addr,
                    depth: d,
                    name: func.and_then(|e| self.source.function_name(e)),
                    func,
                }
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Machine-readable lift coverage for `arch` plus per-range accounting.
    ///
    /// The arch-level tables come from [`crate::decode::ir::coverage`]; `range`
    /// counts come from actual per-instruction lifts of the valid prefix
    /// (see [`Query::disasm_at`]), so `decoded == lifted + unlifted`
    /// exactly and `unlifted_mnemonics` names the distinct fallback
    /// mnemonics (sorted, capped at [`MAX_COVERAGE_MNEMONICS`]) with their
    /// real warning strings. `error_at` mirrors the disassembler's first
    /// bad opcode (`None` on a clean range). Opens nothing new and never
    /// writes; range caps follow [`Query::bytes_at`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when `arch` differs from the binary's
    /// architecture; same as [`Query::disasm_at`] otherwise.
    pub fn ir_coverage_at(
        &self,
        arch: crate::arch::Arch,
        addr: u64,
        len: usize,
    ) -> Result<serde_json::Value> {
        if arch != self.source.binary().arch {
            return Err(Error::Invalid(format!(
                "ir-coverage arch {} does not match binary arch {}",
                crate::arch::arch_name(arch),
                crate::arch::arch_name(self.source.binary().arch),
            )));
        }
        let partial = self.disasm_at(addr, len)?;
        let mut lifted = 0usize;
        let mut unlifted = 0usize;
        let mut counts: BTreeMap<&str, (usize, String)> = BTreeMap::new();
        for insn in &partial.insns {
            let rows = crate::decode::ir::lift(arch, insn);
            let warning = rows.iter().find_map(|r| r.warning.clone());
            match warning {
                Some(w) => {
                    unlifted += 1;
                    counts
                        .entry(insn.mnem.as_str())
                        .and_modify(|(n, _)| *n += 1)
                        .or_insert((1, w));
                }
                None => lifted += 1,
            }
        }
        let (truncated, unlifted_mnemonics): (bool, Vec<serde_json::Value>) = {
            let mut rows: Vec<(&str, (usize, String))> = counts.into_iter().collect();
            let truncated = rows.len() > MAX_COVERAGE_MNEMONICS;
            rows.truncate(MAX_COVERAGE_MNEMONICS);
            let values = rows
                .into_iter()
                .map(|(mnemonic, (count, warning))| {
                    serde_json::json!({"mnemonic": mnemonic, "count": count, "warning": warning})
                })
                .collect();
            (truncated, values)
        };
        let mut value =
            serde_json::to_value(crate::decode::ir::coverage(arch)).expect("coverage serializes");
        let (range_addr, range_hex) = addr_pair(addr);
        value["range"] = serde_json::json!({
            "addr": range_addr, "addr_hex": range_hex,
            "decoded": partial.insns.len(), "lifted": lifted, "unlifted": unlifted,
            "unlifted_mnemonics": unlifted_mnemonics, "truncated": truncated,
            "error_at": partial.error_at,
        });
        Ok(value)
    }
    /// Xrefs filtered by endpoint/kind with the pre-page count, in one pass.
    ///
    /// The single call behind the CLI/MCP `xrefs` page envelope: `total` is the
    /// exact match count and `items` the requested page, computed in one
    /// index-narrowed pass instead of separate count and page scans. `limit`
    /// clips to `MAX_ROWS`, as in [`Query::xrefs`].
    #[must_use]
    pub fn xrefs_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<Xref>) {
        self.source
            .analysis()
            .xrefs_matching_page(to, from, kind, offset, clip_limit(limit))
    }
    /// Xrefs filtered by endpoint/kind, paged.
    #[must_use]
    pub fn xrefs(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> Vec<Xref> {
        self.xrefs_page(to, from, kind, offset, limit).1
    }
    /// Count of xrefs matching the [`Query::xrefs`] filters, before
    /// paging. The CLI/MCP `xrefs` page envelope reports this as `total` so
    /// large result sets page without scanning blind.
    #[must_use]
    pub fn count_xrefs(&self, to: Option<u64>, from: Option<u64>, kind: Option<XrefKind>) -> usize {
        self.xrefs_page(to, from, kind, 0, 0).0
    }
    /// Xrefs filtered by endpoint/kind with listing context, in one pass.
    ///
    /// The enriched single call behind the CLI/MCP `xrefs` page envelope:
    /// `total` is the exact match count and `items` the requested page of
    /// [`XrefRow`] rows, computed in one index-narrowed pass like
    /// [`Query::xrefs_page`]. The listing context (render-time
    /// symbols, imports, strings) builds once per call and every row
    /// reuses the sorted xref storage plus binary searches, so per-page
    /// work scales with the page, never with re-scans. `limit` clips to
    /// `MAX_ROWS`, as in [`Query::xrefs`].
    #[must_use]
    pub fn xref_rows_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<XrefRow>) {
        let (total, rows) =
            self.source
                .analysis()
                .xrefs_matching_page(to, from, kind, offset, clip_limit(limit));
        let ctx = self.enrich_ctx();
        let items = rows
            .into_iter()
            .map(|x| self.enrich_xref(&ctx, x))
            .collect();
        (total, items)
    }
    /// Xrefs filtered by endpoint/kind with listing context, under the protocol-1 envelope.
    ///
    /// Combines [`Query::xref_rows_page`] (exact `total`) with the
    /// [`Page`] envelope: `total` is the exact match count and `items`
    /// holds the requested page of [`XrefRow`] rows. The page carries a
    /// pinned-pagination token for its next page.
    #[must_use]
    pub fn xref_rows_envelope(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> Page<XrefRow> {
        let (total, rows) = self.xref_rows_page(to, from, kind, offset, limit);
        let mut page = page_envelope(total, offset, limit, rows);
        self.stamp_page_token(&mut page);
        page
    }

    /// [`Query::xref_rows_envelope`] with an optional
    /// pinned-pagination token: when `page_token` is present it must
    /// bind this snapshot (else typed [`Error::Invalid`] "stale page
    /// token"), and it determines the offset unless `offset` repeats
    /// it.
    ///
    /// # Errors
    /// [`Error::Invalid`] for a malformed, stale, or
    /// offset-mismatched `page_token`.
    pub fn xref_rows_envelope_pinned(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: Option<usize>,
        limit: usize,
        page_token: Option<&str>,
    ) -> Result<Page<XrefRow>> {
        let offset = resolve_page_offset(
            page_token,
            offset,
            self.source.content_hash(),
            crate::engine::analysis::ANALYSIS_REVISION,
        )?;
        Ok(self.xref_rows_envelope(to, from, kind, offset, limit))
    }

    /// Extracted strings with an optional referencing-instruction list.
    ///
    /// Same filter semantics as [`Query::strings`]; with
    /// `with_xrefs` every row additionally carries the [`StringXref`]s
    /// pointing at its start (bounded at [`MAX_STRING_XREFS`] per row, in
    /// `(from, kind)` order), so agents skip the `strings` then
    /// `xrefs --to --kind string` round-trip. The reverse index builds once
    /// on first use and every row reuses it. Without the flag rows carry
    /// no list and serialize exactly like [`StringHit`].
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_rows(&self, filter: &StringsFilter, with_xrefs: bool) -> Result<Vec<StringRow>> {
        let hits = self.source.analysis().strings_page_filtered(filter)?;
        if !with_xrefs {
            return Ok(hits.into_iter().map(StringRow::plain).collect());
        }
        Ok(hits.into_iter().map(|hit| self.string_row(hit)).collect())
    }
    /// Extracted strings with optional xref context, under the protocol-1 envelope.
    ///
    /// Combines [`Query::strings_envelope`] (exact `total`) with
    /// [`Query::strings_rows`] (optional per-row `xrefs`): `total`
    /// is the exact filtered count and `items` holds the requested page of
    /// [`StringRow`] rows. When `with_xrefs` is false, items serialize
    /// exactly like [`StringHit`] rows.
    ///
    /// # Errors
    /// Same as [`Query::strings`].
    pub fn strings_rows_envelope(
        &self,
        filter: &StringsFilter,
        with_xrefs: bool,
    ) -> Result<Page<StringRow>> {
        self.strings_rows_envelope_pinned(filter, with_xrefs, None, None)
    }

    /// [`Query::strings_rows_envelope`] with an optional
    /// pinned-pagination token; see [`Query::strings_envelope_pinned`]
    /// for the token semantics.
    ///
    /// # Errors
    /// Same as [`Query::strings`], plus [`Error::Invalid`] for a
    /// malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_rows_envelope_pinned(
        &self,
        filter: &StringsFilter,
        with_xrefs: bool,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringRow>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let total = self.source.analysis().strings_count_filtered(&filter)?;
        let items = self.strings_rows(&filter, with_xrefs)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }
    /// Decoded-view strings with an optional referencing-instruction list.
    ///
    /// Same rows as [`Query::strings_decoded`] (re-extracted over
    /// the in-memory transform with original offsets) plus the same bounded
    /// [`StringXref`] list as [`Query::strings_rows`] when
    /// `with_xrefs` is set: references resolve against the original xref
    /// set, which shares the decoded hits' virtual addresses.
    ///
    /// # Errors
    /// [`Error::Invalid`] when the filter pattern is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_decoded_rows(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        with_xrefs: bool,
    ) -> Result<Vec<StringRow>> {
        let hits =
            self.source
                .analysis()
                .strings_decoded_view(self.source.binary(), filter, decode)?;
        if !with_xrefs {
            return Ok(hits.into_iter().map(StringRow::plain).collect());
        }
        Ok(hits.into_iter().map(|hit| self.string_row(hit)).collect())
    }
    /// Decoded-view strings with optional xref context, under the protocol-1 envelope.
    ///
    /// Combines [`Query::strings_decoded_envelope`] (exact `total`)
    /// with [`Query::strings_decoded_rows`] (optional per-row
    /// `xrefs`). When `with_xrefs` is false, items serialize exactly like
    /// decoded [`StringHit`] rows.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`].
    pub fn strings_decoded_rows_envelope(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        with_xrefs: bool,
    ) -> Result<Page<StringRow>> {
        self.strings_decoded_rows_envelope_pinned(filter, decode, with_xrefs, None, None)
    }

    /// [`Query::strings_decoded_rows_envelope`] with an optional
    /// pinned-pagination token; see [`Query::strings_envelope_pinned`]
    /// for the token semantics.
    ///
    /// # Errors
    /// Same as [`Query::strings_decoded`], plus [`Error::Invalid`] for
    /// a malformed, stale, or offset-mismatched `page_token`.
    pub fn strings_decoded_rows_envelope_pinned(
        &self,
        filter: &StringsFilter,
        decode: crate::scan::strings::DecodeSpec,
        with_xrefs: bool,
        requested_start: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<Page<StringRow>> {
        let filter = self.pinned_filter(filter, requested_start, page_token)?;
        let total = self.source.analysis().strings_decoded_count(
            self.source.binary(),
            &filter,
            decode.clone(),
        )?;
        let items = self.strings_decoded_rows(&filter, decode, with_xrefs)?;
        let mut page = page_envelope(total, filter.start, filter.limit, items);
        self.stamp_page_token(&mut page);
        Ok(page)
    }
    /// Build the render-time listing context for one read.
    ///
    /// Pure derived view; building it never writes the binary or the
    /// sidecar.
    fn enrich_ctx(&self) -> EnrichCtx<'_> {
        let mut symbols: BTreeMap<u64, &str> = BTreeMap::new();
        for s in &self.source.binary().symbols {
            symbols.entry(s.address).or_insert(s.name.as_str());
        }
        let mut imports: BTreeMap<u64, &str> = BTreeMap::new();
        for imp in &self.source.binary().imports {
            if let Some(slot) = imp.address {
                imports.entry(slot).or_insert(imp.name.as_str());
            }
        }
        let mut spans: Vec<(u64, u64, &str)> = Vec::new();
        for h in &self.source.analysis().strings {
            let Some(start) = h.vaddr else {
                continue;
            };
            // Same classic-only rule as xref recovery (see `analyze`):
            // multibyte hits are listing coverage, never span participants.
            let len = match h.encoding {
                Encoding::Ascii => h.value.len() as u64,
                Encoding::Utf16Le | Encoding::Utf16Be => h.value.len() as u64 * 2,
                Encoding::Utf8 | Encoding::Utf16LeBmp | Encoding::Base64 => continue,
            };
            spans.push((start, start.wrapping_add(len), h.value.as_str()));
        }
        spans.sort();
        EnrichCtx {
            symbols,
            imports,
            slots: import_slots(self.source.binary()),
            spans,
        }
    }
    /// Display name of a branch or data target: rename-resolved function
    /// name wins, then the symbol table, then the import name. Code
    /// targets (and known function entries) degrade to `func@0x...`;
    /// unresolvable data targets report `None` rather than inventing a
    /// name. Names are escaped with
    /// [`crate::decode::ident::display`] so hostile names stay one token in
    /// rendered listing/pseudo text; plain names pass through unchanged.
    /// Pure read-only lookup for listings.
    fn target_name_in(&self, ctx: &EnrichCtx, target: u64, is_code: bool) -> Option<String> {
        if let Some(name) = self.source.function_name(target) {
            return Some(crate::decode::ident::display(&name).into_owned());
        }
        if let Some(name) = ctx.symbols.get(&target) {
            return Some(crate::decode::ident::display(name).into_owned());
        }
        if let Some(name) = ctx.imports.get(&target) {
            return Some(crate::decode::ident::display(name).into_owned());
        }
        if is_code || self.source.analysis().functions.contains_key(&target) {
            return Some(format!("func@{target:#x}"));
        }
        None
    }
    /// Preview of the recovered string containing `addr`, if any.
    ///
    /// Matches the analysis string-xref rule: the address may point
    /// anywhere inside the span, not just at its start. The preview is
    /// escaped by [`crate::decode::disasm::string_preview`] (controls and
    /// bidirectional/format characters become visible escapes); the
    /// recovered string value itself stays raw in string listings.
    /// Pure read-only lookup for listings.
    fn string_preview_in(&self, ctx: &EnrichCtx, addr: u64) -> Option<String> {
        let idx = ctx.spans.partition_point(|(start, _, _)| *start <= addr);
        ctx.spans[..idx]
            .iter()
            .rev()
            .find(|(start, end, _)| addr >= *start && addr < *end)
            .map(|(_, _, value)| crate::decode::disasm::string_preview(value))
    }
    /// Fill a listing row's additive annotation fields in place.
    ///
    /// `prev` is the address-ordered predecessor for const-pair
    /// resolution (`adrp`/`movw`/`lui`/`auipc`; `None` at a page start
    /// degrades to the row's own `mem_target`). Only absent fields are filled, so stored rows keep
    /// their decoded values and repeated reads agree. Never persists.
    fn enrich_insn(&self, ctx: &EnrichCtx, insn: &mut Insn, prev: Option<&Insn>) {
        if insn.import.is_none()
            && let Some(i) = import_index(
                &ctx.slots,
                &self.source.analysis().import_stubs,
                insn.branch_target,
                insn.mem_target,
            )
            && let Some(imp) = self.source.binary().imports.get(i)
        {
            insn.import = Some(crate::decode::ident::display(&imp.name).into_owned());
        }
        let resolved_mem = prev
            .and_then(|p| resolve_const_pair(p, insn))
            .or(insn.mem_target);
        if insn.target_name.is_none() {
            if let Some(t) = insn.branch_target {
                insn.target_name = self.target_name_in(ctx, t, true);
            } else if let Some(m) = resolved_mem {
                insn.target_name = self.target_name_in(ctx, m, false);
            }
        }
        if insn.comment.is_none() {
            insn.comment = self
                .source
                .annotation(insn.addr)
                .and_then(|a| a.comment.clone());
        }
        if insn.string.is_none()
            && let Some(m) = resolved_mem
        {
            insn.string = self.string_preview_in(ctx, m);
        }
    }
    /// Resolve one xref's listing context: containing function, display
    /// names, and the string preview for string-kind rows.
    ///
    /// Pure read-only lookup over the project; `to_name` reuses the same
    /// rename-over-symbol-over-import resolution as instruction listings
    /// (code targets fall back to `func@0x...`), and `to_string` reuses the
    /// same truncated preview.
    fn enrich_xref(&self, ctx: &EnrichCtx, x: Xref) -> XrefRow {
        let from_func = self.source.analysis().containing_function(x.from);
        let is_code = matches!(x.kind, XrefKind::Code | XrefKind::InferredCode);
        XrefRow {
            from: x.from,
            to: x.to,
            kind: x.kind,
            from_func,
            from_func_name: from_func.and_then(|e| self.source.function_name(e)),
            to_name: self.target_name_in(ctx, x.to, is_code),
            to_string: (x.kind == XrefKind::String)
                .then(|| self.string_preview_in(ctx, x.to))
                .flatten(),
        }
    }
    /// Entries matching [`Query::functions_filtered`], in entry order.
    ///
    /// Shared by the bare-array list, the exact count, and the
    /// envelope so all three agree on the match set.
    fn matching_function_entries(&self, filter: &FunctionFilter) -> Vec<u64> {
        // Resolve anchor addresses once: None = filter disabled,
        // Some(None) = anchor lies in no function (matches nothing).
        // Caller/callee target sets are materialized once as sorted arrays
        // so per-function checks binary-search instead of allocating and
        // sorting a `calls_of` Vec per row.
        let callers: Option<Option<Vec<u64>>> = filter.caller.map(|a| {
            self.source
                .analysis()
                .containing_function(a)
                .map(|c| self.source.analysis().callers_of(c))
        });
        let callee_calls: Option<Option<Vec<u64>>> = filter.callee.map(|a| {
            self.source
                .analysis()
                .containing_function(a)
                .map(|c| self.source.analysis().calls_of(c))
        });
        let range = filter
            .range
            .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
        let query = filter.query.as_deref().map(|s| s.to_lowercase());
        self.source
            .analysis()
            .functions
            .values()
            .filter(|f| range.is_none_or(|(lo, hi)| f.entry >= lo && f.entry <= hi))
            .filter(|f| match &callers {
                None => true,
                Some(None) => false,
                Some(Some(cs)) => cs.binary_search(&f.entry).is_ok(),
            })
            .filter(|f| match &callee_calls {
                None => true,
                Some(None) => false,
                Some(Some(cs)) => cs.binary_search(&f.entry).is_ok(),
            })
            .filter(|f| match &query {
                Some(q) => self
                    .source
                    .function_name(f.entry)
                    .is_some_and(|n| n.to_lowercase().contains(q.as_str())),
                None => true,
            })
            .map(|f| f.entry)
            .collect()
    }
    /// One string row with its bounded reference list, if any.
    ///
    /// References are the [`XrefKind::String`] xrefs pointing at the hit's
    /// start (the same rows `xrefs --to <addr> --kind string` reports),
    /// each resolved to its containing function and rename-resolved name.
    /// Hits with no virtual address (whole-file scans) carry an empty list.
    fn string_row(&self, hit: StringHit) -> StringRow {
        let refs = hit.vaddr.map_or_else(Vec::new, |v| {
            self.source
                .analysis()
                .xrefs_to(v)
                .into_iter()
                .filter(|x| x.kind == XrefKind::String)
                .take(MAX_STRING_XREFS)
                .map(|x| {
                    let from_func = self.source.analysis().containing_function(x.from);
                    StringXref {
                        from: x.from,
                        kind: x.kind,
                        from_func,
                        from_func_name: from_func.and_then(|e| self.source.function_name(e)),
                    }
                })
                .collect()
        });
        StringRow {
            hit,
            xrefs: Some(refs),
        }
    }
}
