use super::graph::Analysis;
use super::model::{Diagnostic, DiagnosticKind, Xref, XrefKind};
use super::seeds::locate_hit;
use crate::decode::disasm::Insn;
use crate::error::Result;
use crate::format::loader::LoadedBinary;
use crate::protocol::clip_limit;
use crate::scan::strings::{self, StringHit};
use serde::{Deserialize, Serialize};

/// Outcome counts for agent planning and golden tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisSummary {
    /// Discovered functions.
    pub functions: usize,
    /// Basic blocks across all functions.
    pub blocks: usize,
    /// Decoded instructions across all blocks.
    pub insns: usize,
    /// Recorded cross-references.
    pub xrefs: usize,
    /// Extracted strings.
    pub strings: usize,
}

/// One function row for list views.
///
/// JSON pairs `entry` with `entry_hex`; `calls` stays a plain integer array
/// (positional address lists have no per-element twins).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FunctionSummary {
    /// Stable ID (`func@0x...`).
    pub id: String,
    /// Function entry address.
    pub entry: u64,
    /// Rename, if one is set.
    pub name: Option<String>,
    /// Basic block count.
    pub blocks: usize,
    /// Instruction count across all blocks.
    pub insns: usize,
    /// Sorted direct call targets.
    pub calls: Vec<u64>,
    /// Whether this function never returns (see [`crate::engine::analysis::Function::noreturn`]).
    ///
    /// Defaults to `false` so rows written before noreturn tracking
    /// still decode.
    #[serde(default)]
    pub noreturn: bool,
}

impl Serialize for FunctionSummary {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("FunctionSummary", 8)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("entry", &self.entry)?;
        st.serialize_field("entry_hex", &crate::protocol::addr_hex(self.entry))?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("blocks", &self.blocks)?;
        st.serialize_field("insns", &self.insns)?;
        st.serialize_field("calls", &self.calls)?;
        st.serialize_field("noreturn", &self.noreturn)?;
        st.end()
    }
}

/// One block row for list views (instructions come via [`Analysis::block_insns`]).
///
/// JSON pairs `start`/`end` with `start_hex`/`end_hex`; `succs` stays a
/// plain integer array.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BlockSummary {
    /// Stable ID (`block@func+start`, both hex).
    pub id: String,
    /// Address of the first instruction.
    pub start: u64,
    /// End address (one past the last instruction's last byte).
    pub end: u64,
    /// Instruction count.
    pub insns: usize,
    /// Successor block starts.
    pub succs: Vec<u64>,
}

impl Serialize for BlockSummary {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("BlockSummary", 7)?;
        st.serialize_field("id", &self.id)?;
        st.serialize_field("start", &self.start)?;
        st.serialize_field("start_hex", &crate::protocol::addr_hex(self.start))?;
        st.serialize_field("end", &self.end)?;
        st.serialize_field("end_hex", &crate::protocol::addr_hex(self.end))?;
        st.serialize_field("insns", &self.insns)?;
        st.serialize_field("succs", &self.succs)?;
        st.end()
    }
}

/// Filters for [`Analysis::strings_page_filtered`]: every present field must
/// match. Paging (`start`/`limit`) applies after filtering.
#[derive(Debug, Clone)]
pub struct StringsFilter {
    /// Case-sensitive substring, or `regex:`-prefixed expression; `None`
    /// disables. An explicit pattern also shows executable-memory hits.
    pub pattern: Option<String>,
    /// Keep strings with at least this many characters; `None` disables.
    /// Filters stored hits (extracted at length 4), so smaller values show
    /// everything stored.
    pub min_len: Option<usize>,
    /// Keep strings in exactly this section; `None` hides executable-memory
    /// hits instead of narrowing. Naming an executable section (e.g.
    /// `.text`) shows its strings.
    pub section: Option<String>,
    /// Show strings in executable memory (hidden by default).
    pub include_code: bool,
    /// Rows to skip after filtering (`start` replaces the old `offset`
    /// paging name, which collided with the per-row file offset).
    pub start: usize,
    /// Max rows (capped at [`crate::protocol::MAX_ROWS`]).
    pub limit: usize,
}

impl Default for StringsFilter {
    fn default() -> Self {
        Self {
            pattern: None,
            min_len: None,
            section: None,
            include_code: false,
            start: 0,
            limit: 50,
        }
    }
}

impl From<crate::protocol::StringsRequest> for StringsFilter {
    fn from(req: crate::protocol::StringsRequest) -> Self {
        let defaults = Self::default();
        Self {
            pattern: req.pattern,
            min_len: req.min_len,
            section: req.section,
            include_code: req.include_code.unwrap_or(defaults.include_code),
            start: req.start.or(req.offset).unwrap_or(defaults.start),
            limit: req.limit.unwrap_or(defaults.limit),
        }
    }
}

pub(super) fn page_slice<T: Clone>(items: &[T], offset: usize, limit: usize) -> Vec<T> {
    items
        .iter()
        .skip(offset)
        .take(clip_limit(limit))
        .cloned()
        .collect()
}

/// Count a match stream while collecting one page: one pass, no intermediate
/// vector. `offset` skips that many matches, `cap` is the already-clipped
/// page size, so `limit == 0` still reports the exact count.
fn count_and_page(
    matches: impl Iterator<Item = Xref>,
    offset: usize,
    cap: usize,
) -> (usize, Vec<Xref>) {
    let mut total = 0usize;
    let mut page = Vec::new();
    for x in matches {
        if total >= offset && page.len() < cap {
            page.push(x);
        }
        total += 1;
    }
    (total, page)
}

impl Analysis {
    /// Counters over the whole result.
    #[must_use]
    pub fn summary(&self) -> AnalysisSummary {
        AnalysisSummary {
            functions: self.functions.len(),
            blocks: self.functions.values().map(|f| f.blocks.len()).sum(),
            insns: self.functions.values().map(|f| f.insn_count()).sum(),
            xrefs: self.xrefs.len(),
            strings: self.strings.len(),
        }
    }

    /// Function rows ordered by entry, paged.
    #[must_use]
    pub fn functions_page(&self, offset: usize, limit: usize) -> Vec<FunctionSummary> {
        self.functions
            .values()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|f| FunctionSummary {
                id: f.id(),
                entry: f.entry,
                name: f.name.clone(),
                blocks: f.blocks.len(),
                insns: f.insn_count(),
                calls: self.calls_of(f.entry),
                noreturn: f.noreturn,
            })
            .collect()
    }

    /// Block rows for one function ordered by start, paged.
    #[must_use]
    pub fn blocks_page(
        &self,
        func_entry: u64,
        offset: usize,
        limit: usize,
    ) -> Option<Vec<BlockSummary>> {
        let f = self.functions.get(&func_entry)?;
        Some(
            f.blocks
                .values()
                .skip(offset)
                .take(clip_limit(limit))
                .map(|b| BlockSummary {
                    id: b.id(func_entry),
                    start: b.start,
                    end: b.end(),
                    insns: b.insns.len(),
                    succs: f.successors(b.start),
                })
                .collect(),
        )
    }

    /// Instructions of one block in address order, paged.
    #[must_use]
    pub fn block_insns(
        &self,
        func_entry: u64,
        block_start: u64,
        offset: usize,
        limit: usize,
    ) -> Option<Vec<Insn>> {
        let b = self.functions.get(&func_entry)?.blocks.get(&block_start)?;
        Some(page_slice(&b.insns, offset, limit))
    }

    /// Xrefs of one kind (or all when `kind` is `None`), paged.
    #[must_use]
    pub fn xrefs_page(&self, kind: Option<XrefKind>, offset: usize, limit: usize) -> Vec<Xref> {
        let cap = clip_limit(limit);
        match kind {
            Some(k) => self
                .xrefs
                .iter()
                .copied()
                .filter(|x| x.kind == k)
                .skip(offset)
                .take(cap)
                .collect(),
            None => self.xrefs.iter().copied().skip(offset).take(cap).collect(),
        }
    }

    /// Positions into [`xrefs`](Self::xrefs) sorted by (`to`, `from`,
    /// `kind`), built once on first use.
    ///
    /// Repeated `to` queries and slices share this one build plus a binary
    /// search each instead of paying a linear scan per request.
    pub(super) fn to_index(&self) -> &[u32] {
        self.to_index.get_or_init(|| {
            let mut idx: Vec<u32> = (0..self.xrefs.len()).map(|i| i as u32).collect();
            idx.sort_by_key(|&i| {
                let x = &self.xrefs[i as usize];
                (x.to, x.from, x.kind)
            });
            idx
        })
    }

    /// Half-open span of [`xrefs`](Self::xrefs) with `from == addr`, via
    /// binary search (rows are sorted `(from, kind, to)`).
    fn span_from(&self, addr: u64) -> (usize, usize) {
        let lo = self.xrefs.partition_point(|x| x.from < addr);
        let hi = self.xrefs.partition_point(|x| x.from <= addr);
        (lo, hi)
    }

    /// Half-open span of `idx` (see [`to_index`](Self::to_index)) whose rows
    /// point at `addr`.
    pub(super) fn span_to(&self, idx: &[u32], addr: u64) -> (usize, usize) {
        let lo = idx.partition_point(|&i| self.xrefs[i as usize].to < addr);
        let hi = idx.partition_point(|&i| self.xrefs[i as usize].to <= addr);
        (lo, hi)
    }

    /// Xrefs pointing at `addr`, in `(from, kind)` order.
    ///
    /// Binary-searches the `to_index` span instead of
    /// scanning: for a fixed `to` the index order is `(from, kind)`, the
    /// same rows the old linear filter returned.
    #[must_use]
    pub fn xrefs_to(&self, addr: u64) -> Vec<Xref> {
        let idx = self.to_index();
        let (lo, hi) = self.span_to(idx, addr);
        idx[lo..hi]
            .iter()
            .map(|&i| self.xrefs[i as usize])
            .collect()
    }

    /// Xrefs originating at `addr`, in `(kind, to)` order.
    ///
    /// Binary-searches the `(from, kind, to)`-sorted rows instead of
    /// scanning; the span keeps storage order, as before.
    #[must_use]
    pub fn xrefs_from(&self, addr: u64) -> Vec<Xref> {
        let (lo, hi) = self.span_from(addr);
        self.xrefs[lo..hi].to_vec()
    }

    /// Xrefs matching the endpoint/kind filters with the pre-page count, in
    /// one pass.
    ///
    /// Rows come in storage order, as the old filter-then-page path
    /// reported: a `from` filter narrows to one binary-searched span, the
    /// unfiltered case scans, and a `to`-only filter walks the `to_index`
    /// span when it is already built (same row
    /// order for a fixed `to`) but falls back to one linear scan while it
    /// is cold — a single request does one lookup, which a scan answers
    /// faster than building the index, while slices and repeated lookups
    /// amortize the build. `limit` clips to [`crate::protocol::MAX_ROWS`]; an `offset` past
    /// the end yields an empty page with the exact count.
    #[must_use]
    pub fn xrefs_matching_page(
        &self,
        to: Option<u64>,
        from: Option<u64>,
        kind: Option<XrefKind>,
        offset: usize,
        limit: usize,
    ) -> (usize, Vec<Xref>) {
        let cap = clip_limit(limit);
        if let Some(f) = from {
            let (lo, hi) = self.span_from(f);
            return count_and_page(
                self.xrefs[lo..hi]
                    .iter()
                    .copied()
                    .filter(move |x| to.is_none_or(|t| x.to == t))
                    .filter(move |x| kind.is_none_or(|k| x.kind == k)),
                offset,
                cap,
            );
        }
        if let Some(t) = to {
            if let Some(idx) = self.to_index.get() {
                let (lo, hi) = self.span_to(idx, t);
                return count_and_page(
                    idx[lo..hi]
                        .iter()
                        .map(|&i| self.xrefs[i as usize])
                        .filter(move |x| kind.is_none_or(|k| x.kind == k)),
                    offset,
                    cap,
                );
            }
            return count_and_page(
                self.xrefs
                    .iter()
                    .copied()
                    .filter(|x| x.to == t)
                    .filter(move |x| kind.is_none_or(|k| x.kind == k)),
                offset,
                cap,
            );
        }
        count_and_page(
            self.xrefs
                .iter()
                .copied()
                .filter(move |x| kind.is_none_or(|k| x.kind == k)),
            offset,
            cap,
        )
    }

    /// Diagnostics filtered by kind and containing function, ordered by
    /// (`kind`, `addr`).
    ///
    /// Filtering precedes paging: callers page this exact set, so the
    /// reported total is the filtered count. `func` is an already-snapped
    /// function entry; sites whose
    /// [`Analysis::containing_function`] differs are dropped. Storage
    /// keeps `(addr, kind)` order; this re-sorts by `(kind, addr)` per
    /// the protocol-1 contract.
    #[must_use]
    pub fn diagnostics_matching(
        &self,
        kind: Option<DiagnosticKind>,
        func: Option<u64>,
    ) -> Vec<Diagnostic> {
        let mut out: Vec<Diagnostic> = self
            .diagnostics
            .records
            .iter()
            .copied()
            .filter(|d| kind.is_none_or(|k| d.kind == k))
            .filter(|d| func.is_none_or(|e| self.containing_function(d.addr) == Some(e)))
            .collect();
        out.sort_by_key(|d| (d.kind, d.addr));
        out
    }

    /// Extracted strings ordered by address, paged.
    ///
    /// Shows every hit, including executable-memory noise;
    /// [`Analysis::strings_page_filtered`] is the default-view query behind
    /// the CLI/MCP `strings` command.
    #[must_use]
    pub fn strings_page(&self, offset: usize, limit: usize) -> Vec<StringHit> {
        page_slice(&self.strings, offset, limit)
    }

    /// Extracted strings ordered by address, filtered then paged.
    ///
    /// Strings in executable memory (code bytes decoded as text) are hidden
    /// unless the query opts back in with [`StringsFilter::include_code`]
    /// or narrows with `section`/`pattern` — an explicit search sees
    /// everything. `section` is an exact name match, `min_len` counts
    /// characters, and `pattern` is a case-sensitive substring unless
    /// `regex:`-prefixed (see [`strings::matches_pattern`]).
    /// Filtering happens before paging so `start`/`limit` apply to dense
    /// matching rows.
    ///
    /// # Errors
    /// [`crate::error::Error::Invalid`] when `pattern` is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_page_filtered(&self, filter: &StringsFilter) -> Result<Vec<StringHit>> {
        filter_string_hits(&self.strings, filter)
    }

    /// Exact count of [`Analysis::strings_page_filtered`] matches, before
    /// paging. Lets agents learn the string count without paging to the
    /// end; the envelope reports this as `total`.
    ///
    /// # Errors
    /// Same as [`Analysis::strings_page_filtered`].
    pub fn strings_count_filtered(&self, filter: &StringsFilter) -> Result<usize> {
        count_string_hits(&self.strings, filter)
    }

    /// Decoded-view strings: re-extract over an in-memory decoded copy.
    ///
    /// Each segment's bytes are transformed with `decode` (see
    /// [`strings::DecodeSpec`]), then extracted and section-tagged exactly
    /// like [`crate::engine::analysis::analyze`], so single-byte XOR/add/rot- and rolling
    /// multi-byte XOR-obfuscated text shows up with its original offsets
    /// and virtual addresses. [`strings::DecodeSpec::Base64`] instead
    /// detects base64 blobs per segment (see [`strings::extract_base64`])
    /// and reports their plaintext. The same [`StringsFilter`] semantics
    /// apply to the decoded rows (a `pattern` matches decoded text).
    /// Strictly read-only: the binary and the sidecar are never written.
    ///
    /// # Errors
    /// [`crate::error::Error::Invalid`] when `pattern` is overlong or a `regex:`
    /// expression fails to compile.
    pub fn strings_decoded_view(
        &self,
        bin: &LoadedBinary,
        filter: &StringsFilter,
        decode: strings::DecodeSpec,
    ) -> Result<Vec<StringHit>> {
        let hits = decoded_string_hits(bin, decode);
        filter_string_hits(&hits, filter)
    }

    /// Exact count of [`Analysis::strings_decoded_view`] matches.
    ///
    /// # Errors
    /// Same as [`Analysis::strings_decoded_view`].
    pub fn strings_decoded_count(
        &self,
        bin: &LoadedBinary,
        filter: &StringsFilter,
        decode: strings::DecodeSpec,
    ) -> Result<usize> {
        let hits = decoded_string_hits(bin, decode);
        count_string_hits(&hits, filter)
    }
}

/// Decoded-view hits over a per-segment decoded copy, section-tagged
/// exactly like [`crate::engine::analysis::analyze`].
///
/// Free of `self` (only the binary matters), so the loader-only open
/// serves `strings --decode` without a decoded analysis; the count and
/// the page agree on the underlying rows via the shared filter helpers.
pub(crate) fn decoded_string_hits(
    bin: &LoadedBinary,
    decode: strings::DecodeSpec,
) -> Vec<StringHit> {
    let mut hits: Vec<StringHit> = Vec::new();
    for seg in &bin.segments {
        // Base64 is detection, not a byte transform: scan the raw
        // segment for blobs instead of decoding a transformed copy.
        if matches!(decode, strings::DecodeSpec::Base64) {
            for mut h in strings::extract_base64(
                &seg.data,
                strings::DEFAULT_MIN_LEN,
                strings::DEFAULT_MAX_HITS,
                Some(seg.vaddr),
            ) {
                let (section, executable) = locate_hit(&bin.sections, seg, h.vaddr);
                h.section = section;
                h.executable = executable;
                hits.push(h);
            }
            continue;
        }
        let decoded = decode.apply(&seg.data);
        for mut h in strings::extract(
            &decoded,
            strings::DEFAULT_MIN_LEN,
            strings::DEFAULT_MAX_HITS,
            Some(seg.vaddr),
        ) {
            // Same tagging as `analyze`: sections win, raw blobs and
            // unmapped hits inherit the segment's flags.
            let (section, executable) = locate_hit(&bin.sections, seg, h.vaddr);
            h.section = section;
            h.executable = executable;
            hits.push(h);
        }
    }
    hits.sort_by_key(|h| h.vaddr.unwrap_or(u64::MAX));
    hits
}

/// Filter stored or decoded-view string hits, then page.
///
/// Shared by [`Analysis::strings_page_filtered`] and
/// [`Analysis::strings_decoded_view`] (plus the loader-only open, which
/// filters stored snapshot rows without a decoded analysis) so the
/// `strings --decode` view keeps the default-view semantics
/// (executable-memory hiding, lazy pattern compile, filter-before-page).
///
/// # Errors
/// [`crate::error::Error::Invalid`] when `filter.pattern` is overlong or a `regex:`
/// expression fails to compile.
pub(crate) fn filter_string_hits(
    hits: &[StringHit],
    filter: &StringsFilter,
) -> Result<Vec<StringHit>> {
    let show_code = filter.include_code || filter.section.is_some() || filter.pattern.is_some();
    // Compiled once, lazily at the first row reaching pattern evaluation:
    // a malformed/overlong pattern errors only when a row survives the
    // earlier filters, and costs zero compilations otherwise.
    let mut matcher: Option<strings::PatternMatcher<'_>> = None;
    let cap = clip_limit(filter.limit);
    let start = filter.start;
    let mut out: Vec<StringHit> = Vec::new();
    let mut matched: usize = 0;
    for h in hits {
        if h.executable && !show_code {
            continue;
        }
        if let Some(sec) = &filter.section
            && h.section.as_deref() != Some(sec.as_str())
        {
            continue;
        }
        if let Some(min) = filter.min_len
            && h.value.chars().count() < min
        {
            continue;
        }
        if let Some(pat) = &filter.pattern {
            if matcher.is_none() {
                matcher = Some(strings::PatternMatcher::compile(pat)?);
            }
            let Some(m) = matcher.as_ref() else {
                continue;
            };
            if !m.is_match(&h.value) {
                continue;
            }
        }
        // Storage-order match at dense index `matched`; clone only the
        // selected page. Comparisons stay split (`matched >= start` plus
        // `out.len() < cap`) so `start + cap` can never overflow.
        if matched >= start && out.len() < cap {
            out.push(h.clone());
        }
        matched += 1;
        // No future row can fail once the matcher outcome is settled, so
        // a filled page ends the scan. With an uncompiled pattern the
        // outcome is unset (no eligible row seen yet), and the scan must
        // continue: this keeps zero-limit/beyond-end error semantics
        // identical to the old collect-all pass.
        if out.len() >= cap && (filter.pattern.is_none() || matcher.is_some()) {
            break;
        }
    }
    Ok(out)
}

/// Exact count of [`filter_string_hits`] matches, before paging.
///
/// Mirrors the filter loop row-for-row (executable-memory hiding, section,
/// length, lazy pattern compile) without the page cap or the filled-page
/// early exit, so the count and the page agree on the match set and on
/// pattern error semantics.
///
/// # Errors
/// [`crate::error::Error::Invalid`] when `filter.pattern` is overlong or a `regex:`
/// expression fails to compile.
pub(crate) fn count_string_hits(hits: &[StringHit], filter: &StringsFilter) -> Result<usize> {
    let show_code = filter.include_code || filter.section.is_some() || filter.pattern.is_some();
    // Compiled once, lazily at the first row reaching pattern evaluation:
    // a malformed/overlong pattern errors only when a row survives the
    // earlier filters, matching `filter_string_hits`.
    let mut matcher: Option<strings::PatternMatcher<'_>> = None;
    let mut matched: usize = 0;
    for h in hits {
        if h.executable && !show_code {
            continue;
        }
        if let Some(sec) = &filter.section
            && h.section.as_deref() != Some(sec.as_str())
        {
            continue;
        }
        if let Some(min) = filter.min_len
            && h.value.chars().count() < min
        {
            continue;
        }
        if let Some(pat) = &filter.pattern {
            if matcher.is_none() {
                matcher = Some(strings::PatternMatcher::compile(pat)?);
            }
            let Some(m) = matcher.as_ref() else {
                continue;
            };
            if !m.is_match(&h.value) {
                continue;
            }
        }
        matched += 1;
    }
    Ok(matched)
}

/// Index over string spans preserving the linear scan's first-match rule.
///
/// Holds `(start, exclusive end)` spans sorted ascending by start, with ends
/// computed by the caller via `wrapping_add` (as in [`crate::engine::analysis::analyze`]).
/// [`StringSpanIndex::lookup`] returns the start of the earliest span with
/// `start <= target < end`, using plain `u64` comparisons exactly like the
/// old linear scan. A naive last-start predecessor lookup misses nested spans
/// (an early wide span can contain a target past a later narrow span's end);
/// the prefix-maximum ends array recovers the earliest span with `end >
/// target`, and the starts upper bound enforces `start <= target`. Build is
/// `O(S)`, each query `O(log S)`.
#[derive(Debug, Clone, Default)]
pub struct StringSpanIndex {
    spans: Vec<(u64, u64)>,
    prefix_max: Vec<u64>,
}

impl StringSpanIndex {
    /// Build the index over `spans` sorted ascending by start.
    #[must_use]
    pub fn new(spans: Vec<(u64, u64)>) -> Self {
        let mut prefix_max = Vec::with_capacity(spans.len());
        let mut running: u64 = 0;
        for (_, e) in &spans {
            running = running.max(*e);
            prefix_max.push(running);
        }
        Self { spans, prefix_max }
    }

    /// Start of the earliest span containing `target`, if any.
    ///
    /// `None` when no span satisfies `start <= target < end`; empty and
    /// wrapped-empty (`end <= start` in plain `u64` order) spans never match,
    /// matching the old linear scan.
    #[must_use]
    pub fn lookup(&self, target: u64) -> Option<u64> {
        let cand = self.prefix_max.partition_point(|&m| m <= target);
        if cand >= self.spans.len() {
            return None;
        }
        let upto = self.spans.partition_point(|&(s, _)| s <= target);
        if cand < upto {
            let (s, e) = self.spans[cand];
            if target >= s && target < e {
                return Some(s);
            }
        }
        None
    }

    /// Number of indexed spans.
    #[must_use]
    pub fn len(&self) -> usize {
        self.spans.len()
    }

    /// Whether the index holds no spans.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }
}
