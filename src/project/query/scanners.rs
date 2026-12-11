//! Snapshot-only scanner queries: stack strings, crypto, yara, diagnostics,
//! annotations, signatures, and Go functions.

use std::collections::HashSet;
use std::path::Path;

use crate::engine::analysis::{DiagnosticKind, DiagnosticRow, diagnostic_detail};
use crate::engine::flirt::FlirtHint;
use crate::error::{Error, Result};
use crate::project::snapshot::Snapshot;
use crate::protocol::{Page, addr_pair, clip_limit, page_envelope};

use super::Query;

impl Query<'_, Snapshot> {
    /// Recovered stack-constructed strings: runs of
    /// `mov [rsp/rbp+off], imm` within one block, reassembled with
    /// function and address (see [`crate::engine::stackstrings::recover`]).
    /// A separate surface from [`Query::strings`]: read-only,
    /// never writes the binary or the sidecar.
    #[must_use]
    pub fn stack_strings(&self) -> Vec<crate::engine::stackstrings::StackString> {
        crate::engine::stackstrings::recover(self.source.analysis())
    }
    /// Recovered stack-constructed strings, paged under the protocol-1 envelope; read-only.
    ///
    /// Same rows as [`Query::stack_strings`], with `total` the full
    /// recovery count and `items` the requested page. Never writes the
    /// binary or the sidecar.
    #[must_use]
    pub fn stack_strings_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Page<crate::engine::stackstrings::StackString> {
        let all = crate::engine::stackstrings::recover(self.source.analysis());
        let total = all.len();
        let items: Vec<crate::engine::stackstrings::StackString> = all
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .collect();
        page_envelope(total, offset, limit, items)
    }
    /// Scan mapped bytes for known crypto constants, paged.
    ///
    /// Runs the static [`crate::scan::crypto::CRYPTO_CONSTS`] table (AES
    /// S-box/T-table, SHA-1/256 round constants, MD5/CRC-32 tables,
    /// `expand 32-byte k`, Blowfish P-array, TEA delta, in LE/BE word
    /// orders) through the same bounded scan as [`Query::search_bytes`].
    /// `name` keeps one constant (e.g. `aes-sbox`); `section` keeps matches
    /// fully inside a file-backed section of that exact name. Rows order by
    /// `(addr, name)` under the protocol-1 [`Page`] envelope; `total` is
    /// exact. Each row's `xrefs_count` counts analysis xrefs (any kind) to
    /// its address, so unreferenced short hits (notably `tea-delta`) read
    /// as indicative only. Read-only: never writes the binary or the
    /// sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `name` matches no table entry or `section`
    /// names no section, [`Error::Limit`] past the per-pattern scan budget.
    pub fn crypto_scan(
        &self,
        name: Option<&str>,
        section: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::scan::crypto::CryptoHit>> {
        let matched = crate::scan::crypto::scan(self.source.binary(), name, section)?;
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|(name, m)| crate::scan::crypto::CryptoHit {
                addr: m.addr,
                name,
                file_off: m.file_off,
                section: m.section,
                len: m.len,
                xrefs_count: self.count_xrefs(Some(m.addr), None, None),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Scan mapped bytes with user-supplied YARA rules, paged.
    ///
    /// Rules come from the user path (never fetched from the network) and
    /// are compiled per call; each mapped segment's file-backed bytes are
    /// scanned separately so gaps and BSS never bridge. `rule` keeps one
    /// rule identifier, `section` keeps matches whose start lies in that
    /// file-backed section. Rows order by `(addr, rule, pattern)` under
    /// the protocol-1 [`Page`] envelope; `total` is exact. Each row maps
    /// the match offset to its virtual address plus the covering section
    /// and containing function. Read-only: never writes the binary or the
    /// sidecar.
    ///
    /// Without the `yara` cargo feature this is
    /// [`Error::Unsupported`]: rebuild with `--features yara`.
    ///
    /// # Errors
    /// [`Error::NotFound`] when the rules path is missing, when `rule`
    /// matches no compiled rule, or when `section` names no section,
    /// [`Error::Invalid`] on malformed rules or a failed scan,
    /// [`Error::Limit`] past the rules-file or hit budget,
    /// [`Error::Unsupported`] without the `yara` feature.
    pub fn scan_yara(
        &self,
        rules: &Path,
        rule: Option<&str>,
        section: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::scan::yara::YaraHit>> {
        if let Some(name) = section
            && !self.source.binary().sections.iter().any(|s| s.name == name)
        {
            return Err(Error::NotFound(format!("no section {name:?}")));
        }
        let text = crate::scan::yara::read_rules_file(rules)?;
        let raw = crate::scan::yara::collect_raw(self.source.binary(), &text, rule)?;
        let total = if section.is_none() {
            raw.len()
        } else {
            raw.iter()
                .filter(|m| {
                    crate::scan::yara::section_of(m.addr, self.source.binary()).as_deref()
                        == section
                })
                .count()
        };
        let items = raw
            .into_iter()
            .filter(|m| {
                section.is_none_or(|want| {
                    crate::scan::yara::section_of(m.addr, self.source.binary()).as_deref()
                        == Some(want)
                })
            })
            .skip(offset)
            .take(clip_limit(limit))
            .map(|m| {
                let func = self.source.analysis().containing_function(m.addr);
                crate::scan::yara::YaraHit {
                    rule: m.rule,
                    pattern: m.pattern,
                    addr: m.addr,
                    file_off: crate::scan::yara::file_off_of(m.addr, self.source.binary()),
                    section: crate::scan::yara::section_of(m.addr, self.source.binary()),
                    len: m.len,
                    func,
                    func_name: func.and_then(|e| self.source.function_name(e)),
                }
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Diagnostics filtered by kind and containing function, under the
    /// protocol-1 [`Page`] envelope.
    ///
    /// Filtering precedes paging (see
    /// [`Analysis::diagnostics_matching`](crate::engine::analysis::Analysis::diagnostics_matching)):
    /// `total` is the filtered count and only the selected page is
    /// materialized into rows. `func` may be any address inside a
    /// function; it snaps to the containing entry exactly like
    /// [`Query::func_detail`]. Read-only: never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `func` lies in no function.
    pub fn diagnostics(
        &self,
        kind: Option<DiagnosticKind>,
        func: Option<u64>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<DiagnosticRow>> {
        let entry = func
            .map(|a| {
                self.source
                    .analysis()
                    .containing_function(a)
                    .ok_or_else(|| Error::NotFound(format!("function {a:#x}")))
            })
            .transpose()?;
        let matched = self.source.analysis().diagnostics_matching(kind, entry);
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .map(|d| DiagnosticRow {
                kind: d.kind,
                addr: d.addr,
                func: self.source.analysis().containing_function(d.addr),
                detail: diagnostic_detail(d.kind).to_string(),
            })
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Current annotation at `addr`.
    #[must_use]
    pub fn annotation_json(&self, addr: u64) -> serde_json::Value {
        let (addr_json, addr_hex) = addr_pair(addr);
        match self.source.annotation(addr) {
            Some(a) => {
                serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "name": a.name, "comment": a.comment })
            }
            None => {
                serde_json::json!({ "addr": addr_json, "addr_hex": addr_hex, "name": null, "comment": null })
            }
        }
    }
    /// FLIRT-like library hints: corpus signature matches over each
    /// function's leading bytes, under the protocol-1 [`Page`] envelope.
    ///
    /// Filtering precedes paging: `addr` snaps to its containing entry
    /// exactly like [`Query::func_detail`] and keeps only that function's
    /// hints (`total` is the filtered count); `None` lists every hint
    /// ordered by entry. Suggested names stay hints: this never renames,
    /// comments, or otherwise writes the binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::NotFound`] when `addr` lies in no function.
    pub fn flirt_hints(
        &self,
        addr: Option<u64>,
        offset: usize,
        limit: usize,
    ) -> Result<Page<FlirtHint>> {
        self.flirt_hints_with(addr, offset, limit, &[])
    }
    /// [`Query::flirt_hints`] plus `extra` user signatures (see
    /// [`crate::engine::flirt::load_signature_file`): builtin hints come first
    /// per function (longest first), then user matches (longest first).
    ///
    /// Read-only like the base query: user files never reach the binary
    /// or the sidecar.
    ///
    /// # Errors
    /// Same as [`Query::flirt_hints`].
    pub fn flirt_hints_with(
        &self,
        addr: Option<u64>,
        offset: usize,
        limit: usize,
        extra: &[crate::engine::flirt::RuntimeSignature],
    ) -> Result<Page<FlirtHint>> {
        let entry = addr
            .map(|a| {
                self.source
                    .analysis()
                    .containing_function(a)
                    .ok_or_else(|| Error::NotFound(format!("function {a:#x}")))
            })
            .transpose()?;
        let matched: Vec<FlirtHint> = match entry {
            Some(e) => {
                let func = self
                    .source
                    .analysis()
                    .functions
                    .get(&e)
                    .ok_or_else(|| Error::NotFound(format!("function {e:#x}")))?;
                crate::engine::flirt::hints_for_function_with(
                    self.source.analysis().arch,
                    func,
                    extra,
                )
            }
            None => crate::engine::flirt::hints_for_analysis_with(self.source.analysis(), extra),
        };
        let total = matched.len();
        let items = matched
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
    /// Emit a JSON signature document for the project's named functions
    /// (see [`crate::engine::flirt::SignatureFile`]): the `sig-gen` output that
    /// `--sigs` reads back.
    ///
    /// Each rename-resolved named function contributes its masked
    /// leading bytes ([`crate::engine::flirt::generate_for_function`]); unnamed,
    /// too-short, or too-masked functions are skipped, and identical
    /// `(arch, bytes)` shapes keep only the lowest entry's name.
    /// Read-only: never writes the binary or the sidecar.
    #[must_use]
    pub fn generate_signatures(&self) -> crate::engine::flirt::SignatureFile {
        let is_mapped = |va: u64| {
            self.source
                .binary()
                .segments
                .iter()
                .any(|g| va >= g.vaddr && va.saturating_sub(g.vaddr) < g.mem_size)
        };
        let mut seen = HashSet::new();
        let mut signatures = Vec::new();
        for (entry, func) in &self.source.analysis().functions {
            let Some(name) = self.source.function_name(*entry) else {
                continue;
            };
            let arch = func.decode_arch.unwrap_or(self.source.analysis().arch);
            let Some(row) =
                crate::engine::flirt::generate_for_function(arch, func, &name, is_mapped)
            else {
                continue;
            };
            if seen.insert((row.arch.clone(), row.bytes.clone())) {
                signatures.push(row);
            }
        }
        crate::engine::flirt::SignatureFile {
            version: crate::engine::flirt::SIGNATURE_FILE_VERSION,
            signatures,
        }
    }
    /// Recover Go functions from the `pclntab` table (see
    /// [`crate::format::gopclntab::recover`]): linker names plus exact
    /// `[entry, end)` ranges, in functab order.
    ///
    /// Empty when no table is located (not a Go binary); only a
    /// located-but-corrupt table errors. Read-only: never writes the
    /// binary or the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt located table,
    /// [`Error::Unsupported`] on a big-endian table.
    pub fn go_funcs(&self) -> Result<Vec<crate::format::gopclntab::GoFunc>> {
        crate::format::gopclntab::recover(self.source.binary())
    }
    /// Recovered Go functions, paged under the protocol-1 envelope; read-only.
    ///
    /// Same rows as [`Query::go_funcs`], with `total` the full table
    /// count and `items` the requested page. Never writes the binary or
    /// the sidecar.
    ///
    /// # Errors
    /// [`Error::Invalid`] on a corrupt located table,
    /// [`Error::Unsupported`] on a big-endian table.
    pub fn go_funcs_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<Page<crate::format::gopclntab::GoFunc>> {
        let all = crate::format::gopclntab::recover(self.source.binary())?;
        let total = all.len();
        let items: Vec<crate::format::gopclntab::GoFunc> = all
            .into_iter()
            .skip(offset)
            .take(clip_limit(limit))
            .collect();
        Ok(page_envelope(total, offset, limit, items))
    }
}
