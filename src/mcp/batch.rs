use std::path::Path;

use crate::project::query::FunctionFilter;
use crate::protocol::{parse_addr, parse_range_pair};
use crate::{Project, parse_xref_kind};

use super::{confine_with_root, warn};

// Per-op parameter shapes: subsets of the top-level tool params without
// the envelope identity. Serde rejects mistyped fields per op; the
// envelope keys are rejected separately in [`run_batch_op`] so a smuggled
// `binary` can never silently read another file.
#[derive(serde::Deserialize)]
struct BatchAddr {
    addr: String,
}

#[derive(serde::Deserialize)]
struct BatchBlocks {
    addr: String,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchBlockInsns {
    addr: String,
    block: String,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchDiagnostics {
    kind: Option<String>,
    func: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchRange {
    addr: String,
    len: usize,
}

#[derive(serde::Deserialize)]
struct BatchBytes {
    addr: String,
    len: usize,
    r#as: Option<String>,
    endian: Option<String>,
    as_type: Option<String>,
}

#[derive(serde::Deserialize)]
struct BatchFunctions {
    query: Option<String>,
    caller: Option<String>,
    callee: Option<String>,
    range_lo: Option<String>,
    range_hi: Option<String>,
    range_start: Option<String>,
    range_end: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    page_token: Option<String>,
    envelope: Option<bool>,
}

#[derive(serde::Deserialize)]
struct BatchXrefs {
    to: Option<String>,
    from: Option<String>,
    kind: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
    page_token: Option<String>,
}

#[derive(serde::Deserialize)]
struct BatchStrings {
    start: Option<usize>,
    offset: Option<usize>,
    limit: Option<usize>,
    page_token: Option<String>,
    envelope: Option<bool>,
    pattern: Option<String>,
    min_len: Option<usize>,
    section: Option<String>,
    include_code: Option<bool>,
    decode: Option<String>,
    with_xrefs: Option<bool>,
}

#[derive(serde::Deserialize)]
struct BatchCallgraph {
    addr: String,
    depth: Option<usize>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchSearchBytes {
    pattern: String,
    section: Option<String>,
    range_start: Option<String>,
    range_end: Option<String>,
    range_lo: Option<String>,
    range_hi: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchFlirt {
    addr: Option<String>,
    sigs: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchPage {
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(serde::Deserialize)]
struct BatchIrCoverage {
    arch: String,
    addr: Option<String>,
    len: Option<usize>,
}

/// Deserialize one op's params, naming the op on type errors.
fn parse_op<T: serde::de::DeserializeOwned>(
    tool: &str,
    params: &serde_json::Value,
) -> Result<T, String> {
    serde_json::from_value(params.clone()).map_err(|e| format!("op {tool:?}: invalid params: {e}"))
}

/// Invalid-argument message text out of a core error (the single-tool
/// surface maps these to `invalid_params` with the same text).
fn invalid_msg(e: crate::error::Error) -> String {
    match e {
        crate::error::Error::Invalid(msg) => msg,
        other => other.to_string(),
    }
}

/// One accepted range spelling: inclusive `[lo, hi]` or half-open `[start, end)`.
pub(super) enum RangeArg {
    Inclusive(u64, u64),
    HalfOpen(u64, u64),
}

/// Shared range-pair parsing for `functions` and `search_bytes`.
pub(super) fn range_arg(
    lo: Option<String>,
    hi: Option<String>,
    start: Option<String>,
    end: Option<String>,
) -> Result<Option<RangeArg>, String> {
    let has_lo = lo.is_some() || hi.is_some();
    let has_half = start.is_some() || end.is_some();
    if has_lo && has_half {
        return Err(
            "give either range_lo/range_hi (inclusive) or range_start/range_end (half-open), not both"
                .to_string(),
        );
    }
    if lo.is_some() != hi.is_some() {
        return Err("range_lo and range_hi must be given together".to_string());
    }
    if start.is_some() != end.is_some() {
        return Err("range_start and range_end must be given together".to_string());
    }
    match (lo, hi, start, end) {
        (Some(lo), Some(hi), None, None) => {
            let (lo, hi) = parse_range_pair(&lo, &hi).map_err(|e| e.to_string())?;
            Ok(Some(RangeArg::Inclusive(lo, hi)))
        }
        (None, None, Some(start), Some(end)) => {
            let (start, end) = parse_range_pair(&start, &end).map_err(|e| e.to_string())?;
            Ok(Some(RangeArg::HalfOpen(start, end)))
        }
        (None, None, None, None) => Ok(None),
        _ => unreachable!("pair presence checked above"),
    }
}

/// Run one batch op against an already-open project.
///
/// Mirrors the matching single tool's validation and query (per-op row
/// and range limits apply unchanged); the only differences are the
/// envelope-owned identity and the string error, which becomes the op's
/// `{"error": ...}` element instead of a tool error.
#[allow(
    clippy::too_many_lines,
    reason = "batch dispatch: one small arm per read tool"
)]
pub(super) fn run_batch_op(
    proj: &Project,
    tool: &str,
    params: &serde_json::Value,
    import_root: Option<&Path>,
) -> Result<serde_json::Value, String> {
    let obj = params
        .as_object()
        .ok_or_else(|| format!("op {tool:?}: params must be an object"))?;
    for key in [
        "binary",
        "db",
        "raw",
        "fat_arch",
        "pdb",
        "debug_file",
        "binary_a",
        "binary_b",
        "db_a",
        "db_b",
    ] {
        if obj.contains_key(key) {
            return Err(format!(
                "op {tool:?}: params must not carry {key:?}; the batch envelope owns the binary identity"
            ));
        }
    }
    match tool {
        "project_info" => {
            Ok(serde_json::to_value(proj.query().project_info()).expect("project_info serializes"))
        }
        "symbols" => Ok(proj.query().symbols_json()),
        "sections" => Ok(proj.query().sections_json()),
        "stats" => proj.query().stats_json().map_err(|e| e.to_string()),
        "headers" => proj.query().headers_json().map_err(|e| e.to_string()),
        "annotations_export" => {
            let doc = proj.query().export_annotations().map_err(|e| e.to_string())?;
            serde_json::from_str(&doc).map_err(|e| format!("encode annotation document: {e}"))
        }
        "func" | "cfg" | "structure" | "pseudo" | "decompile" | "annotation" => {
            let a: BatchAddr = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            match tool {
                "annotation" => Ok(proj.query().annotation_json(addr)),
                "func" => proj
                    .query().func_meta(addr)
                    .map_err(|e| e.to_string())
                    .map(|m| serde_json::to_value(m).expect("func_meta serializes")),
                "cfg" => proj.query().cfg_of(addr).map_err(|e| e.to_string()),
                "structure" => proj.query().structure_of(addr).map_err(|e| e.to_string()),
                "decompile" => proj.query().decompile_of(addr).map_err(|e| e.to_string()),
                _ => proj.query().pseudo_of(addr).map_err(|e| e.to_string()),
            }
        }
        "get_type_hint" => {
            let a: BatchAddr = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let hint = proj.query().type_hint_at(addr).map_err(|e| e.to_string())?;
            let (addr_json, addr_hex) = crate::protocol::addr_pair(addr);
            Ok(serde_json::json!({
                "addr": addr_json,
                "addr_hex": addr_hex,
                "hint": hint.map(|h| crate::project::annotations::type_hint_json(&h)),
            }))
        }
        "blocks" => {
            let a: BatchBlocks = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            proj.query().func_blocks_page(addr, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("blocks page serializes"))
        }
        "block_insns" => {
            let a: BatchBlockInsns = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let block = parse_addr(&a.block).map_err(|e| e.to_string())?;
            proj.query().func_block_insns_page(addr, block, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("block_insns page serializes"))
        }
        "diagnostics" => {
            let a: BatchDiagnostics = parse_op(tool, params)?;
            let kind = a
                .kind
                .as_deref()
                .map(crate::parse_diagnostic_kind)
                .transpose()
                .map_err(invalid_msg)?;
            let func = a
                .func
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            proj.query().diagnostics(kind, func, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("diagnostics page serializes"))
        }
        "disasm" | "ir" => {
            let a: BatchRange = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            if tool == "disasm" {
                proj.query().disasm_at(addr, a.len)
                    .map_err(|e| e.to_string())
                    .map(|v| serde_json::to_value(v).expect("partial disasm serializes"))
            } else {
                proj.query().ir_at(addr, a.len).map_err(|e| e.to_string())
            }
        }
        "bytes" => {
            let a: BatchBytes = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let as_type = a
                .as_type
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            let as_ = a
                .r#as
                .as_deref()
                .map(crate::parse_bytes_as)
                .transpose()
                .map_err(invalid_msg)?
                .unwrap_or(crate::project::query::BytesAs::U8);
            let endian = a
                .endian
                .as_deref()
                .map(crate::parse_bytes_endian)
                .transpose()
                .map_err(invalid_msg)?
                .unwrap_or(crate::project::query::BytesEndian::Le);
            match as_type {
                Some(hint) => proj
                    .query().bytes_view_as_type(addr, a.len, as_, endian, hint)
                    .map_err(|e| e.to_string()),
                None => proj
                    .query().bytes_view(addr, a.len, as_, endian)
                    .map_err(|e| e.to_string())
                    .map(|v| serde_json::to_value(v).expect("bytes view serializes")),
            }
        }
        "functions" => {
            let a: BatchFunctions = parse_op(tool, params)?;
            let range = match range_arg(a.range_lo, a.range_hi, a.range_start, a.range_end)? {
                None => None,
                Some(RangeArg::Inclusive(lo, hi)) => Some((lo, hi)),
                Some(RangeArg::HalfOpen(start, end)) => {
                    if end <= start {
                        return Err(
                            "empty range: range_end must be greater than range_start".to_string(),
                        );
                    }
                    Some((start, end - 1))
                }
            };
            let filter = FunctionFilter {
                query: a.query,
                caller: a
                    .caller
                    .map(|v| parse_addr(&v))
                    .transpose()
                    .map_err(|e| e.to_string())?,
                callee: a
                    .callee
                    .map(|v| parse_addr(&v))
                    .transpose()
                    .map_err(|e| e.to_string())?,
                range,
            };
            if a.envelope == Some(false) {
                warn("warning: functions envelope is always on; envelope:false is ignored");
            }
            let page = proj
                .query()
                .functions_envelope_pinned(
                    &filter,
                    a.offset,
                    a.limit.unwrap_or(50),
                    a.page_token.as_deref(),
                )
                .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("functions envelope serializes"))
        }
        "xrefs" => {
            let a: BatchXrefs = parse_op(tool, params)?;
            let kind = a
                .kind
                .as_deref()
                .map(parse_xref_kind)
                .transpose()
                .map_err(|e| e.to_string())?;
            let to =
                a.to.map(|v| parse_addr(&v))
                    .transpose()
                    .map_err(|e| e.to_string())?;
            let from = a
                .from
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            let page = proj
                .query()
                .xref_rows_envelope_pinned(
                    to,
                    from,
                    kind,
                    a.offset,
                    a.limit.unwrap_or(50),
                    a.page_token.as_deref(),
                )
                .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("xrefs page serializes"))
        }
        "strings" => {
            let a: BatchStrings = parse_op(tool, params)?;
            if a.offset.is_some() {
                warn("warning: strings offset is deprecated, use start");
            }
            let decode = a
                .decode
                .as_deref()
                .map(crate::scan::strings::parse_decode_spec)
                .transpose()
                .map_err(invalid_msg)?;
            let requested_start = a.start.or(a.offset);
            let filter = crate::protocol::StringsRequest {
                pattern: a.pattern,
                min_len: a.min_len,
                section: a.section,
                include_code: a.include_code,
                start: a.start,
                offset: a.offset,
                limit: a.limit,
            }
            .into();
            let with_xrefs = a.with_xrefs.unwrap_or(false);
            if a.envelope == Some(false) {
                warn("warning: strings envelope is always on; envelope:false is ignored");
            }
            let page = match decode {
                Some(spec) => proj.query().strings_decoded_rows_envelope_pinned(
                    &filter,
                    spec,
                    with_xrefs,
                    requested_start,
                    a.page_token.as_deref(),
                ),
                None => proj.query().strings_rows_envelope_pinned(
                    &filter,
                    with_xrefs,
                    requested_start,
                    a.page_token.as_deref(),
                ),
            }
            .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("strings envelope serializes"))
        }
        "stack_strings" => {
            let a: BatchPage = parse_op(tool, params)?;
            Ok(serde_json::to_value(
                proj.query().stack_strings_page(a.offset.unwrap_or(0), a.limit.unwrap_or(50)),
            )
            .expect("stack strings serialize"))
        }
        "callees" | "callers" => {
            let a: BatchCallgraph = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            let depth = a.depth.unwrap_or(crate::engine::analysis::MAX_CALL_DEPTH);
            let page = if tool == "callees" {
                proj.query().callees_page(addr, depth, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
            } else {
                proj.query().callers_page(addr, depth, a.offset.unwrap_or(0), a.limit.unwrap_or(50))
            }
            .map_err(invalid_msg)?;
            Ok(serde_json::to_value(page).expect("callgraph page serializes"))
        }
        "slice" => {
            let a: BatchCallgraph = parse_op(tool, params)?;
            let addr = parse_addr(&a.addr).map_err(|e| e.to_string())?;
            proj.query().slice_page(
                addr,
                a.depth.unwrap_or(crate::engine::analysis::DEFAULT_SLICE_DEPTH),
                a.offset.unwrap_or(0),
                a.limit.unwrap_or(50),
            )
            .map_err(invalid_msg)
            .map(|page| serde_json::to_value(page).expect("slice page serializes"))
        }
        "search_bytes" => {
            let a: BatchSearchBytes = parse_op(tool, params)?;
            let range = match range_arg(a.range_lo, a.range_hi, a.range_start, a.range_end)? {
                None => None,
                Some(RangeArg::HalfOpen(start, end)) => Some((start, end)),
                Some(RangeArg::Inclusive(lo, hi)) => {
                    let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
                    Some((lo, hi.saturating_add(1)))
                }
            };
            proj.query().search_bytes(
                &a.pattern,
                a.section.as_deref(),
                range,
                a.offset.unwrap_or(0),
                a.limit.unwrap_or(50),
            )
            .map_err(invalid_msg)
            .map(|page| serde_json::to_value(page).expect("search_bytes page serializes"))
        }
        "flirt_hints" => {
            let a: BatchFlirt = parse_op(tool, params)?;
            let addr = a
                .addr
                .map(|v| parse_addr(&v))
                .transpose()
                .map_err(|e| e.to_string())?;
            let sigs_confined = a
                .sigs
                .as_deref()
                .map(|s| confine_with_root(import_root, std::path::Path::new(s), "--sigs"))
                .transpose()
                .map_err(invalid_msg)?;
            let extra = sigs_confined
                .as_deref()
                .map(crate::engine::flirt::load_signature_file)
                .transpose()
                .map_err(|e| e.to_string())?
                .unwrap_or_default();
            proj.query().flirt_hints_with(addr, a.offset.unwrap_or(0), a.limit.unwrap_or(50), &extra)
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("flirt hints page serializes"))
        }
        "sig_gen" => Ok(serde_json::to_value(proj.query().generate_signatures())
            .expect("signature document serializes")),
        "go_funcs" => {
            let a: BatchPage = parse_op(tool, params)?;
            proj.query().go_funcs_page(a.offset.unwrap_or(0), a.limit.unwrap_or(50))
                .map_err(|e| e.to_string())
                .map(|page| serde_json::to_value(page).expect("go funcs serialize"))
        }
        "ir_coverage" => {
            let a: BatchIrCoverage = parse_op(tool, params)?;
            let arch = crate::parse_raw_arch(&a.arch).map_err(|e| e.to_string())?;
            match (a.addr, a.len) {
                (None, None) => Ok(crate::ir_coverage(arch)),
                (Some(addr_s), Some(len)) => {
                    let addr = parse_addr(&addr_s).map_err(|e| e.to_string())?;
                    proj.query().ir_coverage_at(arch, addr, len).map_err(invalid_msg)
                }
                _ => Err(
                    "op \"ir_coverage\": addr and len must be given together (binary comes from the batch envelope)"
                        .to_string(),
                ),
            }
        }
        "load"
        | "rename"
        | "comment"
        | "set_type_hint"
        | "define_func"
        | "undefine_func"
        | "patch"
        | "annotations_import" => Err(format!(
            "batch rejects write tool {tool:?}: run it as a top-level call to keep writes explicit"
        )),
        "diff" | "diff_func" => Err(
            "batch rejects two-binary diff tools: they open two binaries; call them as top-level tools"
                .to_string(),
        ),
        "batch" => Err("batch ops cannot nest".to_string()),
        other => Err(format!("unknown batch op tool {other:?}")),
    }
}
