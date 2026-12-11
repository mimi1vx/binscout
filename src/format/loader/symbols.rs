//! Object import/export collection and symbol-table collectors.

use std::collections::{HashMap, HashSet};

use object::{Object, ObjectSymbol};

use super::names::{account_meta, decode_owned_name, demangle_bounded};
use super::{
    ArmHints, ExportRef, ImportRef, MAX_SYMBOLS, Section, Segment, SymbolRef, canonical_code_addr,
    merged_exec_ranges,
};
use crate::arch::Arch;
use crate::error::{Error, Result};

pub(super) fn import_from_object(
    library: &[u8],
    name: object::NameOrOrdinal<&[u8]>,
    meta: &mut u64,
    cache: &mut HashMap<String, Option<String>>,
) -> Result<ImportRef> {
    let library = decode_owned_name(library, meta)?;
    match name {
        object::NameOrOrdinal::Ordinal(o) => {
            let name = format!("#{o}");
            account_meta(meta, name.len())?;
            Ok(ImportRef {
                library,
                name,
                ordinal: Some(u32::from(o)),
                unresolved: true,
                demangled: None,
                address: None,
            })
        }
        object::NameOrOrdinal::Name(b) => {
            let raw = decode_owned_name(b, meta)?;
            let demangled = demangle_bounded(&raw, meta, cache)?;
            Ok(ImportRef {
                library,
                name: raw,
                ordinal: None,
                unresolved: false,
                demangled,
                address: None,
            })
        }
    }
}

pub(super) fn export_from_object(
    name: object::NameOrOrdinal<&[u8]>,
    address: Option<u64>,
    meta: &mut u64,
    cache: &mut HashMap<String, Option<String>>,
) -> Result<ExportRef> {
    match name {
        object::NameOrOrdinal::Ordinal(o) => {
            let name = format!("#{o}");
            account_meta(meta, name.len())?;
            Ok(ExportRef {
                name,
                address,
                ordinal: Some(u32::from(o)),
                demangled: None,
            })
        }
        object::NameOrOrdinal::Name(b) => {
            let raw = decode_owned_name(b, meta)?;
            let demangled = demangle_bounded(&raw, meta, cache)?;
            Ok(ExportRef {
                name: raw,
                address,
                ordinal: None,
                demangled,
            })
        }
    }
}

/// Collect 32-bit ARM decode hints (see [`ArmHints`]).
///
/// Reads `$a`/`$t` mapping symbols (plus `$d` data boundaries) and
/// Thumb-bit `STT_FUNC` symbols from the regular and dynamic tables.
/// Anything else (other architectures, relocatable objects, unreadable
/// symbols, out-of-range mappings) yields empty hints, never an error —
/// except hostile table sizes, which fail with [`Error::Limit`] like the
/// other table collectors.
///
/// Mapping ranges extend from each marker to the next marker (any kind),
/// clamped to the containing executable range; `$d` markers only bound
/// their neighbors. A bare `$t` start with no executable cover is
/// dropped. Names match exactly or with a dotted suffix (`$t.0`).
pub(super) fn collect_arm_hints<'a>(
    file: &object::File<'a, &'a [u8]>,
    arch: Arch,
    sections: &[Section],
    segments: &[Segment],
) -> Result<ArmHints> {
    let mut hints = ArmHints::default();
    if arch != Arch::Arm32 {
        return Ok(hints);
    }
    let ranges = merged_exec_ranges(sections, segments);
    let in_exec = |addr: u64| -> bool {
        ranges
            .binary_search_by(|(lo, hi)| {
                if addr < *lo {
                    std::cmp::Ordering::Greater
                } else if addr >= *hi {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    };
    let exec_end = |addr: u64| -> Option<u64> {
        ranges
            .iter()
            .find(|(lo, hi)| *lo <= addr && addr < *hi)
            .map(|(_, hi)| *hi)
    };
    // (address, mode): `Some(true)` is `$t`, `Some(false)` is `$a`,
    // `None` is a `$d` boundary (bounds neighbors, no range of its own).
    let mut starts: Vec<(u64, Option<bool>)> = Vec::new();
    // Chaining is lazy: dynamic rows only decode when the regular table
    // is exhausted, mirroring [`collect_symbols`].
    for sym in file.symbols().chain(file.dynamic_symbols()) {
        if !matches!(sym.section(), object::SymbolSection::Section(_)) {
            continue;
        }
        let Ok(name) = sym.name_bytes() else {
            continue;
        };
        if name == b"$a" || name.starts_with(b"$a.") {
            if starts.len() >= MAX_SYMBOLS {
                return Err(Error::Limit("symbols exceed cap".to_string()));
            }
            starts.push((sym.address(), Some(false)));
        } else if name == b"$t" || name.starts_with(b"$t.") {
            if starts.len() >= MAX_SYMBOLS {
                return Err(Error::Limit("symbols exceed cap".to_string()));
            }
            starts.push((sym.address(), Some(true)));
        } else if name == b"$d" || name.starts_with(b"$d.") {
            if starts.len() >= MAX_SYMBOLS {
                return Err(Error::Limit("symbols exceed cap".to_string()));
            }
            starts.push((sym.address(), None));
        } else if sym.kind() == object::SymbolKind::Text
            && arch == Arch::Arm32
            && sym.address() & 1 == 1
        {
            let addr = canonical_code_addr(arch, sym.address());
            if in_exec(addr) {
                if hints.thumb_seeds.len() >= MAX_SYMBOLS {
                    return Err(Error::Limit("symbols exceed cap".to_string()));
                }
                hints.thumb_seeds.push(addr);
            }
        }
    }
    starts.sort_unstable();
    starts.dedup_by_key(|(addr, _)| *addr);
    for (i, (addr, mode)) in starts.iter().enumerate() {
        let Some(mode) = mode else {
            continue;
        };
        let next = starts.get(i + 1).map(|(a, _)| *a).unwrap_or(u64::MAX);
        let Some(hi) = exec_end(*addr) else {
            continue;
        };
        let end = next.min(hi);
        if end <= *addr {
            continue;
        }
        if hints.thumb_ranges.len() + hints.arm_ranges.len() >= MAX_SYMBOLS {
            return Err(Error::Limit("symbols exceed cap".to_string()));
        }
        if *mode {
            hints.thumb_ranges.push((*addr, end));
        } else {
            hints.arm_ranges.push((*addr, end));
        }
    }
    hints.thumb_seeds.sort_unstable();
    hints.thumb_seeds.dedup();
    Ok(hints)
}

/// Collect defined code symbols from the regular and dynamic tables.
///
/// Keeps `SymbolKind::Text` definitions sectioned in executable memory
/// (locals included: statics, non-exported globals), canonicalized via
/// [`canonical_code_addr`] and deduplicated by address with the first
/// table row winning. Names and demangled copies count against the
/// shared metadata budget; unique rows are capped at [`MAX_SYMBOLS`].
///
/// The executable-range check runs over the loader's own mapped
/// sections (segments as fallback) so `Text`-kind rows pointing at
/// data never seed or name functions.
pub(super) fn collect_symbols<'a>(
    file: &object::File<'a, &'a [u8]>,
    arch: Arch,
    sections: &[Section],
    segments: &[Segment],
    meta: &mut u64,
    cache: &mut HashMap<String, Option<String>>,
) -> Result<Vec<SymbolRef>> {
    let ranges = merged_exec_ranges(sections, segments);
    let in_exec = |addr: u64| -> bool {
        ranges
            .binary_search_by(|(lo, hi)| {
                if addr < *lo {
                    std::cmp::Ordering::Greater
                } else if addr >= *hi {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    };

    let mut out: Vec<SymbolRef> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    // Chaining is lazy: dynamic rows only decode when the regular table
    // is exhausted, and every row below is filtered before any copy.
    for sym in file.symbols().chain(file.dynamic_symbols()) {
        if sym.kind() != object::SymbolKind::Text {
            continue;
        }
        if !matches!(sym.section(), object::SymbolSection::Section(_)) {
            continue;
        }
        let address = canonical_code_addr(arch, sym.address());
        if !in_exec(address) {
            continue;
        }
        let raw = match sym.name_bytes() {
            Ok(b) if !b.is_empty() => decode_owned_name(b, meta)?,
            _ => continue,
        };
        if !seen.insert(address) {
            continue;
        }
        if out.len() >= MAX_SYMBOLS {
            return Err(Error::Limit("symbols exceed cap".to_string()));
        }
        let demangled = demangle_bounded(&raw, meta, cache)?;
        out.push(SymbolRef {
            name: raw,
            address,
            demangled,
        });
    }
    Ok(out)
}
