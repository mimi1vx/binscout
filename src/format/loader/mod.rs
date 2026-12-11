//! M1 loader: binary format readers mapped to shared [`Segment`]s.
//!
//! ELF/PE/Mach-O/COFF go through the `object` crate (parent epic
//! `rsdbg-m1-loader-0tp`); the LE branch is a custom pure-Rust reader in
//! [`le`] because `object` has no Linear Executable support. Raw blobs
//! (firmware, shellcode, `--base` dumps) map via [`load_raw`]. Printable
//! runs live in [`crate::scan::strings`].

pub mod debuginfo;
pub mod le;

mod container;
mod elf;
mod macho;
mod names;
mod pe;
mod relocatable;
mod symbols;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use object::{FileKind, Object, ObjectSection, ObjectSegment};

use crate::arch::Arch;
use crate::error::{Error, Result};

use self::elf::{elf_got_slots, elf_init_funcs};
use self::macho::{
    load_fat_slice, macho_chained_fixups, macho_entry_va, macho_function_starts,
    macho_stub_addresses,
};
use self::names::{account_meta, decode_owned_name};
use self::pe::{pe_iat_slots, pe_pdata_ranges, pe_tls_callbacks};
use self::relocatable::{is_elf_relocatable, load_relocatable};
use self::symbols::{collect_arm_hints, collect_symbols, export_from_object, import_from_object};

pub use self::container::{container_kind, is_recognized, sniff_container};
pub use self::le::convert_le;
pub use self::macho::normalize_fat_selector;
pub use self::names::demangle_cpp;

/// Cap on segments per binary.
pub const MAX_SEGMENTS: usize = 256;

/// Cap on sections per binary.
pub const MAX_SECTIONS: usize = 2048;

/// Cap on materialized segment bytes and, separately, file-backed section
/// bytes named by the table (zero-fill/`bss` tails stay virtual).
pub const MAX_MAPPED_BYTES: u64 = 256 * 1024 * 1024;

/// Cap on imports per binary.
pub const MAX_IMPORTS: usize = 100_000;

/// Cap on exports per binary.
pub const MAX_EXPORTS: usize = 100_000;

/// Cap on defined text symbols (locals and globals) per binary.
///
/// Matches [`MAX_IMPORTS`]/[`MAX_EXPORTS`]: 100k short names fit the
/// [`MAX_METADATA_BYTES`] budget with headroom, and the per-symbol work
/// is one binary search over the executable ranges plus one budgeted
/// name copy.
pub const MAX_SYMBOLS: usize = 100_000;

/// Cap on total input bytes read before parsing (all formats).
///
/// Twice [`MAX_MAPPED_BYTES`] so containers with large unmapped
/// overlays/debug data still open while pre-parse allocation stays bounded.
pub const MAX_INPUT_BYTES: u64 = 512 * 1024 * 1024;

/// Cap on one decoded symbol/section/library name in bytes.
///
/// 4 KiB covers mangled C++/Rust template expansions while keeping a
/// single name allocation trivial.
pub const MAX_NAME_BYTES: usize = 4096;

/// Cap on one demangled C++ name in bytes.
///
/// Demanglers expand templates, so the output budget is twice the input
/// name budget while still bounding each owned copy.
pub const MAX_DEMANGLED_BYTES: usize = 8192;

/// Cap on aggregate owned name/demangled bytes per binary.
///
/// 16 MiB holds 100k typical (~160 B) names with headroom yet rejects
/// 100k repeated 4 KiB names (~400 MiB) well before OOM.
pub const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;

/// Cap on PE `.pdata` function ranges per binary.
///
/// Matches [`MAX_SYMBOLS`]: one range per non-leaf function, bounded like
/// any other table-derived seed source.
pub const MAX_PDATA_FUNCS: usize = 100_000;

/// Cap on PE TLS callback addresses per binary.
///
/// Callbacks are a null-terminated pointer array; real images carry a
/// handful, so this cap only bounds hostile tables.
pub const MAX_TLS_CALLBACKS: usize = 4096;

/// Cap on ELF init/fini addresses per binary.
///
/// Covers `.init_array`/`.fini_array`/`.ctors` entries plus `DT_INIT`,
/// `DT_FINI`, and `DT_INIT_ARRAY`/`DT_FINI_ARRAY` slots.
pub const MAX_INIT_FUNCS: usize = 100_000;

/// Cap on Mach-O `LC_FUNCTION_STARTS` addresses per binary.
///
/// Matches [`MAX_SYMBOLS`]: one start per function, bounded like any
/// other table-derived seed source.
pub const MAX_FUNC_STARTS: usize = 100_000;

/// Base virtual address for synthetic relocatable layouts.
///
/// Relocatable objects (ELF `ET_REL`, COFF `.obj`) link at address 0, so
/// every section overlaps. The loader lays mapped sections out from here
/// instead, leaving the null page unmapped like a linked image.
pub const RELOC_BASE: u64 = 0x10000;

/// Alignment between synthetic relocatable sections.
///
/// Sections lay out in file order, each start rounded up to this boundary
/// (or its own stricter alignment), so no two mapped ranges overlap.
pub const RELOC_ALIGN: u64 = 16;

/// Cap on applied relocations per relocatable object.
///
/// Matches [`MAX_IMPORTS`]: one relocation row is at most one import or
/// one patched site, bounded like any other table-derived source.
pub const MAX_RELOCS: usize = 100_000;

/// Cap on member names reported for a sniffed container (ZIP).
///
/// 128 matches the `headers` list caps (needed libraries, dylibs); the
/// declared total entry count is still carried separately for messages.
pub const MAX_CONTAINER_MEMBERS: usize = 128;

/// One loaded object: a contiguous virtual range with its file bytes.
///
/// `data` holds the file-backed prefix of the range (zero-padded per page by
/// the LE reader); `mem_size` is the full in-memory size, which may exceed
/// `data.len()` when the tail is zero-fill or `bss`-like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Flat virtual address of the first byte.
    pub vaddr: u64,
    /// In-memory size of the object.
    pub mem_size: u64,
    /// File-backed bytes starting at `vaddr`.
    pub data: Vec<u8>,
    /// Object is readable.
    pub readable: bool,
    /// Object is writable.
    pub writable: bool,
    /// Object is executable.
    pub executable: bool,
}

impl Segment {
    /// Architecture the segment's code targets (LE is x86-only for now).
    #[must_use]
    pub fn arch(&self) -> Arch {
        Arch::X86_32
    }

    /// Length of the file-backed prefix.
    #[must_use]
    pub fn file_size(&self) -> usize {
        self.data.len()
    }
}

/// Detected container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    /// ELF (Unix).
    Elf,
    /// PE (Windows).
    Pe,
    /// Mach-O (macOS).
    MachO,
    /// COFF relocatable object (e.g. Windows `.obj`): sections lay out at
    /// synthetic non-overlapping addresses from [`RELOC_BASE`] (aligned to
    /// [`RELOC_ALIGN`] in file order), entry is `None`, and imports are
    /// synthesized from undefined symbols referenced by relocations in
    /// executable sections (each carrying a synthetic stub `address`).
    Coff,
    /// Linear Executable (DOS4GW), analyzed as [`Arch::X86_32`].
    Le,
    /// Flat bytes with caller-supplied architecture and base.
    Raw,
}

/// One named section mapping over the [`Segment`] byte store.
///
/// Sections carry no owned bytes: `file_off` plus `file_size` name the
/// file-backed prefix at `vaddr` (`file_size` is `0` for `bss`-like
/// sections whose `size` is purely virtual, and may trail `size` when the
/// tail is zero-fill). Byte reads resolve through segments by VA, so a
/// container holds the input once instead of twice.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    /// Section name (`objN` for LE objects, which have no names).
    pub name: String,
    /// Flat virtual address of the first byte.
    pub vaddr: u64,
    /// In-memory size.
    pub size: u64,
    /// File offset of the raw data (`0` when the section has no on-disk
    /// range, e.g. `bss`, or the container has no section table).
    pub file_off: u64,
    /// File-backed byte count starting at `vaddr`.
    pub file_size: u64,
    /// Shannon entropy of the file-backed bytes, in bits per byte (0-8).
    pub entropy: f64,
    /// Section is readable.
    pub readable: bool,
    /// Section is writable.
    pub writable: bool,
    /// Section is executable.
    pub executable: bool,
}

impl Section {
    /// Shannon entropy of the file-backed bytes, in bits per byte (0–8).
    ///
    /// Stored at load time from the file-backed prefix; empty
    /// (virtual-only, e.g. `bss`) sections report `0.0`. Values near
    /// 8 mark dense or encrypted/packed bytes; values under ~6 are typical
    /// of code and tables. First-minute triage compares this against ~7.2
    /// when judging whether a section is packed.
    #[must_use]
    pub fn entropy(&self) -> f64 {
        self.entropy
    }
}

/// Shannon entropy of `data` in bits per byte (0–8); empty input is `0.0`.
#[must_use]
pub fn section_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in data {
        counts[usize::from(*b)] += 1;
    }
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// One imported symbol: `library!name`, where `name` is `#ordinal` for
/// ordinal-only imports and `@0xoff` for LE name-table references.
///
/// Ordinal-only imports carry `ordinal: Some(n)` plus `unresolved: true`
/// because the providing DLL's export names are not visible from the
/// importing image; named imports carry `ordinal: None` and
/// `unresolved: false`. C++ names (MSVC `?...` and Itanium `_Z...`)
/// additionally carry `demangled: Some(...)` when the demangler succeeds.
/// Resolved imports carry the pointer they are called through in
/// `address`: the `__stubs`/`__auth_stubs` entry on Mach-O, the IAT slot
/// on PE, the GOT slot named by `.rela.plt`/`.rel.plt` `R_*_JUMP_SLOT`
/// relocations on ELF, or the synthetic stub past the last section on
/// relocatable objects (ELF `.o`, COFF `.obj`). Unresolved imports carry
/// `address: None`. JSON
/// pairs `address` with `address_hex` (`null` on both sides for
/// address-less imports).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ImportRef {
    /// Providing module (`""` when the format names none).
    pub library: String,
    /// Symbol name, `#ordinal`, or `@0xoff`.
    pub name: String,
    /// Ordinal number for ordinal-only imports (`None` for named imports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    /// True when the import has no name to resolve (ordinal-only).
    #[serde(default)]
    pub unresolved: bool,
    /// Demangled C++ name, when `name` is a recognized mangling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
    /// `__stubs`/`__auth_stubs` entry address on Mach-O, IAT slot on PE,
    /// GOT slot on ELF, synthetic stub on relocatable objects (`None` for
    /// unmapped imports; see `load`).
    #[serde(default)]
    pub address: Option<u64>,
}

impl Serialize for ImportRef {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut len = 5;
        if self.ordinal.is_some() {
            len += 1;
        }
        if self.demangled.is_some() {
            len += 1;
        }
        let mut st = serializer.serialize_struct("ImportRef", len)?;
        st.serialize_field("library", &self.library)?;
        st.serialize_field("name", &self.name)?;
        if self.ordinal.is_some() {
            st.serialize_field("ordinal", &self.ordinal)?;
        } else {
            st.skip_field("ordinal")?;
        }
        st.serialize_field("unresolved", &self.unresolved)?;
        if self.demangled.is_some() {
            st.serialize_field("demangled", &self.demangled)?;
        } else {
            st.skip_field("demangled")?;
        }
        st.serialize_field("address", &self.address)?;
        st.serialize_field("address_hex", &self.address.map(crate::protocol::addr_hex))?;
        st.end()
    }
}

/// One exported symbol.
///
/// Ordinal-only exports carry `ordinal: Some(n)` with `name` as `#n`;
/// named exports carry `ordinal: None`. C++ names additionally carry
/// `demangled: Some(...)` when the demangler succeeds. JSON pairs `address`
/// with `address_hex` (`null` on both sides for address-less exports).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExportRef {
    /// Symbol name (LE: decimal ordinal).
    pub name: String,
    /// Export address (`None` for re-exports, TLS, and resolver stubs).
    pub address: Option<u64>,
    /// Ordinal number for ordinal-only exports (`None` for named exports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<u32>,
    /// Demangled C++ name, when `name` is a recognized mangling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
}

impl Serialize for ExportRef {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut len = 3;
        if self.ordinal.is_some() {
            len += 1;
        }
        if self.demangled.is_some() {
            len += 1;
        }
        let mut st = serializer.serialize_struct("ExportRef", len)?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("address", &self.address)?;
        st.serialize_field("address_hex", &self.address.map(crate::protocol::addr_hex))?;
        if self.ordinal.is_some() {
            st.serialize_field("ordinal", &self.ordinal)?;
        } else {
            st.skip_field("ordinal")?;
        }
        if self.demangled.is_some() {
            st.serialize_field("demangled", &self.demangled)?;
        } else {
            st.skip_field("demangled")?;
        }
        st.end()
    }
}

/// One defined code symbol from the object symbol table.
///
/// Unlike [`ExportRef`], this covers locals: static functions, section-
/// relative labels, and any other `SymbolKind::Text` definition in an
/// executable section, whether or not it is exported. C++ names carry
/// `demangled: Some(...)` when the demangler succeeds. JSON pairs
/// `address` with `address_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SymbolRef {
    /// Symbol name as recorded in the table.
    pub name: String,
    /// Canonical code address (Thumb bit cleared on ARM, see
    /// [`canonical_code_addr`]).
    pub address: u64,
    /// Demangled C++ name, when `name` is a recognized mangling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<String>,
}

impl Serialize for SymbolRef {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut len = 3;
        if self.demangled.is_some() {
            len += 1;
        }
        let mut st = serializer.serialize_struct("SymbolRef", len)?;
        st.serialize_field("name", &self.name)?;
        st.serialize_field("address", &self.address)?;
        st.serialize_field("address_hex", &crate::protocol::addr_hex(self.address))?;
        if self.demangled.is_some() {
            st.serialize_field("demangled", &self.demangled)?;
        } else {
            st.skip_field("demangled")?;
        }
        st.end()
    }
}

/// ARM/Thumb decode hints for 32-bit ARM containers.
///
/// ARM ELF images mix ARM and Thumb code in one executable segment. The
/// mode is recorded per address: `$a`/`$t` mapping symbols mark ARM/Thumb
/// regions, and `STT_FUNC` symbols carry the Thumb bit (bit 0) for Thumb
/// functions. These hints let analysis seed each address in its own mode
/// instead of decoding everything as ARM.
///
/// Empty on other architectures and on raw/LE/relocatable mappings (which
/// have no mapping tables). All addresses are canonical (Thumb bit
/// cleared, see [`canonical_code_addr`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArmHints {
    /// Thumb-mode code ranges from `$t` mapping symbols, as
    /// `(start, end)` with `start < end`, in table order.
    pub thumb_ranges: Vec<(u64, u64)>,
    /// ARM-mode code ranges from `$a` mapping symbols, same shape.
    pub arm_ranges: Vec<(u64, u64)>,
    /// Canonical Thumb-function addresses (`STT_FUNC` with bit 0 set).
    pub thumb_seeds: Vec<u64>,
}

/// A parsed binary ready for disassembly and analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedBinary {
    /// Container format.
    pub format: BinaryFormat,
    /// Target architecture for disassembly.
    pub arch: Arch,
    /// Entry-point virtual address (`None` for libraries/objects).
    pub entry: Option<u64>,
    /// Loadable segments in file order.
    pub segments: Vec<Segment>,
    /// Sections in file order (empty for raw blobs, which have no table).
    pub sections: Vec<Section>,
    /// Imported symbols in table order.
    pub imports: Vec<ImportRef>,
    /// Exported symbols in table order.
    pub exports: Vec<ExportRef>,
    /// Defined code symbols in table order, deduplicated by address.
    ///
    /// Empty for raw blobs and LE images, which have no symbol tables.
    pub symbols: Vec<SymbolRef>,
    /// PE `.pdata` function ranges as `(start_va, end_va)` in table order.
    ///
    /// Exact starts and ends for every non-leaf function on 64-bit Windows
    /// (`RUNTIME_FUNCTION` records); empty on other formats. Capped at
    /// [`MAX_PDATA_FUNCS`].
    pub pdata_funcs: Vec<(u64, u64)>,
    /// PE TLS callback addresses in callback-array order.
    ///
    /// `IMAGE_TLS_DIRECTORY.AddressOfCallBacks` null-terminated array;
    /// empty when absent (most binaries) or on other formats. Capped at
    /// [`MAX_TLS_CALLBACKS`].
    pub tls_callbacks: Vec<u64>,
    /// ELF init/fini addresses in discovery order.
    ///
    /// `.init_array`/`.fini_array`/`.ctors`/`.dtors` entries plus `DT_INIT`,
    /// `DT_FINI`, and `DT_INIT_ARRAY`/`DT_FINI_ARRAY` slots; empty on
    /// other formats. Capped at [`MAX_INIT_FUNCS`].
    pub init_funcs: Vec<u64>,
    /// Mach-O `LC_FUNCTION_STARTS` addresses in table order.
    ///
    /// Exact starts decoded from ULEB deltas off the `__TEXT` base; empty
    /// on other formats. Capped at [`MAX_FUNC_STARTS`].
    pub func_starts: Vec<u64>,
    /// Debug-info functions: DWARF `DW_TAG_subprogram` rows (embedded or
    /// `--debug-file`) and `--pdb` public/procedure rows.
    ///
    /// Exact starts with optional ends and names; empty without debug info
    /// (raw blobs, LE images, and relocatable objects never carry rows).
    /// Capped at [`debuginfo::MAX_DEBUG_FUNCS`].
    pub debug_funcs: Vec<debuginfo::DebugFunc>,
    /// Whether this binary is a relocatable object with a synthetic layout.
    ///
    /// True for COFF `.obj` and ELF `ET_REL`: sections lay out at
    /// non-overlapping synthetic addresses from [`RELOC_BASE`] (see
    /// [`RELOC_ALIGN`]), relocations are applied to the mapped bytes, and
    /// undefined symbols referenced from executable code become imports
    /// with synthetic stub addresses. Linked images report `false`.
    pub relocatable: bool,
    /// 32-bit ARM decode hints (mapping symbols, Thumb-bit functions).
    ///
    /// Empty on other architectures and on raw/LE/relocatable mappings,
    /// which have no mapping tables.
    pub arm_hints: ArmHints,
    /// Plain (non-authenticated) Mach-O chained-fixup rebase targets as
    /// `(slot VA, target VA)` pairs in walk order, for analysis to emit
    /// as data xrefs. Empty on other formats and on raw/LE/relocatable
    /// mappings. Authenticated arm64e rebase slots are skipped (signing
    /// is never verified, only read), as are cache/firmware/kernel
    /// pointer formats whose targets are not image-relative. Targets
    /// outside every segment's file-backed range are dropped at
    /// collection, so every pair is exact. Capped at [`MAX_RELOCS`]
    /// entries (further rebases are truncated, never fabricated);
    /// analysis additionally enforces its per-kind xref cap.
    pub rebase_xrefs: Vec<(u64, u64)>,
}

/// Options for [`load_raw`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawOptions {
    /// Virtual address of the first byte.
    pub base: u64,
    /// Architecture to disassemble as.
    pub arch: Arch,
    /// Entry-point address, if known.
    pub entry: Option<u64>,
}

/// Archive/container sniff result (see [`sniff_container`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInfo {
    /// Container kind: `"zip"`, `"gzip"`, `"dmg"`, or `"img4"`.
    pub kind: &'static str,
    /// Declared ZIP total entries from the end-of-central-directory;
    /// 0 for other kinds.
    pub entries: usize,
    /// Member names from the ZIP central directory, capped at
    /// [`MAX_CONTAINER_MEMBERS`]; empty for other kinds.
    pub members: Vec<String>,
}

/// Parse any supported binary: LE via [`le`], ELF/PE/Mach-O/COFF via `object`.
///
/// Input longer than [`MAX_INPUT_BYTES`] is rejected before sniffing so a
/// huge blob cannot allocate before table caps run; oversize returns
/// [`Error::Limit`] (never [`Error::Invalid`]) so the raw fallback
/// does not apply.
///
/// Fat (universal) Mach-O containers need a slice selection; without one
/// this errors listing the available slice archs (see [`load_with_slice`]).
///
/// # Errors
/// [`Error::Invalid`] on empty or unrecognized input, [`Error::Unsupported`]
/// on recognized formats this loader does not handle (Wasm, archives, …)
/// or architectures without a disassembler, [`Error::Limit`] when input,
/// table, byte, name, demangled, or aggregate metadata caps are exceeded.
pub fn load(bytes: &[u8]) -> Result<LoadedBinary> {
    load_with_slice(bytes, None)
}

/// Parse any supported binary, selecting a fat Mach-O slice by arch name.
///
/// For thin containers `fat_arch` must be `None`: supplying a selection
/// for thin (non-fat) input errors with [`Error::Invalid`] instead of
/// silently ignoring the flag, so a misspelled workflow fails loudly
/// rather than opening under an unintended mapping. For fat input the slice
/// is required — a missing, unknown, or ambiguous selection errors with
/// [`Error::Invalid`] listing the available slice archs, so the failure
/// names what to retry with instead of surfacing an `object` parse error.
/// The selected slice bytes re-enter the `load_object` Mach-O path, so thin and
/// sliced opens share every table cap and mapping rule.
///
/// `fat_arch` accepts the canonical loader arch names case-insensitively
/// (`x86_64`, `x86_32`, `aarch64`, `arm32`) plus the common `lipo` aliases
/// (`x86-64`, `i386`/`x86`, `arm64`, `arm`). This is the internal hook the
/// CLI `--fat-arch` / MCP `fat_arch` plumbing wires to: pass the flag value
/// through unchanged.
///
/// # Errors
/// Same as [`load`], plus [`Error::Invalid`] when a selection is supplied
/// for thin input, when fat input has no usable selection (missing,
/// unknown, or ambiguous), or when the selected slice range is unreadable.
pub fn load_with_slice(bytes: &[u8], fat_arch: Option<&str>) -> Result<LoadedBinary> {
    load_with_debug(bytes, fat_arch, &debuginfo::DebugInputs::none())
}

/// [`load_with_slice`] with explicit debug inputs.
///
/// Embedded DWARF parses automatically; `debug.external` (a `--debug-file`
/// object) and `debug.pdb` (a `--pdb` file, PE only) attach their function
/// rows. LE images accept an external DWARF object but reject `--pdb`.
///
/// # Errors
/// Same as [`load_with_slice`], plus [`Error::Invalid`] when `--pdb`
/// names a non-PE binary or fails to parse, or when `--debug-file`
/// parses but carries no DWARF sections. Sniffed archive containers
/// (ZIP/gzip/DMG/IMG4) return [`Error::Unsupported`] naming the kind
/// (truncated ZIP: [`Error::Invalid`]) instead of raw fallback;
/// explicit raw mapping never reaches this path, so `--raw` bypasses.
pub fn load_with_debug(
    bytes: &[u8],
    fat_arch: Option<&str>,
    debug: &debuginfo::DebugInputs,
) -> Result<LoadedBinary> {
    if bytes.is_empty() {
        return Err(Error::Invalid("empty input".to_string()));
    }
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(Error::Limit("input exceeds 512 MiB".to_string()));
    }
    // Containers must never decode as raw x86-64 (the fallback in
    // `crate::load_or_raw` only fires on `Invalid` for unrecognized
    // bytes, and `is_recognized` covers these magics regardless).
    if let Some(info) = sniff_container(bytes)? {
        return Err(match info.kind {
            "zip" => Error::Unsupported(format!(
                "zip container: {} entries; extract a child binary first",
                info.entries
            )),
            "gzip" => Error::Unsupported(
                "gzip container: compressed stream; extract a child binary first".to_string(),
            ),
            "dmg" => Error::Unsupported(
                "dmg container: disk image; extract a child binary first".to_string(),
            ),
            _ => Error::Unsupported(
                "img4 container: firmware image; extract a child binary first".to_string(),
            ),
        });
    }
    if le::is_le(bytes) {
        if fat_arch.is_some() {
            return Err(Error::Invalid(
                "--fat-arch selects a fat Mach-O slice, but the input is not a fat container"
                    .to_string(),
            ));
        }
        let mut bin = convert_le(le::parse_le(bytes)?);
        if let Some(pdb) = &debug.pdb {
            return Err(Error::Invalid(format!(
                "{}: PDB input needs a PE binary, got LE",
                pdb.label
            )));
        }
        if let Some(ext) = &debug.external {
            let mut meta_bytes: u64 = 0;
            let funcs = debuginfo::dwarf_funcs(&ext.bytes, &ext.label, bin.arch, &mut meta_bytes)?;
            bin.debug_funcs = filter_debug_funcs(funcs, &bin.sections, &bin.segments);
        }
        return Ok(bin);
    }
    let kind = FileKind::parse(bytes).map_err(|e| {
        if fat_arch.is_some() {
            Error::Invalid(format!("--fat-arch requires a fat Mach-O container: {e}"))
        } else {
            Error::Invalid(format!("unrecognized binary format: {e}"))
        }
    })?;
    if !matches!(kind, FileKind::MachOFat32 | FileKind::MachOFat64) && fat_arch.is_some() {
        return Err(Error::Invalid(
            "--fat-arch selects a fat Mach-O slice, but the input is not a fat container"
                .to_string(),
        ));
    }
    match kind {
        FileKind::Elf32 | FileKind::Elf64 => load_object(bytes, BinaryFormat::Elf, debug),
        FileKind::Pe32 | FileKind::Pe64 => load_object(bytes, BinaryFormat::Pe, debug),
        FileKind::MachO32 | FileKind::MachO64 => load_object(bytes, BinaryFormat::MachO, debug),
        FileKind::MachOFat32 | FileKind::MachOFat64 => load_fat_slice(bytes, kind, fat_arch, debug),
        FileKind::Coff => load_object(bytes, BinaryFormat::Coff, debug),
        other => Err(Error::Unsupported(format!("file kind {other:?}"))),
    }
}

/// Keep executable-range starts, deduplicated and capped, for opens whose
/// container parse does not run [`debuginfo::collect_debug_funcs`] (LE with
/// an external DWARF object; raw blobs via the same rule in `lib.rs`).
#[must_use]
pub fn filter_debug_funcs(
    funcs: Vec<debuginfo::DebugFunc>,
    sections: &[Section],
    segments: &[Segment],
) -> Vec<debuginfo::DebugFunc> {
    debuginfo::finalize(funcs, sections, segments)
}

/// Merged executable address ranges over sections (segments when no
/// executable section exists).
///
/// Shared by symbol collection and debug-info filtering so both agree on
/// what "executable" means: section ranges win when present, segments are
/// the fallback for section-less layouts, and overlaps merge so a binary
/// search (or linear scan) cannot miss a hit hiding behind a neighbor.
pub(super) fn merged_exec_ranges(sections: &[Section], segments: &[Segment]) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for s in sections {
        if s.executable && s.size > 0 {
            ranges.push((s.vaddr, s.vaddr.saturating_add(s.size)));
        }
    }
    if ranges.is_empty() {
        for s in segments {
            if s.executable && s.mem_size > 0 {
                ranges.push((s.vaddr, s.vaddr.saturating_add(s.mem_size)));
            }
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (lo, hi) in ranges {
        if let Some((_, last_hi)) = merged.last_mut()
            && lo <= *last_hi
        {
            *last_hi = (*last_hi).max(hi);
            continue;
        }
        merged.push((lo, hi));
    }
    merged
}

/// Canonical raw arch name for diagnostics (`x86_64`, `x86_32`, `aarch64`,
/// `arm32`, `thumb`, `riscv32`, `riscv64`, `mips32`, `ppc32`, `ppc64`).
#[must_use]
pub fn raw_arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64",
        Arch::X86_32 => "x86_32",
        Arch::Aarch64 => "aarch64",
        Arch::Arm32 => "arm32",
        Arch::Thumb => "thumb",
        Arch::Riscv32 => "riscv32",
        Arch::Riscv64 => "riscv64",
        Arch::Mips32 => "mips32",
        Arch::Ppc32 => "ppc32",
        Arch::Ppc64 => "ppc64",
    }
}

/// Required entry alignment in bytes for a raw [`Arch`].
///
/// x86 targets decode from any byte; AArch64/ARM32/MIPS32/PowerPC need
/// 4-byte words; Thumb and RISC-V need 2-byte halfwords (their 4-byte forms
/// still require 4-byte alignment, enforced by the decoder, not the entry).
/// Bases accept any alignment: only the entry must satisfy the mode.
#[must_use]
pub fn raw_entry_alignment(arch: Arch) -> u64 {
    match arch {
        Arch::X86_64 | Arch::X86_32 => 1,
        Arch::Aarch64 | Arch::Arm32 | Arch::Mips32 | Arch::Ppc32 | Arch::Ppc64 => 4,
        Arch::Thumb | Arch::Riscv32 | Arch::Riscv64 => 2,
    }
}

/// Map a raw blob to a single `RWX` segment at `opts.base`.
///
/// Permissions are unknown for raw input; the segment is marked `RWX` as the
/// neutral stand-in. Sections/imports/exports/symbols are empty: raw has
/// no tables.
///
/// # Errors
/// [`Error::Invalid`] on empty input, base-plus-length overflow, an entry
/// outside the mapped range, or a mode-misaligned entry;
/// [`Error::Limit`] when the blob exceeds [`MAX_MAPPED_BYTES`].
pub fn load_raw(bytes: &[u8], opts: RawOptions) -> Result<LoadedBinary> {
    load_raw_vec(bytes.to_vec(), opts)
}

/// [`load_raw`] taking ownership of the input: the segment reuses the
/// caller's allocation instead of copying it, so a raw open holds the input
/// once. Open paths prefer this; the borrowing form stays for callers that
/// only hold a slice.
///
/// # Errors
/// Same as [`load_raw`].
pub fn load_raw_vec(bytes: Vec<u8>, opts: RawOptions) -> Result<LoadedBinary> {
    if bytes.is_empty() {
        return Err(Error::Invalid("empty raw input".to_string()));
    }
    if bytes.len() as u64 > MAX_MAPPED_BYTES {
        return Err(Error::Limit("raw blob exceeds 256 MiB".to_string()));
    }
    let len = bytes.len() as u64;
    let end = opts.base.checked_add(len).ok_or_else(|| {
        Error::Invalid(format!(
            "raw base {:#x} with length {len} overflows address space",
            opts.base
        ))
    })?;
    if let Some(entry) = opts.entry {
        if entry < opts.base || entry >= end {
            return Err(Error::Invalid(format!(
                "raw entry {entry:#x} outside mapped range {:#x}..{end:#x}",
                opts.base
            )));
        }
        let align = raw_entry_alignment(opts.arch);
        if entry % align != 0 {
            return Err(Error::Invalid(format!(
                "raw entry {entry:#x} misaligned for {} (needs {align}-byte alignment)",
                raw_arch_name(opts.arch)
            )));
        }
    }
    Ok(LoadedBinary {
        format: BinaryFormat::Raw,
        arch: opts.arch,
        entry: opts.entry,
        segments: vec![Segment {
            vaddr: opts.base,
            mem_size: len,
            data: bytes,
            readable: true,
            writable: true,
            executable: true,
        }],
        sections: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        symbols: Vec::new(),
        pdata_funcs: Vec::new(),
        tls_callbacks: Vec::new(),
        init_funcs: Vec::new(),
        func_starts: Vec::new(),
        debug_funcs: Vec::new(),
        relocatable: false,
        arm_hints: ArmHints::default(),
        rebase_xrefs: Vec::new(),
    })
}

/// Map an `object` architecture to a disassembler target.
///
/// 32-bit ARM containers default to ARM mode; Thumb regions decode through
/// [`Arch::Thumb`] seeds derived from [`ArmHints`] (mapping symbols and
/// Thumb-bit function addresses), direct `blx` targets, and explicit
/// `define-func --mode` seeds.
///
/// # Errors
/// [`Error::Unsupported`] for any architecture without a disassembler.
pub fn arch_from_object(arch: object::Architecture) -> Result<Arch> {
    use object::Architecture as A;
    match arch {
        A::X86_64 | A::X86_64_X32 => Ok(Arch::X86_64),
        A::I386 => Ok(Arch::X86_32),
        A::Aarch64 | A::Aarch64_Ilp32 => Ok(Arch::Aarch64),
        A::Arm => Ok(Arch::Arm32),
        A::Riscv32 => Ok(Arch::Riscv32),
        A::Riscv64 => Ok(Arch::Riscv64),
        // 32-bit MIPS ELF (both endiannesses report `Mips`); the decoder
        // only reads little-endian words, so big-endian containers are
        // rejected at load (see `load_object`).
        A::Mips => Ok(Arch::Mips32),
        A::PowerPc => Ok(Arch::Ppc32),
        A::PowerPc64 => Ok(Arch::Ppc64),
        other => Err(Error::Unsupported(format!("architecture {other:?}"))),
    }
}

/// Canonical code address for `addr` under `arch`.
///
/// 32-bit ARM containers link Thumb functions with bit 0 set; the
/// address the decoder (and every seed/name/table row) uses clears it.
/// Every other architecture passes through unchanged. Apply at the
/// producer (loader tables), never at each consumer, so seeds, names,
/// and `symbols` output agree on one address per function.
#[must_use]
pub fn canonical_code_addr(arch: Arch, addr: u64) -> u64 {
    match arch {
        Arch::Arm32 => addr & !1,
        _ => addr,
    }
}

fn load_object(
    bytes: &[u8],
    format: BinaryFormat,
    debug: &debuginfo::DebugInputs,
) -> Result<LoadedBinary> {
    let file =
        object::File::parse(bytes).map_err(|e| Error::Invalid(format!("object parse: {e}")))?;
    let arch = arch_from_object(file.architecture())?;
    // MIPS32 decodes little-endian words only: a big-endian MIPS
    // container would decode as garbage, so it is rejected instead.
    if arch == Arch::Mips32 && file.endianness() != object::Endianness::Little {
        return Err(Error::Unsupported(
            "big-endian MIPS is not supported (mips32 decodes little-endian words only)"
                .to_string(),
        ));
    }
    // PowerPC decodes big-endian words only: a little-endian ELF
    // container (notably ppc64le) would decode as garbage, so it is
    // rejected instead. COFF headers are always little-endian
    // regardless of code endianness (PPC COFF code stays big-endian),
    // so relocatable COFF objects skip this gate.
    if matches!(arch, Arch::Ppc32 | Arch::Ppc64)
        && format != BinaryFormat::Coff
        && file.endianness() != object::Endianness::Big
    {
        return Err(Error::Unsupported(
            "little-endian PowerPC is not supported (ppc32/ppc64 decode big-endian words only)"
                .to_string(),
        ));
    }
    // Owned-name budget shared by sections/imports/exports below; counted
    // before each copy so repeated long names fail fast instead of OOMing.
    let mut meta_bytes: u64 = 0;
    let mut demangle_cache: HashMap<String, Option<String>> = HashMap::new();
    if format == BinaryFormat::Coff || (format == BinaryFormat::Elf && is_elf_relocatable(bytes)) {
        return load_relocatable(&file, format, arch, &mut meta_bytes, &mut demangle_cache);
    }

    let mut mapped: u64 = 0;
    let mut segments = Vec::new();
    for seg in file.segments() {
        if segments.len() >= MAX_SEGMENTS {
            return Err(Error::Limit("segments exceed cap".to_string()));
        }
        let data = seg
            .data()
            .map_err(|e| Error::Invalid(format!("bad segment data: {e}")))?;
        mapped = mapped
            .checked_add(data.len() as u64)
            .filter(|m| *m <= MAX_MAPPED_BYTES)
            .ok_or_else(|| Error::Limit("segment bytes exceed 256 MiB".to_string()))?;
        let perms = seg.permissions();
        segments.push(Segment {
            vaddr: seg.address(),
            mem_size: seg.size(),
            data: data.to_vec(),
            readable: perms.readable(),
            writable: perms.writable(),
            executable: perms.executable(),
        });
    }

    let mut smapped: u64 = 0;
    let mut sections = Vec::new();
    for sec in file.sections() {
        if sections.len() >= MAX_SECTIONS {
            return Err(Error::Limit("sections exceed cap".to_string()));
        }
        let name = match sec.name_bytes() {
            Ok(b) => decode_owned_name(b, &mut meta_bytes)?,
            Err(_) => {
                account_meta(&mut meta_bytes, "<invalid>".len())?;
                "<invalid>".to_string()
            }
        };
        let data = match sec.data() {
            Ok(d) => d,
            Err(_) if sec.size() == 0 || is_bss(sec.kind()) => &[],
            Err(e) => return Err(Error::Invalid(format!("bad section data: {e}"))),
        };
        smapped = smapped
            .checked_add(data.len() as u64)
            .filter(|m| *m <= MAX_MAPPED_BYTES)
            .ok_or_else(|| Error::Limit("section bytes exceed 256 MiB".to_string()))?;
        let (readable, writable, executable) = section_perms(sec.kind());
        let (file_off, _) = sec.file_range().unwrap_or((0, 0));
        sections.push(Section {
            name,
            vaddr: sec.address(),
            size: sec.size(),
            file_off,
            file_size: data.len() as u64,
            entropy: section_entropy(data),
            readable,
            writable,
            executable,
        });
    }

    let entry = match file.entry() {
        0 => None,
        e => Some(macho_entry_va(&file, bytes, format, e)),
    };

    let mut imports = Vec::new();
    for imp in file
        .imports()
        .map_err(|e| Error::Invalid(format!("bad import table: {e}")))?
    {
        let imp = imp.map_err(|e| Error::Invalid(format!("bad import: {e}")))?;
        if imports.len() >= MAX_IMPORTS {
            return Err(Error::Limit("imports exceed cap".to_string()));
        }
        imports.push(import_from_object(
            imp.library(),
            imp.name(),
            &mut meta_bytes,
            &mut demangle_cache,
        )?);
    }

    let mut rebase_xrefs: Vec<(u64, u64)> = Vec::new();
    if format == BinaryFormat::MachO {
        if let Some(stubs) = macho_stub_addresses(bytes, &imports) {
            for (imp, addr) in imports.iter_mut().zip(stubs) {
                imp.address = Some(addr);
            }
        } else if let Some(outcome) = macho_chained_fixups(bytes, &imports) {
            if let Some(stubs) = outcome.stubs {
                for (imp, addr) in imports.iter_mut().zip(stubs) {
                    if let Some(addr) = addr {
                        imp.address = Some(addr);
                    }
                }
            }
            rebase_xrefs = outcome.rebases;
        }
    }

    if format == BinaryFormat::Pe
        && let Some(slots) = pe_iat_slots(bytes, imports.len())
    {
        for (imp, slot) in imports.iter_mut().zip(slots) {
            imp.address = Some(slot);
        }
    }

    if format == BinaryFormat::Elf {
        elf_got_slots(&file, bytes, arch, &mut imports);
    }

    let mut exports = Vec::new();
    for exp in file
        .exports()
        .map_err(|e| Error::Invalid(format!("bad export table: {e}")))?
    {
        let exp = exp.map_err(|e| Error::Invalid(format!("bad export: {e}")))?;
        if exports.len() >= MAX_EXPORTS {
            return Err(Error::Limit("exports exceed cap".to_string()));
        }
        exports.push(export_from_object(
            exp.name(),
            match exp.target() {
                object::ExportTarget::Address { address } => Some(address),
                _ => None,
            },
            &mut meta_bytes,
            &mut demangle_cache,
        )?);
    }

    let symbols = collect_symbols(
        &file,
        arch,
        &sections,
        &segments,
        &mut meta_bytes,
        &mut demangle_cache,
    )?;

    let arm_hints = collect_arm_hints(&file, arch, &sections, &segments)?;

    let (pdata_funcs, tls_callbacks, init_funcs, func_starts) = match format {
        BinaryFormat::Pe => (
            pe_pdata_ranges(bytes, &segments),
            pe_tls_callbacks(bytes, &segments),
            Vec::new(),
            Vec::new(),
        ),
        BinaryFormat::Elf => (
            Vec::new(),
            Vec::new(),
            elf_init_funcs(bytes, &segments, &sections),
            Vec::new(),
        ),
        BinaryFormat::MachO => (
            Vec::new(),
            Vec::new(),
            Vec::new(),
            macho_function_starts(bytes),
        ),
        _ => (Vec::new(), Vec::new(), Vec::new(), Vec::new()),
    };

    let debug_funcs = debuginfo::collect_debug_funcs(
        &file,
        bytes,
        format,
        arch,
        &sections,
        &segments,
        debug,
        &mut meta_bytes,
    )?;

    Ok(LoadedBinary {
        format,
        arch,
        entry,
        segments,
        sections,
        imports,
        exports,
        symbols,
        pdata_funcs,
        tls_callbacks,
        init_funcs,
        func_starts,
        debug_funcs,
        relocatable: false,
        arm_hints,
        rebase_xrefs,
    })
}

/// File-backed bytes at `va` within a single segment, if any.
///
/// Discovery tables (`.pdata`, TLS directories, init arrays) live in one
/// section, so cross-segment spans and BSS tails report `None` rather than
/// synthesizing bytes.
fn segment_bytes_at(segments: &[Segment], va: u64, len: usize) -> Option<&[u8]> {
    for seg in segments {
        let Some(off) = va.checked_sub(seg.vaddr) else {
            continue;
        };
        let Ok(off) = usize::try_from(off) else {
            continue;
        };
        let Some(end) = off.checked_add(len) else {
            continue;
        };
        if end <= seg.data.len() {
            return seg.data.get(off..end);
        }
    }
    None
}

fn is_bss(kind: object::SectionKind) -> bool {
    kind.is_bss()
}

fn section_perms(kind: object::SectionKind) -> (bool, bool, bool) {
    use object::SectionKind as K;
    match kind {
        K::Text => (true, false, true),
        K::Data | K::Tls | K::UninitializedData | K::UninitializedTls => (true, true, false),
        _ => (true, false, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_mapping_covers_supported_targets() {
        use object::Architecture as A;
        assert_eq!(arch_from_object(A::X86_64).unwrap(), Arch::X86_64);
        assert_eq!(arch_from_object(A::I386).unwrap(), Arch::X86_32);
        assert_eq!(arch_from_object(A::Aarch64).unwrap(), Arch::Aarch64);
        assert_eq!(arch_from_object(A::Arm).unwrap(), Arch::Arm32);
        assert_eq!(arch_from_object(A::Riscv32).unwrap(), Arch::Riscv32);
        assert_eq!(arch_from_object(A::Riscv64).unwrap(), Arch::Riscv64);
        assert_eq!(arch_from_object(A::Mips).unwrap(), Arch::Mips32);
        assert_eq!(arch_from_object(A::PowerPc).unwrap(), Arch::Ppc32);
        assert_eq!(arch_from_object(A::PowerPc64).unwrap(), Arch::Ppc64);
        assert!(matches!(
            arch_from_object(A::Mips64).unwrap_err(),
            Error::Unsupported(_)
        ));
    }

    #[test]
    fn load_rejects_empty_input() {
        assert!(matches!(load(&[]).unwrap_err(), Error::Invalid(_)));
        assert!(matches!(
            load_raw(
                &[],
                RawOptions {
                    base: 0,
                    arch: Arch::X86_64,
                    entry: None
                }
            )
            .unwrap_err(),
            Error::Invalid(_)
        ));
    }

    #[test]
    fn load_rejects_garbage() {
        assert!(matches!(
            load(b"this is not a binary at all..........").unwrap_err(),
            Error::Invalid(_)
        ));
    }
}
