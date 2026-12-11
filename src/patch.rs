//! Patch export: assemble replacement bytes at a VA without writing the binary.
//!
//! The first decode at the target address sets the boundary (aarch64
//! instructions are always 4 bytes); the replacement (assembled `--asm` —
//! one or more x86 instructions on x86, exactly one on aarch64 — or literal
//! `--bytes`) must fit inside it, and shorter x86 replacements are padded
//! with single-byte NOPs. The result
//! is a [`PatchPreview`] (`va`, `file_off`, `old_hex`, `new_hex`,
//! `size_ok`); an optional `--out` file carries the same bytes as JSON or
//! IPS. The analyzed binary is never written: the output path must differ
//! from it (see [`reject_output_is_binary`]) and overflowing or
//! non-file-backed patches are refused outright.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use serde::Serialize;

use crate::arch::Arch;
use crate::error::{Error, Result};

/// Single-byte NOP used to pad short x86 replacements up to the
/// instruction boundary.
pub const X86_NOP: u8 = 0x90;

/// A64 `nop` (little-endian bytes of 0xD503201F).
pub const AARCH64_NOP: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];

/// Replacement source for [`crate::query::Query::patch_preview`]: assembled
/// x86 or aarch64 text or literal bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchInput {
    /// Assembly text encoded at the target address: general-purpose x86
    /// Intel syntax (the legacy `nop`/`ret`/`int3`/`jmp ADDR`/`call ADDR`
    /// forms included) or the small aarch64 subset (`nop`, `ret`,
    /// `brk #IMM`, `b ADDR`, `bl ADDR`) — see [`assemble_x86`] and
    /// [`assemble_aarch64`].
    Asm(String),
    /// Literal replacement bytes (see [`parse_patch_bytes`]).
    Bytes(Vec<u8>),
}

/// One-instruction patch preview: the original bytes, the replacement, and
/// whether it fits.
///
/// `file_off` is the file offset of the range start, or null when the
/// address is not file-backed (BSS/zero-fill tails); JSON pairs `va` with
/// its `0x`-hex twin like every other address in the protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchPreview {
    /// Virtual address of the patched instruction.
    pub addr: u64,
    /// File offset of the range start, if file-backed.
    pub file_off: Option<u64>,
    /// Original instruction bytes.
    pub old: Vec<u8>,
    /// Replacement bytes (NOP-padded to `old` when they fit, unpadded
    /// otherwise with `size_ok` false).
    pub new: Vec<u8>,
    /// Whether the replacement fits the instruction boundary.
    pub size_ok: bool,
}

impl PatchPreview {
    /// Continuous lowercase hex of [`PatchPreview::old`].
    #[must_use]
    pub fn old_hex(&self) -> String {
        hex_of(&self.old)
    }

    /// Continuous lowercase hex of [`PatchPreview::new`].
    #[must_use]
    pub fn new_hex(&self) -> String {
        hex_of(&self.new)
    }
}

impl Serialize for PatchPreview {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = serializer.serialize_struct("PatchPreview", 6)?;
        st.serialize_field("va", &self.addr)?;
        st.serialize_field("va_hex", &crate::protocol::addr_hex(self.addr))?;
        st.serialize_field("file_off", &self.file_off)?;
        st.serialize_field("old_hex", &self.old_hex())?;
        st.serialize_field("new_hex", &self.new_hex())?;
        st.serialize_field("size_ok", &self.size_ok)?;
        st.end()
    }
}

/// Continuous lowercase hex, as in [`crate::query::BytesView::bytes_hex`].
fn hex_of(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Patch file format for `--out` (see [`parse_patch_format`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchFileFormat {
    /// One JSON object: the preview fields plus `arch`.
    Json,
    /// IPS record (`PATCH` + one 24-bit-offset entry + `EOF`).
    Ips,
}

/// Parse an `--out` format name (`json` or `ips`, case-insensitive).
///
/// # Errors
/// [`Error::Invalid`] for anything else.
pub fn parse_patch_format(s: &str) -> Result<PatchFileFormat> {
    match s.to_lowercase().as_str() {
        "json" => Ok(PatchFileFormat::Json),
        "ips" => Ok(PatchFileFormat::Ips),
        _ => Err(Error::Invalid(format!(
            "bad patch format: {s:?} (expected json or ips)"
        ))),
    }
}

/// Parse `--bytes` text as whitespace-separated two-hex-digit pairs.
///
/// Case-insensitive; empty input and malformed tokens are errors, never
/// silent truncation.
///
/// # Errors
/// [`Error::Invalid`] on empty input or a non-hex-pair token.
pub fn parse_patch_bytes(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for tok in text.split_whitespace() {
        if tok.len() != 2 || !tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Invalid(format!(
                "bad --bytes token {tok:?}: expected two hex digits (e.g. \"90 90\")"
            )));
        }
        let byte = u8::from_str_radix(tok, 16).map_err(|_| {
            Error::Invalid(format!(
                "bad --bytes token {tok:?}: expected two hex digits (e.g. \"90 90\")"
            ))
        })?;
        out.push(byte);
    }
    if out.is_empty() {
        return Err(Error::Invalid(
            "empty --bytes: expected whitespace-separated hex pairs (e.g. \"90 90\")".to_string(),
        ));
    }
    Ok(out)
}

/// Assemble `--asm` text at `va` with the iced-x86 encoder.
///
/// The legacy hot-fix forms keep their exact encodings: bare
/// `nop`/`ret`/`int3` and `jmp ADDR`/`call ADDR` (absolute targets in
/// `0x`-hex or decimal). Any other text is parsed as general-purpose
/// integer Intel syntax and encoded through iced-x86's `Encoder`, trying
/// every legacy-encoding `Code` of the mnemonic and keeping the shortest
/// encoding that decodes back to the same instruction. Instructions are
/// separated by `;` or newlines and encoded back to back from `va`, so
/// branch and RIP-relative displacements are computed against each
/// instruction's own address. Branch operands are absolute addresses or
/// `$`-relative (`$`, `$+0x10`, `$-4`); a bare `[ADDR]` memory operand is
/// RIP-relative in 64-bit mode, `[rip+N]` takes an explicit displacement,
/// `fs:`/`gs:` overrides and `byte/word/dword/qword ptr` size hints are
/// honored, and an unsized memory operand whose size the mnemonic does
/// not determine is an error. SSE/AVX/x87, string, far-branch, segment
/// register, and prefixed (lock/rep) forms are not encoded; use
/// [`parse_patch_bytes`] for arbitrary encodings.
///
/// # Errors
/// [`Error::Unsupported`] on non-x86 archs, [`Error::Invalid`] on empty or
/// malformed text, unsupported mnemonics or operands, out-of-range
/// immediates or targets, and encoder failures (the iced message is kept).
pub fn assemble_x86(arch: Arch, va: u64, text: &str) -> Result<Vec<u8>> {
    let bitness = match arch {
        Arch::X86_64 => 64,
        Arch::X86_32 => 32,
        _ => {
            return Err(Error::Unsupported(format!(
                "patch --asm is x86-only (binary arch is {})",
                crate::project::store::arch_name(arch)
            )));
        }
    };
    let text = text.trim();
    if text.is_empty() {
        return Err(Error::Invalid(
            "empty --asm: expected x86 assembly text (e.g. \"nop\" or \"mov eax, 1; ret\")"
                .to_string(),
        ));
    }
    if let Some(legacy) = legacy_x86_form(text) {
        return assemble_legacy_x86(bitness, va, text, &legacy);
    }
    let mut out = Vec::new();
    let mut ip = va;
    for piece in split_x86_instructions(text) {
        let piece = piece.trim();
        if piece.is_empty() {
            continue;
        }
        let bytes = assemble_one_x86(bitness, ip, piece)?;
        ip = ip.wrapping_add(bytes.len() as u64);
        out.extend_from_slice(&bytes);
    }
    if out.is_empty() {
        return Err(Error::Invalid(format!(
            "empty --asm {text:?}: expected x86 assembly text"
        )));
    }
    Ok(out)
}

/// Split `--asm` text into instructions on `;` and newlines at bracket
/// depth zero.
fn split_x86_instructions(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (at, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ';' | '\n' if depth == 0 => {
                parts.push(&text[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// A legacy hot-fix form recognized verbatim: a bare mnemonic, or a branch
/// with one absolute-address operand. Returns the lowercased head and the
/// branch target, if any.
fn legacy_x86_form(text: &str) -> Option<(String, Option<u64>)> {
    let (head, tail) = match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim()),
        None => (text, ""),
    };
    let head = head.to_ascii_lowercase();
    match head.as_str() {
        "nop" | "ret" | "int3" if tail.is_empty() => Some((head, None)),
        "jmp" | "call"
            if !tail.is_empty() && !tail.contains(char::is_whitespace) && !tail.contains(';') =>
        {
            let target = crate::protocol::parse_addr(tail).ok()?;
            Some((head, Some(target)))
        }
        _ => None,
    }
}

/// Encode a form matched by [`legacy_x86_form`] through the fluent
/// `CodeAssembler`, preserving the historical byte choices (shortest
/// branch encodings) exactly.
fn assemble_legacy_x86(
    bitness: u32,
    va: u64,
    text: &str,
    legacy: &(String, Option<u64>),
) -> Result<Vec<u8>> {
    let mut asm = iced_x86::code_asm::CodeAssembler::new(bitness)
        .map_err(|e| Error::Invalid(format!("cannot assemble {text:?} at {va:#x}: {e}")))?;
    match (legacy.0.as_str(), legacy.1) {
        ("nop", None) => asm.nop(),
        ("ret", None) => asm.ret(),
        ("int3", None) => asm.int3(),
        ("jmp", Some(target)) => asm.jmp(target),
        ("call", Some(target)) => asm.call(target),
        _ => unreachable!("legacy_x86_form only returns the forms above"),
    }
    .map_err(|e| Error::Invalid(format!("cannot assemble {text:?} at {va:#x}: {e}")))?;
    asm.assemble(va)
        .map_err(|e| Error::Invalid(format!("cannot encode {text:?} at {va:#x}: {e}")))
}

/// General-purpose integer mnemonics the text assembler encodes, as
/// written, with the iced-x86 mnemonic they denote.
const ASM_MNEMONICS: &[(&str, iced_x86::Mnemonic)] = &[
    ("mov", iced_x86::Mnemonic::Mov),
    ("movzx", iced_x86::Mnemonic::Movzx),
    ("movsx", iced_x86::Mnemonic::Movsx),
    ("movsxd", iced_x86::Mnemonic::Movsxd),
    ("lea", iced_x86::Mnemonic::Lea),
    ("add", iced_x86::Mnemonic::Add),
    ("adc", iced_x86::Mnemonic::Adc),
    ("sub", iced_x86::Mnemonic::Sub),
    ("sbb", iced_x86::Mnemonic::Sbb),
    ("and", iced_x86::Mnemonic::And),
    ("or", iced_x86::Mnemonic::Or),
    ("xor", iced_x86::Mnemonic::Xor),
    ("cmp", iced_x86::Mnemonic::Cmp),
    ("test", iced_x86::Mnemonic::Test),
    ("inc", iced_x86::Mnemonic::Inc),
    ("dec", iced_x86::Mnemonic::Dec),
    ("neg", iced_x86::Mnemonic::Neg),
    ("not", iced_x86::Mnemonic::Not),
    ("mul", iced_x86::Mnemonic::Mul),
    ("imul", iced_x86::Mnemonic::Imul),
    ("div", iced_x86::Mnemonic::Div),
    ("idiv", iced_x86::Mnemonic::Idiv),
    ("shl", iced_x86::Mnemonic::Shl),
    ("sal", iced_x86::Mnemonic::Shl),
    ("shr", iced_x86::Mnemonic::Shr),
    ("sar", iced_x86::Mnemonic::Sar),
    ("rol", iced_x86::Mnemonic::Rol),
    ("ror", iced_x86::Mnemonic::Ror),
    ("push", iced_x86::Mnemonic::Push),
    ("pop", iced_x86::Mnemonic::Pop),
    ("xchg", iced_x86::Mnemonic::Xchg),
    ("bswap", iced_x86::Mnemonic::Bswap),
    ("bt", iced_x86::Mnemonic::Bt),
    ("bts", iced_x86::Mnemonic::Bts),
    ("btr", iced_x86::Mnemonic::Btr),
    ("jmp", iced_x86::Mnemonic::Jmp),
    ("call", iced_x86::Mnemonic::Call),
    ("ret", iced_x86::Mnemonic::Ret),
    ("nop", iced_x86::Mnemonic::Nop),
    ("int3", iced_x86::Mnemonic::Int3),
    ("int", iced_x86::Mnemonic::Int),
    ("ud2", iced_x86::Mnemonic::Ud2),
    ("hlt", iced_x86::Mnemonic::Hlt),
    ("leave", iced_x86::Mnemonic::Leave),
    ("cdq", iced_x86::Mnemonic::Cdq),
    ("cqo", iced_x86::Mnemonic::Cqo),
    ("cdqe", iced_x86::Mnemonic::Cdqe),
    ("cwde", iced_x86::Mnemonic::Cwde),
];

/// Condition-code spellings and their canonical forms, for `j*`/`set*`/
/// `cmov*` mnemonics.
const ASM_CONDITIONS: &[(&str, &str)] = &[
    ("o", "o"),
    ("no", "no"),
    ("b", "b"),
    ("c", "b"),
    ("nae", "b"),
    ("ae", "ae"),
    ("nb", "ae"),
    ("nc", "ae"),
    ("e", "e"),
    ("z", "e"),
    ("ne", "ne"),
    ("nz", "ne"),
    ("be", "be"),
    ("na", "be"),
    ("a", "a"),
    ("nbe", "a"),
    ("s", "s"),
    ("ns", "ns"),
    ("p", "p"),
    ("pe", "p"),
    ("np", "np"),
    ("po", "np"),
    ("l", "l"),
    ("nge", "l"),
    ("ge", "ge"),
    ("nl", "ge"),
    ("le", "le"),
    ("ng", "le"),
    ("g", "g"),
    ("nle", "g"),
];

fn asm_mnemonic_table() -> &'static HashMap<String, iced_x86::Mnemonic> {
    static TABLE: OnceLock<HashMap<String, iced_x86::Mnemonic>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let by_name: HashMap<String, iced_x86::Mnemonic> = iced_x86::Mnemonic::values()
            .map(|m| (format!("{m:?}").to_ascii_lowercase(), m))
            .collect();
        let mut table: HashMap<String, iced_x86::Mnemonic> = ASM_MNEMONICS
            .iter()
            .map(|(name, mnemonic)| ((*name).to_owned(), *mnemonic))
            .collect();
        for prefix in ["j", "set", "cmov"] {
            for (spelling, canonical) in ASM_CONDITIONS {
                if let Some(mnemonic) = by_name.get(&format!("{prefix}{canonical}")) {
                    table.insert(format!("{prefix}{spelling}"), *mnemonic);
                }
            }
        }
        table
    })
}

fn asm_register_table() -> &'static HashMap<String, iced_x86::Register> {
    static TABLE: OnceLock<HashMap<String, iced_x86::Register>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = HashMap::new();
        for register in iced_x86::Register::values().filter(|register| register.is_gpr()) {
            let name = format!("{register:?}").to_ascii_lowercase();
            if let Some(number) = name.strip_suffix('l').filter(|n| n.starts_with('r')) {
                // iced spells r8b..r15b as R8L..R15L.
                table.insert(format!("{number}b"), register);
            }
            table.insert(name, register);
        }
        table
    })
}

/// One parsed x86 operand.
#[derive(Debug, Clone, PartialEq)]
enum AsmOperand {
    Reg(iced_x86::Register),
    Imm(i128),
    Mem(AsmMemory),
    /// A branch target (absolute).
    Target(u64),
}

/// One parsed `[base+index*scale+disp]` memory operand.
#[derive(Debug, Clone, PartialEq)]
struct AsmMemory {
    /// Size in bytes from a `ptr` hint.
    size: Option<usize>,
    segment: iced_x86::Register,
    base: iced_x86::Register,
    index: iced_x86::Register,
    scale: u32,
    displacement: i64,
    /// RIP-relative with a displacement from the next instruction.
    rip_offset: Option<i64>,
    /// A RIP-relative operand at this absolute address.
    rip_target: Option<u64>,
}

fn asm_is_branch(mnemonic: iced_x86::Mnemonic) -> bool {
    matches!(mnemonic, iced_x86::Mnemonic::Jmp | iced_x86::Mnemonic::Call)
        || format!("{mnemonic:?}").starts_with('J')
}

/// A number as assemblers print or take it: decimal, `0x` hex, MASM
/// `0FFh` hex, optional sign. At most 64 bits of magnitude.
fn asm_parse_number(text: &str) -> Option<i128> {
    let text = text.trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() {
        return None;
    }
    let magnitude = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        if hex.is_empty() || hex.len() > 16 {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()?
    } else if let Some(hex) = digits
        .strip_suffix('h')
        .or_else(|| digits.strip_suffix('H'))
    {
        if !hex.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        let hex = hex.trim_start_matches('0');
        if hex.len() > 16 {
            return None;
        }
        if hex.is_empty() {
            0
        } else {
            u64::from_str_radix(hex, 16).ok()?
        }
    } else {
        if !digits.chars().all(|c: char| c.is_ascii_digit()) || digits.len() > 20 {
            return None;
        }
        digits.parse::<u64>().ok()?
    };
    let value = i128::from(magnitude);
    Some(if negative { -value } else { value })
}

/// `$+N` / `$-N` / `$`: an offset from the instruction's own address.
fn asm_parse_relative(text: &str) -> Option<i128> {
    let rest = text.trim().strip_prefix('$')?.trim();
    if rest.is_empty() {
        return Some(0);
    }
    let (negative, number) = if let Some(number) = rest.strip_prefix('-') {
        (true, number)
    } else {
        (false, rest.strip_prefix('+')?)
    };
    let value = asm_parse_number(number.trim())?;
    if value < 0 {
        return None;
    }
    Some(if negative { -value } else { value })
}

fn asm_split_operands(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (at, c) in text.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(text[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    let last = text[start..].trim();
    if !last.is_empty() || !parts.is_empty() {
        parts.push(last);
    }
    parts
}

fn asm_parse_operand(
    bitness: u32,
    ip: u64,
    text: &str,
    branch: bool,
) -> std::result::Result<AsmOperand, String> {
    use iced_x86::Register;
    let mut text = text.trim();
    for word in ["short ", "near ptr ", "near "] {
        if let Some(rest) = text.strip_prefix(word) {
            if !branch {
                return Err(format!("`{}` applies to branches only", word.trim()));
            }
            text = rest.trim();
        }
    }
    if text.starts_with("far ") {
        return Err("far branches are not encoded".to_string());
    }
    let mut size = None;
    for (word, bytes) in [
        ("byte ptr", 1usize),
        ("word ptr", 2),
        ("dword ptr", 4),
        ("qword ptr", 8),
    ] {
        if let Some(rest) = text.strip_prefix(word) {
            size = Some(bytes);
            text = rest.trim();
        }
    }
    for word in [
        "xmmword ptr",
        "ymmword ptr",
        "zmmword ptr",
        "tbyte ptr",
        "fword ptr",
    ] {
        if text.starts_with(word) {
            return Err(format!("`{word}` operands are not encoded"));
        }
    }
    let mut segment = Register::None;
    for (prefix, register) in [("fs:", Register::FS), ("gs:", Register::GS)] {
        if let Some(rest) = text.strip_prefix(prefix) {
            segment = register;
            text = rest.trim();
        }
    }
    for prefix in ["cs:", "ds:", "es:", "ss:"] {
        if text.starts_with(prefix) {
            return Err("only fs: and gs: segment overrides are encoded".to_string());
        }
    }
    if text.starts_with('[') {
        let inner = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .ok_or_else(|| format!("`{text}`: unbalanced brackets"))?;
        return Ok(AsmOperand::Mem(asm_parse_memory(
            bitness, inner, size, segment,
        )?));
    }
    if size.is_some() || segment != Register::None {
        return Err(format!(
            "`{text}`: a size or segment needs a memory operand in brackets"
        ));
    }
    if let Some(register) = asm_register_table().get(text) {
        return Ok(AsmOperand::Reg(*register));
    }
    if iced_x86::Register::values().any(|r| format!("{r:?}").eq_ignore_ascii_case(text)) {
        return Err(format!(
            "register `{text}` is not a general-purpose register; only those are encoded"
        ));
    }
    if let Some(offset) = asm_parse_relative(text) {
        if !branch {
            return Err(format!(
                "`{text}`: a `$` offset is only accepted as a branch target"
            ));
        }
        let target = i128::from(ip) + offset;
        if !(0..=i128::from(u64::MAX)).contains(&target) {
            return Err(format!("`{text}` is outside the address space"));
        }
        return Ok(AsmOperand::Target(target as u64));
    }
    if let Some(value) = asm_parse_number(text) {
        if branch {
            if !(0..=i128::from(u64::MAX)).contains(&value) {
                return Err(format!(
                    "branch target `{text}` is not an address (use an absolute address or $±offset)"
                ));
            }
            return Ok(AsmOperand::Target(value as u64));
        }
        return Ok(AsmOperand::Imm(value));
    }
    Err(format!("`{text}` is not an operand"))
}

fn asm_parse_memory(
    bitness: u32,
    inner: &str,
    size: Option<usize>,
    segment: iced_x86::Register,
) -> std::result::Result<AsmMemory, String> {
    use iced_x86::Register;
    let mut base = Register::None;
    let mut index = Register::None;
    let mut scale = 1u32;
    let mut displacement: i128 = 0;
    let mut rip = false;
    // Split into signed terms.
    let mut terms: Vec<(bool, String)> = Vec::new();
    let mut current = String::new();
    let mut negative = false;
    for c in inner.chars() {
        match c {
            '+' | '-' => {
                let term = current.trim();
                if term.is_empty() {
                    if !terms.is_empty() || c == '+' || negative {
                        return Err(format!("[{inner}]: a sign without a term"));
                    }
                } else {
                    terms.push((negative, term.to_owned()));
                }
                current.clear();
                negative = c == '-';
            }
            c if c.is_whitespace() => current.push(' '),
            c => current.push(c),
        }
    }
    if current.trim().is_empty() {
        return Err(format!("[{inner}]: ends with a sign or is empty"));
    }
    terms.push((negative, current.trim().to_owned()));
    let addr_reg_ok = |register: Register| {
        if bitness == 64 {
            register.is_gpr64()
        } else {
            register.is_gpr32()
        }
    };
    for (negative, term) in terms {
        let term = term.replace(' ', "");
        if let Some((left, right)) = term.split_once('*') {
            let (register, factor) = match (
                asm_register_table().get(left),
                asm_register_table().get(right),
            ) {
                (Some(register), None) => (*register, right),
                (None, Some(register)) => (*register, left),
                _ => return Err(format!("[{inner}]: `{term}` is not register*scale")),
            };
            let factor = asm_parse_number(factor)
                .filter(|f| matches!(f, 1 | 2 | 4 | 8))
                .ok_or_else(|| format!("[{inner}]: the scale must be 1, 2, 4 or 8"))?;
            if negative || index != Register::None {
                return Err(format!("[{inner}]: one positive index register at most"));
            }
            if !addr_reg_ok(register) {
                return Err(format!(
                    "[{inner}]: only {}-bit address registers are encoded",
                    if bitness == 64 { 64 } else { 32 }
                ));
            }
            index = register;
            scale = factor as u32;
            continue;
        }
        if term == "rip" {
            if bitness != 64 {
                return Err(format!("[{inner}]: rip addressing needs 64-bit mode"));
            }
            if negative || base != Register::None || rip {
                return Err(format!("[{inner}]: rip must be the only base"));
            }
            rip = true;
            continue;
        }
        if let Some(register) = asm_register_table().get(term.as_str()) {
            if negative {
                return Err(format!("[{inner}]: a register cannot be subtracted"));
            }
            if !addr_reg_ok(*register) {
                return Err(format!(
                    "[{inner}]: only {}-bit address registers are encoded",
                    if bitness == 64 { 64 } else { 32 }
                ));
            }
            if base == Register::None && !rip {
                base = *register;
            } else if index == Register::None {
                index = *register;
            } else {
                return Err(format!("[{inner}]: at most a base and an index"));
            }
            continue;
        }
        if let Some(value) = asm_parse_number(&term) {
            displacement += if negative { -value } else { value };
            continue;
        }
        return Err(format!("[{inner}]: `{term}` is not a register or a number"));
    }
    if index
        == if bitness == 64 {
            Register::RSP
        } else {
            Register::ESP
        }
    {
        return Err(format!("[{inner}]: the stack register cannot be an index"));
    }
    let mut memory = AsmMemory {
        size,
        segment,
        base,
        index,
        scale,
        displacement: 0,
        rip_offset: None,
        rip_target: None,
    };
    if rip {
        if index != Register::None {
            return Err(format!("[{inner}]: rip takes no index"));
        }
        memory.base = Register::RIP;
        memory.rip_offset = Some(
            i64::try_from(displacement)
                .ok()
                .filter(|d| i32::try_from(*d).is_ok())
                .ok_or_else(|| format!("[{inner}]: displacement out of 32-bit range"))?,
        );
        return Ok(memory);
    }
    if base == Register::None && index == Register::None && segment == Register::None {
        if bitness == 64 {
            // A bare address: RIP-relative.
            if !(0..=i128::from(u64::MAX)).contains(&displacement) {
                return Err(format!("[{inner}]: not an address"));
            }
            memory.base = Register::RIP;
            memory.rip_target = Some(displacement as u64);
            return Ok(memory);
        }
        // 32-bit mode: an absolute disp32 address.
        if !(0..=i128::from(u32::MAX)).contains(&displacement)
            && i32::try_from(displacement).is_err()
        {
            return Err(format!("[{inner}]: address out of 32-bit range"));
        }
        memory.displacement = displacement as i64;
        return Ok(memory);
    }
    // Register-based or segment-absolute: a 32-bit displacement. An
    // unsigned 32-bit pattern in 32-bit mode encodes the same bits.
    let value = if let Ok(value) = i32::try_from(displacement) {
        i64::from(value)
    } else if bitness == 32 && (0..=i128::from(u32::MAX)).contains(&displacement) {
        displacement as i64
    } else if (i128::from(u64::MAX) - i128::from(i32::MAX)..=i128::from(u64::MAX))
        .contains(&displacement)
    {
        (displacement as u64) as i64
    } else {
        return Err(format!("[{inner}]: displacement out of 32-bit range"));
    };
    memory.displacement = value;
    Ok(memory)
}

fn asm_gpr_size(register: iced_x86::Register) -> usize {
    if register.is_gpr8() {
        1
    } else if register.is_gpr16() {
        2
    } else if register.is_gpr32() {
        4
    } else {
        8
    }
}

/// Whether an iced operand kind accepts a parsed operand.
fn asm_accepts(
    kind: iced_x86::OpCodeOperandKind,
    operand: &AsmOperand,
    memory_size: iced_x86::MemorySize,
) -> bool {
    use iced_x86::{OpCodeOperandKind as K, Register};
    let register_of = |size: usize| match operand {
        AsmOperand::Reg(register) => asm_gpr_size(*register) == size,
        _ => false,
    };
    let memory_of = |size: usize| match operand {
        AsmOperand::Mem(memory) => {
            let code_size = memory_size.size();
            memory.size.is_none_or(|hint| hint == code_size) && code_size == size
        }
        _ => false,
    };
    match kind {
        K::r8_or_mem => register_of(1) || memory_of(1),
        K::r16_or_mem => register_of(2) || memory_of(2),
        K::r32_or_mem => register_of(4) || memory_of(4),
        K::r64_or_mem => register_of(8) || memory_of(8),
        K::r8_reg | K::r8_opcode => register_of(1),
        K::r16_reg | K::r16_rm | K::r16_opcode => register_of(2),
        K::r32_reg | K::r32_rm | K::r32_opcode => register_of(4),
        K::r64_reg | K::r64_rm | K::r64_opcode => register_of(8),
        K::mem => match operand {
            AsmOperand::Mem(memory) => {
                let code_size = memory_size.size();
                code_size == 0 || memory.size.is_none_or(|hint| hint == code_size)
            }
            _ => false,
        },
        K::al => *operand == AsmOperand::Reg(Register::AL),
        K::cl => *operand == AsmOperand::Reg(Register::CL),
        K::ax => *operand == AsmOperand::Reg(Register::AX),
        K::dx => *operand == AsmOperand::Reg(Register::DX),
        K::eax => *operand == AsmOperand::Reg(Register::EAX),
        K::rax => *operand == AsmOperand::Reg(Register::RAX),
        K::imm8
        | K::imm8sex16
        | K::imm8sex32
        | K::imm8sex64
        | K::imm16
        | K::imm32
        | K::imm32sex64
        | K::imm64 => matches!(operand, AsmOperand::Imm(_)),
        K::imm8_const_1 => *operand == AsmOperand::Imm(1),
        K::br32_1 | K::br32_4 | K::br64_1 | K::br64_4 => {
            matches!(operand, AsmOperand::Target(_))
        }
        _ => false,
    }
}

fn asm_kind_supported(kind: iced_x86::OpCodeOperandKind) -> bool {
    use iced_x86::OpCodeOperandKind as K;
    matches!(
        kind,
        K::r8_or_mem
            | K::r16_or_mem
            | K::r32_or_mem
            | K::r64_or_mem
            | K::r8_reg
            | K::r8_opcode
            | K::r16_reg
            | K::r16_rm
            | K::r16_opcode
            | K::r32_reg
            | K::r32_rm
            | K::r32_opcode
            | K::r64_reg
            | K::r64_rm
            | K::r64_opcode
            | K::mem
            | K::al
            | K::cl
            | K::ax
            | K::dx
            | K::eax
            | K::rax
            | K::imm8
            | K::imm8sex16
            | K::imm8sex32
            | K::imm8sex64
            | K::imm16
            | K::imm32
            | K::imm32sex64
            | K::imm64
            | K::imm8_const_1
            | K::br32_1
            | K::br32_4
            | K::br64_1
            | K::br64_4
    )
}

/// Candidate codes of the wanted mnemonics: legacy encodings only, far
/// segment-pointer and operand-size-by-name-only forms excluded.
fn asm_code_table() -> &'static HashMap<iced_x86::Mnemonic, Vec<iced_x86::Code>> {
    use iced_x86::{EncodingKind, MemorySize, OpCodeOperandKind as K};
    static TABLE: OnceLock<HashMap<iced_x86::Mnemonic, Vec<iced_x86::Code>>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let wanted: std::collections::HashSet<iced_x86::Mnemonic> =
            asm_mnemonic_table().values().copied().collect();
        let mut table: HashMap<iced_x86::Mnemonic, Vec<iced_x86::Code>> = HashMap::new();
        for code in iced_x86::Code::values() {
            let info = code.op_code();
            let sized_by_name_only = info.operand_size() == 16
                && info.op_kinds().iter().all(|kind| {
                    matches!(
                        kind,
                        K::imm8 | K::imm8sex16 | K::imm16 | K::imm8sex32 | K::imm8sex64
                    )
                });
            let excluded = sized_by_name_only
                || matches!(
                    info.memory_size(),
                    MemorySize::SegPtr16 | MemorySize::SegPtr32 | MemorySize::SegPtr64
                );
            if !excluded
                && wanted.contains(&info.mnemonic())
                && info.is_instruction()
                && info.encoding() == EncodingKind::Legacy
                && info.op_kinds().iter().all(|kind| asm_kind_supported(*kind))
            {
                table.entry(info.mnemonic()).or_default().push(code);
            }
        }
        table
    })
}

fn asm_memory_operand(memory: &AsmMemory, next_ip: u64, bitness: u32) -> iced_x86::MemoryOperand {
    use iced_x86::{MemoryOperand, Register};
    if memory.base == Register::RIP {
        let target = match (memory.rip_target, memory.rip_offset) {
            (Some(target), _) => target,
            (None, Some(offset)) => next_ip.wrapping_add(offset as u64),
            (None, None) => next_ip,
        };
        return MemoryOperand::new(
            Register::RIP,
            Register::None,
            1,
            target as i64,
            8,
            false,
            memory.segment,
        );
    }
    let displ_size = if memory.base == Register::None {
        // 64-bit: a sign-extended disp32 (size 4 would mean the 0x67
        // 32-bit address-size form); 32-bit: a plain disp32.
        if bitness == 64 { 8 } else { 4 }
    } else if memory.displacement == 0 {
        0
    } else if i8::try_from(memory.displacement).is_ok() {
        1
    } else {
        4
    };
    MemoryOperand::new(
        memory.base,
        memory.index,
        memory.scale,
        memory.displacement,
        displ_size,
        false,
        memory.segment,
    )
}

/// Integer forms of an immediate that may be tried.
#[derive(Clone, Copy)]
enum AsmInt {
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
}

fn asm_ints(value: i128) -> Vec<AsmInt> {
    let mut out = Vec::new();
    if let Ok(v) = i32::try_from(value) {
        out.push(AsmInt::I32(v));
    }
    if let Ok(v) = u32::try_from(value) {
        out.push(AsmInt::U32(v));
    }
    if let Ok(v) = i64::try_from(value) {
        out.push(AsmInt::I64(v));
    }
    if let Ok(v) = u64::try_from(value) {
        out.push(AsmInt::U64(v));
        if v > i64::MAX as u64 {
            if let Ok(small) = i32::try_from(v as i64) {
                out.push(AsmInt::I32(small));
            }
            out.push(AsmInt::I64(v as i64));
        }
    }
    out
}

/// Build the instruction for `code` with the operands, or nothing when
/// the operands do not fit it.
fn asm_build(
    code: iced_x86::Code,
    operands: &[AsmOperand],
    next_ip: u64,
    bitness: u32,
) -> Vec<iced_x86::Instruction> {
    use AsmOperand::{Imm, Mem, Reg, Target};
    use iced_x86::Instruction;
    let mem = |memory: &AsmMemory| asm_memory_operand(memory, next_ip, bitness);
    let mut out = Vec::new();
    let mut push = |result: std::result::Result<Instruction, iced_x86::IcedError>| {
        if let Ok(instruction) = result {
            out.push(instruction);
        }
    };
    match operands {
        [] => push(Ok(Instruction::with(code))),
        [Reg(r)] => push(Instruction::with1(code, *r)),
        [Mem(m)] => push(Instruction::with1(code, mem(m))),
        [Target(t)] => push(Instruction::with_branch(code, *t)),
        [Imm(v)] => {
            for int in asm_ints(*v) {
                match int {
                    AsmInt::I32(i) => push(Instruction::with1(code, i)),
                    AsmInt::U32(u) => push(Instruction::with1(code, u)),
                    _ => {}
                }
            }
        }
        [Reg(a), Reg(b)] => push(Instruction::with2(code, *a, *b)),
        [Reg(a), Mem(m)] => push(Instruction::with2(code, *a, mem(m))),
        [Mem(m), Reg(b)] => push(Instruction::with2(code, mem(m), *b)),
        [Reg(a), Imm(v)] => {
            for int in asm_ints(*v) {
                match int {
                    AsmInt::I32(i) => push(Instruction::with2(code, *a, i)),
                    AsmInt::U32(u) => push(Instruction::with2(code, *a, u)),
                    AsmInt::I64(i) => push(Instruction::with2(code, *a, i)),
                    AsmInt::U64(u) => push(Instruction::with2(code, *a, u)),
                }
            }
        }
        [Mem(m), Imm(v)] => {
            for int in asm_ints(*v) {
                match int {
                    AsmInt::I32(i) => push(Instruction::with2(code, mem(m), i)),
                    AsmInt::U32(u) => push(Instruction::with2(code, mem(m), u)),
                    _ => {}
                }
            }
        }
        [Reg(a), Reg(b), Imm(v)] => {
            for int in asm_ints(*v) {
                match int {
                    AsmInt::I32(i) => push(Instruction::with3(code, *a, *b, i)),
                    AsmInt::U32(u) => push(Instruction::with3(code, *a, *b, u)),
                    _ => {}
                }
            }
        }
        [Reg(a), Mem(m), Imm(v)] => {
            for int in asm_ints(*v) {
                match int {
                    AsmInt::I32(i) => push(Instruction::with3(code, *a, mem(m), i)),
                    AsmInt::U32(u) => push(Instruction::with3(code, *a, mem(m), u)),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

fn asm_immediate_width(kind: iced_x86::OpKind) -> Option<u32> {
    use iced_x86::OpKind;
    Some(match kind {
        OpKind::Immediate8 | OpKind::Immediate8_2nd => 8,
        OpKind::Immediate16 | OpKind::Immediate8to16 => 16,
        OpKind::Immediate32 | OpKind::Immediate8to32 => 32,
        OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => 64,
        _ => return None,
    })
}

/// The immediate operand denotes the value asked for at its width (as
/// either a signed or an unsigned number).
fn asm_immediate_denotes(instruction: &iced_x86::Instruction, operand: u32, wanted: i128) -> bool {
    let kind = instruction.op_kind(operand);
    let Some(width) = asm_immediate_width(kind) else {
        return false;
    };
    let raw = instruction.immediate(operand);
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let unsigned = i128::from(raw & mask);
    let signed = if width == 64 {
        i128::from(raw as i64)
    } else {
        let shift = 64 - width;
        i128::from(((raw << shift) as i64) >> shift)
    };
    wanted == unsigned || wanted == signed
}

/// Compare a decoded instruction with the one built: operation,
/// registers, immediates, memory, and branch target.
fn asm_same(decoded: &iced_x86::Instruction, built: &iced_x86::Instruction, bitness: u32) -> bool {
    use iced_x86::{OpKind, Register};
    if decoded.code() != built.code() || decoded.op_count() != built.op_count() {
        return false;
    }
    for operand in 0..built.op_count() {
        let kind = built.op_kind(operand);
        if decoded.op_kind(operand) != kind {
            return false;
        }
        let equal = match kind {
            OpKind::Register => decoded.op_register(operand) == built.op_register(operand),
            OpKind::NearBranch64 => decoded.near_branch64() == built.near_branch64(),
            OpKind::NearBranch32 => decoded.near_branch32() == built.near_branch32(),
            OpKind::Memory => {
                let disp_equal = if bitness == 32 {
                    (decoded.memory_displacement64() as u32)
                        == (built.memory_displacement64() as u32)
                } else {
                    decoded.memory_displacement64() == built.memory_displacement64()
                };
                decoded.memory_base() == built.memory_base()
                    && decoded.memory_index() == built.memory_index()
                    && (built.memory_index() == Register::None
                        || decoded.memory_index_scale() == built.memory_index_scale())
                    && disp_equal
                    && decoded.segment_prefix() == built.segment_prefix()
            }
            _ if asm_immediate_width(kind).is_some() => {
                decoded.immediate(operand) == built.immediate(operand)
            }
            _ => false,
        };
        if !equal {
            return false;
        }
    }
    true
}

/// Outcome of trying every candidate code for one mnemonic.
struct AsmSearch {
    encodings: Vec<(Vec<u8>, iced_x86::Instruction)>,
    matched_kinds: bool,
    sizes: BTreeSet<usize>,
    first_error: Option<String>,
}

fn asm_search(
    bitness: u32,
    ip: u64,
    mnemonic: iced_x86::Mnemonic,
    operands: &[AsmOperand],
) -> AsmSearch {
    let mut found = AsmSearch {
        encodings: Vec::new(),
        matched_kinds: false,
        sizes: BTreeSet::new(),
        first_error: None,
    };
    let rip_relative = operands
        .iter()
        .any(|operand| matches!(operand, AsmOperand::Mem(memory) if memory.rip_offset.is_some()));
    let has_unsized = operands
        .iter()
        .any(|operand| matches!(operand, AsmOperand::Mem(memory) if memory.size.is_none()));
    let Some(table_codes) = asm_code_table().get(&mnemonic) else {
        return found;
    };
    for &code in table_codes {
        let info = code.op_code();
        if bitness == 64 && !info.mode64() {
            continue;
        }
        if bitness == 32 && !info.mode32() {
            continue;
        }
        if info.op_count() as usize != operands.len()
            || !info
                .op_kinds()
                .iter()
                .zip(operands)
                .all(|(kind, operand)| asm_accepts(*kind, operand, info.memory_size()))
        {
            continue;
        }
        found.matched_kinds = true;
        // RIP-relative `[rip+N]` depends on the instruction's own length:
        // encode, then encode again with the length found.
        let mut guess = 7u64;
        for _ in 0..3 {
            let mut length_found = None;
            for instruction in asm_build(code, operands, ip.wrapping_add(guess), bitness) {
                let fits = operands
                    .iter()
                    .enumerate()
                    .all(|(index, operand)| match operand {
                        AsmOperand::Imm(value) => {
                            asm_immediate_denotes(&instruction, index as u32, *value)
                        }
                        _ => true,
                    });
                if !fits {
                    continue;
                }
                let mut encoder = iced_x86::Encoder::new(bitness);
                let length = match encoder.encode(&instruction, ip) {
                    Ok(length) => length,
                    Err(e) => {
                        found.first_error.get_or_insert_with(|| e.to_string());
                        continue;
                    }
                };
                let bytes = encoder.take_buffer();
                length_found.get_or_insert(length as u64);
                if rip_relative && length as u64 != guess {
                    continue;
                }
                if has_unsized {
                    found.sizes.insert(info.memory_size().size());
                }
                found.encodings.push((bytes, instruction));
            }
            match length_found {
                Some(length) if rip_relative && length != guess => guess = length,
                _ => break,
            }
        }
    }
    found.sizes.remove(&0);
    // Shortest first; among equals, the first code.
    found.encodings.sort_by_key(|(bytes, _)| bytes.len());
    found
}

/// Assemble one parsed instruction at `ip`: parse, search the candidate
/// codes, and return the shortest encoding that decodes back to the same
/// instruction.
fn assemble_one_x86(bitness: u32, ip: u64, line: &str) -> Result<Vec<u8>> {
    let invalid =
        |message: String| Error::Invalid(format!("cannot assemble {line:?} at {ip:#x}: {message}"));
    let lowered = line.trim().to_ascii_lowercase();
    let (word, rest) = match lowered.find(char::is_whitespace) {
        Some(at) => (&lowered[..at], lowered[at..].trim()),
        None => (lowered.as_str(), ""),
    };
    if matches!(
        word,
        "lock" | "rep" | "repe" | "repz" | "repne" | "repnz" | "notrack" | "bnd"
    ) {
        return Err(invalid(format!(
            "the prefix `{word}` is not encoded; write the instruction without it"
        )));
    }
    let mnemonic = asm_mnemonic_table().get(word).copied().ok_or_else(|| {
        invalid(format!(
            "`{word}` is not a supported --asm mnemonic (general-purpose integer \
             instructions only; use --bytes for arbitrary encodings)"
        ))
    })?;
    let branch = asm_is_branch(mnemonic);
    let mut operands = Vec::new();
    for text in asm_split_operands(rest) {
        if text.is_empty() {
            return Err(invalid("an operand is empty".to_string()));
        }
        operands.push(asm_parse_operand(bitness, ip, text, branch).map_err(&invalid)?);
    }
    if operands.len() > 3 {
        return Err(invalid("at most three operands".to_string()));
    }
    if mnemonic == iced_x86::Mnemonic::Imul
        && let [AsmOperand::Reg(register), AsmOperand::Imm(value)] = operands.as_slice()
    {
        // `imul r, imm` is `imul r, r, imm`.
        operands = vec![
            AsmOperand::Reg(*register),
            AsmOperand::Reg(*register),
            AsmOperand::Imm(*value),
        ];
    }
    let mut found = asm_search(bitness, ip, mnemonic, &operands);
    if !found.matched_kinds
        && matches!(
            mnemonic,
            iced_x86::Mnemonic::Xchg | iced_x86::Mnemonic::Test
        )
        && operands.len() == 2
    {
        // Both orders denote the same operation.
        operands.swap(0, 1);
        found = asm_search(bitness, ip, mnemonic, &operands);
    }
    let unsized_memory = operands
        .iter()
        .any(|operand| matches!(operand, AsmOperand::Mem(memory) if memory.size.is_none()));
    if unsized_memory && found.sizes.len() > 1 {
        let default_size = if bitness == 64 { 8 } else { 4 };
        let stack_or_branch = matches!(
            mnemonic,
            iced_x86::Mnemonic::Push
                | iced_x86::Mnemonic::Pop
                | iced_x86::Mnemonic::Jmp
                | iced_x86::Mnemonic::Call
        );
        if stack_or_branch && found.sizes.contains(&default_size) {
            // Intel syntax defaults these to the addressing width.
            for operand in &mut operands {
                if let AsmOperand::Mem(memory) = operand {
                    memory.size = Some(default_size);
                }
            }
            found = asm_search(bitness, ip, mnemonic, &operands);
        } else {
            return Err(invalid(format!(
                "the memory operand size is ambiguous ({}); write byte ptr, word ptr, \
                 dword ptr or qword ptr",
                found
                    .sizes
                    .iter()
                    .map(|size| format!("{} bits", size * 8))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }
    if found.encodings.is_empty() {
        let detail = found
            .first_error
            .map(|message| format!(" ({message})"))
            .unwrap_or_default();
        return Err(invalid(if found.matched_kinds {
            format!(
                "an operand is out of range for every encoding (an immediate too wide \
                 for the operand size, or a branch or RIP-relative target beyond \
                 unreachable range){detail}"
            )
        } else {
            format!(
                "no encoding takes these operands (general-purpose integer forms \
                 only; use --bytes for arbitrary encodings){detail}"
            )
        }));
    }
    for (bytes, built) in found.encodings {
        let mut decoder =
            iced_x86::Decoder::with_ip(bitness, &bytes, ip, iced_x86::DecoderOptions::NONE);
        let decoded = decoder.decode();
        if decoded.is_invalid()
            || decoded.len() != bytes.len()
            || !asm_same(&decoded, &built, bitness)
        {
            continue;
        }
        return Ok(bytes);
    }
    Err(invalid(
        "the encoder produced bytes the decoder reads back as a different \
         instruction; not emitted (use --bytes for arbitrary encodings)"
            .to_string(),
    ))
}

/// Assemble one `--asm` line at `va` for aarch64 (little-endian).
///
/// Only the hot-fix subset is supported: bare `nop`/`ret`, `brk #IMM`
/// (`#` optional, 16-bit immediate), and `b ADDR`/`bl ADDR` (absolute
/// targets in `0x`-hex or decimal, encoded relative to `va`). Anything
/// else is an error naming the subset; use [`parse_patch_bytes`] for
/// arbitrary encodings.
///
/// # Errors
/// [`Error::Invalid`] on unknown mnemonics, bad immediates, or branch
/// targets that are misaligned or out of the ±128MiB range.
pub fn assemble_aarch64(va: u64, text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    let (head, tail) = match text.find(char::is_whitespace) {
        Some(i) => (text[..i].to_string(), text[i..].trim().to_string()),
        None => (text.to_string(), String::new()),
    };
    let word = match head.to_ascii_lowercase().as_str() {
        "nop" if tail.is_empty() => 0xD503_201Fu32,
        "ret" if tail.is_empty() => 0xD65F_03C0u32,
        "brk" if !tail.is_empty() && !tail.contains(char::is_whitespace) => {
            let imm_text = tail.strip_prefix('#').unwrap_or(&tail);
            let imm = crate::protocol::parse_addr(imm_text)?;
            if imm > 0xFFFF {
                return Err(Error::Invalid(format!(
                    "brk immediate {imm_text:?} out of range (expected 0..=0xFFFF)"
                )));
            }
            0xD420_0000u32 | ((imm as u32) << 5)
        }
        "b" | "bl" if !tail.is_empty() && !tail.contains(char::is_whitespace) => {
            let target = crate::protocol::parse_addr(&tail)?;
            let off = target as i64 - va as i64;
            if off % 4 != 0 {
                return Err(Error::Invalid(format!(
                    "branch target {target:#x} from {va:#x} is misaligned (offset {off} is not a multiple of 4)"
                )));
            }
            if !(-(1 << 27)..=(1 << 27) - 4).contains(&off) {
                return Err(Error::Invalid(format!(
                    "branch target {target:#x} from {va:#x} is out of range (offset {off} exceeds ±128MiB)"
                )));
            }
            let base = if head.eq_ignore_ascii_case("b") {
                0x1400_0000u32
            } else {
                0x9400_0000u32
            };
            base | (((off >> 2) & 0x03FF_FFFF) as u32)
        }
        _ => {
            return Err(Error::Invalid(format!(
                "unsupported --asm {text:?}: expected nop, ret, brk #IMM, b ADDR, or bl ADDR (use --bytes for arbitrary encodings)"
            )));
        }
    };
    Ok(word.to_le_bytes().to_vec())
}

/// Encode one IPS patch record: `PATCH` + 24-bit big-endian offset +
/// 16-bit big-endian length + data + `EOF`.
///
/// IPS has no per-record address space beyond the 24-bit file offset, so
/// larger offsets and empty/oversize payloads are errors.
///
/// # Errors
/// [`Error::Invalid`] when `file_off` exceeds the 24-bit range or the
/// payload is empty/longer than 65535 bytes.
pub fn ips_bytes(file_off: u64, new_bytes: &[u8]) -> Result<Vec<u8>> {
    if new_bytes.is_empty() || new_bytes.len() > 0xffff {
        return Err(Error::Invalid(format!(
            "IPS patch of {} bytes is out of range (1..=65535)",
            new_bytes.len()
        )));
    }
    let Some(off) = u32::try_from(file_off).ok().filter(|&o| o <= 0x00ff_ffff) else {
        return Err(Error::Invalid(format!(
            "file offset {file_off:#x} exceeds the IPS 24-bit range"
        )));
    };
    let mut out = Vec::with_capacity(5 + 5 + new_bytes.len() + 3);
    out.extend_from_slice(b"PATCH");
    out.extend_from_slice(&off.to_be_bytes()[1..]);
    out.extend_from_slice(&(new_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(new_bytes);
    out.extend_from_slice(b"EOF");
    Ok(out)
}

/// Reject an `--out` path that resolves to the analyzed binary.
///
/// Same identity as the `--db` guard (canonicalized equality, plus
/// `(dev, ino)` on unix for hard links): the patch writer must never
/// overwrite its input, and a missing output path simply does not match.
///
/// # Errors
/// [`Error::Invalid`] when `out` names the same file as `binary`.
pub fn reject_output_is_binary(binary: &std::path::Path, out: &std::path::Path) -> Result<()> {
    if crate::project::open::same_file(binary, out) {
        return Err(Error::Invalid(
            "--out must not be the analyzed binary".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_parse_accepts_pairs_and_rejects_junk() {
        assert_eq!(parse_patch_bytes("90 90").expect("pairs"), vec![0x90, 0x90]);
        assert_eq!(
            parse_patch_bytes("  E9\t0b 00 00 00 ").expect("ws/case"),
            vec![0xE9, 0x0b, 0, 0, 0]
        );
        for bad in ["", "   ", "9", "900", "zz", "90 ??", "0x90"] {
            assert!(parse_patch_bytes(bad).is_err(), "{bad:?} must fail");
        }
    }

    #[test]
    fn format_parse_is_case_insensitive() {
        assert_eq!(
            parse_patch_format("json").expect("json"),
            PatchFileFormat::Json
        );
        assert_eq!(
            parse_patch_format("IPS").expect("ips"),
            PatchFileFormat::Ips
        );
        assert!(parse_patch_format("bsdiff").is_err());
    }

    #[test]
    fn asm_encodes_fixed_and_branch_insns() {
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "nop").expect("nop"),
            vec![0x90]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "  RET ").expect("ret"),
            vec![0xC3]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "int3").expect("int3"),
            vec![0xCC]
        );
        // jmp rel8 from 0x1000 to 0x1010: assemble() picks the shortest
        // encoding (rel = 0x1010 - 0x1002 = 0x0e).
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "jmp 0x1010").expect("jmp"),
            vec![0xEB, 0x0E]
        );
        assert_eq!(
            assemble_x86(Arch::X86_32, 0x1000, "call 0x1010").expect("call"),
            vec![0xE8, 0x0B, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn asm_encodes_arbitrary_text_and_multi_instruction() {
        // Hand-checked encodings (Intel syntax, shortest form).
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "mov eax, 1").expect("mov imm32"),
            vec![0xB8, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "mov eax, 1; ret").expect("multi"),
            vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "mov eax, 1\nret").expect("newline multi"),
            vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "add rsp, 8").expect("add rsp imm8"),
            vec![0x48, 0x83, 0xC4, 0x08]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "xor eax, eax").expect("xor"),
            vec![0x31, 0xC0]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "mov rax, [rbp-8]").expect("mem disp8"),
            vec![0x48, 0x8B, 0x45, 0xF8]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "lea rax, [rbx+rcx*4+0x10]").expect("lea sib"),
            vec![0x48, 0x8D, 0x44, 0x8B, 0x10]
        );
        // RIP-relative [rip+0x10] at 0x1000 is a 7-byte instruction, so the
        // disp32 is 0x10 itself (relative to the following instruction).
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "mov rax, qword ptr [rip+0x10]").expect("rip"),
            vec![0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00]
        );
        // $-relative branch: target 0x1010 from 0x1000 picks rel8 (0x0e).
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "jmp $+0x10").expect("jmp rel"),
            vec![0xEB, 0x0E]
        );
        // A branch mid-sequence resolves against its own address: the jmp
        // sits at 0x1001, targets 0x1011, rel = 0x1011 - 0x1003 = 0x0e.
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "nop; jmp $+0x10; ret").expect("mid branch"),
            vec![0x90, 0xEB, 0x0E, 0xC3]
        );
        // 32-bit mode: no REX, stack frame in 32-bit registers.
        assert_eq!(
            assemble_x86(Arch::X86_32, 0x1000, "push ebp; mov ebp, esp; pop ebp; ret")
                .expect("32-bit frame"),
            vec![0x55, 0x89, 0xE5, 0x5D, 0xC3]
        );
        assert_eq!(
            assemble_x86(Arch::X86_64, 0x1000, "push rbp; mov rbp, rsp").expect("64-bit frame"),
            vec![0x55, 0x48, 0x89, 0xE5]
        );
    }

    #[test]
    fn asm_rejects_other_archs_and_bad_text() {
        let e = assemble_x86(Arch::Aarch64, 0x1000, "nop").expect_err("arm");
        assert!(matches!(e, Error::Unsupported(_)), "{e}");
        for bad in [
            "",
            "mov eax,",
            "mov eax, zz",
            "frobnicate eax",
            "jmp",
            "jmp 0x1 0x2",
            "nop 5",
            "jecxz 0x10",
            "mov [rax], 1",
            "mov rax, [eax]",
            "lock inc eax",
        ] {
            assert!(
                matches!(
                    assemble_x86(Arch::X86_64, 0x1000, bad),
                    Err(Error::Invalid(_))
                ),
                "{bad:?} must fail"
            );
        }
        // 64-bit registers are not encodable in 32-bit mode.
        assert!(matches!(
            assemble_x86(Arch::X86_32, 0x1000, "mov rax, 1"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn aarch64_encodes_fixed_brk_and_branches() {
        assert_eq!(
            assemble_aarch64(0x1000, "nop").expect("nop"),
            vec![0x1f, 0x20, 0x03, 0xd5]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "  RET ").expect("ret"),
            vec![0xc0, 0x03, 0x5f, 0xd6]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "brk #0").expect("brk 0"),
            vec![0x00, 0x00, 0x20, 0xd4]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "brk 0x3e8").expect("brk imm"),
            vec![0x00, 0x7d, 0x20, 0xd4]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "b 0x1010").expect("b"),
            vec![0x04, 0x00, 0x00, 0x14]
        );
        assert_eq!(
            assemble_aarch64(0x1000, "bl 0xff0").expect("bl"),
            vec![0xfc, 0xff, 0xff, 0x97]
        );
        for bad in ["", "mov x0, 0", "b", "b 0x1 0x2", "nop 5", "brk #0x10000"] {
            assert!(
                matches!(assemble_aarch64(0x1000, bad), Err(Error::Invalid(_))),
                "{bad:?} must fail"
            );
        }
        assert!(matches!(
            assemble_aarch64(0x1000, "b 0x1002"),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            assemble_aarch64(0x1000, "b 0x10001000"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn ips_layout_is_header_offset_len_data_eof() {
        let bytes = ips_bytes(0x120, &[0x90, 0x90]).expect("ips");
        assert_eq!(
            bytes.as_slice(),
            b"PATCH\x00\x01\x20\x00\x02\x90\x90EOF".as_slice()
        );
        assert!(ips_bytes(0x1_000_000, &[0x90]).is_err(), "24-bit cap");
        assert!(ips_bytes(0, &[]).is_err(), "empty payload");
    }

    #[test]
    fn preview_serializes_spec_shape() {
        let v = serde_json::to_value(PatchPreview {
            addr: 0x401000,
            file_off: Some(0x400),
            old: vec![0x74, 0x02],
            new: vec![0x90, 0x90],
            size_ok: true,
        })
        .expect("serializes");
        assert_eq!(
            v,
            serde_json::json!({
                "va": 0x401000u64,
                "va_hex": "0x401000",
                "file_off": 0x400u64,
                "old_hex": "7402",
                "new_hex": "9090",
                "size_ok": true,
            })
        );
    }
}
