use crate::error::Error;

pub(super) fn limit_err(max_insns: usize) -> Error {
    Error::Limit(format!("more than {max_insns} instructions in range"))
}

/// Legacy x86 prefixes (plus the CET/MPX/HLE prefix words iced-x86 folds
/// into formatted text: `notrack`, `bnd`, `xacquire`, `xrelease`).
/// [`split_asm`]
/// strips these so the mnemonic is the real operation (`rep movsb` becomes
/// `movsb`, `lock add ..` becomes `add`); no ARM backend prints these words
/// as a mnemonic head, so the strip is x86-only in effect.
const X86_PREFIXES: &[&str] = &[
    "rep", "repe", "repne", "lock", "notrack", "bnd", "xacquire", "xrelease",
];

/// Split `mnem op1, op2` into a lowercase mnemonic and operand strings.
///
/// iced-x86 folds legacy prefixes into the formatted text
/// (`rep movsb`, `lock add ..`), which would otherwise surface as bogus
/// `rep`/`lock` mnemonics. [`X86_PREFIXES`] are stripped here so both the
/// disassembly listing and the IR lift see the real operation; operand
/// immediates leave iced-x86 in MASM suffix form (`402100h`), so each
/// operand goes through [`masm_to_hex`] so agents only ever see `0x` form.
///
/// Commas inside `[...]`/`{...}` never split: `ldr pc, [pc, #-4]` keeps
/// `[pc, #-4]` as one operand and `ldm r0, {r1, r2}` keeps `{r1, r2}`.
pub(super) fn split_asm(text: &str) -> (String, Vec<String>) {
    let text = text.trim();
    let (mut head, mut tail) = match text.find(char::is_whitespace) {
        Some(i) => (&text[..i], text[i..].trim()),
        None => (text, ""),
    };
    // At most one prefix is ever present, but loop against the table length
    // so stacked prefixes (`lock` + `rep`) still terminate.
    for _ in 0..X86_PREFIXES.len() {
        if !X86_PREFIXES.contains(&head.to_ascii_lowercase().as_str()) {
            break;
        }
        match tail.find(char::is_whitespace) {
            Some(i) => {
                head = &tail[..i];
                tail = tail[i..].trim();
            }
            None => {
                head = tail;
                tail = "";
                break;
            }
        }
    }
    let ops = if tail.is_empty() {
        Vec::new()
    } else {
        split_operands(tail)
            .into_iter()
            .map(|s| masm_to_hex(s.trim()))
            .collect()
    };
    (head.to_lowercase(), ops)
}

/// Split an operand tail on commas at bracket/brace depth 0.
///
/// `[`/`{` nest one level deeper, `]`/`}` come back out (saturating at 0
/// so a stray closer cannot swallow the rest of the line); commas at
/// depth 0 separate operands, anything nested is operand-internal
/// (`[pc, #-4]`, `{r1, r2}`).
fn split_operands(tail: &str) -> Vec<&str> {
    let mut depth: u32 = 0;
    let mut start = 0;
    let bytes = tail.as_bytes();
    let mut ends: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' | b'{' => depth = depth.saturating_add(1),
            b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                ends.push(i);
            }
            _ => {}
        }
        i += 1;
    }
    let mut splits: Vec<&str> = Vec::with_capacity(ends.len() + 1);
    for end in ends {
        splits.push(&tail[start..end]);
        start = end + 1;
    }
    splits.push(&tail[start..]);
    splits
}

/// Rewrite MASM-suffixed hex inside one operand as canonical `0x`-hex.
///
/// iced-x86's `IntelFormatter` emits `402100h` / `0052C2E0h` (with a leading
/// `0` when the digits start with `A`-`F`, e.g. `0FFFFFFFFh`). Only words
/// that start with a decimal digit qualify, so registers (`ah`, `bh`),
/// keywords (`short`, `near`, `ptr`), and symbols pass through untouched;
/// every other character (brackets, `+`, spaces) is preserved verbatim.
fn masm_to_hex(op: &str) -> String {
    let mut out = String::with_capacity(op.len());
    let mut word = String::new();
    for c in op.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
        } else {
            out.push_str(&masm_word(&word));
            word.clear();
            out.push(c);
        }
    }
    out.push_str(&masm_word(&word));
    out
}

/// Rewrite one word of [`masm_to_hex`]: `402100h` becomes `0x402100`.
fn masm_word(word: &str) -> String {
    let b = word.as_bytes();
    let is_suffixed = b.len() >= 2
        && b[0].is_ascii_digit()
        && (b[b.len() - 1] == b'h' || b[b.len() - 1] == b'H')
        && b[..b.len() - 1].iter().all(|c| c.is_ascii_hexdigit());
    if !is_suffixed {
        return word.to_string();
    }
    let digits = &word[..word.len() - 1];
    match u64::from_str_radix(digits, 16) {
        Ok(v) => crate::protocol::addr_hex(v),
        Err(_) => format!("0x{}", digits.to_ascii_lowercase()),
    }
}
