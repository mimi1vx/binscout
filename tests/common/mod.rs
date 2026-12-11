//! Shared M6 e2e helpers: temp dirs, synthetic ELF fixture, binary paths,
//! plus F0 synthetic PE32/LE/garbage fixtures and ground-truth helpers.
//!
//! Each integration test target compiles this module separately and uses a
//! different subset, so unused helpers are expected.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// F0 synthetic fixture builders (PE32/LE/garbage).
#[path = "../fixtures/builders.rs"]
pub mod builders;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Unique temp dir for one test.
pub fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "binscout-m6-{}-{}-{}",
        tag,
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

pub fn cleanup(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}

/// Path of the `binscout` CLI under test.
pub fn binscout_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_binscout"))
}

/// Path of the `binscout-mcp` server: sibling of the CLI binary, so the
/// dashed target name never has to round-trip through an env var.
pub fn mcp_bin() -> PathBuf {
    let cli = binscout_bin();
    cli.parent()
        .expect("cli has a parent dir")
        .join(format!("binscout-mcp{}", std::env::consts::EXE_SUFFIX))
}

/// Minimal 64-bit LE ELF: one `PT_LOAD` (`nop; nop; ret`) at `0x400000`.
pub fn minimal_elf() -> Vec<u8> {
    fn put16(v: &mut [u8], off: usize, x: u16) {
        v[off..off + 2].copy_from_slice(&x.to_le_bytes());
    }
    fn put32(v: &mut [u8], off: usize, x: u32) {
        v[off..off + 4].copy_from_slice(&x.to_le_bytes());
    }
    fn put64(v: &mut [u8], off: usize, x: u64) {
        v[off..off + 8].copy_from_slice(&x.to_le_bytes());
    }
    let mut f = vec![0u8; 0x78];
    f[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    f[4] = 2;
    f[5] = 1;
    f[6] = 1;
    put16(&mut f, 16, 2);
    put16(&mut f, 18, 62);
    put32(&mut f, 20, 1);
    put64(&mut f, 24, 0x400000);
    put64(&mut f, 32, 64);
    put16(&mut f, 52, 64);
    put16(&mut f, 54, 56);
    put16(&mut f, 56, 1);
    let p = 64;
    put32(&mut f, p, 1);
    put32(&mut f, p + 4, 5);
    put64(&mut f, p + 8, 0x78);
    put64(&mut f, p + 16, 0x400000);
    put64(&mut f, p + 32, 3);
    put64(&mut f, p + 40, 3);
    put64(&mut f, p + 48, 0x1000);
    f.extend_from_slice(&[0x90, 0x90, 0xC3]);
    f
}

/// Write `bytes` to `dir/name`; returns the binary path.
pub fn write_bin(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let bin = dir.join(name);
    std::fs::write(&bin, bytes).expect("write fixture binary");
    bin
}

/// Temp DB path that cannot collide with a fixture sidecar.
pub fn temp_db(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}.redb"))
}

/// Build fixture `name` from scratch (deterministic, hermetic, no I/O).
pub fn fixture_bytes(name: &str) -> Vec<u8> {
    builders::build(name)
}

/// Write fixture `name` to `dir/name`; returns the binary path.
pub fn write_fixture(dir: &Path, name: &str) -> PathBuf {
    let bin = dir.join(name);
    std::fs::write(&bin, fixture_bytes(name)).expect("write fixture binary");
    bin
}

/// Write fixture `name` to a fresh file under `dir` and open it with a temp
/// DB; panics when the fixture does not open (raw blobs fall back to raw
/// x86-64 at base 0 via [`binscout::Project::open`]).
pub fn open_test_project(dir: &Path, name: &str) -> binscout::Project {
    let bin = write_fixture(dir, name);
    let db = temp_db(dir, name);
    binscout::Project::open_with_db(&bin, &db).expect("fixture must open")
}

/// `nop` x 1500, then `jmp +0` x 1200 (each targeting the next), then
/// `ret`: one function with 1201 blocks / 2701 instructions, past the
/// 1024-row page cap. Mirrors `tests/function_pages.rs`.
#[must_use]
pub fn big_blob() -> Vec<u8> {
    let mut b = vec![0x90u8; 1500];
    for _ in 0..1200 {
        b.extend([0xEB, 0x00]);
    }
    b.push(0xC3);
    b
}

/// Stored (no compression) ZIP with `entries` as `(name, data)` pairs:
/// local headers + central directory + EOCD. Empty slice yields the
/// 22-byte empty archive (EOCD only).
pub fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    fn put16(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn put32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    let mut out: Vec<u8> = Vec::new();
    let mut centrals: Vec<u8> = Vec::new();
    for (name, data) in entries {
        let name = name.as_bytes();
        let local_off = u32::try_from(out.len()).expect("fixture fits u32");
        put32(&mut out, 0x0403_4b50); // local header sig
        put16(&mut out, 20); // version needed
        put16(&mut out, 0); // flags
        put16(&mut out, 0); // method: stored
        put16(&mut out, 0); // time
        put16(&mut out, 0); // date
        put32(&mut out, 0); // crc (sniffing does not validate data)
        let size = u32::try_from(data.len()).expect("fixture fits u32");
        put32(&mut out, size); // compressed
        put32(&mut out, size); // uncompressed
        put16(&mut out, u16::try_from(name.len()).expect("short name"));
        put16(&mut out, 0); // extra
        out.extend_from_slice(name);
        out.extend_from_slice(data);

        put32(&mut centrals, 0x0201_4b50); // central directory sig
        put16(&mut centrals, 20); // version made by
        put16(&mut centrals, 20); // version needed
        put16(&mut centrals, 0); // flags
        put16(&mut centrals, 0); // method
        put16(&mut centrals, 0); // time
        put16(&mut centrals, 0); // date
        put32(&mut centrals, 0); // crc
        put32(&mut centrals, size);
        put32(&mut centrals, size);
        put16(
            &mut centrals,
            u16::try_from(name.len()).expect("short name"),
        );
        put16(&mut centrals, 0); // extra
        put16(&mut centrals, 0); // comment
        put16(&mut centrals, 0); // disk start
        put16(&mut centrals, 0); // internal attrs
        put32(&mut centrals, 0); // external attrs
        put32(&mut centrals, local_off);
        centrals.extend_from_slice(name);
    }
    let cd_offset = u32::try_from(out.len()).expect("fixture fits u32");
    out.extend_from_slice(&centrals);
    let cd_size = u32::try_from(centrals.len()).expect("fixture fits u32");
    let count = u16::try_from(entries.len()).expect("fixture fits u16");
    put32(&mut out, 0x0605_4b50); // EOCD sig
    put16(&mut out, 0); // disk
    put16(&mut out, 0); // cd disk
    put16(&mut out, count); // entries on this disk
    put16(&mut out, count); // total entries
    put32(&mut out, cd_size);
    put32(&mut out, cd_offset);
    put16(&mut out, 0); // comment
    out
}

/// Ground-truth scan for X2/A4: virtual addresses in `code` (loaded at
/// `code_base`) holding a 4-byte little-endian occurrence of `target`.
/// Counts absolute `imm32` data refs like the two `push`es of
/// [`builders::BASIC_STRING_VA`] in the basic fixture's `.text`.
#[must_use]
pub fn le32_refs(code: &[u8], code_base: u64, target: u64) -> Vec<u64> {
    let Ok(t) = u32::try_from(target) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, w) in code.windows(4).enumerate() {
        let w: [u8; 4] = w.try_into().expect("window is 4 bytes");
        if u32::from_le_bytes(w) == t {
            out.push(code_base.wrapping_add(i as u64));
        }
    }
    out
}

/// File-backed bytes of section `idx`, resolved through the segment store
/// the way every consumer reads them now that sections are metadata-only:
/// the covering segment's slice at the section's VA. Panics when no
/// segment covers the section's file-backed range.
#[must_use]
pub fn section_bytes(bin: &binscout::format::loader::LoadedBinary, idx: usize) -> &[u8] {
    let sec = &bin.sections[idx];
    let seg = bin
        .segments
        .iter()
        .find(|s| {
            s.vaddr <= sec.vaddr
                && sec
                    .vaddr
                    .saturating_sub(s.vaddr)
                    .saturating_add(sec.file_size)
                    <= s.data.len() as u64
        })
        .expect("section must be covered by a segment");
    let off = (sec.vaddr - seg.vaddr) as usize;
    &seg.data[off..off + sec.file_size as usize]
}
