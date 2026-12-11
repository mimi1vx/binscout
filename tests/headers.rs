//! `headers` surface: on-demand triage metadata plus file hashes.
//!
//! Fixtures are built in-code (no binaries checked in): the PE/ELF/LE
//! fixtures come from `tests/fixtures/builders.rs` and `minimal_elf`,
//! while the RELRO/NX/PIE ELF and the Mach-O triage image are assembled
//! below. Assertions pin exact values (timestamp, interp, dylibs, UUID),
//! never just shapes.

mod common;

use serde_json::Value;

use common::{binscout_bin, cleanup, open_test_project, temp_db, tmpdir, write_bin, write_fixture};

fn headers_of(bin: &std::path::Path, db: &std::path::Path) -> Value {
    let proj = binscout::Project::open_with_db(bin, db).expect("fixture must open");
    serde_json::to_value(proj.query().headers_json().expect("headers")).expect("json")
}

fn put16(v: &mut [u8], off: usize, x: u16) {
    v[off..off + 2].copy_from_slice(&x.to_le_bytes());
}

fn put32(v: &mut [u8], off: usize, x: u32) {
    v[off..off + 4].copy_from_slice(&x.to_le_bytes());
}

fn put64(v: &mut [u8], off: usize, x: u64) {
    v[off..off + 8].copy_from_slice(&x.to_le_bytes());
}

/// ELF64 `ET_DYN` with INTERP, NEEDED x2, RUNPATH, BIND_NOW, RELRO, NX
/// stack, GNU build-id and section headers (no `.symtab`): exercises every
/// parsed ELF field. Base VA `0x400000`, file offsets identity-mapped.
fn rich_elf() -> Vec<u8> {
    const BASE: u64 = 0x400_000;
    let interp = b"/lib64/ld-linux-x86-64.so.2\0";
    // "\0libc.so.6\0libm.so.6\0/run/path\0": NEEDED1=1, NEEDED2=11, RUNPATH=21.
    let dynstr = b"\0libc.so.6\0libm.so.6\0/run/path\0";
    let build_id: Vec<u8> = (0..20u8).collect();
    let code = [0x90u8, 0x90, 0xC3];
    // Note payload: namesz=4, descsz=20, type=3, "GNU\0", 20 id bytes.
    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes());
    note.extend_from_slice(&20u32.to_le_bytes());
    note.extend_from_slice(&3u32.to_le_bytes());
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&build_id);

    let ehsize = 64usize;
    let phnum = 6usize;
    let phoff = ehsize;
    let phsize = 56usize;
    let data_off = ehsize + phnum * phsize;
    let interp_off = data_off;
    // Dynamic: NEEDED, NEEDED, STRTAB, STRSZ, RUNPATH, FLAGS_1, NULL.
    let dyn_off = interp_off + interp.len();
    let dyn_count = 7usize;
    let dynstr_off = dyn_off + dyn_count * 16;
    let note_off = dynstr_off + dynstr.len();
    let code_off = note_off + note.len();
    let shstr = b"\0.interp\0.dynstr\0.note.gnu.build-id\0.text\0.shstrtab\0";
    let shstr_off = code_off + code.len();
    let shoff = shstr_off + shstr.len();
    let shnum = 6usize;
    let shstrndx = 5usize;

    let mut f = vec![0u8; shoff + shnum * 64];
    f[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    f[4] = 2; // 64-bit
    f[5] = 1; // LE
    f[6] = 1;
    put16(&mut f, 16, 3); // ET_DYN
    put16(&mut f, 18, 62); // x86-64
    put32(&mut f, 20, 1);
    put64(&mut f, 24, BASE + code_off as u64); // entry at .text
    put64(&mut f, 32, phoff as u64);
    put64(&mut f, 40, shoff as u64);
    put16(&mut f, 52, 64);
    put16(&mut f, 54, 56);
    put16(&mut f, 56, phnum as u16);
    put16(&mut f, 58, 64);
    put16(&mut f, 60, shnum as u16);
    put16(&mut f, 62, shstrndx as u16);

    // Program headers: LOAD covers everything, then INTERP/DYNAMIC/NOTE/RELRO/STACK.
    let mut ph =
        |i: usize, ty: u32, flags: u32, off: usize, va: u64, filesz: usize, memsz: usize| {
            let b = phoff + i * phsize;
            put32(&mut f, b, ty);
            put32(&mut f, b + 4, flags);
            put64(&mut f, b + 8, off as u64);
            put64(&mut f, b + 16, va);
            put64(&mut f, b + 24, va);
            put64(&mut f, b + 32, filesz as u64);
            put64(&mut f, b + 40, memsz as u64);
            put64(&mut f, b + 48, 0x1000);
        };
    let total = shoff + shnum * 64;
    ph(0, 1, 5, 0, BASE, total, total); // PT_LOAD R+X
    ph(
        1,
        3,
        4,
        interp_off,
        BASE + interp_off as u64,
        interp.len(),
        interp.len(),
    );
    ph(
        2,
        2,
        6,
        dyn_off,
        BASE + dyn_off as u64,
        dyn_count * 16,
        dyn_count * 16,
    );
    ph(
        3,
        4,
        4,
        note_off,
        BASE + note_off as u64,
        note.len(),
        note.len(),
    );
    ph(
        4,
        0x6474_e552,
        4,
        dyn_off,
        BASE + dyn_off as u64,
        dyn_count * 16,
        dyn_count * 16,
    );
    ph(5, 0x6474_e551, 6, 0, 0, 0, 0); // PT_GNU_STACK RW (NX)

    // Dynamic entries.
    let strtab_va = BASE + dynstr_off as u64;
    let mut dyn_entry = |i: usize, tag: i64, val: u64| {
        let b = dyn_off + i * 16;
        put64(&mut f, b, tag as u64);
        put64(&mut f, b + 8, val);
    };
    dyn_entry(0, 1, 1); // NEEDED libc
    dyn_entry(1, 1, 11); // NEEDED libm
    dyn_entry(2, 5, strtab_va); // STRTAB
    dyn_entry(3, 10, dynstr.len() as u64); // STRSZ
    dyn_entry(4, 29, 21); // RUNPATH
    dyn_entry(5, 0x6fff_fffb, 1); // FLAGS_1 DF_1_NOW
    dyn_entry(6, 0, 0); // NULL

    f[interp_off..interp_off + interp.len()].copy_from_slice(interp);
    f[dynstr_off..dynstr_off + dynstr.len()].copy_from_slice(dynstr);
    f[note_off..note_off + note.len()].copy_from_slice(&note);
    f[code_off..code_off + code.len()].copy_from_slice(&code);
    f[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

    // Section headers: null, .interp, .dynstr, .note.gnu.build-id, .text, .shstrtab.
    let mut sh = |i: usize, name: usize, ty: u32, flags: u64, off: usize, size: usize, va: u64| {
        let b = shoff + i * 64;
        put32(&mut f, b, name as u32);
        put32(&mut f, b + 4, ty);
        put64(&mut f, b + 8, flags);
        put64(&mut f, b + 16, va);
        put64(&mut f, b + 24, off as u64);
        put64(&mut f, b + 32, size as u64);
        put32(&mut f, b + 48, 1);
    };
    sh(0, 0, 0, 0, 0, 0, 0);
    sh(
        1,
        1,
        1,
        2,
        interp_off,
        interp.len(),
        BASE + interp_off as u64,
    );
    sh(2, 9, 1, 2, dynstr_off, dynstr.len(), strtab_va);
    sh(3, 17, 7, 2, note_off, note.len(), BASE + note_off as u64);
    sh(4, 36, 1, 6, code_off, code.len(), BASE + code_off as u64);
    sh(5, 42, 3, 0, shstr_off, shstr.len(), 0);
    f
}

fn put32macho(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn put64macho(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// Thin Mach-O x86-64 with UUID, BUILD_VERSION, one dylib and a code
/// signature carrying entitlements: exercises every Mach-O field.
fn triage_macho() -> (Vec<u8>, usize) {
    let code = [0x90u8, 0x90, 0xC3, 0x90];
    let dylib = b"/usr/lib/libSystem.B.dylib\0";
    let ent = b"<?xml plist test entitlements?>";
    // Command sizes: seg(72+80) uuid(24) buildver(24) dylib(24+padded name) codesig(16).
    let name_padded = dylib.len().div_ceil(8) * 8;
    let dylib_size = 24 + name_padded;
    let seg_size = 72 + 80;
    let sizeofcmds = seg_size + 24 + 24 + dylib_size + 16;
    let code_off = 32 + sizeofcmds;
    let sig_off = code_off + code.len();
    // Superblob: header(8) + 1 index(8) + blob header(8) + entitlements.
    let blob_len = 8 + ent.len();
    let sig_size = 8 + 8 + blob_len;

    let mut f = Vec::new();
    put32macho(&mut f, 0xFEED_FACF); // 64-bit LE
    put32macho(&mut f, 0x0100_0007); // x86-64
    put32macho(&mut f, 3);
    put32macho(&mut f, 2); // MH_EXECUTE
    put32macho(&mut f, 5); // ncmds
    put32macho(&mut f, sizeofcmds as u32);
    put32macho(&mut f, 0); // flags
    put32macho(&mut f, 0); // reserved

    // LC_SEGMENT_64 + one __text section.
    put32macho(&mut f, 0x19);
    put32macho(&mut f, seg_size as u32);
    f.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    put64macho(&mut f, 0x1000); // vmaddr
    put64macho(&mut f, code.len() as u64); // vmsize
    put64macho(&mut f, code_off as u64); // fileoff
    put64macho(&mut f, code.len() as u64); // filesize
    put32macho(&mut f, 5);
    put32macho(&mut f, 5);
    put32macho(&mut f, 1); // nsects
    put32macho(&mut f, 0); // flags
    f.extend_from_slice(b"__text\0\0\0\0\0\0\0\0\0\0");
    f.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    put64macho(&mut f, 0x1000);
    put64macho(&mut f, code.len() as u64);
    put32macho(&mut f, code_off as u32);
    put32macho(&mut f, 2); // align
    put32macho(&mut f, 0); // reloff
    put32macho(&mut f, 0); // nreloc
    put32macho(&mut f, 0x8000_0400); // pure instructions
    put32macho(&mut f, 0);
    put32macho(&mut f, 0);
    put32macho(&mut f, 0);

    // LC_UUID: 00..0f.
    put32macho(&mut f, 0x1b);
    put32macho(&mut f, 24);
    f.extend_from_slice(&(0..16u8).collect::<Vec<u8>>());

    // LC_BUILD_VERSION: macos 14.0, sdk 14.2.
    put32macho(&mut f, 0x32);
    put32macho(&mut f, 24);
    put32macho(&mut f, 1); // macos
    put32macho(&mut f, 14 << 16); // 14.0
    put32macho(&mut f, (14 << 16) | (2 << 8)); // 14.2
    put32macho(&mut f, 0); // ntools

    // LC_LOAD_DYLIB.
    put32macho(&mut f, 0xc);
    put32macho(&mut f, dylib_size as u32);
    put32macho(&mut f, 24); // name offset
    put32macho(&mut f, 0); // timestamp
    put32macho(&mut f, 0); // current version
    put32macho(&mut f, 0); // compat version
    f.extend_from_slice(dylib);
    f.extend(std::iter::repeat_n(0, name_padded - dylib.len()));

    // LC_CODE_SIGNATURE.
    put32macho(&mut f, 0x1d);
    put32macho(&mut f, 16);
    put32macho(&mut f, sig_off as u32);
    put32macho(&mut f, sig_size as u32);

    assert_eq!(f.len(), code_off, "commands must end at code");
    f.extend_from_slice(&code);
    // Superblob with one entitlements slot.
    f.extend_from_slice(&0xfade_0cc0u32.to_be_bytes());
    f.extend_from_slice(&(8 + 8 + blob_len as u32).to_be_bytes());
    f.extend_from_slice(&1u32.to_be_bytes());
    f.extend_from_slice(&5u32.to_be_bytes()); // CSSLOT_ENTITLEMENTS
    f.extend_from_slice(&20u32.to_be_bytes()); // blob offset past header + index
    f.extend_from_slice(&0xfade_7171u32.to_be_bytes());
    f.extend_from_slice(&(blob_len as u32).to_be_bytes());
    f.extend_from_slice(ent);
    (f, blob_len)
}

#[test]
fn pe_basic_headers_pin_fixture_values() {
    let dir = tmpdir("headers-pe");
    let bin = write_fixture(&dir, "pe32-basic.exe");
    let db = common::temp_db(&dir, "basic");
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "pe");
    assert_eq!(v["size"], 2048);
    assert_eq!(v["sha256"].as_str().expect("sha256").len(), 64);
    assert_eq!(v["md5"].as_str().expect("md5").len(), 32);
    let pe = &v["pe"];
    assert_eq!(pe["timestamp"], 0x1234_5678);
    assert_eq!(pe["subsystem"], 3);
    assert_eq!(pe["subsystem_name"], "WINDOWS_CUI");
    assert_eq!(pe["dll_characteristics"], 0);
    assert_eq!(pe["aslr"], false);
    assert_eq!(pe["dep"], false);
    assert_eq!(pe["cfg"], false);
    assert_eq!(pe["high_entropy_va"], false);
    assert_eq!(pe["rich"]["present"], false);
    assert!(pe["imphash"].is_null(), "basic fixture has no imports");
    assert_eq!(pe["authenticode"]["present"], false);
    assert_eq!(pe["authenticode"]["size"], 0);
    assert!(pe["pdb"].is_null());
    assert_eq!(pe["version_info"]["present"], false);
    assert_eq!(
        pe["resources"],
        serde_json::json!({
            "present": false, "types": [], "strings": [],
            "truncated": false, "count": 0,
        })
    );
    assert!(pe["delay_load"].as_array().expect("array").is_empty());
    assert!(
        pe["export_forwarders"]
            .as_array()
            .expect("array")
            .is_empty()
    );
    assert!(v["elf"].is_null() && v["macho"].is_null());
    assert!(
        v["container"].is_null(),
        "non-container headers carry no container"
    );
    cleanup(&dir);
}

#[test]
fn pe_ordinals_imphash_is_pinned() {
    let dir = tmpdir("headers-ord");
    let bin = write_fixture(&dir, "pe32-ordinals.exe");
    let db = common::temp_db(&dir, "ord");
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "pe");
    // Independently verified with Python hashlib over the loader's
    // `library.name` table order (`testdll.dll.1,2,?myfunc…`).
    assert_eq!(v["pe"]["imphash"], "4a7adcd188dec44fcc029c7dfab11da9");
    cleanup(&dir);
}

#[test]
fn elf_minimal_fields_degrade_cleanly() {
    let dir = tmpdir("headers-elf-min");
    let bin = write_bin(&dir, "minimal.elf", &common::minimal_elf());
    let db = common::temp_db(&dir, "min");
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "elf");
    let elf = &v["elf"];
    assert!(elf["interp"].is_null());
    assert!(elf["needed"].as_array().expect("array").is_empty());
    assert!(elf["runpath"].is_null() && elf["rpath"].is_null());
    assert_eq!(elf["relro"], "none");
    assert_eq!(elf["nx"], false);
    assert_eq!(elf["pie"], false, "minimal fixture is ET_EXEC");
    assert!(elf["build_id"].is_null());
    assert_eq!(elf["stripped"], true);
    assert!(v["pe"].is_null() && v["macho"].is_null());
    cleanup(&dir);
}

#[test]
fn elf_rich_fields_parse() {
    let dir = tmpdir("headers-elf-rich");
    let bin = write_bin(&dir, "rich.elf", &rich_elf());
    let db = common::temp_db(&dir, "rich");
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "elf");
    let elf = &v["elf"];
    assert_eq!(elf["interp"], "/lib64/ld-linux-x86-64.so.2");
    assert_eq!(elf["needed"], serde_json::json!(["libc.so.6", "libm.so.6"]));
    assert_eq!(elf["runpath"], "/run/path");
    assert!(elf["rpath"].is_null());
    assert_eq!(elf["relro"], "full", "RELRO plus DF_1_NOW");
    assert_eq!(elf["nx"], true);
    assert_eq!(elf["pie"], true, "ET_DYN with an interpreter");
    assert_eq!(elf["build_id"], "000102030405060708090a0b0c0d0e0f10111213");
    assert_eq!(elf["stripped"], true, "sections exist but no .symtab");
    cleanup(&dir);
}

#[test]
fn macho_triage_fields_parse() {
    let dir = tmpdir("headers-macho");
    let (bytes, blob_len) = triage_macho();
    let bin = write_bin(&dir, "triage.macho", &bytes);
    let db = common::temp_db(&dir, "macho");
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "macho");
    let macho = &v["macho"];
    assert_eq!(
        macho["commands"],
        serde_json::json!([
            "LC_SEGMENT_64",
            "LC_UUID",
            "LC_BUILD_VERSION",
            "LC_LOAD_DYLIB",
            "LC_CODE_SIGNATURE"
        ])
    );
    assert_eq!(
        macho["dylibs"],
        serde_json::json!(["/usr/lib/libSystem.B.dylib"])
    );
    assert_eq!(macho["platform"], "macos");
    assert_eq!(macho["min_os"], "14.0");
    assert_eq!(macho["sdk"], "14.2");
    assert_eq!(macho["code_signature"]["present"], true);
    assert!(macho["code_signature"]["size"].as_u64().expect("size") > 0);
    assert_eq!(macho["entitlements"]["present"], true);
    assert_eq!(macho["entitlements"]["size"], blob_len as u64);
    assert_eq!(macho["uuid"], "00010203-0405-0607-0809-0a0b0c0d0e0f");
    assert!(v["pe"].is_null() && v["elf"].is_null());
    cleanup(&dir);
}

#[test]
fn raw_and_garbage_degrade_to_hashes_only() {
    let dir = tmpdir("headers-raw");
    // `raw-x64.bin` is checked in but has no builder; read it directly.
    let raw = std::fs::read("tests/fixtures/raw-x64.bin").expect("checked-in fixture");
    let raw_bin = write_bin(&dir, "raw.bin", &raw);
    let garbage_bin = write_fixture(&dir, "text-garbage.bin");
    for (name, bin) in [("raw-x64.bin", raw_bin), ("text-garbage.bin", garbage_bin)] {
        let db = common::temp_db(&dir, name);
        let v = headers_of(&bin, &db);
        assert!(
            v["pe"].is_null() && v["elf"].is_null() && v["macho"].is_null(),
            "{name}"
        );
        assert_eq!(v["md5"].as_str().expect("md5").len(), 32);
        assert_eq!(v["sha256"].as_str().expect("sha256").len(), 64);
    }
    cleanup(&dir);
}

#[test]
fn headers_read_never_creates_sidecar() {
    let dir = tmpdir("headers-readonly");
    let bin = write_fixture(&dir, "pe32-basic.exe");
    let db = common::temp_db(&dir, "basic");
    let proj = binscout::Project::open_with_db(&bin, &db).expect("open");
    proj.query().headers_json().expect("headers");
    assert!(!db.exists(), "reads never create the sidecar");
    cleanup(&dir);
}

#[test]
fn cli_headers_prints_one_json_value() {
    use std::process::Command;
    let dir = tmpdir("headers-cli");
    let bin = write_fixture(&dir, "pe32-basic.exe");
    let db = common::temp_db(&dir, "basic");
    let out = Command::new(binscout_bin())
        .args([
            "headers",
            &bin.display().to_string(),
            "--db",
            &db.display().to_string(),
        ])
        .output()
        .expect("run binscout headers");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("stdout is one JSON value");
    assert_eq!(v["format"], "pe");
    assert_eq!(v["pe"]["timestamp"], 0x1234_5678);
    assert!(!db.exists(), "reads never create the sidecar");
    cleanup(&dir);
}

#[test]
fn open_test_project_helper_opens_headers() {
    let dir = tmpdir("headers-helper");
    let proj = open_test_project(&dir, "le-minimal.exe");
    let v = proj.query().headers_json().expect("headers");
    assert_eq!(v["format"], "le");
    assert!(v["pe"].is_null() && v["elf"].is_null() && v["macho"].is_null());
    cleanup(&dir);
}

/// A cache-hit `headers` call re-verifies the re-read bytes: swapping the
/// binary after the open turns the query into a `Storage` error instead of
/// serving the stale digest.
#[test]
fn cache_hit_headers_rejects_replaced_binary() {
    let dir = tmpdir("headers-cache-hit");
    let mut blob = vec![0x90u8; 64];
    blob.extend_from_slice(b"cache-hit-probe\x00");
    let bin = write_bin(&dir, "hit.bin", &blob);
    let db = temp_db(&dir, "hit");
    {
        let full = binscout::Project::open_with_db(&bin, &db).expect("warm open");
        full.snapshot().save().expect("warm the sidecar");
    }
    let debug = binscout::DebugOptions::default();
    let opened = binscout::open_mapped_loader_only(&bin, Some(&db), None, None, &debug)
        .expect("loader-only open");
    assert!(
        matches!(opened, binscout::LoaderOpened::Cached(_)),
        "warmed sidecar must hit"
    );
    // Sanity: the hit serves headers before the swap.
    opened.query().headers_json().expect("headers before swap");
    // Swap the binary out from under the open.
    std::fs::write(&bin, vec![0xccu8; 128]).expect("overwrite binary");
    let err = opened
        .query()
        .headers_json()
        .expect_err("replaced binary must error");
    assert!(
        err.to_string().contains("binary changed since open"),
        "unexpected error: {err}"
    );
    cleanup(&dir);
}

fn open_raw_headers(bin: &std::path::Path, db: &std::path::Path) -> Value {
    let proj = binscout::Project::open_raw(
        bin,
        db,
        binscout::format::loader::RawOptions {
            base: 0x1000,
            arch: binscout::decode::disasm::Arch::X86_64,
            entry: None,
        },
    )
    .expect("explicit raw open");
    serde_json::to_value(proj.query().headers_json().expect("headers")).expect("json")
}

#[test]
fn zip_headers_via_explicit_raw_report_container() {
    let dir = tmpdir("headers-zip-raw");
    let bytes = common::stored_zip(&[("a.txt", b"hello"), ("b.bin", &[0x90, 0x90, 0xC3])]);
    let bin = write_bin(&dir, "sample.zip", &bytes);
    let db = common::temp_db(&dir, "zip");
    let v = open_raw_headers(&bin, &db);
    assert_eq!(v["format"], "raw");
    assert_eq!(v["container"]["kind"], "zip");
    assert_eq!(
        v["container"]["members"],
        serde_json::json!(["a.txt", "b.bin"])
    );
    assert!(v["pe"].is_null() && v["elf"].is_null() && v["macho"].is_null());
    cleanup(&dir);
}

#[test]
fn headers_container_members_capped_and_names_clipped() {
    let dir = tmpdir("headers-zip-caps");
    let owned: Vec<(String, &[u8])> = (0..200)
        .map(|i| (format!("f{i:03}.txt"), b"x".as_slice()))
        .collect();
    let refs: Vec<(&str, &[u8])> = owned.iter().map(|(n, d)| (n.as_str(), *d)).collect();
    let bin = write_bin(&dir, "many.zip", &common::stored_zip(&refs));
    let db = common::temp_db(&dir, "many");
    let v = open_raw_headers(&bin, &db);
    let members = v["container"]["members"].as_array().expect("members");
    assert_eq!(
        members.len(),
        binscout::format::loader::MAX_CONTAINER_MEMBERS
    );
    assert_eq!(members[0], "f000.txt");
    assert_eq!(members[127], "f127.txt");

    let long_name = "a".repeat(300);
    let bin = write_bin(&dir, "long.zip", &common::stored_zip(&[(&long_name, b"x")]));
    let db = common::temp_db(&dir, "long");
    let v = open_raw_headers(&bin, &db);
    let member = v["container"]["members"][0].as_str().expect("member name");
    assert_eq!(
        member.chars().count(),
        binscout::format::headers::MAX_HEADER_STR
    );
    cleanup(&dir);
}

#[test]
fn cli_zip_load_and_headers_are_unsupported_raw_bypass_reports_container() {
    use std::process::Command;
    let dir = tmpdir("headers-zip-cli");
    let bytes = common::stored_zip(&[("a.txt", b"hello"), ("b.bin", b"world")]);
    let bin = write_bin(&dir, "sample.zip", &bytes);
    let bin_s = bin.display().to_string();
    let db = common::temp_db(&dir, "zip");
    let db_s = db.display().to_string();

    for args in [
        vec!["--db", &db_s, "load", &bin_s],
        vec!["--db", &db_s, "headers", &bin_s],
    ] {
        let out = Command::new(binscout_bin())
            .args(&args)
            .output()
            .expect("run binscout");
        assert!(!out.status.success(), "{args:?} must fail on a zip");
        let v: Value = serde_json::from_slice(&out.stdout).expect("one JSON value");
        assert_eq!(v["kind"], "unsupported", "{v}");
        let msg = v["error"].as_str().expect("error envelope");
        assert!(msg.contains("zip") && msg.contains("2 entries"), "{v}");
        assert!(v.get("functions").is_none(), "never raw functions: {v}");
        assert!(!db.exists(), "failed open must not create a sidecar");
    }

    let out = Command::new(binscout_bin())
        .args([
            "--db", &db_s, "--raw", "--arch", "x86_64", "--base", "0x1000", "headers", &bin_s,
        ])
        .output()
        .expect("run binscout --raw headers");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("one JSON value");
    assert_eq!(v["container"]["kind"], "zip");
    assert_eq!(
        v["container"]["members"],
        serde_json::json!(["a.txt", "b.bin"])
    );
    cleanup(&dir);
}

/// Length-prefixed UTF-16LE slots for one `RT_STRING` block.
fn encode_string_table(strings: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in strings {
        let units: Vec<u16> = s.encode_utf16().collect();
        out.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            out.extend_from_slice(&u.to_le_bytes());
        }
    }
    out
}

fn dir_header(r: &mut [u8], off: usize, named: u16, ids: u16) {
    put16(r, off + 12, named);
    put16(r, off + 14, ids);
}

fn dir_entry(r: &mut [u8], off: usize, name_raw: u32, off_raw: u32) {
    put32(r, off, name_raw);
    put32(r, off + 4, off_raw);
}

fn data_entry(r: &mut [u8], off: usize, data_off: usize, size: usize) {
    put32(r, off, common::builders::DATA_RVA + data_off as u32);
    put32(r, off + 4, size as u32);
}

/// Resource section with three types: `RT_STRING` (block 1, lang 1033) with
/// slots `""`, `"Hello"`, `"héllo→"`; `RT_RCDATA` (name 5, lang 1031); and a
/// named type `"CUSTOM"` (name 7, lang 1033). With `corrupt_string` the
/// `RT_STRING` language entry points at an unmapped data entry instead.
fn resource_blob(corrupt_string: bool) -> Vec<u8> {
    const SUB: u32 = 0x8000_0000;
    let string_data = encode_string_table(&["", "Hello", "héllo→"]);
    let rc_data = b"rcdata!";
    let cust_data = b"custom-data";
    let mut r = vec![0u8; 1024];
    let mut next = 0usize;
    let mut alloc = |n: usize| {
        let at = next;
        next += n;
        at
    };
    let root = alloc(16 + 3 * 8);
    let str_sub = alloc(16 + 8);
    let str_lang = alloc(16 + 8);
    let str_de = alloc(16);
    let rc_sub = alloc(16 + 8);
    let rc_lang = alloc(16 + 8);
    let rc_de = alloc(16);
    let cust_sub = alloc(16 + 8);
    let cust_lang = alloc(16 + 8);
    let cust_de = alloc(16);
    let cust_name = alloc(2 + 12);
    let str_data_off = alloc(string_data.len());
    let rc_data_off = alloc(rc_data.len());
    let cust_data_off = alloc(cust_data.len());

    // Root: one named ("CUSTOM") entry, then IDs 6 (RT_STRING) and 10 (RCDATA).
    dir_header(&mut r, root, 1, 2);
    dir_entry(
        &mut r,
        root + 16,
        SUB | cust_name as u32,
        SUB | cust_sub as u32,
    );
    dir_entry(&mut r, root + 24, 6, SUB | str_sub as u32);
    dir_entry(&mut r, root + 32, 10, SUB | rc_sub as u32);
    // RT_STRING: block 1 -> lang 1033 -> data entry (or a bogus offset).
    dir_header(&mut r, str_sub, 0, 1);
    dir_entry(&mut r, str_sub + 16, 1, SUB | str_lang as u32);
    dir_header(&mut r, str_lang, 0, 1);
    let str_de_off = if corrupt_string {
        0x7fff_fff0
    } else {
        str_de as u32
    };
    dir_entry(&mut r, str_lang + 16, 1033, str_de_off);
    data_entry(&mut r, str_de, str_data_off, string_data.len());
    // RT_RCDATA: name 5 -> lang 1031 -> data entry.
    dir_header(&mut r, rc_sub, 0, 1);
    dir_entry(&mut r, rc_sub + 16, 5, SUB | rc_lang as u32);
    dir_header(&mut r, rc_lang, 0, 1);
    dir_entry(&mut r, rc_lang + 16, 1031, rc_de as u32);
    data_entry(&mut r, rc_de, rc_data_off, rc_data.len());
    // Named type CUSTOM: name 7 -> lang 1033 -> data entry.
    dir_header(&mut r, cust_sub, 0, 1);
    dir_entry(&mut r, cust_sub + 16, 7, SUB | cust_lang as u32);
    dir_header(&mut r, cust_lang, 0, 1);
    dir_entry(&mut r, cust_lang + 16, 1033, cust_de as u32);
    data_entry(&mut r, cust_de, cust_data_off, cust_data.len());

    put16(&mut r, cust_name, 6);
    for (i, u) in "CUSTOM".encode_utf16().enumerate() {
        put16(&mut r, cust_name + 2 + 2 * i, u);
    }
    r[str_data_off..str_data_off + string_data.len()].copy_from_slice(&string_data);
    r[rc_data_off..rc_data_off + rc_data.len()].copy_from_slice(rc_data);
    r[cust_data_off..cust_data_off + cust_data.len()].copy_from_slice(cust_data);
    r.truncate(next);
    r
}

/// Root directory claiming 513 type entries (> the 512 per-level cap), each
/// pointing at an unmapped subdirectory.
fn truncated_resource_blob() -> Vec<u8> {
    let mut r = vec![0u8; 16 + 513 * 8];
    dir_header(&mut r, 0, 0, 513);
    for i in 0..513u32 {
        dir_entry(&mut r, 16 + 8 * i as usize, i + 1, 0x8000_0000 | 0xffff);
    }
    r
}

#[test]
fn pe_resources_enumerates_types_and_decodes_rt_string() {
    let dir = tmpdir("headers-resources");
    let bin = write_bin(
        &dir,
        "resources.exe",
        &common::builders::pe32_with_resources(&resource_blob(false)),
    );
    let db = common::temp_db(&dir, "res");
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "pe");
    assert_eq!(v["pe"]["version_info"]["present"], false);
    let res = &v["pe"]["resources"];
    assert_eq!(res["present"], true);
    assert_eq!(res["truncated"], false);
    assert_eq!(res["count"], 3);
    assert_eq!(
        res["types"],
        serde_json::json!([
            {"id": 6, "name": null, "count": 1,
             "names": [{"id": 1, "name": null}],
             "languages": [{"id": 1033, "name": null}]},
            {"id": 10, "name": null, "count": 1,
             "names": [{"id": 5, "name": null}],
             "languages": [{"id": 1031, "name": null}]},
            {"id": null, "name": "CUSTOM", "count": 1,
             "names": [{"id": 7, "name": null}],
             "languages": [{"id": 1033, "name": null}]},
        ])
    );
    // Bead ID formula with zero-based block_id (name 1 -> block 0):
    // slot index + 1, so ids 1, 2, 3 for slots 0, 1, 2.
    assert_eq!(
        res["strings"],
        serde_json::json!([
            {"id": 1, "text": ""},
            {"id": 2, "text": "Hello"},
            {"id": 3, "text": "héllo→"},
        ])
    );
    cleanup(&dir);
}

#[test]
fn pe_resources_truncates_above_per_level_cap() {
    let dir = tmpdir("headers-resources-trunc");
    let bin = write_bin(
        &dir,
        "truncated.exe",
        &common::builders::pe32_with_resources(&truncated_resource_blob()),
    );
    let db = common::temp_db(&dir, "trunc");
    let v = headers_of(&bin, &db);
    let res = &v["pe"]["resources"];
    assert_eq!(res["present"], true);
    assert_eq!(res["truncated"], true);
    assert_eq!(res["count"], 0);
    let types = res["types"].as_array().expect("types");
    assert_eq!(types.len(), 512);
    assert_eq!(types[0]["id"], 1);
    assert_eq!(types[511]["id"], 512);
    assert!(
        res["strings"].as_array().expect("strings").is_empty(),
        "no readable subdirectories: {res}"
    );
    cleanup(&dir);
}

#[test]
fn pe_resources_corrupt_leaf_is_partial_not_panic() {
    let dir = tmpdir("headers-resources-corrupt");
    let bin = write_bin(
        &dir,
        "corrupt.exe",
        &common::builders::pe32_with_resources(&resource_blob(true)),
    );
    let db = common::temp_db(&dir, "corrupt");
    // Must return a document (a panic or error here fails the test).
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "pe");
    let res = &v["pe"]["resources"];
    assert_eq!(res["present"], true);
    assert_eq!(res["truncated"], false);
    assert_eq!(res["count"], 2, "only the intact leaves count: {res}");
    assert!(
        res["strings"].as_array().expect("strings").is_empty(),
        "corrupt RT_STRING leaf contributes no strings: {res}"
    );
    let types = res["types"].as_array().expect("types");
    let find = |id: u64| {
        types
            .iter()
            .find(|t| t["id"].as_u64() == Some(id))
            .unwrap_or_else(|| panic!("type {id} missing: {res}"))
    };
    let string_type = find(6);
    assert_eq!(string_type["count"], 0);
    assert_eq!(
        string_type["names"],
        serde_json::json!([{"id": 1, "name": null}])
    );
    assert_eq!(
        string_type["languages"],
        serde_json::json!([{"id": 1033, "name": null}])
    );
    assert_eq!(find(10)["count"], 1, "RCDATA leaf survives: {res}");
    cleanup(&dir);
}

#[test]
fn pe_debug_dir_hostile_rva_does_not_overflow() {
    let dir = tmpdir("headers-debug-overflow");
    let mut bytes = common::builders::pe32_basic();
    // PE32 optional header at 0x98; data directories start at +96 (0xF8),
    // debug (index 6) RVA/size at 0x128/0x12C.
    put32(&mut bytes, 0x128, 0xFFFF_FFF0);
    put32(&mut bytes, 0x12C, 0x100);
    let bin = write_bin(&dir, "debug-overflow.exe", &bytes);
    let db = common::temp_db(&dir, "debug");
    let v = headers_of(&bin, &db);
    assert_eq!(v["format"], "pe");
    assert!(v["pe"]["pdb"].is_null(), "hostile debug dir yields no pdb");
    cleanup(&dir);
}
