//! Derive `ANALYSIS_REVISION` from the analysis inputs.
//!
//! FNV-1a 64 over every `.rs` file under `src/` (sorted by normalized
//! relative path, hashing path + length + contents), the resolved
//! dependency versions in `Cargo.lock` (excluding the `binscout` root
//! package so release version bumps do not invalidate sidecars), and
//! this script itself. Any library module can feed analysis, so the hash
//! intentionally covers all of `src/`; over-invalidation is the safe
//! direction.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const FNV_OFFSET: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

fn mix(h: &mut u64, bytes: &[u8]) {
    for b in bytes {
        *h ^= u64::from(*b);
        *h = h.wrapping_mul(FNV_PRIME);
    }
}

fn mix_u64(h: &mut u64, v: u64) {
    mix(h, &v.to_le_bytes());
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("build script reads src/");
    for entry in entries {
        let entry = entry.expect("build script reads src entries");
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn relative_name(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("src file under manifest dir")
        .to_string_lossy()
        .replace('\\', "/")
}

fn parse_lock_pairs(lock: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut in_package = false;
    for line in lock.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take())
                && n != "binscout"
            {
                pairs.push((n, v));
            }
            in_package = true;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = ") {
            name = Some(rest.trim().trim_matches('"').to_string());
        } else if let Some(rest) = line.strip_prefix("version = ") {
            version = Some(rest.trim().trim_matches('"').to_string());
        }
    }
    if let (Some(n), Some(v)) = (name, version)
        && n != "binscout"
    {
        pairs.push((n, v));
    }
    pairs.sort();
    pairs
}

fn main() {
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=build.rs");
    let manifest =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set"));
    if manifest.join("Cargo.lock").exists() {
        println!("cargo:rerun-if-changed=Cargo.lock");
    }

    let mut h = FNV_OFFSET;

    let src = manifest.join("src");
    let mut files = Vec::new();
    collect_rs(&src, &mut files);
    let mut names: Vec<String> = files.iter().map(|p| relative_name(&manifest, p)).collect();
    names.sort();
    for name in &names {
        let bytes = fs::read(manifest.join(name)).expect("build script reads src file");
        mix(&mut h, name.as_bytes());
        mix(&mut h, &[0]);
        mix_u64(&mut h, bytes.len() as u64);
        mix(&mut h, &bytes);
    }

    let lock_path = manifest.join("Cargo.lock");
    match fs::read_to_string(&lock_path) {
        Ok(lock) => {
            for (name, version) in parse_lock_pairs(&lock) {
                mix(&mut h, name.as_bytes());
                mix(&mut h, &[0]);
                mix(&mut h, version.as_bytes());
                mix(&mut h, &[0]);
            }
        }
        Err(_) => mix(&mut h, b"no-lock"),
    }

    let own = fs::read(manifest.join("build.rs")).expect("build script reads itself");
    mix(&mut h, b"build.rs");
    mix(&mut h, &[0]);
    mix_u64(&mut h, own.len() as u64);
    mix(&mut h, &own);

    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is set"));
    fs::write(out.join("analysis_revision.rs"), format!("0x{h:016x}u64"))
        .expect("build script writes analysis_revision.rs");
}
