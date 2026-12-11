use crate::error::{Error, Result};
use crate::scan::strings::StringHit;

/// Little-endian binary writer for derived snapshot rows.
///
/// `functions` and `strings` chunked blobs plus `xrefs` chunked entries
/// store compact binary instead of JSON: per-instruction JSON objects,
/// `0x`-hex twins, and `format!`-built keys once made small binaries
/// produce ~20x sidecars. Counts are `u32` (row sizes stay far below 4 GiB:
/// mapped bytes cap at 256 MiB), addresses `u64`, sizes single bytes.
pub(super) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(super) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(super) fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(super) fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    /// Length-prefixed bytes (`u32` length, then the bytes).
    pub(super) fn bytes(&mut self, v: &[u8]) {
        // Infallible: every stored blob derives from mapped bytes or their
        // names, all bounded by the 256 MiB loader cap.
        self.u32(v.len() as u32);
        self.buf.extend_from_slice(v);
    }

    pub(super) fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }

    /// Raw bytes, appended without a length prefix.
    ///
    /// Only for concatenating self-delimiting rows in chunked blobs: the
    /// reader consumes exactly one row per call and checks the chunk end
    /// afterwards.
    pub(super) fn raw(&mut self, v: &[u8]) {
        self.buf.extend_from_slice(v);
    }

    /// Unsigned LEB128: block-start deltas ascend, so small gaps take one
    /// or two bytes instead of eight.
    pub(super) fn uleb128(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.u8(b);
                break;
            }
            self.u8(b | 0x80);
        }
    }

    /// Flag byte (`0` = none, `1` = some) plus the length-prefixed string.
    pub(super) fn opt_str(&mut self, v: Option<&str>) {
        match v {
            Some(s) => {
                self.u8(1);
                self.str(s);
            }
            None => self.u8(0),
        }
    }

    /// Count plus the `u64` items.
    pub(super) fn u64_vec(&mut self, vs: &[u64]) {
        // Infallible: row item counts stay far below `u32::MAX` (snapshot
        // row caps bound every vector encoded here).
        self.u32(vs.len() as u32);
        for &v in vs {
            self.u64(v);
        }
    }

    /// Successor and inferred-successor lists of one block.
    ///
    /// Direct successors never exceed two per block (branch target plus
    /// fallthrough at most) and inferred never exceed fifteen, so both
    /// counts usually pack into one byte: the low two bits hold the direct
    /// count, the high six the inferred count. Longer lists (only reachable
    /// if analysis ever grows new edge shapes) take the `0xFF` escape hatch
    /// plus two `u32` counts.
    pub(super) fn succ_lists(&mut self, succs: &[u64], inferred: &[u64]) {
        if succs.len() <= 3 && inferred.len() <= 15 {
            self.u8(succs.len() as u8 | ((inferred.len() as u8) << 2));
        } else {
            self.u8(0xFF);
            // Infallible: lengths stay far below `u32::MAX` (see above).
            self.u32(succs.len() as u32);
            self.u32(inferred.len() as u32);
        }
        for &v in succs.iter().chain(inferred) {
            self.u64(v);
        }
    }

    pub(super) fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Little-endian binary reader for derived snapshot rows.
///
/// Every failure reports `decode row`, the same marker the stale-cache
/// policy keys corrupt-row errors on.
pub(super) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(super) fn u8(&mut self) -> Result<u8> {
        let (&b, rest) = self
            .buf
            .split_first()
            .ok_or_else(|| Error::Storage("decode row: truncated".to_string()))?;
        self.buf = rest;
        Ok(b)
    }

    pub(super) fn u32(&mut self) -> Result<u32> {
        let (b, rest) = self
            .buf
            .split_at_checked(4)
            .ok_or_else(|| Error::Storage("decode row: truncated".to_string()))?;
        self.buf = rest;
        Ok(u32::from_le_bytes(b.try_into().expect("split 4 bytes")))
    }

    pub(super) fn u64(&mut self) -> Result<u64> {
        let (b, rest) = self
            .buf
            .split_at_checked(8)
            .ok_or_else(|| Error::Storage("decode row: truncated".to_string()))?;
        self.buf = rest;
        Ok(u64::from_le_bytes(b.try_into().expect("split 8 bytes")))
    }

    /// A `u32` count of `width`-byte items, bounded by the bytes left so a
    /// forged count cannot pre-size a huge allocation.
    pub(super) fn count(&mut self, width: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n > self.buf.len() / width.max(1) {
            return Err(Error::Storage("decode row: count exceeds row".to_string()));
        }
        Ok(n)
    }

    pub(super) fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.count(1)?;
        let (b, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(b)
    }

    pub(super) fn str(&mut self) -> Result<&'a str> {
        let b = self.bytes()?;
        std::str::from_utf8(b).map_err(|_| Error::Storage("decode row: bad utf-8".to_string()))
    }

    pub(super) fn opt_string(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str()?.to_string())),
            _ => Err(Error::Storage("decode row: bad option flag".to_string())),
        }
    }

    /// Count plus the `u64` items.
    pub(super) fn u64_vec(&mut self) -> Result<Vec<u64>> {
        let n = self.count(8)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.u64()?);
        }
        Ok(out)
    }

    /// Successor and inferred-successor lists of one block (see
    /// [`Writer::succ_lists`]).
    pub(super) fn succ_lists(&mut self) -> Result<(Vec<u64>, Vec<u64>)> {
        let (n, m) = match self.u8()? {
            // Guarded below like [`Reader::count`]: a forged escape must
            // not pre-size a huge allocation.
            0xFF => (self.u32()? as usize, self.u32()? as usize),
            b => {
                let m = (b >> 2) as usize;
                if m > 15 {
                    return Err(Error::Storage(
                        "decode row: bad successor counts".to_string(),
                    ));
                }
                ((b & 0x03) as usize, m)
            }
        };
        let total = n
            .checked_add(m)
            .ok_or_else(|| Error::Storage("decode row: bad successor counts".to_string()))?;
        if total > self.buf.len() / 8 {
            return Err(Error::Storage("decode row: count exceeds row".to_string()));
        }
        let mut out = Vec::with_capacity(total);
        for _ in 0..total {
            out.push(self.u64()?);
        }
        let inferred = out.split_off(n.min(out.len()));
        Ok((out, inferred))
    }

    /// Flag byte (`0` = absent, `1` = present) plus the `u64` item.
    pub(super) fn opt_u64(&mut self) -> Result<Option<u64>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(Error::Storage("decode row: bad option flag".to_string())),
        }
    }

    /// Unsigned LEB128 (see [`Writer::uleb128`]).
    pub(super) fn uleb128(&mut self) -> Result<u64> {
        let mut out = 0u64;
        for i in 0..10 {
            let b = self.u8()?;
            if i == 9 && b & 0x7e != 0 {
                return Err(Error::Storage("decode row: varint overflow".to_string()));
            }
            out |= ((b & 0x7f) as u64) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(out);
            }
        }
        Err(Error::Storage("decode row: bad varint".to_string()))
    }

    pub(super) fn end(&self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Storage("decode row: trailing bytes".to_string()))
        }
    }
}

impl TryFrom<u8> for crate::engine::analysis::XrefKind {
    type Error = Error;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Code),
            1 => Ok(Self::Data),
            2 => Ok(Self::String),
            3 => Ok(Self::Import),
            4 => Ok(Self::InferredCode),
            _ => Err(Error::Storage(format!("decode row: bad xref kind {v}"))),
        }
    }
}

impl TryFrom<u8> for crate::engine::analysis::DiscoveryReason {
    type Error = Error;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Entry),
            1 => Ok(Self::Export),
            2 => Ok(Self::Symbol),
            3 => Ok(Self::DirectCall),
            4 => Ok(Self::Prologue),
            5 => Ok(Self::User),
            6 => Ok(Self::Pdata),
            7 => Ok(Self::TlsCallback),
            8 => Ok(Self::InitArray),
            9 => Ok(Self::FunctionStarts),
            10 => Ok(Self::Pointer),
            11 => Ok(Self::Debug),
            _ => Err(Error::Storage(format!("decode row: bad reason {v}"))),
        }
    }
}

impl TryFrom<u8> for crate::engine::analysis::DiagnosticKind {
    type Error = Error;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::UnresolvedIndirectJump),
            1 => Ok(Self::UnresolvedIndirectCall),
            2 => Ok(Self::DecodeFailure),
            3 => Ok(Self::NoreturnCut),
            _ => Err(Error::Storage(format!(
                "decode row: bad diagnostic kind {v}"
            ))),
        }
    }
}

impl TryFrom<u8> for crate::scan::strings::Encoding {
    type Error = Error;

    fn try_from(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Ascii),
            1 => Ok(Self::Utf16Le),
            2 => Ok(Self::Utf16Be),
            3 => Ok(Self::Utf8),
            4 => Ok(Self::Utf16LeBmp),
            5 => Ok(Self::Base64),
            _ => Err(Error::Storage(format!("decode row: bad encoding {v}"))),
        }
    }
}

/// Encode one function row: name, sorted callees, reasons, decode-arch
/// override, and its block layouts in start order. The entry rides in the
/// table key; blocks ride in the value so one row holds the whole function
/// and no per-block key repeats the entry. The first block start is
/// absolute, the rest are unsigned LEB128 deltas from the previous start
/// (starts ascend, so deltas never go negative and small gaps take one or
/// two bytes). Lengths are `u32`: blocks never exceed the 256 MiB loader
/// cap.
pub(super) fn encode_function(f: &crate::engine::analysis::FunctionLayout) -> Vec<u8> {
    let mut w = Writer::new();
    w.opt_str(f.name.as_deref());
    w.u64_vec(&f.calls);
    // Infallible: reasons stay in the single digits.
    w.u32(f.reasons.len() as u32);
    for &r in &f.reasons {
        w.u8(r as u8);
    }
    w.opt_str(f.arch.as_deref());
    let mut blocks: Vec<&crate::engine::analysis::BlockLayout> = f.blocks.iter().collect();
    blocks.sort_by_key(|b| b.start);
    // Infallible: block counts stay far below `u32::MAX` (snapshot row caps
    // bound every vector encoded here).
    w.u32(blocks.len() as u32);
    let mut prev = 0u64;
    let mut first = true;
    for b in blocks {
        if first {
            w.u64(b.start);
            first = false;
        } else {
            w.uleb128(b.start.wrapping_sub(prev));
        }
        prev = b.start;
        // Infallible: block lengths stay far below `u32::MAX` (blocks lie
        // within mapped bytes, capped at 256 MiB).
        w.u32(b.end.wrapping_sub(b.start) as u32);
        // Infallible: blocks hold far fewer than `u32::MAX` instructions.
        w.u32(b.insns.len() as u32);
        for i in &b.insns {
            w.u8(i.size);
        }
        let mut addr = b.start;
        let mut contiguous = true;
        for i in &b.insns {
            if i.addr != addr {
                contiguous = false;
            }
            addr = addr.wrapping_add(u64::from(i.size));
        }
        if contiguous {
            w.u8(0);
        } else {
            w.u8(1);
            for i in &b.insns {
                w.u64(i.addr);
            }
        }
        w.succ_lists(&b.succs, &b.inferred_succs);
    }
    w.finish()
}

/// Decode one function row; `entry` rides in the table key.
pub(super) fn decode_function(
    entry: u64,
    raw: &[u8],
) -> Result<(crate::engine::analysis::FunctionLayout, usize)> {
    let mut r = Reader::new(raw);
    let name = r.opt_string()?;
    let calls = r.u64_vec()?;
    let n_reasons = r.count(1)?;
    let mut reasons = Vec::with_capacity(n_reasons);
    for _ in 0..n_reasons {
        reasons.push(crate::engine::analysis::DiscoveryReason::try_from(r.u8()?)?);
    }
    let arch = r.opt_string()?;
    let n_blocks = r.count(8)?;
    let mut blocks = Vec::with_capacity(n_blocks.min(1024));
    let mut prev = 0u64;
    let mut first = true;
    for _ in 0..n_blocks {
        let start = if first {
            first = false;
            r.u64()?
        } else {
            prev.wrapping_add(r.uleb128()?)
        };
        prev = start;
        let len = r.u32()?;
        let end = start.wrapping_add(u64::from(len));
        let n = r.count(1)?;
        let mut sizes = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            sizes.push(r.u8()?);
        }
        let mut addrs: Vec<u64> = Vec::with_capacity(n.min(1024));
        match r.u8()? {
            0 => {
                let mut addr = start;
                for &size in &sizes {
                    addrs.push(addr);
                    addr = addr.wrapping_add(u64::from(size));
                }
            }
            1 => {
                for _ in 0..n {
                    addrs.push(r.u64()?);
                }
            }
            f => {
                return Err(Error::Storage(format!(
                    "decode row: bad block address flag {f}"
                )));
            }
        }
        let (succs, inferred_succs) = r.succ_lists()?;
        let insns = sizes
            .into_iter()
            .zip(addrs)
            .map(|(size, addr)| crate::engine::analysis::InsnLayout { addr, size })
            .collect();
        blocks.push(crate::engine::analysis::BlockLayout {
            start,
            end,
            insns,
            succs,
            inferred_succs,
        });
    }
    let layout = crate::engine::analysis::FunctionLayout {
        entry,
        name,
        calls,
        blocks,
        reasons,
        arch,
    };
    let n = layout.blocks.len();
    r.end()?;
    Ok((layout, n))
}

/// Encode one string row without the wire `vaddr_hex` twin.
pub(super) fn encode_string(h: &StringHit) -> Vec<u8> {
    let mut w = Writer::new();
    // Infallible: offsets index mapped bytes, bounded by the 256 MiB loader
    // cap, so they always fit `u32`.
    w.u32(h.offset as u32);
    match h.vaddr {
        Some(v) => {
            w.u8(1);
            w.u64(v);
        }
        None => w.u8(0),
    }
    w.u8(h.encoding as u8);
    w.str(&h.value);
    w.opt_str(h.section.as_deref());
    w.u8(u8::from(h.executable));
    w.finish()
}

/// Decode one string body from the shared chunk reader. Consumes exactly
/// one body: the caller checks the chunk end afterwards.
pub(super) fn decode_string(r: &mut Reader<'_>) -> Result<StringHit> {
    let offset = r.u32()? as usize;
    let vaddr = r.opt_u64()?;
    let encoding = crate::scan::strings::Encoding::try_from(r.u8()?)?;
    let value = r.str()?.to_string();
    let section = r.opt_string()?;
    let executable = match r.u8()? {
        0 => false,
        1 => true,
        f => {
            return Err(Error::Storage(format!(
                "decode row: bad executable flag {f}"
            )));
        }
    };
    Ok(StringHit {
        offset,
        vaddr,
        encoding,
        value,
        section,
        executable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_layout() -> crate::engine::analysis::FunctionLayout {
        use crate::engine::analysis::{BlockLayout, DiscoveryReason, FunctionLayout, InsnLayout};
        FunctionLayout {
            entry: 0x1000,
            name: Some("f".to_string()),
            calls: vec![0x1020, 0x1040],
            blocks: vec![
                BlockLayout {
                    start: 0x1000,
                    end: 0x1008,
                    insns: vec![
                        InsnLayout {
                            addr: 0x1000,
                            size: 5,
                        },
                        InsnLayout {
                            addr: 0x1005,
                            size: 3,
                        },
                    ],
                    succs: vec![0x1008, 0x1010],
                    inferred_succs: vec![0x1020],
                },
                BlockLayout {
                    start: 0x1008,
                    end: 0x1009,
                    insns: vec![InsnLayout {
                        addr: 0x1008,
                        size: 1,
                    }],
                    succs: vec![],
                    inferred_succs: vec![],
                },
            ],
            reasons: vec![DiscoveryReason::Entry, DiscoveryReason::DirectCall],
            arch: Some("thumb".to_string()),
        }
    }

    fn decode_body(entry: u64, raw: &[u8]) -> Result<crate::engine::analysis::FunctionLayout> {
        let (layout, _) = decode_function(entry, raw)?;
        Ok(layout)
    }

    #[test]
    fn binary_function_row_round_trip() {
        let layout = sample_layout();
        let back = decode_body(layout.entry, &encode_function(&layout)).expect("round trip");
        assert_eq!(back, layout);
        let minimal = crate::engine::analysis::FunctionLayout {
            entry: 0x2000,
            name: None,
            calls: vec![],
            blocks: vec![],
            reasons: vec![],
            arch: None,
        };
        let back = decode_body(minimal.entry, &encode_function(&minimal)).expect("round trip");
        assert_eq!(back, minimal);
    }

    #[test]
    fn binary_explicit_addresses_survive() {
        // Overlapping decodes never share one block from real analysis, but
        // the explicit-address flag must not lose them if they ever do.
        let mut layout = sample_layout();
        layout.blocks[0].insns[1].addr = 0x1001;
        let raw = encode_function(&layout);
        let back = decode_body(layout.entry, &raw).expect("round trip");
        assert_eq!(back, layout);
        assert_eq!(back.blocks[0].insns[1].addr, 0x1001);
    }

    fn decode_str(raw: &[u8]) -> Result<StringHit> {
        let mut r = Reader::new(raw);
        let hit = decode_string(&mut r)?;
        r.end()?;
        Ok(hit)
    }

    #[test]
    fn binary_rows_reject_garbage() {
        for bad in [
            vec![2u8],               // bad option flag
            vec![1, 9, 0, 0, 0, 65], // bad UTF-8
            vec![255u8],             // bad varint
            vec![1, 0, 0, 0],        // truncated string
        ] {
            let err = decode_str(&bad).unwrap_err();
            assert!(
                err.to_string().contains("decode row"),
                "unexpected: {err:?}"
            );
        }
        for v in [255u8, 12] {
            for err in [
                crate::engine::analysis::XrefKind::try_from(v).unwrap_err(),
                crate::engine::analysis::DiagnosticKind::try_from(v).unwrap_err(),
                crate::engine::analysis::DiscoveryReason::try_from(v).unwrap_err(),
                crate::scan::strings::Encoding::try_from(v).unwrap_err(),
            ] {
                assert!(
                    err.to_string().contains("decode row"),
                    "unexpected: {err:?}"
                );
            }
        }
        // Truncations and trailing bytes fail.
        let good = encode_function(&sample_layout());
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad.truncate(i);
            let err = decode_body(sample_layout().entry, &bad).unwrap_err();
            assert!(
                err.to_string().contains("decode row"),
                "prefix {i} decoded: {bad:?}"
            );
        }
        let mut bad = good.clone();
        bad.push(0);
        assert!(decode_body(sample_layout().entry, &bad).is_err());
    }

    #[test]
    fn codec_uleb128_round_trip() {
        for v in [0u64, 1, 127, 128, 300, 0xFFFF_FFFF, u64::MAX] {
            let mut w = Writer::new();
            w.uleb128(v);
            let raw = w.finish();
            let mut r = Reader::new(&raw);
            assert_eq!(r.uleb128().unwrap(), v);
            assert!(r.end().is_ok());
        }
        assert!(Reader::new(&[0x80]).uleb128().is_err());
        let mut bad = vec![0xFF; 9];
        bad.push(0x7F);
        assert!(Reader::new(&bad).uleb128().is_err());
    }

    #[test]
    fn codec_string_row_round_trip() {
        let hit = StringHit {
            offset: 12,
            vaddr: Some(0x1012),
            encoding: crate::scan::strings::Encoding::Ascii,
            value: "hi".to_string(),
            section: Some(".text".to_string()),
            executable: true,
        };
        assert_eq!(decode_str(&encode_string(&hit)).unwrap(), hit);
        let bare = StringHit {
            offset: 0,
            vaddr: None,
            encoding: crate::scan::strings::Encoding::Utf16Le,
            value: "AB".to_string(),
            section: None,
            executable: false,
        };
        assert_eq!(decode_str(&encode_string(&bare)).unwrap(), bare);
    }
}
