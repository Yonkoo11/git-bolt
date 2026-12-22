//! Verification of Git's `multi-pack-index` (flat and incremental chains in `multi-pack-index.d/`).
//!
//! A `multi-pack-index` maps `(oid) -> (pack, offset)`. If it points to a pack without a `.idx` or to a
//! different offset than that pack's `.idx` records, Git could read one object during verification and
//! another object when the MIDX is absent or rewritten. Every entry in a MIDX must match a validated `.idx`.

use super::{NAMES_AT, PackIndex};
use crate::fsutil::is_there;
use crate::git::{GitOid, ObjectFormat};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

/// The pack offsets table from one v2 `.idx` file, loaded only when a MIDX references that pack.
struct PackOffsets {
    n: usize,
    off4: Vec<u8>,
    off8: Vec<u8>,
}

impl PackOffsets {
    fn read(path: &Path, expected_len: usize, format: ObjectFormat) -> Result<Self, String> {
        let width = format.oid_len();
        let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let off4_at = NAMES_AT.checked_add(expected_len.checked_mul(width + 4).ok_or("pack index overflow")?).ok_or("pack index overflow")?;
        let off8_at = off4_at.checked_add(expected_len.checked_mul(4).ok_or("pack index overflow")?).ok_or("pack index overflow")?;
        let trailer_at = raw
            .len()
            .checked_sub(2 * width)
            .filter(|&end| off8_at <= end && (end - off8_at).is_multiple_of(8))
            .ok_or_else(|| format!("{} has changed", path.display()))?;
        Ok(Self { n: expected_len, off4: raw[off4_at..off8_at].to_vec(), off8: raw[off8_at..trailer_at].to_vec() })
    }

    fn offset(&self, slot: usize) -> Option<u64> {
        if slot >= self.n {
            return None;
        }
        let v = u32::from_be_bytes(self.off4.get(slot * 4..slot * 4 + 4)?.try_into().ok()?);
        if v & 0x8000_0000 == 0 {
            return Some(u64::from(v));
        }
        let idx = (v & 0x7fff_ffff) as usize;
        let at = idx.checked_mul(8)?;
        let end = at.checked_add(8)?;
        Some(u64::from_be_bytes(self.off8.get(at..end)?.try_into().ok()?))
    }
}

/// Checks that every `multi-pack-index` (and every layer of `multi-pack-index.d/`) in `pack_dir`
/// references only packs in `packs` and agrees with their `.idx` files on every `(oid, offset)`.
pub(crate) fn verify_midx(pack_dir: &Path, packs: &[(PathBuf, &PackIndex)], format: ObjectFormat) -> Result<(), String> {
    let flat = pack_dir.join("multi-pack-index");
    let chain_dir = pack_dir.join("multi-pack-index.d");
    let has_flat = is_there(&flat)?;
    let has_chain = is_there(&chain_dir)?;
    if !has_flat && !has_chain {
        return Ok(());
    }
    let mut by_name: HashMap<OsString, (&Path, &PackIndex)> = HashMap::with_capacity(packs.len());
    for (path, index) in packs {
        if let Some(name) = path.file_name() {
            by_name.insert(name.to_os_string(), (path.as_path(), *index));
        }
    }
    let mut offsets: HashMap<OsString, PackOffsets> = HashMap::new();
    if has_flat {
        check_layer(&flat, format, &by_name, &mut offsets)?;
    }
    if has_chain {
        let chain_file = chain_dir.join("multi-pack-index-chain");
        let text = fs::read_to_string(&chain_file).map_err(|e| format!("read {}: {e}", chain_file.display()))?;
        for line in text.lines().filter(|l| !l.is_empty()) {
            let layer = chain_dir.join(format!("multi-pack-index-{line}.midx"));
            check_layer(&layer, format, &by_name, &mut offsets)?;
        }
    }
    Ok(())
}

fn check_layer(
    path: &Path,
    format: ObjectFormat,
    by_name: &HashMap<OsString, (&Path, &PackIndex)>,
    offsets: &mut HashMap<OsString, PackOffsets>,
) -> Result<(), String> {
    let bad = |why: &str| format!("{}: {why}", path.display());
    let width = format.oid_len();
    let raw = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.len() < 12 + 12 + width {
        return Err(bad("not a valid multi-pack-index"));
    }
    let expected_hash_id = if format == ObjectFormat::Sha1 { 1u8 } else { 2u8 };
    if &raw[0..4] != b"MIDX" || raw[4] != 1 || raw[5] != expected_hash_id {
        return Err(bad("unsupported multi-pack-index version or format"));
    }
    let num_chunks = usize::from(raw[6]);
    let num_packs = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    let table_end =
        12usize.checked_add((num_chunks + 1).checked_mul(12).ok_or_else(|| bad("chunk table overflow"))?).ok_or_else(|| bad("chunk table overflow"))?;
    let data_end = raw.len() - width;
    if table_end > data_end {
        return Err(bad("truncated chunk table"));
    }
    let mut entries = Vec::with_capacity(num_chunks + 1);
    let mut prev_off = table_end as u64;
    for i in 0..=num_chunks {
        let at = 12 + i * 12;
        let id: [u8; 4] = raw[at..at + 4].try_into().unwrap();
        let off = u64::from_be_bytes(raw[at + 4..at + 12].try_into().unwrap());
        if off < prev_off || off > data_end as u64 {
            return Err(bad("invalid chunk offset"));
        }
        prev_off = off;
        entries.push((id, usize::try_from(off).map_err(|_| bad("chunk offset overflow"))?));
    }
    if entries.last().map(|(id, _)| *id) != Some([0; 4]) {
        return Err(bad("missing chunk table terminator"));
    }
    let mut chunks: HashMap<[u8; 4], &[u8]> = HashMap::with_capacity(num_chunks);
    for pair in entries.windows(2) {
        let (id, start) = pair[0];
        let (_, end) = pair[1];
        if chunks.insert(id, &raw[start..end]).is_some() {
            return Err(bad("duplicate chunk"));
        }
    }

    // Parse PNAM: `num_packs` NUL-terminated filenames belonging to this layer (0-indexed in OOFF).
    let mut layer_packs = Vec::with_capacity(num_packs);
    if num_packs > 0 {
        let pnam = chunks.get(b"PNAM").ok_or_else(|| bad("missing PNAM chunk"))?;
        let mut rest = *pnam;
        for _ in 0..num_packs {
            let nul = rest.iter().position(|&b| b == 0).ok_or_else(|| bad("truncated PNAM chunk"))?;
            if nul == 0 {
                return Err(bad("empty pack name in PNAM"));
            }
            let name = os_from_bytes(&rest[..nul]).ok_or_else(|| bad("invalid pack name encoding in PNAM"))?;
            if !by_name.contains_key(&name) {
                return Err(bad(&format!("references pack {} which has no validated index here", name.to_string_lossy())));
            }
            layer_packs.push(name);
            rest = &rest[nul + 1..];
        }
        if rest.iter().any(|&b| b != 0) {
            return Err(bad("unexpected trailing bytes in PNAM"));
        }
    }

    let oidf = chunks.get(b"OIDF").ok_or_else(|| bad("missing OIDF chunk"))?;
    if oidf.len() != 1024 {
        return Err(bad("invalid OIDF chunk size"));
    }
    let mut prev_count = 0u32;
    for chunk in oidf.chunks_exact(4) {
        let c = u32::from_be_bytes(chunk.try_into().unwrap());
        if c < prev_count {
            return Err(bad("non-monotonic OIDF fanout"));
        }
        prev_count = c;
    }
    let n_oids = usize::try_from(prev_count).map_err(|_| bad("OID count overflow"))?;
    if n_oids == 0 {
        return Ok(());
    }
    let oidl = chunks.get(b"OIDL").ok_or_else(|| bad("missing OIDL chunk"))?;
    let ooff = chunks.get(b"OOFF").ok_or_else(|| bad("missing OOFF chunk"))?;
    let loff = chunks.get(b"LOFF").copied();
    if oidl.len() != n_oids.checked_mul(width).ok_or_else(|| bad("OIDL size overflow"))?
        || ooff.len() != n_oids.checked_mul(8).ok_or_else(|| bad("OOFF size overflow"))?
    {
        return Err(bad("OIDL or OOFF size mismatch"));
    }

    let mut prev_oid: Option<&[u8]> = None;
    for i in 0..n_oids {
        let oid_bytes = &oidl[i * width..(i + 1) * width];
        if let Some(prev) = prev_oid
            && prev >= oid_bytes
        {
            return Err(bad("unsorted or duplicate OID in multi-pack-index"));
        }
        prev_oid = Some(oid_bytes);
        let oid = GitOid::from_bytes(oid_bytes, format).expect("width matches format");
        let pack_id = u32::from_be_bytes(ooff[i * 8..i * 8 + 4].try_into().unwrap()) as usize;
        let off32 = u32::from_be_bytes(ooff[i * 8 + 4..i * 8 + 8].try_into().unwrap());
        let offset = if off32 & 0x8000_0000 != 0 {
            let loff = loff.ok_or_else(|| bad("64-bit offset without LOFF chunk"))?;
            let at = ((off32 & 0x7fff_ffff) as usize).checked_mul(8).ok_or_else(|| bad("LOFF index overflow"))?;
            let end = at.checked_add(8).ok_or_else(|| bad("LOFF index overflow"))?;
            u64::from_be_bytes(loff.get(at..end).ok_or_else(|| bad("LOFF index out of bounds"))?.try_into().unwrap())
        } else {
            u64::from(off32)
        };
        let pack_name = layer_packs.get(pack_id).ok_or_else(|| bad("pack ID out of range"))?;
        let &(idx_path, pack_idx) = by_name.get(pack_name).ok_or_else(|| bad("missing pack index"))?;
        if !offsets.contains_key(pack_name) {
            offsets.insert(pack_name.clone(), PackOffsets::read(idx_path, pack_idx.len(), format)?);
        }
        let pack_off = &offsets[pack_name];
        if !pack_idx.find(&oid).any(|slot| pack_off.offset(slot) == Some(offset)) {
            return Err(bad(&format!("disagrees with {} on object {}", pack_name.to_string_lossy(), oid.to_hex())));
        }
    }
    Ok(())
}

fn os_from_bytes(bytes: &[u8]) -> Option<OsString> {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Some(OsStr::from_bytes(bytes).to_os_string())
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(OsString::from)
    }
}
