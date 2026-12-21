#!/usr/bin/env python3
"""Independent pure-Python generator for vectors/b31-kats.json (SPEC.md).

Computes all canonical bytes, BLAKE3 derive-key digests (via tools/blake3_ref.py),
versioned 52-char Crockford Base32 encodings (4-bit version nibble in char #52),
GBIX v3 shard bytes, GBNB v3 shard bytes + keyed BLAKE3 trailer checksum, and
4-column # git-bolt-pins-v4 rows without invoking any Rust code.
"""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import blake3_ref

CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"
CTX_FILE = "git-bolt 2026-11-28 file"
CTX_DIR = "git-bolt 2026-11-28 directory"
CTX_COMMIT_B31 = "git-bolt 2026-12-21 commit b31"
CTX_GBNB_V3 = "git-bolt notebook gbnb v3"


def encode_b3(digest: bytes, version: int) -> str:
    assert len(digest) == 32 and 0 <= version < 16
    val = (int.from_bytes(digest, "big") << 4) | version
    chars = []
    for _ in range(52):
        chars.append(CROCKFORD[val & 0x1F])
        val >>= 5
    return "".join(reversed(chars))


def is_any_gpgsig_b31(line: bytes) -> bool:
    if line.startswith(b"gpgsig "):
        return True
    if not line.startswith(b"gpgsig-"):
        return False
    rest = line[len(b"gpgsig-"):]
    sp = rest.find(b" ")
    if sp is None or sp == 0:
        return False
    return all((ord("a") <= b <= ord("z")) or (ord("0") <= b <= ord("9")) or b == ord("-") for b in rest[:sp])


def is_stripped_b31(line: bytes) -> bool:
    if line.startswith((b"tree ", b"parent ", b"mergetag ", b"bolt-tree ", b"bolt-parent ", b"bolt-gitlink ", b"signet-tree ", b"signet-parent ", b"gpgsig-sha256 ")):
        return True
    if line == b"bolt-links" or line.startswith(b"bolt-links "):
        return True
    return is_any_gpgsig_b31(line)


def build_canonical_commit_b31(tree_b31: bytes, parents_b31: list[bytes], raw: bytes) -> bytes:
    if b"\n\n" in raw:
        hdr, body = raw.split(b"\n\n", 1)
        has_body = True
    else:
        hdr, body = raw, b""
        has_body = False
    out = bytearray()
    out += b"tree " + tree_b31.hex().encode() + b"\n"
    for p in parents_b31:
        out += b"parent " + p.hex().encode() + b"\n"
    # Group header blocks with continuation lines starting with ASCII space (matching HeaderBlocks).
    blocks = []
    cur = []
    for line in hdr.split(b"\n"):
        if line.startswith(b" ") and cur:
            cur.append(line)
        else:
            if cur:
                blocks.append(cur)
            cur = [line]
    if cur:
        blocks.append(cur)
    kept_any = False
    for blk in blocks:
        first = blk[0]
        if not first.startswith(b" ") and is_stripped_b31(first):
            continue
        for i, line in enumerate(blk):
            if i > 0:
                out += b"\n"
            out += line
        out += b"\n"
        kept_any = True
    if has_body:
        out += b"\n" + body
    elif kept_any or parents_b31:
        out.pop()
    return bytes(out)


def main() -> None:
    zero = bytes(32)
    ones = bytes([0xFF] * 32)
    ramp = bytes([(i * 17 + 3) & 0xFF for i in range(32)])

    b3_kats = [
        {"name": "zero_v0", "hex": zero.hex(), "version": 0, "b3": encode_b3(zero, 0)},
        {"name": "zero_v1", "hex": zero.hex(), "version": 1, "b3": encode_b3(zero, 1)},
        {"name": "ones_v0", "hex": ones.hex(), "version": 0, "b3": encode_b3(ones, 0)},
        {"name": "ones_v1", "hex": ones.hex(), "version": 1, "b3": encode_b3(ones, 1)},
        {"name": "ramp_v0", "hex": ramp.hex(), "version": 0, "b3": encode_b3(ramp, 0)},
        {"name": "ramp_v1", "hex": ramp.hex(), "version": 1, "b3": encode_b3(ramp, 1)},
        {"name": "ramp_v15", "hex": ramp.hex(), "version": 15, "b3": encode_b3(ramp, 15)},
    ]

    tree_b31 = bytes([0x11] * 32)
    p1_b31 = bytes([0x22] * 32)
    p2_b31 = bytes([0x33] * 32)
    sha1_t, sha1_p1, sha1_p2 = "a" * 40, "b" * 40, "c" * 40
    sha256_t, sha256_p1, sha256_p2 = "a" * 64, "b" * 64, "c" * 64

    bare = (
        f"tree {sha1_t}\nparent {sha1_p1}\nparent {sha1_p2}\n"
        f"author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\nmerge v1.0\n"
    ).encode()
    with_sha1_mergetag = (
        f"tree {sha1_t}\nparent {sha1_p1}\nparent {sha1_p2}\n"
        f"author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n"
        f"mergetag object {sha1_p2}\n type commit\n tag v1.0\n tagger Alice <a@e> 1795850000 +0000\n \n "
        f"notes\n -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nmerge v1.0\n"
    ).encode()
    with_sha256_mergetag = (
        f"tree {sha256_t}\nparent {sha256_p1}\nparent {sha256_p2}\n"
        f"author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n"
        f"mergetag object {sha256_p2}\n type commit\n tag v1.0\n tagger Alice <a@e> 1795850000 +0000\n "
        f"gpgsig -----BEGIN SSH SIGNATURE-----\n  AAAA\n  -----END SSH SIGNATURE-----\n \n notes\n"
        f"bolt-links pqc1 sha256 future=opaque\n"
        f"gpgsig-future -----BEGIN SIG-----\n ZZZ\n -----END SIG-----\n\nmerge v1.0\n"
    ).encode()

    canon0 = build_canonical_commit_b31(tree_b31, [p1_b31, p2_b31], bare)
    canon1 = build_canonical_commit_b31(tree_b31, [p1_b31, p2_b31], with_sha1_mergetag)
    canon2 = build_canonical_commit_b31(tree_b31, [p1_b31, p2_b31], with_sha256_mergetag)
    assert canon0 == canon1 == canon2
    commit_b31 = blake3_ref.derive_key(CTX_COMMIT_B31, canon0)

    # Canonical tree with b31 gitlink tag 0x04:
    gl_canon = b"160000 sub\0" + b"\x04" + ramp
    gl_tree_dig = blake3_ref.derive_key(CTX_DIR, gl_canon)

    # GBIX v3 golden shard (SHA-1, profile byte 4 = b31, shard 0xab, 1 row = 8 + 52 = 60 B):
    gbix_dig = bytes([0xAB, 0x10, 0x22] + [0x00] * 28 + [0x77])
    gbix_oid = bytes([0x11] * 20)
    gbix_raw = b"GBIX" + bytes([3, 4, 20, 0xAB]) + gbix_dig + gbix_oid

    # GBNB v3 golden shard (1 SHA-1 commit row + 32 B header + 32 B keyed BLAKE3 trailer = 117 B):
    gbnb_body = gbix_oid + bytes([3]) + gbix_dig
    gbnb_hdr = b"GBNB" + bytes([3, 0, 0, 0]) + b"b31\0" + bytes(4) + (1).to_bytes(8, "little") + (0).to_bytes(8, "little")
    gbnb_tag = blake3_ref.derive_key(CTX_GBNB_V3, gbnb_hdr + gbnb_body)
    gbnb_raw = gbnb_hdr + gbnb_body + gbnb_tag

    # Additional cold-implementability KATs:
    # 1. Blob digest (CTX_FILE)
    blob_bytes = b"hello b31\n"
    blob_dig = blake3_ref.derive_key(CTX_FILE, blob_bytes)

    # 2. Multi-entry tree in strict Git sort order: verbatim "40000" (no leading 0), "100644", "100755", "120000", and gitlink tags 0x04/0x01(20B)/0x03(32B)
    t_sub_dig = bytes([0x44] * 32)
    t_exec_dig = bytes([0x55] * 32)
    t_link_dig = bytes([0x66] * 32)
    gl_sha1_oid = bytes([0x77] * 20)
    gl_sha256_oid = bytes([0x88] * 32)
    multi_tree_canon = (
        b"100644 a.txt\0" + blob_dig
        + b"100755 bin\0" + t_exec_dig
        + b"40000 dir\0" + t_sub_dig
        + b"160000 sub-b31\0" + b"\x04" + ramp
        + b"160000 sub-sha1\0" + b"\x01" + gl_sha1_oid
        + b"160000 sub-sha256\0" + b"\x03" + gl_sha256_oid
        + b"120000 sym\0" + t_link_dig
    )
    multi_tree_dig = blake3_ref.derive_key(CTX_DIR, multi_tree_canon)

    # 3. Root commit with no "\n\n" body separator
    no_body_raw = b"tree " + sha1_t.encode() + b"\nauthor Alice <a@e> 1 +0000\ncommitter Alice <a@e> 1 +0000"
    no_body_canon = build_canonical_commit_b31(tree_b31, [], no_body_raw)
    no_body_dig = blake3_ref.derive_key(CTX_COMMIT_B31, no_body_canon)

    # 4. GBWF v2 golden WAL frame (1 SHA-1 commit row; 16 B header + 53 B body + 32 B keyed BLAKE3 trailer)
    ctx_gbwf_v2 = "git-bolt notebook wal frame v2 b31"
    gbwf_body = gbix_oid + bytes([3]) + gbix_dig
    gbwf_hdr = b"GBWF" + bytes([2, 0, 0, 0]) + (1).to_bytes(4, "little") + (0).to_bytes(4, "little")
    gbwf_tag = blake3_ref.derive_key(ctx_gbwf_v2, gbwf_hdr + gbwf_body)
    gbwf_raw = gbwf_hdr + gbwf_body + gbwf_tag

    # 5. Canonical bolt-links b31 line
    bolt_links_b31_line = (
        f"bolt-links b31 sha1 t={sha1_t}:{encode_b3(tree_b31, 1)} "
        f"p={sha1_p1}:{encode_b3(p1_b31, 1)} "
        f"g={'d' * 40}:{encode_b3(ramp, 1)}"
    )

    out = {
        "spec": "git-bolt-b31",
        "base32_version": 1,
        "commit_context": CTX_COMMIT_B31,
        "gitlink_tag_b31": 4,
        "gbix_profile_byte": 4,
        "b3_kats": b3_kats,
        "b3_invalid_samples": [
            {"name": "wrong_version_v0_as_b31", "b3": encode_b3(ramp, 0), "expected_version": 1},
            {"name": "reserved_version_v2", "b3": encode_b3(ramp, 2), "expected_version": 1},
            {"name": "too_short_51", "b3": encode_b3(ramp, 1)[:51], "expected_version": 1},
            {"name": "excluded_char_i", "b3": "i" + encode_b3(ramp, 1)[1:], "expected_version": 1},
            {"name": "uppercase", "b3": encode_b3(ramp, 1).upper(), "expected_version": 1},
        ],
        "blob_kat": {
            "raw_hex": blob_bytes.hex(),
            "digest_hex": blob_dig.hex(),
            "digest_b3": encode_b3(blob_dig, 1),
        },
        "commit_mergetag_parity": {
            "tree_hex": tree_b31.hex(),
            "parents_hex": [p1_b31.hex(), p2_b31.hex()],
            "bare_raw_hex": bare.hex(),
            "sha1_mergetag_raw_hex": with_sha1_mergetag.hex(),
            "sha256_compat_raw_hex": with_sha256_mergetag.hex(),
            "canonical_hex": canon0.hex(),
            "digest_hex": commit_b31.hex(),
            "digest_b3": encode_b3(commit_b31, 1),
        },
        "commit_no_body_kat": {
            "tree_hex": tree_b31.hex(),
            "raw_hex": no_body_raw.hex(),
            "canonical_hex": no_body_canon.hex(),
            "digest_hex": no_body_dig.hex(),
            "digest_b3": encode_b3(no_body_dig, 1),
        },
        "gitlink_tree_b31": {
            "target_hex": ramp.hex(),
            "canonical_hex": gl_canon.hex(),
            "digest_hex": gl_tree_dig.hex(),
            "digest_b3": encode_b3(gl_tree_dig, 1),
        },
        "multi_entry_tree_kat": {
            "canonical_hex": multi_tree_canon.hex(),
            "digest_hex": multi_tree_dig.hex(),
            "digest_b3": encode_b3(multi_tree_dig, 1),
        },
        "bolt_links_b31_line": bolt_links_b31_line,
        "gbix_v3": {
            "shard": 0xAB,
            "profile_byte": 4,
            "digest_hex": gbix_dig.hex(),
            "oid_hex": gbix_oid.hex(),
            "raw_hex": gbix_raw.hex(),
        },
        "gbnb_v3": {
            "oid_hex": gbix_oid.hex(),
            "digest_hex": gbix_dig.hex(),
            "raw_hex": gbnb_raw.hex(),
        },
        "gbwf_v2": {
            "context": ctx_gbwf_v2,
            "oid_hex": gbix_oid.hex(),
            "digest_hex": gbix_dig.hex(),
            "raw_hex": gbwf_raw.hex(),
        },
        "pins_lock_v4_row": f"# git-bolt-pins-v4\nacme/demo\t{gbix_oid.hex()}\ttree\tb3:{encode_b3(ramp, 1)}\n",
    }
    dst = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "b31-kats.json"
    dst.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {dst} ({dst.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
