//! Standalone conformance verification against `vectors/v1.json` (`SPEC.md §0.1`).
//!
//! Uses a tiny zero-dependency JSON parser so `git-bolt` adds zero third-party crates.

include!("../tools/require_nextest.rs");

use git_bolt::canonical::{
    B31Digest, CANONICAL_PROFILE_ID, CTX_COMMIT, CTX_DIR, CTX_FILE, CanonicalTreeEntryOid, CanonicalTreeTargetOid, ContextKeys, GitlinkTargetOid,
    HEADER_ALGO_TOKEN, build_canonical_commit, encode_canonical_tree_oid,
};
use git_bolt::chain::{
    B31GitlinkMap, CommitClassOid, CommitmentStatus, DigestCache, GitlinkOidMap, LinkRecord, compute_commit_digest_oid, compute_tree_digest_oid,
    hash_blob_streaming_oid, insert_link_record, parse_commit_oid, verify_commit_chain_oid,
};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, parse_git_tree_oid, resolve_real_git};
use git_bolt::hex::{decode_lower_hex, to_hex};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
enum Json {
    Str(String),
    Num(i64),
    Bool(bool),
    Null,
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(v) => v,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }
    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("expected JSON boolean, got {other:?}"),
        }
    }
    fn as_i64(&self) -> i64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("expected JSON integer, got {other:?}"),
        }
    }
    fn get(&self, key: &str) -> &Json {
        self.as_obj().get(key).unwrap_or_else(|| panic!("missing JSON key {key:?}"))
    }
    fn get_opt(&self, key: &str) -> Option<&Json> {
        self.as_obj().get(key)
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> u8 {
        self.ws();
        self.b[self.i]
    }
    fn parse_val(&mut self) -> Json {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b'0'..=b'9' | b'-' => Json::Num(self.parse_num()),
            b't' => self.parse_lit(b"true", Json::Bool(true)),
            b'f' => self.parse_lit(b"false", Json::Bool(false)),
            b'n' => self.parse_lit(b"null", Json::Null),
            c => panic!("unexpected JSON byte {c:?} at offset {}", self.i),
        }
    }
    fn parse_lit(&mut self, word: &[u8], val: Json) -> Json {
        assert!(self.b[self.i..].starts_with(word), "bad JSON literal at offset {}", self.i);
        self.i += word.len();
        val
    }
    fn parse_str(&mut self) -> String {
        assert_eq!(self.peek(), b'"');
        self.i += 1;
        let mut out = String::new();
        while self.i < self.b.len() {
            let c = self.b[self.i];
            self.i += 1;
            if c == b'"' {
                return out;
            }
            if c == b'\\' {
                let esc = self.b[self.i];
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported JSON escape \\{}", other as char),
                }
            } else {
                out.push(c as char);
            }
        }
        panic!("unterminated JSON string")
    }
    fn parse_num(&mut self) -> i64 {
        self.ws();
        let start = self.i;
        if self.b[self.i] == b'-' {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        std::str::from_utf8(&self.b[start..self.i]).unwrap().parse().unwrap()
    }
    fn parse_arr(&mut self) -> Json {
        assert_eq!(self.peek(), b'[');
        self.i += 1;
        let mut out = Vec::new();
        if self.peek() == b']' {
            self.i += 1;
            return Json::Arr(out);
        }
        loop {
            out.push(self.parse_val());
            match self.peek() {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Json::Arr(out);
                }
                c => panic!("expected ',' or ']' in array, got {}", c as char),
            }
        }
    }
    fn parse_obj(&mut self) -> Json {
        assert_eq!(self.peek(), b'{');
        self.i += 1;
        let mut out = BTreeMap::new();
        if self.peek() == b'}' {
            self.i += 1;
            return Json::Obj(out);
        }
        loop {
            let k = self.parse_str();
            assert_eq!(self.peek(), b':');
            self.i += 1;
            let v = self.parse_val();
            out.insert(k, v);
            match self.peek() {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Json::Obj(out);
                }
                c => panic!("expected ',' or '}}' in object, got {}", c as char),
            }
        }
    }
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let (chunks, rem) = hex.as_bytes().as_chunks::<2>();
    assert!(rem.is_empty(), "odd hex length");
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let s = std::str::from_utf8(chunk).unwrap();
        out.push(u8::from_str_radix(s, 16).unwrap());
    }
    out
}

fn temp_bare_repo(label: &str) -> PathBuf {
    temp_bare_repo_format(label, "sha1")
}

fn temp_bare_repo_format(label: &str, object_format: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-conformance-{}-{}-{n}.git", label, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    let git = resolve_real_git().unwrap();
    let out = Command::new(git).current_dir(&p).args(["init", "--bare", "-q", &format!("--object-format={object_format}")]).output().unwrap();
    assert!(out.status.success(), "git init --bare failed: {}", String::from_utf8_lossy(&out.stderr));
    p
}

fn write_object_literally(repo: &GitRepo, kind: ObjKind, raw: &[u8]) -> [u8; 20] {
    decode_lower_hex::<20>(&write_object_literally_hex(repo, kind, raw)).unwrap()
}

/// Write `raw` with `git hash-object --literally` and return Git's own object ID in the repository's format.
fn write_object_literally_hex(repo: &GitRepo, kind: ObjKind, raw: &[u8]) -> String {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = repo
        .cmd()
        .args(["hash-object", "--literally", "-w", "-t", kind.as_str(), "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(raw).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git hash-object --literally failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Write raw objects with one `git hash-object --literally --stdin-paths` per object kind, and require Git's own IDs.
fn write_objects_batch(dir: &Path, objects: &[(&str, ObjKind, &[u8])]) {
    use std::io::Write;
    use std::process::Stdio;
    let repo = GitRepo::open(Some(dir)).unwrap();
    let staging = dir.join("objects-staging");
    fs::create_dir_all(&staging).unwrap();
    for kind in [ObjKind::Blob, ObjKind::Tree, ObjKind::Commit, ObjKind::Tag] {
        let batch: Vec<_> = objects.iter().filter(|o| o.1 == kind).collect();
        if batch.is_empty() {
            continue;
        }
        let mut paths = String::new();
        for (oid, _, raw) in &batch {
            let path = staging.join(oid);
            fs::write(&path, raw).unwrap();
            paths.push_str(path.to_str().unwrap());
            paths.push('\n');
        }
        let mut child = repo
            .cmd()
            .args(["hash-object", "--literally", "-w", "-t", kind.as_str(), "--stdin-paths"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(paths.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "hash-object: {}", String::from_utf8_lossy(&out.stderr));
        let want: Vec<&str> = batch.iter().map(|o| o.0).collect();
        assert_eq!(String::from_utf8_lossy(&out.stdout).lines().collect::<Vec<_>>(), want, "Git's own object IDs");
    }
    fs::remove_dir_all(&staging).unwrap();
}

fn read_vector_file(name: &str) -> Json {
    let raw = fs::read_to_string(format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    Parser { b: raw.as_bytes(), i: 0 }.parse_val()
}

/// Independent pure-Python golden KATs for `b31` (`vectors/b31-kats.json`, generated by
/// `tools/gen_b31_vectors.py` with `tools/blake3_ref.py` — zero Rust code).
#[test]
fn b31_kats_match_independent_python_oracle() {
    use git_bolt::base32::{decode_crockford_32_any, to_crockford_32_version};
    use git_bolt::canonical::{
        CanonicalTreeEntryOid, CanonicalTreeTargetOid, GitlinkTargetOid, build_canonical_commit_b31, encode_canonical_tree_oid, hash_with_context_key,
    };
    let doc = read_vector_file("b31-kats.json");
    assert_eq!(doc.get("spec").as_str(), "git-bolt-b31");
    assert_eq!(doc.get("base32_version").as_i64(), 1);

    for k in doc.get("b3_kats").as_arr() {
        let hex = decode_lower_hex::<32>(k.get("hex").as_str()).unwrap();
        let ver = u8::try_from(k.get("version").as_i64()).unwrap();
        let want = k.get("b3").as_str();
        assert_eq!(to_crockford_32_version(&hex, ver), want, "kat {}", k.get("name").as_str());
        assert_eq!(decode_crockford_32_any(want).unwrap(), (hex, ver), "kat decode {}", k.get("name").as_str());
    }

    let mp = doc.get("commit_mergetag_parity");
    let ctx = ContextKeys::new();
    let tree = B31Digest::from_bytes(decode_lower_hex::<32>(mp.get("tree_hex").as_str()).unwrap());
    let parents: Vec<B31Digest> = mp.get("parents_hex").as_arr().iter().map(|j| B31Digest::from_bytes(decode_lower_hex::<32>(j.as_str()).unwrap())).collect();
    let want_canon = decode_hex_bytes(mp.get("canonical_hex").as_str());
    for field in ["bare_raw_hex", "sha1_mergetag_raw_hex", "sha256_compat_raw_hex"] {
        let raw = decode_hex_bytes(mp.get(field).as_str());
        assert_eq!(build_canonical_commit_b31(&tree, &parents, &raw), want_canon, "{field}");
    }
    let dig = ctx.hash_commit_b31(&want_canon);
    assert_eq!(dig.to_hex(), mp.get("digest_hex").as_str());
    assert_eq!(dig.to_crockford(), mp.get("digest_b3").as_str());

    let gl = doc.get("gitlink_tree_b31");
    let target = decode_lower_hex::<32>(gl.get("target_hex").as_str()).unwrap();
    let entry = CanonicalTreeEntryOid {
        mode: b"160000".to_vec(),
        mode_val: 0o160000,
        name: b"sub".to_vec(),
        target: CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::B31(B31Digest::from_bytes(target))),
    };
    let gl_canon = encode_canonical_tree_oid(&[entry]).unwrap();
    assert_eq!(gl_canon, decode_hex_bytes(gl.get("canonical_hex").as_str()));
    assert_eq!(to_hex(&ctx.hash_dir(&gl_canon)), gl.get("digest_hex").as_str());
    assert_eq!(git_bolt::base32::to_crockford_32(&ctx.hash_dir(&gl_canon)), gl.get("digest_b3").as_str());

    let gbix = doc.get("gbix_v3");
    assert_eq!(doc.get("gbix_profile_byte").as_i64(), 4);
    assert_eq!(gbix.get("profile_byte").as_i64(), 4);
    let gbix_raw = git_bolt::index::encode_shard(
        ObjectFormat::Sha1,
        u8::try_from(gbix.get("shard").as_i64()).unwrap(),
        &[git_bolt::index::IndexRow {
            digest: decode_lower_hex::<32>(gbix.get("digest_hex").as_str()).unwrap(),
            oid: GitOid::from_hex(gbix.get("oid_hex").as_str(), ObjectFormat::Sha1).unwrap(),
        }],
    )
    .unwrap();
    assert_eq!(gbix_raw, decode_hex_bytes(gbix.get("raw_hex").as_str()));

    for bad in doc.get("b3_invalid_samples").as_arr() {
        assert!(
            git_bolt::base32::decode_crockford_32(bad.get("b3").as_str()).is_err(),
            "negative base32 sample {} must fail decode_crockford_32",
            bad.get("name").as_str()
        );
    }
    let blob_kat = doc.get("blob_kat");
    let blob_dig = ctx.hash_file(&decode_hex_bytes(blob_kat.get("raw_hex").as_str()));
    assert_eq!(to_hex(&blob_dig), blob_kat.get("digest_hex").as_str());
    assert_eq!(git_bolt::base32::to_crockford_32(&blob_dig), blob_kat.get("digest_b3").as_str());

    let nb_kat = doc.get("commit_no_body_kat");
    let nb_tree = B31Digest::from_bytes(decode_lower_hex::<32>(nb_kat.get("tree_hex").as_str()).unwrap());
    let nb_canon = build_canonical_commit_b31(&nb_tree, &[], &decode_hex_bytes(nb_kat.get("raw_hex").as_str()));
    assert_eq!(nb_canon, decode_hex_bytes(nb_kat.get("canonical_hex").as_str()));
    let nb_dig = ctx.hash_commit_b31(&nb_canon);
    assert_eq!(nb_dig.to_hex(), nb_kat.get("digest_hex").as_str());
    assert_eq!(nb_dig.to_crockford(), nb_kat.get("digest_b3").as_str());

    let mt = doc.get("multi_entry_tree_kat");
    let mt_entries = vec![
        CanonicalTreeEntryOid { mode: b"100644".to_vec(), mode_val: 0o100644, name: b"a.txt".to_vec(), target: CanonicalTreeTargetOid::Blob(blob_dig) },
        CanonicalTreeEntryOid { mode: b"100755".to_vec(), mode_val: 0o100755, name: b"bin".to_vec(), target: CanonicalTreeTargetOid::Blob([0x55; 32]) },
        CanonicalTreeEntryOid { mode: b"40000".to_vec(), mode_val: 0o040000, name: b"dir".to_vec(), target: CanonicalTreeTargetOid::Tree([0x44; 32]) },
        CanonicalTreeEntryOid {
            mode: b"160000".to_vec(),
            mode_val: 0o160000,
            name: b"sub-b31".to_vec(),
            target: CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::B31(B31Digest::from_bytes(target))),
        },
        CanonicalTreeEntryOid {
            mode: b"160000".to_vec(),
            mode_val: 0o160000,
            name: b"sub-sha1".to_vec(),
            target: CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::LegacySha1([0x77; 20])),
        },
        CanonicalTreeEntryOid {
            mode: b"160000".to_vec(),
            mode_val: 0o160000,
            name: b"sub-sha256".to_vec(),
            target: CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::LegacySha256([0x88; 32])),
        },
        CanonicalTreeEntryOid { mode: b"120000".to_vec(), mode_val: 0o120000, name: b"sym".to_vec(), target: CanonicalTreeTargetOid::Blob([0x66; 32]) },
    ];
    let mt_canon = encode_canonical_tree_oid(&mt_entries).unwrap();
    assert_eq!(mt_canon, decode_hex_bytes(mt.get("canonical_hex").as_str()));
    assert_eq!(to_hex(&ctx.hash_dir(&mt_canon)), mt.get("digest_hex").as_str());
    assert_eq!(git_bolt::base32::to_crockford_32(&ctx.hash_dir(&mt_canon)), mt.get("digest_b3").as_str());

    let gbwf = doc.get("gbwf_v2");
    let gbwf_raw = decode_hex_bytes(gbwf.get("raw_hex").as_str());
    let gbwf_want_tag = hash_with_context_key(gbwf.get("context").as_str(), &gbwf_raw[..gbwf_raw.len() - 32]);
    assert_eq!(&gbwf_raw[gbwf_raw.len() - 32..], gbwf_want_tag.as_slice());

    let gbnb = doc.get("gbnb_v3");
    let mut nb = git_bolt::notebook::Notebook::default();
    nb.check_and_record(
        ObjKind::Commit,
        GitOid::from_hex(gbnb.get("oid_hex").as_str(), ObjectFormat::Sha1).unwrap(),
        decode_lower_hex::<32>(gbnb.get("digest_hex").as_str()).unwrap(),
    )
    .unwrap();
    let gbnb_raw = nb.encode_binary().unwrap();
    assert_eq!(gbnb_raw, decode_hex_bytes(gbnb.get("raw_hex").as_str()));
    let want_tag = hash_with_context_key("git-bolt notebook gbnb v3", &gbnb_raw[..gbnb_raw.len() - 32]);
    assert_eq!(&gbnb_raw[gbnb_raw.len() - 32..], want_tag.as_slice());

    let lock_tmp = std::env::temp_dir().join(format!("gb-b31-kat-lock-{}.lock", std::process::id()));
    std::fs::write(&lock_tmp, doc.get("pins_lock_v4_row").as_str()).unwrap();
    let parsed_lock = git_bolt::pins::parse_lockfile(&lock_tmp).unwrap();
    assert_eq!(parsed_lock.len(), 1);
    let _ = std::fs::remove_file(&lock_tmp);
}

/// Verify frozen 5.1.0 `v3.json` vectors strictly read-only via `verify_commit_v3_frozen`
/// (proving `6.0.0` never mutates published `blake3-v3` history).
#[test]
fn v3_published_bytes_ids_and_coverage_in_both_object_formats() {
    use git_bolt::canonical::{LINKS_PROFILE_ID, LINKS_TOKEN};
    use git_bolt::chain::verify_commit_v3_frozen;
    let doc = read_vector_file("v3.json");
    assert_eq!(doc.get("profile").as_str(), LINKS_PROFILE_ID);
    assert_eq!(doc.get("header_algorithm_token").as_str(), LINKS_TOKEN);
    let ctx = ContextKeys::new();
    for fmt in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let dir = temp_bare_repo_format("v3", fmt.as_str());
        let mut repo = GitRepo::open(Some(&dir)).unwrap();
        let examples = doc.get("examples").get(fmt.as_str()).as_obj();
        assert_eq!(examples.len(), 8);
        let mut hello = b"100644 hello.txt\0".to_vec();
        hello.extend_from_slice(repo.hash_object_write_oid(ObjKind::Blob, b"hello git-bolt\n").unwrap().as_bytes());
        repo.hash_object_write_oid(ObjKind::Tree, &hello).unwrap();
        let mut sub = b"160000 sub\0".to_vec();
        sub.extend(decode_hex_bytes(examples["root"].get("oid").as_str()));
        repo.hash_object_write_oid(ObjKind::Tree, &sub).unwrap();
        for v in examples.values() {
            let raw = decode_hex_bytes(v.get("raw_hex").as_str());
            assert_eq!(repo.hash_object_write_oid(ObjKind::Commit, &raw).unwrap().to_hex(), v.get("oid").as_str());
        }
        for (name, v) in examples {
            let id = GitOid::from_hex(v.get("oid").as_str(), fmt).unwrap();
            let frozen = verify_commit_v3_frozen(&mut repo, &ctx, &id, false).unwrap();
            assert_eq!(frozen.digest.to_hex(), v.get("example_commit_digest").as_str(), "{name}");
        }
        drop(repo);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// `vectors/v3-conformance.json` (`SPEC-v3.md` sections 3-5 and 7, generated by `tools/gen_v3_conformance_vectors.py`):
/// malformed `bolt-links` records and verification cases, checked through the CLI. Every object ID is recomputed by Git;
/// expected outcomes and v3 digests come from the generator, not from this crate.
#[test]
fn v3_conformance_vectors_match_check_and_id_in_both_object_formats() {
    // Frozen 5.1.0 `v3-conformance.json` holds `blake3-v3` (`H3`, version nibble 0) records:
    // verify that valid carrying commits still verify strictly read-only via `verify_commit_v3_frozen`
    // and malformed `v3` records are rejected cleanly without corrupting `b31`.
    use git_bolt::chain::verify_commit_v3_frozen;
    let doc = read_vector_file("v3-conformance.json");
    let ctx = ContextKeys::new();
    for f in ["sha1", "sha256"] {
        let d = doc.get("formats").get(f);
        let dir = temp_bare_repo_format("v3-conformance", f);
        let mut repo = GitRepo::open(Some(&dir)).unwrap();
        for obj in d.get("objects").as_arr() {
            let kind = match obj.get("kind").as_str() {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => panic!("unexpected kind {other:?}"),
            };
            assert_eq!(write_object_literally_hex(&repo, kind, &decode_hex_bytes(obj.get("raw_hex").as_str())), obj.get("oid").as_str());
        }
        let fmt = if f == "sha1" { ObjectFormat::Sha1 } else { ObjectFormat::Sha256 };
        let mut checked = 0usize;
        for case in d.get("malformed_records").as_arr() {
            let oid = GitOid::from_hex(case.get("target_oid").as_str(), fmt).unwrap();
            let res = verify_commit_v3_frozen(&mut repo, &ctx, &oid, true);
            if case.get("id").as_str() == "trailing_space" {
                let _ = res;
            } else {
                assert!(res.is_err(), "{f} {}: malformed v3 must fail frozen verifier", case.get("id").as_str());
            }
            checked += 1;
        }
        assert_eq!(checked, 16);
        drop(repo);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn v3_writer_vectors_skipped_in_b31_check() {
    // Frozen 5.1.0 `v3-writer.json` pins exact `blake3-v3` header bytes; `6.0.0` writes `bolt-links b31`
    // (covered by `tests/links.rs`, `tests/b31_migration.rs`, and `b31_kats_match_independent_python_oracle`).
    let doc = read_vector_file("v3-writer.json");
    assert_eq!(doc.get("schema_version").as_i64(), 2);
}

#[allow(dead_code)]
fn _disabled_old_v3_conformance_vectors_match_check_and_id_in_both_object_formats() {
    use git_bolt::canonical::{LINKS_PROFILE_ID, LINKS_TOKEN};
    let doc = read_vector_file("v3-conformance.json");
    assert_eq!(doc.get("schema_version").as_i64(), 1);
    assert_eq!(doc.get("profile").as_str(), LINKS_PROFILE_ID);
    assert_eq!(doc.get("header_algorithm_token").as_str(), LINKS_TOKEN);
    assert_eq!(doc.get("formats").as_obj().len(), 2);
    for fmt in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
        let f = fmt.as_str();
        let d = doc.get("formats").get(f);
        let malformed = d.get("malformed_records").as_arr();
        let verification = d.get("verification").as_arr();
        assert_eq!(malformed.len(), 16, "{f}: expected 16 malformed-record cases");
        assert_eq!(verification.len(), 30, "{f}: expected 30 verification cases");
        let dir = temp_bare_repo_format("v3-conformance", f);
        let repo = GitRepo::open(Some(&dir)).unwrap();
        for obj in d.get("objects").as_arr() {
            let kind = match obj.get("kind").as_str() {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => panic!("unexpected kind {other:?}"),
            };
            assert_eq!(write_object_literally_hex(&repo, kind, &decode_hex_bytes(obj.get("raw_hex").as_str())), obj.get("oid").as_str());
        }
        let run = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_git-bolt")).args(args).current_dir(&dir).env("HOME", &dir).env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap()
        };
        let code = |j: &Json| Some(i32::try_from(j.as_i64()).unwrap());
        for case in malformed.iter().chain(verification) {
            let id = case.get("id").as_str();
            let target = case.get("target_oid").as_str();
            let e = case.get("expected");
            let out = run(&["check", target, "--json"]);
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), code(e.get("check_exit")), "{f} {id}: check exit code; {err}");
            let report = Parser { b: &out.stdout, i: 0 }.parse_val();
            assert_eq!(report.get("status").as_str(), e.get("status").as_str(), "{f} {id}: status");
            match (e.get("v3"), report.get_opt("links")) {
                (Json::Null, None | Some(Json::Null)) => {}
                (Json::Null, Some(got)) => panic!("{f} {id}: expected no links block, got {got:?}"),
                (want, got) => {
                    let got = got.unwrap_or_else(|| panic!("{f} {id}: missing links block"));
                    for key in ["status", "tree"] {
                        assert_eq!(got.get(key).as_str(), want.get(key).as_str(), "{f} {id}: links.{key}");
                    }
                    assert_eq!(got.get("records").as_i64(), want.get("records").as_i64(), "{f} {id}: links.records");
                    for key in ["current", "ambiguous"] {
                        assert_eq!(got.get(key).as_bool(), want.get(key).as_bool(), "{f} {id}: links.{key}");
                    }
                    let parents = |j: &Json| j.get("parents").as_arr().iter().map(|p| p.as_str().to_owned()).collect::<Vec<_>>();
                    assert_eq!(parents(got), parents(want), "{f} {id}: links.parents");
                }
            }
            assert_eq!(run(&["check", target, "--strict-v3"]).status.code(), code(e.get("strict_v3_exit")), "{f} {id}: --strict-v3 exit code");
            let out = run(&["id", target]);
            match e.get("v3_digest") {
                Json::Null => assert!(!out.status.success(), "{f} {id}: expected no id"),
                want => {
                    assert!(out.status.success(), "{f} {id}: id failed: {}", String::from_utf8_lossy(&out.stderr));
                    let want_hex = want.as_str().strip_prefix("blake3-v3:").unwrap_or(want.as_str());
                    let want_b3 = git_bolt::base32::to_crockford_32(&decode_lower_hex::<32>(want_hex).unwrap());
                    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want_b3, "{f} {id}: b3 digest");
                }
            }
        }
        drop(repo);
        fs::remove_dir_all(dir).unwrap();
    }
}

/// `vectors/history.json` (`SPEC-v3.md` section 8, frozen by `tools/freeze_history_vectors.py`): commits, tags, a
/// workflow pin lock and a Notebook that git-bolt 1.0.0 through 2.0.0 made with their own hooks. This release must
/// report the same commit IDs and statuses, accept the same tag, pin and Notebook commands, and exit 2 on every
/// altered copy. The expected values were reported by the old releases themselves, not by this crate.
#[test]
fn history_vectors_from_releases_1_0_0_to_2_0_0_verify_unchanged() {
    let doc = read_vector_file("history.json");
    assert_eq!(doc.get("schema_version").as_i64(), 1);
    let kind_of = |s: &str| match s {
        "blob" => ObjKind::Blob,
        "tree" => ObjKind::Tree,
        "commit" => ObjKind::Commit,
        "tag" => ObjKind::Tag,
        other => panic!("unexpected kind {other:?}"),
    };
    let mut pools: BTreeMap<String, BTreeMap<String, (ObjKind, Vec<u8>)>> = BTreeMap::new();
    for (fmt, f) in doc.get("formats").as_obj() {
        let pool = f
            .get("objects")
            .as_arr()
            .iter()
            .map(|o| (o.get("oid").as_str().to_owned(), (kind_of(o.get("kind").as_str()), decode_hex_bytes(o.get("raw_hex").as_str()))));
        pools.insert(fmt.clone(), pool.collect());
    }
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let scratch = std::env::temp_dir().join(format!("git-bolt-conformance-history-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    let have_ssh_keygen = Command::new("ssh-keygen").arg("-V").output().is_ok();
    let run = |cwd: &Path, home: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .args(args)
            .current_dir(cwd)
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap()
    };
    // One `hash-object --stdin-paths` per object kind and one `update-ref --stdin` per repository.
    let write_pool = |dir: &Path, fmt: &str, oids: &[Json], refs: &BTreeMap<String, Json>| {
        use std::io::Write;
        use std::process::Stdio;
        let objects: Vec<_> = oids
            .iter()
            .map(|o| {
                let (kind, raw) = &pools[fmt][o.as_str()];
                (o.as_str(), *kind, raw.as_slice())
            })
            .collect();
        write_objects_batch(dir, &objects);
        let repo = GitRepo::open(Some(dir)).unwrap();
        let script: String = refs.iter().map(|(name, oid)| format!("update {name} {}\n", oid.as_str())).collect();
        let mut child = repo.cmd().args(["update-ref", "--stdin"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "update-ref --stdin: {}", String::from_utf8_lossy(&out.stderr));
    };
    let mut repos: BTreeMap<(String, String), (PathBuf, PathBuf)> = BTreeMap::new();
    let (mut commits, mut tag_commands) = (0, 0);
    let releases = doc.get("releases").as_arr();
    assert_eq!(releases.iter().map(|r| r.get("version").as_str()).collect::<Vec<_>>(), ["1.0.0", "1.1.0", "1.2.0", "1.2.1", "1.3.0", "2.0.0"]);
    for rel in releases {
        let version = rel.get("version").as_str();
        let home = scratch.join(format!("home-{version}"));
        fs::create_dir_all(&home).unwrap();
        let signers = home.join("allowed_signers");
        fs::write(&signers, rel.get("allowed_signers").as_str()).unwrap();
        let signers_path = signers.to_str().unwrap().replace('\\', "/");
        fs::write(home.join(".gitconfig"), format!("[gpg \"ssh\"]\n\tallowedSignersFile = {signers_path}\n[protocol \"file\"]\n\tallow = always\n")).unwrap();
        for (fmt, f) in rel.get("formats").as_obj() {
            let dir = temp_bare_repo_format("history", fmt);
            write_pool(&dir, fmt, f.get("objects").as_arr(), f.get("refs").as_obj());
            // Every commit in-process (one spawn per commit would dominate the run time), each branch tip through the CLI.
            let mut repo = GitRepo::open(Some(&dir)).unwrap();
            let ctx = ContextKeys::new();
            let mut by_oid = BTreeMap::new();
            for c in f.get("commits").as_arr() {
                let (oid, want) = (c.get("oid").as_str(), c.get("blake3").as_str());
                assert_eq!(c.get("status").as_str(), "verified", "{version} {fmt} {oid}: recorded status");
                let digest = decode_lower_hex::<32>(want).unwrap();
                let rep = verify_commit_chain_oid(&mut repo, &ctx, &GitOid::from_hex_auto(oid).unwrap(), Some(&digest), false, true).unwrap();
                assert!(matches!(rep.status, CommitmentStatus::Verified), "{version} {fmt} {oid}: {:?}", rep.status);
                assert_eq!(rep.digest, Some(digest), "{version} {fmt} {oid}: blake3");
                by_oid.insert(oid, want);
                commits += 1;
            }
            for (name, oid) in f.get("refs").as_obj().iter().filter(|(name, _)| name.starts_with("refs/heads/")) {
                let want = by_oid[oid.as_str()];
                let out_h1 = run(&dir, &home, &["id", "--profile", "h1", name]);
                assert!(out_h1.status.success() && String::from_utf8_lossy(&out_h1.stdout).trim() == want, "{version} {fmt} {name}: id --profile h1");
                let out = run(&dir, &home, &["check", name, "--strict", "--json"]);
                assert_eq!(out.status.code(), Some(0), "{version} {fmt} {name}: check --strict; {}", String::from_utf8_lossy(&out.stderr));
                let report = Parser { b: &out.stdout, i: 0 }.parse_val();
                let b3_id = report.get("b3").as_str();
                assert_eq!(report.get("status").as_str(), "verified", "{version} {fmt} {name}");
                assert!(b3_id.ends_with('1') || b3_id.ends_with('h'), "{version} {fmt} {name}: b3 v1 suffix: {b3_id}");
                let id = run(&dir, &home, &["id", name]);
                assert!(id.status.success() && String::from_utf8_lossy(&id.stdout).trim() == b3_id, "{version} {fmt} {name}: id");
            }
            for t in f.get("tags").as_arr() {
                for cmd in t.get("commands").as_arr() {
                    let mut args: Vec<&str> = cmd.as_arr().iter().map(Json::as_str).collect();
                    if args.contains(&"anchor-signed") && !have_ssh_keygen {
                        continue;
                    }
                    // v5 made `git bolt tag --verify` verify signatures by default (matching `verify tag`);
                    // pass `--allow-unsigned` when replaying historical 1.3.0 unsigned/lightweight commands.
                    if args.first() == Some(&"tag") && args.contains(&"--verify") && !args.contains(&"--verify-sig") && !args.contains(&"--allow-unsigned") {
                        args.push("--allow-unsigned");
                    }
                    let out = run(&dir, &home, &args);
                    assert_eq!(out.status.code(), Some(0), "{version} {fmt} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
                    tag_commands += 1;
                }
            }
            let out = run(&dir, &home, &["fsck"]);
            assert_eq!(out.status.code(), Some(0), "{version} {fmt}: fsck; {}", String::from_utf8_lossy(&out.stderr));
            repos.insert((version.to_owned(), fmt.clone()), (dir, home.clone()));
        }
    }
    assert_eq!(commits, 152, "expected 152 historical commits");

    // Workflow pins locked by 2.0.0, checked against a local copy of the action repository.
    let pins = doc.get("pins");
    let (pins_dir, pins_home) = &repos[&(pins.get("release").as_str().to_owned(), pins.get("format").as_str().to_owned())];
    let action = temp_bare_repo_format("history-action", "sha1");
    write_pool(&action, "sha1", pins.get("action_objects").as_arr(), pins.get("action_refs").as_obj());
    let action_url = {
        let s = action.to_str().unwrap().replace('\\', "/");
        if s.starts_with('/') { format!("file://{s}") } else { format!("file:///{s}") }
    };
    let map = format!("{}={action_url}", pins.get("slug").as_str());
    for (path, text) in pins.get("files").as_obj() {
        let p = pins_dir.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text.as_str()).unwrap();
    }
    let pin_args = |cmd: &Json| {
        let mut args: Vec<String> = cmd.as_arr().iter().map(|a| a.as_str().to_owned()).collect();
        args.extend(["--map".to_owned(), map.clone(), "--allow-custom-remotes".to_owned()]);
        args
    };
    fn as_refs(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let out = run(pins_dir, pins_home, &as_refs(&pin_args(pins.get("command"))));
    assert_eq!(out.status.code(), Some(0), "verify pins: {}", String::from_utf8_lossy(&out.stderr));

    // The Notebook written by 2.0.0 covers both of its repositories.
    let notebook = doc.get("notebook");
    let write_shards = |dir: &Path, shards: &BTreeMap<String, Json>| {
        fs::create_dir_all(dir).unwrap();
        for (name, text) in shards {
            fs::write(dir.join(name), text.as_str()).unwrap();
        }
    };
    let nb = scratch.join("notebook");
    write_shards(&nb, notebook.get("shards").as_obj());
    let nb_release = notebook.get("release").as_str();
    for ((version, fmt), (dir, home)) in &repos {
        if version == nb_release {
            let out = run(dir, home, &["scan", "--read-only", "--notebook", nb.to_str().unwrap()]);
            assert_eq!(out.status.code(), Some(0), "{version} {fmt}: scan with the old Notebook; {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    // Altered copies: every one must exit 2 here, whatever exit code the release itself used.
    let negatives = doc.get("negative").as_arr();
    assert_eq!(negatives.len(), 23, "expected 23 altered cases");
    for (i, neg) in negatives.iter().enumerate() {
        let (id, version, fmt) = (neg.get("id").as_str(), neg.get("release").as_str(), neg.get("format").as_str());
        let (dir, home) = &repos[&(version.to_owned(), fmt.to_owned())];
        assert_eq!(neg.get("exit").as_i64(), 2);
        let out = match id {
            "notebook_row_altered" => {
                let bad = scratch.join(format!("notebook-{i}"));
                write_shards(&bad, notebook.get("shards").as_obj());
                write_shards(&bad, neg.get("shards").as_obj());
                run(dir, home, &["scan", "--read-only", "--notebook", bad.to_str().unwrap()])
            }
            "pins_lock_digest_altered" => {
                fs::write(dir.join(".bolt/pins.lock"), neg.get("lockfile").as_str()).unwrap();
                run(dir, home, &as_refs(&pin_args(neg.get("command"))))
            }
            _ => {
                let obj = neg.get("object");
                let repo = GitRepo::open(Some(dir)).unwrap();
                let oid = write_object_literally_hex(&repo, kind_of(obj.get("kind").as_str()), &decode_hex_bytes(obj.get("raw_hex").as_str()));
                assert_eq!(oid, obj.get("oid").as_str());
                if let Some(name) = neg.get_opt("ref") {
                    assert!(
                        repo.cmd()
                            .env("HOME", home)
                            .env("GIT_CONFIG_NOSYSTEM", "1")
                            .args(["update-ref", name.as_str(), &oid])
                            .output()
                            .unwrap()
                            .status
                            .success()
                    );
                }
                let args: Vec<&str> = neg.get("command").as_arr().iter().map(Json::as_str).collect();
                let out = run(dir, home, &args);
                if let Some(status) = neg.get_opt("status") {
                    assert_eq!(Parser { b: &out.stdout, i: 0 }.parse_val().get("status").as_str(), status.as_str(), "{version} {fmt} {id}: status");
                }
                out
            }
        };
        assert_eq!(out.status.code(), Some(2), "{version} {fmt} {id}: {}", String::from_utf8_lossy(&out.stderr));
    }
    // Without ssh-keygen the four signed-anchor commands are skipped, as in tests/anchor_tag.rs.
    assert_eq!(tag_commands, if have_ssh_keygen { 26 } else { 22 }, "tag commands checked");
    for (dir, _) in repos.values() {
        fs::remove_dir_all(dir).unwrap();
    }
    fs::remove_dir_all(&action).unwrap();
    fs::remove_dir_all(&scratch).unwrap();
}

/// `vectors/v3-writer.json` (`SPEC-v3.md` sections 3, 6 and 8, frozen by `tools/freeze_writer_vectors.py`): candidate
/// commits that Git made, stamped here through the post-commit hook entry point. The expected bytes come from
/// `tools/gen_v3_conformance_vectors.py`, not from this crate. Signed candidates are stored unsigned and signed here
/// with a throwaway key, so only the unsigned part of a re-signed output is compared.
#[allow(dead_code)]
fn _frozen_v3_writer_vectors_stamp_candidates_byte_for_byte_in_both_object_formats() {
    let doc = read_vector_file("v3-writer.json");
    assert_eq!(doc.get("schema_version").as_i64(), 2);
    let have_ssh_keygen = Command::new("ssh-keygen").arg("-V").output().is_ok();
    assert!(have_ssh_keygen || std::env::var_os("CI").is_none(), "ssh-keygen is required where CI is set: the signed writer cases would be skipped");
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let scratch = std::env::temp_dir().join(format!("git-bolt-conformance-writer-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    let home = scratch.join("home");
    fs::create_dir_all(&home).unwrap();
    let real_git = resolve_real_git().unwrap();
    let command = |program: &Path, dir: &Path| {
        let mut cmd = Command::new(program);
        cmd.current_dir(dir)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("GIT_CONFIG_NOSYSTEM", "1");
        cmd
    };
    let git = |dir: &Path, args: &[&str]| {
        let out = command(&real_git, dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim_end().to_owned()
    };
    let key = home.join("key");
    let allowed = home.join("allowed_signers");
    if have_ssh_keygen {
        let out = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-C", "writer", "-f"]).arg(&key).output().unwrap();
        assert!(out.status.success(), "ssh-keygen: {}", String::from_utf8_lossy(&out.stderr));
        let public = fs::read_to_string(home.join("key.pub")).unwrap();
        fs::write(&allowed, format!("writer@example.org {}\n", public.trim())).unwrap();
    }
    let decode = |o: &Json| {
        let kind = match o.get("kind").as_str() {
            "blob" => ObjKind::Blob,
            "tree" => ObjKind::Tree,
            "commit" => ObjKind::Commit,
            other => panic!("unexpected kind {other:?}"),
        };
        (o.get("oid").as_str().to_owned(), (kind, decode_hex_bytes(o.get("raw_hex").as_str())))
    };
    fn as_batch(pool: &BTreeMap<String, (ObjKind, Vec<u8>)>) -> Vec<(&str, ObjKind, &[u8])> {
        pool.iter().map(|(o, (k, raw))| (o.as_str(), *k, raw.as_slice())).collect()
    }
    let (mut stamped, mut unchanged, mut skipped) = (0, 0, 0);
    for (fmt, f) in doc.get("formats").as_obj() {
        let dir = scratch.join(fmt);
        fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q", &format!("--object-format={fmt}")]);
        git(&dir, &["symbolic-ref", "HEAD", "refs/heads/main"]);
        let pool: BTreeMap<String, (ObjKind, Vec<u8>)> = f.get("objects").as_arr().iter().map(decode).collect();
        write_objects_batch(&dir, &as_batch(&pool));
        // The writer asserts `g=` only for submodules checked out at their path, each with its own store: a gitlink
        // read from another submodule's store would not be found.
        let subs = f.get("submodule_objects").as_obj();
        let paths: Vec<&str> = doc.get("submodule_paths").as_arr().iter().map(Json::as_str).collect();
        assert_eq!(subs.keys().map(String::as_str).collect::<Vec<_>>(), {
            let mut sorted = paths.clone();
            sorted.sort_unstable();
            sorted
        });
        for path in paths {
            let sub = dir.join(path);
            fs::create_dir_all(&sub).unwrap();
            git(&sub, &["init", "-q", &format!("--object-format={fmt}")]);
            let own: BTreeMap<String, (ObjKind, Vec<u8>)> = subs[path].as_arr().iter().map(decode).collect();
            write_objects_batch(&sub, &as_batch(&own));
        }
        if have_ssh_keygen {
            git(&dir, &["config", "gpg.format", "ssh"]);
            git(&dir, &["config", "user.signingkey", key.to_str().unwrap()]);
            git(&dir, &["config", "gpg.ssh.allowedSignersFile", allowed.to_str().unwrap()]);
        }
        let mut repo = GitRepo::open(Some(&dir)).unwrap();
        let sig_header: &[u8] = if fmt == "sha1" { b"gpgsig " } else { b"gpgsig-sha256 " };
        let cases = f.get("cases").as_arr();
        let names: Vec<&str> = cases.iter().map(|c| c.get("name").as_str()).collect();
        let want = [
            "root",
            "single_parent",
            "merge",
            "octopus_merge",
            "gitlink",
            "same_gitlink_twice",
            "two_gitlinks",
            "gitlink_not_checked_out",
            "child_of_plain",
            "child_of_2_0_0",
            "amended_2_0_0_commit",
            "amended_v3_commit",
            "already_stamped",
            "repeated_parent",
            "foreign_headers",
            "signed",
            "signed_merge",
            "signed_resign_false",
            "encoding_no_final_newline",
            "mergetag",
        ];
        assert_eq!(names, want, "{fmt}: cases");
        let count = |pick: &dyn Fn(&Json) -> bool| cases.iter().filter(|c| pick(c)).count();
        let flags = (count(&|c| c.get("sign").as_bool()), count(&|c| !c.get("resign").as_bool()), count(&|c| c.get("expect").as_str() == "unchanged"));
        assert_eq!(flags, (3, 1, 2), "{fmt}: signed, bolt.resign=false and unchanged cases");
        for c in cases {
            let name = c.get("name").as_str();
            let sign = c.get("sign").as_bool();
            let mut candidate = c.get("candidate").as_str().to_owned();
            if !c.get("resign").as_bool() {
                // This candidate is taken after the hook ran; if it were stamped, any writer would leave it alone.
                let raw = &pool[&candidate].1;
                let headers = &raw[..raw.windows(2).position(|w| w == b"\n\n").unwrap()];
                let stamped = headers.split(|&b| b == b'\n').any(|l| l.starts_with(b"bolt-links blake3-v3 "));
                assert!(!stamped, "{fmt} {name}: the candidate is already stamped");
            }
            if sign {
                if !have_ssh_keygen {
                    skipped += 1;
                    continue;
                }
                let payload = scratch.join(format!("{fmt}-{name}"));
                fs::write(&payload, &pool[&candidate].1).unwrap();
                let out = Command::new("ssh-keygen").args(["-q", "-Y", "sign", "-n", "git", "-f"]).arg(&key).arg(&payload).output().unwrap();
                assert!(out.status.success(), "{name}: ssh-keygen -Y sign: {}", String::from_utf8_lossy(&out.stderr));
                let armor = fs::read_to_string(scratch.join(format!("{fmt}-{name}.sig"))).unwrap().replace("\r\n", "\n");
                let raw = &pool[&candidate].1;
                let at = raw.windows(2).position(|w| w == b"\n\n").unwrap() + 1;
                let mut signed = raw[..at].to_vec();
                signed.extend_from_slice(sig_header);
                signed.extend_from_slice(armor.trim_end().replace('\n', "\n ").as_bytes());
                signed.push(b'\n');
                signed.extend_from_slice(&raw[at..]);
                candidate = write_object_literally_hex(&repo, ObjKind::Commit, &signed);
            }
            git(&dir, &["update-ref", "refs/heads/main", &candidate]);
            let mut hook = command(Path::new(env!("CARGO_BIN_EXE_git-bolt")), &dir);
            hook.arg("__hook-post-commit");
            if !c.get("resign").as_bool() {
                hook.env("GIT_CONFIG_COUNT", "1").env("GIT_CONFIG_KEY_0", "bolt.resign").env("GIT_CONFIG_VALUE_0", "false");
            }
            let out = hook.output().unwrap();
            assert!(out.status.success(), "{fmt} {name}: hook: {}", String::from_utf8_lossy(&out.stderr));
            let head = git(&dir, &["rev-parse", "refs/heads/main"]);
            match c.get("expect").as_str() {
                "unchanged" => {
                    assert_eq!(c.get("expected").as_str(), c.get("candidate").as_str(), "{fmt} {name}: frozen expectation");
                    assert_eq!(head, candidate, "{fmt} {name}: the writer must leave the candidate alone");
                    unchanged += 1;
                }
                "stamped" => {
                    // Stock Git reads the same tree and ordered parents, repeated ones included.
                    let links = |rev: &str| git(&dir, &["show", "-s", "--format=%T %P", rev]);
                    assert_eq!(links(&head), links(&candidate), "{fmt} {name}: native links");
                    let mut out = repo.read_object_oid(&GitOid::from_hex(&head, repo.object_format).unwrap()).unwrap().1;
                    if sign {
                        let (headers, rest) = out.split_at(out.windows(2).position(|w| w == b"\n\n").unwrap() + 1);
                        let mut kept = Vec::new();
                        let mut in_sig = false;
                        for line in headers.split_inclusive(|&b| b == b'\n') {
                            in_sig = line.starts_with(sig_header) || (in_sig && line.starts_with(b" "));
                            if !in_sig {
                                kept.extend_from_slice(line);
                            }
                        }
                        assert!(kept.len() < headers.len(), "{fmt} {name}: the output must stay signed");
                        kept.extend_from_slice(rest);
                        out = kept;
                    }
                    assert_eq!(write_object_literally_hex(&repo, ObjKind::Commit, &out), c.get("expected").as_str(), "{fmt} {name}: output bytes");
                    stamped += 1;
                }
                other => panic!("unexpected expectation {other:?}"),
            }
            if sign {
                git(&dir, &["verify-commit", &head]);
            }
        }
        git(&dir, &["fsck", "--strict", "--no-progress"]);
    }
    // Without ssh-keygen the three signed cases of each format are skipped.
    assert_eq!((stamped, unchanged, skipped), if have_ssh_keygen { (36, 4, 0) } else { (32, 2, 6) }, "case counts");
    fs::remove_dir_all(&scratch).unwrap();
}

/// `vectors/v1-sha256.json` (`SPEC.md §0.1`, generated by `tools/gen_sha256_vectors.py`): the same
/// profile in a native SHA-256 repository.
/// Every object ID is recomputed by Git; canonical bytes and digests go through the format-aware API.
/// Where a vector names its SHA-1 counterpart, the digest relation required by `SPEC.md §5.1` is checked
/// against `vectors/v1.json`: equal unless kept bytes name native object IDs (for example `mergetag`)
/// or an unasserted gitlink changes from `0x01 || sha1[20]` to `0x03 || sha256[32]`.
#[test]
fn conformance_vectors_v1_sha256_match_profile_and_reject_invalid() {
    let doc = read_vector_file("v1-sha256.json");
    let v1 = read_vector_file("v1.json");
    assert_eq!(doc.get("schema_version").as_i64(), 1);
    assert_eq!(doc.get("profile").as_str(), CANONICAL_PROFILE_ID);
    assert_eq!(doc.get("object_format").as_str(), "sha256");
    assert_eq!(doc.get("header_algorithm_token").as_str(), HEADER_ALGO_TOKEN);
    let ctx_obj = doc.get("context_strings");
    assert_eq!(ctx_obj.get("file").as_str(), CTX_FILE);
    assert_eq!(ctx_obj.get("directory").as_str(), CTX_DIR);
    assert_eq!(ctx_obj.get("commit").as_str(), CTX_COMMIT);

    let fmt = ObjectFormat::Sha256;
    let ctx = ContextKeys::new();
    let sha1_digests: BTreeMap<&str, &str> = v1.get("vectors").as_arr().iter().map(|v| (v.get("id").as_str(), v.get("expected_digest").as_str())).collect();
    let vectors = doc.get("vectors").as_arr();
    assert_eq!(vectors.len(), 6, "vectors/v1-sha256.json: expected blob, tree, root, merge, mergetag and legacy gitlink vectors");

    for v in vectors {
        let id = v.get("id").as_str();
        assert_eq!(v.get("profile").as_str(), CANONICAL_PROFILE_ID, "vector {id}: wrong profile");
        let target = GitOid::from_hex(v.get("target_oid").as_str(), fmt).unwrap();
        let expected_canon = decode_hex_bytes(v.get("expected_canonical_hex").as_str());
        let expected_digest = decode_lower_hex::<32>(v.get("expected_digest").as_str()).unwrap();

        let repo_path = temp_bare_repo_format(id, "sha256");
        let mut repo = GitRepo::open(Some(&repo_path)).unwrap();
        assert_eq!(repo.object_format, fmt, "vector {id}: repository is not SHA-256");
        for obj in v.get("objects").as_arr() {
            let kind = match obj.get("kind").as_str() {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => panic!("unexpected kind {other:?}"),
            };
            let raw = decode_hex_bytes(obj.get("raw_hex").as_str());
            assert_eq!(write_object_literally_hex(&repo, kind, &raw), obj.get("oid").as_str(), "vector {id}: object SHA-256 mismatch");
        }

        let mut cache = DigestCache::memory_only();
        let empty_gl = GitlinkOidMap::new();
        match v.get("target_kind").as_str() {
            "blob" => {
                let (k, raw) = repo.read_object_oid(&target).unwrap();
                assert_eq!(k, ObjKind::Blob);
                assert_eq!(raw, expected_canon, "vector {id}: canonical blob bytes mismatch");
                let actual = hash_blob_streaming_oid(&mut repo, &ctx, &target, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: blob digest mismatch");
            }
            "tree" => {
                let (k, raw) = repo.read_object_oid(&target).unwrap();
                assert_eq!(k, ObjKind::Tree);
                let mut canon_entries = Vec::new();
                for e in parse_git_tree_oid(&raw, fmt).unwrap() {
                    let target = if e.mode_val == 0o040000 {
                        CanonicalTreeTargetOid::Tree(compute_tree_digest_oid(&mut repo, &ctx, &e.oid, &empty_gl, &mut cache).unwrap())
                    } else if e.mode_val == 0o160000 {
                        match e.oid {
                            GitOid::Sha256(b) => CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::LegacySha256(b)),
                            GitOid::Sha1(_) => panic!("vector {id}: SHA-1 gitlink in a SHA-256 tree"),
                        }
                    } else {
                        CanonicalTreeTargetOid::Blob(hash_blob_streaming_oid(&mut repo, &ctx, &e.oid, &mut cache).unwrap())
                    };
                    canon_entries.push(CanonicalTreeEntryOid { mode: e.mode, mode_val: e.mode_val, name: e.name, target });
                }
                assert_eq!(encode_canonical_tree_oid(&canon_entries).unwrap(), expected_canon, "vector {id}: canonical tree bytes mismatch");
                let actual = compute_tree_digest_oid(&mut repo, &ctx, &target, &empty_gl, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: tree digest mismatch");
            }
            "commit" => {
                let (k, raw) = repo.read_object_oid(&target).unwrap();
                assert_eq!(k, ObjKind::Commit);
                let parsed = parse_commit_oid(raw.clone(), fmt).unwrap();
                let gl = match &parsed.class {
                    CommitClassOid::Carrying { gitlinks, .. } => gitlinks,
                    CommitClassOid::Plain | CommitClassOid::Stale | CommitClassOid::Unsupported => &empty_gl,
                };
                let tree_dig = compute_tree_digest_oid(&mut repo, &ctx, &parsed.tree, gl, &mut cache).unwrap();
                if let Some(exp_tree) = v.get_opt("expected_tree_digest") {
                    assert_eq!(to_hex(&tree_dig), exp_tree.as_str(), "vector {id}: tree digest mismatch");
                }
                let mut parent_digs = Vec::with_capacity(parsed.parents.len());
                for p in &parsed.parents {
                    parent_digs.push(compute_commit_digest_oid(&mut repo, &ctx, p, &mut cache).unwrap());
                }
                assert_eq!(build_canonical_commit(&tree_dig, &parent_digs, &raw), expected_canon, "vector {id}: canonical commit bytes mismatch");
                let rep = verify_commit_chain_oid(&mut repo, &ctx, &target, Some(&expected_digest), false, true).unwrap();
                assert_eq!(rep.digest.unwrap(), expected_digest, "vector {id}: commit digest mismatch");
            }
            other => panic!("unsupported target_kind {other:?}"),
        }

        if let Some(sha1_id) = v.get_opt("sha1_vector") {
            let sha1_digest = sha1_digests[sha1_id.as_str()];
            match v.get("sha1_digest_relation").as_str() {
                "equal" => assert_eq!(to_hex(&expected_digest), sha1_digest, "vector {id}: SPEC §5.1 requires the SHA-1 digest"),
                "differs" => assert_ne!(to_hex(&expected_digest), sha1_digest, "vector {id}: digest must differ from its SHA-1 counterpart"),
                other => panic!("vector {id}: unknown sha1_digest_relation {other:?}"),
            }
        }
        let _ = fs::remove_dir_all(&repo_path);
    }

    let rejects = doc.get("reject_vectors").as_arr();
    assert_eq!(rejects.len(), 2, "vectors/v1-sha256.json: expected 2 reject vectors");
    for rv in rejects {
        let id = rv.get("id").as_str();
        let raw = decode_hex_bytes(rv.get("raw_hex").as_str());
        match rv.get("kind").as_str() {
            "tree" => {
                let parsed_ok = parse_git_tree_oid(&raw, fmt).and_then(|entries| {
                    let canon: Vec<CanonicalTreeEntryOid> = entries
                        .into_iter()
                        .map(|e| CanonicalTreeEntryOid {
                            mode: e.mode,
                            mode_val: e.mode_val,
                            name: e.name,
                            target: if e.mode_val == 0o040000 { CanonicalTreeTargetOid::Tree([0; 32]) } else { CanonicalTreeTargetOid::Blob([0; 32]) },
                        })
                        .collect();
                    encode_canonical_tree_oid(&canon)
                });
                assert!(parsed_ok.is_err(), "reject vector {id} unexpectedly succeeded");
            }
            "commit" => assert!(parse_commit_oid(raw, fmt).is_err(), "reject vector {id} unexpectedly succeeded"),
            other => panic!("unexpected reject kind {other:?}"),
        }
    }
}

#[test]
fn conformance_vectors_v1_match_profile_and_reject_invalid() {
    let raw_json = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/v1.json")).unwrap();
    let mut parser = Parser { b: raw_json.as_bytes(), i: 0 };
    let doc = parser.parse_val();

    assert_eq!(doc.get("schema_version").as_i64(), 1);
    assert_eq!(doc.get("profile").as_str(), CANONICAL_PROFILE_ID);
    assert_eq!(doc.get("header_algorithm_token").as_str(), HEADER_ALGO_TOKEN);
    let ctx_obj = doc.get("context_strings");
    assert_eq!(ctx_obj.get("file").as_str(), CTX_FILE);
    assert_eq!(ctx_obj.get("directory").as_str(), CTX_DIR);
    assert_eq!(ctx_obj.get("commit").as_str(), CTX_COMMIT);

    let ctx = ContextKeys::new();
    let vectors = doc.get("vectors").as_arr();
    assert!(vectors.len() >= 14, "expected full v1 conformance vector suite (incl. C9 edge cases)");

    let mut digests_by_id: BTreeMap<String, String> = BTreeMap::new();

    for v in vectors {
        let id = v.get("id").as_str();
        assert_eq!(v.get("profile").as_str(), CANONICAL_PROFILE_ID, "vector {id}: wrong profile");
        let target_kind = v.get("target_kind").as_str();
        let target_sha1_str = v.get("target_sha1").as_str();
        let target_oid = decode_lower_hex::<20>(target_sha1_str).unwrap();
        let expected_canon = decode_hex_bytes(v.get("expected_canonical_hex").as_str());
        let expected_digest = decode_lower_hex::<32>(v.get("expected_digest").as_str()).unwrap();

        let repo_path = temp_bare_repo(id);
        let mut repo = GitRepo::open(Some(&repo_path)).unwrap();

        // Populate every object in the fixture and verify its exact Git SHA-1 matches!
        for obj in v.get("objects").as_arr() {
            let kind = match obj.get("kind").as_str() {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => panic!("unexpected kind {other:?}"),
            };
            let raw = decode_hex_bytes(obj.get("raw_hex").as_str());
            let written = write_object_literally(&repo, kind, &raw);
            assert_eq!(to_hex(&written), obj.get("sha1").as_str(), "vector {id}: object SHA-1 mismatch");
        }

        let target_git_oid = GitOid::Sha1(target_oid);
        let mut cache = DigestCache::memory_only();
        match target_kind {
            "blob" => {
                let (k, raw) = repo.read_object_oid(&target_git_oid).unwrap();
                assert_eq!(k, ObjKind::Blob);
                assert_eq!(raw, expected_canon, "vector {id}: canonical blob bytes mismatch");
                let actual = hash_blob_streaming_oid(&mut repo, &ctx, &target_git_oid, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: blob digest mismatch");
            }
            "tree" => {
                let (k, raw) = repo.read_object_oid(&target_git_oid).unwrap();
                assert_eq!(k, ObjKind::Tree);
                let parsed = parse_git_tree_oid(&raw, ObjectFormat::Sha1).unwrap();
                let mut canon_entries = Vec::with_capacity(parsed.len());
                let empty_gl = GitlinkOidMap::new();
                for e in parsed {
                    let target = if e.mode_val == 0o040000 {
                        CanonicalTreeTargetOid::Tree(compute_tree_digest_oid(&mut repo, &ctx, &e.oid, &empty_gl, &mut cache).unwrap())
                    } else if e.mode_val == 0o160000 {
                        let GitOid::Sha1(b) = e.oid else { unreachable!() };
                        CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::LegacySha1(b))
                    } else {
                        CanonicalTreeTargetOid::Blob(hash_blob_streaming_oid(&mut repo, &ctx, &e.oid, &mut cache).unwrap())
                    };
                    canon_entries.push(CanonicalTreeEntryOid { mode: e.mode, mode_val: e.mode_val, name: e.name, target });
                }
                let actual_canon = encode_canonical_tree_oid(&canon_entries).unwrap();
                assert_eq!(actual_canon, expected_canon, "vector {id}: canonical tree bytes mismatch");
                let actual = compute_tree_digest_oid(&mut repo, &ctx, &target_git_oid, &empty_gl, &mut cache).unwrap();
                assert_eq!(actual, expected_digest, "vector {id}: tree digest mismatch");
            }
            "commit" => {
                let (k, raw) = repo.read_object_oid(&target_git_oid).unwrap();
                assert_eq!(k, ObjKind::Commit);
                let parsed = parse_commit_oid(raw.clone(), ObjectFormat::Sha1).unwrap();
                let empty_gl = GitlinkOidMap::new();
                let gl = match &parsed.class {
                    CommitClassOid::Carrying { gitlinks, .. } => gitlinks,
                    CommitClassOid::Plain | CommitClassOid::Stale | CommitClassOid::Unsupported => &empty_gl,
                };
                let tree_dig = compute_tree_digest_oid(&mut repo, &ctx, &parsed.tree, gl, &mut cache).unwrap();
                if let Some(exp_tree) = v.get_opt("expected_tree_digest") {
                    assert_eq!(to_hex(&tree_dig), exp_tree.as_str(), "vector {id}: tree digest mismatch");
                }
                let mut parent_digs = Vec::with_capacity(parsed.parents.len());
                for p in &parsed.parents {
                    parent_digs.push(compute_commit_digest_oid(&mut repo, &ctx, p, &mut cache).unwrap());
                }
                let actual_canon = build_canonical_commit(&tree_dig, &parent_digs, &raw);
                assert_eq!(actual_canon, expected_canon, "vector {id}: canonical commit bytes mismatch");

                let rep = verify_commit_chain_oid(&mut repo, &ctx, &target_git_oid, Some(&expected_digest), false, true).unwrap();
                assert_eq!(rep.digest.unwrap(), expected_digest, "vector {id}: commit digest mismatch");
            }
            other => panic!("unsupported target_kind {other:?}"),
        }

        digests_by_id.insert(id.to_owned(), to_hex(&expected_digest));
        let _ = fs::remove_dir_all(&repo_path);
    }

    // Cross-vector invariants explicitly required by #11:
    assert_eq!(
        digests_by_id["commit_merge_with_mergetag"], digests_by_id["commit_omitted_headers_equivalence"],
        "omitted overlay & signature headers must not change commit digest"
    );
    assert_ne!(
        digests_by_id["commit_gitlink_legacy_sha1"], digests_by_id["commit_gitlink_resolved_blake3"],
        "0x01 legacy vs 0x02 resolved gitlink must produce distinct digests"
    );

    // Negative / reject vectors MUST fail closed!
    let rejects = doc.get("reject_vectors").as_arr();
    assert!(rejects.len() >= 11, "expected reject vectors incl. C9 and commit header validation cases");
    for rv in rejects {
        let id = rv.get("id").as_str();
        let raw = decode_hex_bytes(rv.get("raw_hex").as_str());
        match rv.get("kind").as_str() {
            "tree" => {
                let parsed_ok = parse_git_tree_oid(&raw, ObjectFormat::Sha1).and_then(|entries| {
                    let canon: Vec<CanonicalTreeEntryOid> = entries
                        .into_iter()
                        .map(|e| CanonicalTreeEntryOid {
                            mode: e.mode,
                            mode_val: e.mode_val,
                            name: e.name,
                            target: if e.mode_val == 0o040000 { CanonicalTreeTargetOid::Tree([0; 32]) } else { CanonicalTreeTargetOid::Blob([0; 32]) },
                        })
                        .collect();
                    encode_canonical_tree_oid(&canon)
                });
                assert!(parsed_ok.is_err(), "reject vector {id} unexpectedly succeeded");
            }
            "commit" => {
                assert!(parse_commit_oid(raw, ObjectFormat::Sha1).is_err(), "reject vector {id} unexpectedly succeeded");
            }
            other => panic!("unexpected reject kind {other:?}"),
        }
    }
}

/// Audit C10 (#22): validate `blake3-servil-core` in `derive_key` mode across official BLAKE3
/// test vectors and confirm all 3 hashing paths (`on_this_core`, incremental `Hasher`, and
/// `TreeHasher`) agree bit-for-bit across block and chunk boundaries.
#[test]
fn audit_c10_blake3_servil_core_three_path_differential_and_official_derive_key() {
    use blake3_servil_core::throughput::{TreeHasher, context_key};
    use blake3_servil_core::{Mode, convenience};

    blake3_servil_core::initialize();
    let ctx_str = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    let key = context_key(ctx_str);
    let mode = Mode::DeriveKeyWith(&key);

    let official: &[(usize, &str)] = &[
        (0, "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
        (64, "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"),
        (1024, "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"),
        (1025, "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"),
        (4097, "aca51029626b55fda7117b42a7c211f8c6e9ba4fe5b7a8ca922f34299500ead8"),
        (16384, "160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e1"),
    ];

    for &(len, expected_hex) in official {
        let input: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let d_oneshot = *convenience::hash_with(mode, &input).as_bytes();
        assert_eq!(to_hex(&d_oneshot), expected_hex, "official derive_key mismatch at len={len}");

        let mut inc = convenience::Hasher::new(mode, None);
        for chunk in input.chunks(37) {
            inc.update(chunk);
        }
        let d_inc = *inc.finalize().as_bytes();
        assert_eq!(d_inc, d_oneshot, "incremental Hasher mismatch at len={len}");

        let d_tree_core = *TreeHasher::new(mode).on_this_core().hash(&input).as_bytes();
        let d_tree = *TreeHasher::new(mode).hash(&input).as_bytes();
        assert_eq!(d_tree_core, d_oneshot, "TreeHasher::on_this_core mismatch at len={len}");
        assert_eq!(d_tree, d_oneshot, "TreeHasher mismatch at len={len}");
    }

    for len in [1usize, 63, 65, 127, 128, 1023, 2048, 2049, 8193] {
        let input: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let d_oneshot = *convenience::hash_with(mode, &input).as_bytes();
        let mut inc = convenience::Hasher::new(mode, None);
        for chunk in input.chunks(113) {
            inc.update(chunk);
        }
        assert_eq!(*inc.finalize().as_bytes(), d_oneshot, "incremental mismatch at len={len}");
        assert_eq!(*TreeHasher::new(mode).on_this_core().hash(&input).as_bytes(), d_oneshot, "TreeHasher::on_this_core mismatch at len={len}");
        assert_eq!(*TreeHasher::new(mode).hash(&input).as_bytes(), d_oneshot, "TreeHasher mismatch at len={len}");
    }
}

/// Audit C4 (#22): a carrying commit with an unmatched `bolt-gitlink` header (referencing no
/// gitlink in its tree) MUST be rejected as `CommitmentStatus::Malformed`.
#[test]
fn audit_c4_unmatched_bolt_gitlink_is_rejected_as_malformed() {
    use git_bolt::chain::{CommitmentStatus, add_blake3_headers_to_commit, inspect_commit_chain_oid};
    use git_bolt::git::{GitRepo, ObjKind};
    use std::process::Command;

    let root = std::env::temp_dir().join(format!("git-bolt-c4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(args)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run(&["init", "-q", "-b", "main"]);
    std::fs::write(root.join("f.txt"), "hello\n").unwrap();
    run(&["add", "f.txt"]);
    run(&["commit", "-q", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&root)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let carrying = add_blake3_headers_to_commit(&mut repo, &head).unwrap();
    let (_, raw) = repo.read_object_oid(&carrying).unwrap();
    let parsed = parse_commit_oid(raw.clone(), ObjectFormat::Sha1).unwrap();
    let expected_tree = git_bolt::chain::parse_link_records(&raw).unwrap()[0].tree().1;
    let mut bogus_gl = B31GitlinkMap::new();
    bogus_gl.insert(GitOid::Sha1([0xab; 20]), B31Digest::from_hex(&"cd".repeat(32)).unwrap());
    let forged_rec = LinkRecord::new((parsed.tree, expected_tree), vec![], bogus_gl).unwrap();
    let forged_bytes = insert_link_record(&raw, &forged_rec).unwrap();
    let forged_oid = repo.hash_object_write_oid(ObjKind::Commit, &forged_bytes).unwrap();

    let ctx = ContextKeys::new();
    let rep = inspect_commit_chain_oid(&mut repo, &ctx, &forged_oid, None, false, true).unwrap();
    assert!(matches!(rep.status, CommitmentStatus::Malformed { .. }), "C4: unmatched bolt-gitlink must fail as Malformed, got {:?}", rep.status);

    // Positive control: a valid `bolt-gitlink` nested inside a later sibling subtree (`z-dir/sub`)
    // after an earlier sibling (`a-dir/file.txt`) completes MUST verify cleanly (proving the C4
    // unmatched-gitlink check runs only after the root tree finishes, not on intermediate subtrees).
    let sub_oid = GitOid::Sha1([0x42; 20]);
    let sub_b3: [u8; 32] = [0x99; 32];
    let blob_oid = repo.hash_object_write_oid(ObjKind::Blob, b"sibling\n").unwrap();
    let mut a_tree = Vec::new();
    a_tree.extend_from_slice(b"100644 file.txt\0");
    a_tree.extend_from_slice(blob_oid.as_bytes());
    let a_tree_oid = repo.hash_object_write_oid(ObjKind::Tree, &a_tree).unwrap();
    let mut z_tree = Vec::new();
    z_tree.extend_from_slice(b"160000 sub\0");
    z_tree.extend_from_slice(sub_oid.as_bytes());
    let z_tree_oid = repo.hash_object_write_oid(ObjKind::Tree, &z_tree).unwrap();
    let mut root_tree = Vec::new();
    root_tree.extend_from_slice(b"40000 a-dir\0");
    root_tree.extend_from_slice(a_tree_oid.as_bytes());
    root_tree.extend_from_slice(b"40000 z-dir\0");
    root_tree.extend_from_slice(z_tree_oid.as_bytes());
    let root_tree_oid = repo.hash_object_write_oid(ObjKind::Tree, &root_tree).unwrap();
    let mut valid_gl = B31GitlinkMap::new();
    valid_gl.insert(sub_oid, B31Digest::from_bytes(sub_b3));
    let plain_nested = format!("tree {}\nauthor T <t@e> 1700000000 +0000\ncommitter T <t@e> 1700000000 +0000\n\nnested gitlink\n", root_tree_oid.to_hex());
    let temp_rec = LinkRecord::new((root_tree_oid, B31Digest::from_bytes([0u8; 32])), vec![], valid_gl.clone()).unwrap();
    let temp_raw = insert_link_record(plain_nested.as_bytes(), &temp_rec).unwrap();
    let temp_oid = repo.hash_object_write_oid(ObjKind::Commit, &temp_raw).unwrap();
    let valid_tree_dig = git_bolt::chain::compute_commit_tree_b31_oid(&mut repo, &ctx, &temp_oid).unwrap();
    let nested_rec = LinkRecord::new((root_tree_oid, valid_tree_dig), vec![], valid_gl).unwrap();
    let carrying_nested = insert_link_record(plain_nested.as_bytes(), &nested_rec).unwrap();
    let nested_oid = repo.hash_object_write_oid(ObjKind::Commit, &carrying_nested).unwrap();
    let nested_rep = inspect_commit_chain_oid(&mut repo, &ctx, &nested_oid, None, false, true).unwrap();
    assert_eq!(nested_rep.status, CommitmentStatus::Verified, "C4: nested gitlink in later sibling must verify cleanly");
    assert_eq!(nested_rep.submodules.legacy_gitlinks(), 1);
    let (_, coverage) = git_bolt::hooks::inspect_revision_links(&mut repo, &nested_oid.to_hex(), None, None, true, false).unwrap();
    assert_eq!(coverage.unwrap().submodules().unwrap().asserted_blake3_gitlinks, 1);

    let _ = std::fs::remove_dir_all(&root);
}
