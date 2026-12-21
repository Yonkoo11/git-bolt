//! L3 differential conformance (#30): canonical bytes computed by the Lean
//! model (`lean/TestVectors.lean`, regenerated and diffed in CI) must match
//! the shipped Rust `build_canonical_commit` byte-for-byte, so the proved
//! model cannot drift from the code.

include!("../tools/require_nextest.rs");

use git_bolt::anchor::parse_anchor_tag_object;
use git_bolt::canonical::{
    CanonicalTreeEntryOid, CanonicalTreeTargetOid, GitlinkTargetOid, H3Digest, build_canonical_commit, build_canonical_commit_v3, encode_canonical_tree_oid,
};
use git_bolt::git::{GitOid, ObjKind, ObjectFormat, parse_commit_tree_and_parents_oid};
use git_bolt::hex::{decode_lower_hex, extract_digest_pin_from_refname, to_hex};
use git_bolt::notebook::Notebook;
use git_bolt::pins::validate_remote_spec;
use std::fs;

fn unescape(s: &str) -> Vec<u8> {
    let inner = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')).expect("quoted string");
    let mut out = Vec::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next().expect("escape") {
                'n' => out.push(b'\n'),
                'r' => out.push(b'\r'),
                't' => out.push(b'\t'),
                '\\' => out.push(b'\\'),
                '"' => out.push(b'"'),
                other => panic!("unsupported escape \\{other}"),
            }
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

#[test]
fn lean_model_canonical_bytes_match_rust() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/lean/test-vectors.txt");
    let text = fs::read_to_string(path).expect("lean/test-vectors.txt (generate: cd lean && lake env lean --run TestVectors.lean > test-vectors.txt)");
    let mut canon_cases = 0usize;
    let mut anchor_cases = 0usize;
    let mut hdr_cases = 0usize;
    let mut pin_cases = 0usize;
    let mut nb_cases = 0usize;
    let mut nb_merge_cases = 0usize;
    let mut remote_spec_cases = 0usize;
    let mut tree_cases = 0usize;
    let mut link_cases = 0usize;
    let mut v3_mergetag_cases = 0usize;
    let mut v3_seen: std::collections::BTreeMap<String, Vec<u8>> = std::collections::BTreeMap::new();
    let mut id = String::new();
    let mut oid_len = 40usize;
    let mut allow_custom = false;
    let mut tree = [0u8; 32];
    let mut parents: Vec<[u8; 32]> = Vec::new();
    let mut raw: Vec<u8> = Vec::new();
    let mut obs: Vec<(ObjKind, GitOid, [u8; 32])> = Vec::new();
    let mut tree_entries: Vec<CanonicalTreeEntryOid> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("ANCHOR_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("COMMIT_HDR_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("PIN_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("NOTEBOOK_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("NOTEBOOK_MERGE_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("REMOTE_SPEC_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("LINK_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("V3_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("LINK_CURRENT ") {
            let fmt = if oid_len == 40 { ObjectFormat::Sha1 } else { ObjectFormat::Sha256 };
            let (parsed, records) = git_bolt::chain::parse_commit_links_oid(raw.clone(), fmt).unwrap();
            assert_eq!(records.len(), 1);
            let current = records[0].matches(&parsed);
            assert_eq!(current.to_string(), rest, "{id}: v3 structural coverage");
            link_cases += 1;
        } else if let Some(rest) = line.strip_prefix("TREE_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("TREE_ENTRIES ") {
            tree_entries = if rest == "-" {
                Vec::new()
            } else {
                rest.split(';')
                    .map(|item| {
                        let p: Vec<&str> = item.split(',').collect();
                        assert_eq!(p.len(), 3, "TREE_ENTRIES item {item}");
                        let mode_val = u32::from_str_radix(p[0], 8).expect("octal mode");
                        let (kind, hex) = p[2].split_once(':').expect("kind:hex");
                        let target = match kind {
                            "blob" => CanonicalTreeTargetOid::Blob(decode_lower_hex::<32>(hex).unwrap()),
                            "tree" => CanonicalTreeTargetOid::Tree(decode_lower_hex::<32>(hex).unwrap()),
                            "gl1" => CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::LegacySha1(decode_lower_hex::<20>(hex).unwrap())),
                            "gl2" => CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::Blake3(decode_lower_hex::<32>(hex).unwrap())),
                            "gl3" => CanonicalTreeTargetOid::Gitlink(GitlinkTargetOid::LegacySha256(decode_lower_hex::<32>(hex).unwrap())),
                            other => panic!("unsupported tree target kind {other}"),
                        };
                        CanonicalTreeEntryOid { mode: p[0].as_bytes().to_vec(), mode_val, name: p[1].as_bytes().to_vec(), target }
                    })
                    .collect()
            };
        } else if let Some(rest) = line.strip_prefix("ALLOW_CUSTOM ") {
            allow_custom = rest == "true";
        } else if let Some(rest) = line.strip_prefix("OBS ") {
            obs = rest
                .split(';')
                .filter(|s| !s.is_empty())
                .map(|item| {
                    let parts: Vec<&str> = item.split(',').collect();
                    assert_eq!(parts.len(), 3, "OBS tuple {item}");
                    let kind = match parts[0] {
                        "blob" => ObjKind::Blob,
                        "tree" => ObjKind::Tree,
                        "commit" => ObjKind::Commit,
                        "tag" => ObjKind::Tag,
                        other => panic!("unsupported OBS kind {other}"),
                    };
                    (kind, GitOid::from_hex_auto(parts[1]).unwrap(), decode_lower_hex::<32>(parts[2]).unwrap())
                })
                .collect();
        } else if let Some(rest) = line.strip_prefix("OID_LEN ") {
            oid_len = rest.parse().expect("OID_LEN integer");
        } else if let Some(rest) = line.strip_prefix("TREE ") {
            tree = decode_lower_hex::<32>(rest).unwrap();
        } else if let Some(rest) = line.strip_prefix("PARENTS ") {
            parents = if rest == "-" { Vec::new() } else { rest.split(',').map(|h| decode_lower_hex::<32>(h).unwrap()).collect() };
        } else if let Some(rest) = line.strip_prefix("RAW ") {
            raw = unescape(rest);
        } else if let Some(rest) = line.strip_prefix("EXPECTED ") {
            let expected = unescape(rest);
            let actual = build_canonical_commit(&tree, &parents, &raw);
            assert_eq!(actual, expected, "L3 canonical case {id}: Lean model and Rust build_canonical_commit disagree");
            canon_cases += 1;
        } else if let Some(rest) = line.strip_prefix("V3_EXPECTED ") {
            let expected = unescape(rest);
            let tree_h3 = H3Digest::from_hex(&to_hex(&tree)).unwrap();
            let parent_h3s: Vec<H3Digest> = parents.iter().map(|p| H3Digest::from_hex(&to_hex(p)).unwrap()).collect();
            let actual = build_canonical_commit_v3(&tree_h3, &parent_h3s, &raw);
            assert_eq!(actual, expected, "L3 v3 canonical case {id}: Lean model and Rust build_canonical_commit_v3 disagree");
            v3_seen.insert(id.clone(), actual);
            v3_mergetag_cases += 1;
        } else if let Some(rest) = line.strip_prefix("ANCHOR_EXPECTED ") {
            let actual = match parse_anchor_tag_object(&raw) {
                Err(_) => "ERR".to_owned(),
                Ok(parsed) => {
                    let td = parsed.tree_digest.map(|d| to_hex(d.as_bytes())).unwrap_or_else(|| "-".to_owned());
                    let cd = parsed.commit_digest.map(|d| to_hex(d.as_bytes())).unwrap_or_else(|| "-".to_owned());
                    format!("OK {} {} {}", parsed.inner_name, td, cd)
                }
            };
            assert_eq!(actual, rest, "L3 anchor case {id}: Lean model and Rust parse_anchor_tag_object disagree");
            anchor_cases += 1;
        } else if let Some(rest) = line.strip_prefix("COMMIT_HDR_EXPECTED ") {
            let fmt = match oid_len {
                40 => ObjectFormat::Sha1,
                64 => ObjectFormat::Sha256,
                other => panic!("unsupported OID_LEN {other}"),
            };
            let actual = match parse_commit_tree_and_parents_oid(&raw, fmt) {
                Err(_) => "ERR".to_owned(),
                Ok((t, ps)) => {
                    let pstr = if ps.is_empty() { "-".to_owned() } else { ps.iter().map(|p| p.to_hex()).collect::<Vec<_>>().join(",") };
                    format!("OK {} {pstr}", t.to_hex())
                }
            };
            assert_eq!(actual, rest, "L3 commit header case {id}: Lean model and Rust parse_commit_tree_and_parents_oid disagree");
            hdr_cases += 1;
        } else if let Some(rest) = line.strip_prefix("PIN_EXPECTED ") {
            let refname = std::str::from_utf8(&raw).expect("UTF-8 pin refname");
            let actual = match extract_digest_pin_from_refname(refname) {
                Err(_) => "ERR".to_owned(),
                Ok(None) => "NONE".to_owned(),
                Ok(Some(d)) => format!("OK {}", to_hex(d.as_bytes())),
            };
            assert_eq!(actual, rest, "L3 pin case {id}: Lean model and Rust extract_digest_pin_from_refname disagree");
            pin_cases += 1;
        } else if let Some(rest) = line.strip_prefix("NOTEBOOK_EXPECTED ") {
            let text_raw = std::str::from_utf8(&raw).expect("UTF-8 notebook raw");
            let actual = match Notebook::parse(text_raw) {
                Err(_) => "ERR".to_owned(),
                Ok(nb) => {
                    let mut parts = rest.splitn(3, ' ');
                    let _tag = parts.next();
                    let _cnt = parts.next();
                    let expected_map = parts.next().unwrap_or("-");
                    let mut rebuilt = Vec::new();
                    if expected_map != "-" {
                        for item in expected_map.split(';') {
                            let f: Vec<&str> = item.split(',').collect();
                            let kind = match f[0] {
                                "blob" => ObjKind::Blob,
                                "tree" => ObjKind::Tree,
                                "commit" => ObjKind::Commit,
                                other => panic!("unexpected kind {other}"),
                            };
                            let oid = GitOid::from_hex_auto(f[1]).unwrap();
                            let got = nb.get(kind, &oid).map(|d| to_hex(&d));
                            assert_eq!(got.as_deref(), Some(f[2]), "L3 notebook case {id}: mapping mismatch for {item}");
                            rebuilt.push(item.to_owned());
                        }
                    }
                    let rendered = if rebuilt.is_empty() { "-".to_owned() } else { rebuilt.join(";") };
                    format!("OK {} {rendered}", nb.len())
                }
            };
            assert_eq!(actual, rest, "L3 notebook case {id}: Lean model and Rust Notebook::parse disagree");
            nb_cases += 1;
        } else if let Some(rest) = line.strip_prefix("NOTEBOOK_MERGE_EXPECTED ") {
            let text_raw = std::str::from_utf8(&raw).expect("UTF-8 notebook base");
            let mut nb = Notebook::parse(text_raw).expect("valid base notebook");
            let before = nb.clone();
            let actual = match nb.merge_observations(&obs) {
                Err(_) => {
                    assert_eq!(nb, before, "L3 notebook merge case {id}: failed merge mutated Notebook");
                    "ERR".to_owned()
                }
                Ok((added, matched)) => {
                    let mut parts = rest.splitn(5, ' ');
                    let (_t, _a, _m, _l) = (parts.next(), parts.next(), parts.next(), parts.next());
                    let expected_map = parts.next().unwrap_or("-");
                    let mut rebuilt = Vec::new();
                    if expected_map != "-" {
                        for item in expected_map.split(';') {
                            let f: Vec<&str> = item.split(',').collect();
                            let kind = match f[0] {
                                "blob" => ObjKind::Blob,
                                "tree" => ObjKind::Tree,
                                "commit" => ObjKind::Commit,
                                other => panic!("unexpected kind {other}"),
                            };
                            let oid = GitOid::from_hex_auto(f[1]).unwrap();
                            let got = nb.get(kind, &oid).map(|d| to_hex(&d));
                            assert_eq!(got.as_deref(), Some(f[2]), "L3 notebook merge case {id}: mapping mismatch for {item}");
                            rebuilt.push(item.to_owned());
                        }
                    }
                    let rendered = if rebuilt.is_empty() { "-".to_owned() } else { rebuilt.join(";") };
                    format!("OK {added} {matched} {} {rendered}", nb.len())
                }
            };
            assert_eq!(actual, rest, "L3 notebook merge case {id}: Lean model and Rust Notebook::merge_observations disagree");
            nb_merge_cases += 1;
        } else if let Some(rest) = line.strip_prefix("REMOTE_SPEC_EXPECTED ") {
            let spec = std::str::from_utf8(&raw).expect("UTF-8 remote spec");
            let actual = if validate_remote_spec(spec, allow_custom).is_ok() { "OK" } else { "ERR" };
            assert_eq!(actual, rest, "L3 remote spec case {id}: Lean model and Rust validate_remote_spec disagree");
            remote_spec_cases += 1;
        } else if let Some(rest) = line.strip_prefix("TREE_EXPECTED ") {
            let actual_bytes = encode_canonical_tree_oid(&tree_entries).expect("valid tree entries");
            assert_eq!(to_hex(&actual_bytes), rest, "L3 tree case {id}: Lean model and Rust encode_canonical_tree_oid disagree");
            tree_cases += 1;
        }
    }
    assert_eq!(canon_cases, 11, "expected all 11 Lean L3 canonical cases");
    assert_eq!(anchor_cases, 9, "expected all 9 Lean L3 anchor tag cases");
    assert_eq!(hdr_cases, 8, "expected all 8 Lean L3 commit header cases");
    assert_eq!(pin_cases, 18, "expected all 18 Lean L3 digest-pin cases");
    assert_eq!(nb_cases, 10, "expected all 10 Lean L3 notebook parse cases");
    assert_eq!(nb_merge_cases, 5, "expected all 5 Lean L3 notebook merge cases");
    assert_eq!(remote_spec_cases, 18, "expected all 18 Lean L3 remote specifier cases");
    assert_eq!(tree_cases, 7, "expected all 7 Lean L3 canonical tree cases");
    assert_eq!(link_cases, 12, "expected all v3 direct link cases");
    assert_eq!(v3_mergetag_cases, 8, "expected all 8 Lean L3 v3 mergetag cases");
    assert_eq!(v3_seen["sha1_signed_mergetag"], v3_seen["sha256_compat_signed_mergetag"]);
    assert_eq!(v3_seen["sha1_empty_mergetag"], v3_seen["sha256_compat_empty_mergetag"]);
    assert_eq!(v3_seen["sha1_nested_mergetag"], v3_seen["sha256_compat_nested_mergetag"]);
    assert_eq!(v3_seen["sha1_bodyless_mergetag"], v3_seen["sha256_compat_bodyless_mergetag"]);
}
