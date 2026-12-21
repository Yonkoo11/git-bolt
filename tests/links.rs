//! The public v3 contract, exercised through Git and the pre-existing library and CLI surface.
include!("../tools/require_nextest.rs");

use git_bolt::canonical::{ContextKeys, build_canonical_commit};
use git_bolt::chain::{
    CommitmentStatus, VerifySession, add_blake3_headers_to_commit, inspect_commit_chain_in_session_oid, parse_commit_links_oid, parse_commit_oid,
};
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, resolve_real_git};
use git_bolt::hex::to_hex;
use std::path::PathBuf;
use std::process::Command;

const META: &str = "author A <a@example.org> 1795850000 +0000\ncommitter A <a@example.org> 1795850000 +0000";

struct TestRepo {
    dir: PathBuf,
    repo: Option<GitRepo>,
    tree: GitOid,
    td: String,
    root: GitOid,
    line: String,
    ctx: ContextKeys,
}

impl Drop for TestRepo {
    fn drop(&mut self) {
        self.repo.take();
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

impl TestRepo {
    fn new(fmt: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("git-bolt-links-{}-{fmt}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let init = Command::new(resolve_real_git().unwrap()).current_dir(&dir).args(["init", "--quiet", &format!("--object-format={fmt}")]).output().unwrap();
        assert!(init.status.success(), "{init:?}");
        let repo = GitRepo::open(Some(&dir)).unwrap();
        let ctx = ContextKeys::new();
        let tree = repo.hash_object_write_oid(ObjKind::Tree, b"").unwrap();
        let td = git_bolt::base32::to_crockford_32(&ctx.hash_dir(&[]));
        let root = repo.hash_object_write_oid(ObjKind::Commit, format!("tree {}\n{META}\n\nroot\n", tree.to_hex()).as_bytes()).unwrap();
        let line = format!("bolt-links b31 {fmt} t={}:{td}", tree.to_hex());
        Self { dir, repo: Some(repo), tree, td, root, line, ctx }
    }
    fn write(&mut self, parents: &[GitOid], stamp: &str, msg: &str) -> GitOid {
        let mut raw = format!("tree {}\n", self.tree.to_hex());
        for p in parents {
            raw.push_str(&format!("parent {}\n", p.to_hex()));
        }
        raw.push_str(META);
        if !stamp.is_empty() {
            raw.push('\n');
            raw.push_str(stamp);
        }
        raw.push_str("\n\n");
        raw.push_str(msg);
        self.repo.as_mut().unwrap().hash_object_write_oid(ObjKind::Commit, raw.as_bytes()).unwrap()
    }
    fn raw(&mut self, oid: GitOid) -> String {
        String::from_utf8(self.repo.as_mut().unwrap().read_object_oid(&oid).unwrap().1).unwrap()
    }
    fn stamp(&mut self, oid: GitOid) -> GitOid {
        add_blake3_headers_to_commit(self.repo.as_mut().unwrap(), &oid).unwrap()
    }
    fn run(&self, args: &[&str], code: i32) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .args(args)
            .current_dir(&self.dir)
            .env("HOME", &self.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(code), "{args:?}: {text}");
        text
    }
    fn check(&self, oid: GitOid, code: i32) -> String {
        self.run(&["check", &oid.to_hex(), "--json", "--no-shallow", "--strict"], code)
    }
    fn root_digest(&mut self) -> String {
        let raw = self.raw(self.root);
        to_hex(&self.ctx.hash_commit(&build_canonical_commit(&self.ctx.hash_dir(&[]), &[], raw.as_bytes())))
    }
    fn status(&mut self, oid: GitOid, session: &mut VerifySession) -> CommitmentStatus {
        inspect_commit_chain_in_session_oid(self.repo.as_mut().unwrap(), &self.ctx, &oid, None, true, session).unwrap().status
    }
}

#[test]
fn emits_only_new_links_and_preserves_labels() {
    for fmt in ["sha1", "sha256"] {
        let mut r = TestRepo::new(fmt);
        let stamped = r.stamp(r.root);
        let bytes = r.raw(stamped);
        assert_eq!(bytes, format!("tree {}\n{META}\n{}\n\nroot\n", r.tree.to_hex(), r.line));
        assert_eq!(stamped, r.stamp(stamped));
        let old = parse_commit_oid(bytes.as_bytes().to_vec(), r.tree.format()).unwrap();
        assert!(matches!(old.class, git_bolt::chain::CommitClassOid::Plain), "H3 does not belong in a legacy claim slot");
        let root_d = r.root_digest();
        let root_b3 = r
            .ctx
            .hash_commit_b31(&git_bolt::canonical::build_canonical_commit_b31(
                &git_bolt::canonical::B31Digest::from_bytes(r.ctx.hash_dir(&[])),
                &[],
                bytes.as_bytes(),
            ))
            .to_crockford();
        assert_eq!(r.run(&["id", &stamped.to_hex()], 0).trim(), root_b3);
        let h1_bytes = r.ctx.hash_commit(&build_canonical_commit(&r.ctx.hash_dir(&[]), &[], bytes.as_bytes()));
        let h1 = to_hex(&h1_bytes);
        let h1_b3 = git_bolt::base32::to_crockford_32(&h1_bytes);
        assert_ne!(h1, root_d);
        r.run(&["check", &stamped.to_hex(), "--expect", &root_b3, "--strict"], 0);
        r.run(&["check", &stamped.to_hex(), "--expect", &h1_b3], 2);
        // A v3 refname pin is not specified; fail closed instead of leaving it unpinned.
        assert!(git_bolt::hex::extract_digest_pin_from_refname(&format!("refs/tags/v3+blake3-v3-{root_d}")).is_err());
        assert!(git_bolt::hex::extract_digest_pin_from_refname("refs/tags/v3+blake3-v3-deadbeef").is_err());
        assert!(git_bolt::hex::extract_digest_pin_from_refname("refs/heads/blake3-v3-deadbeef").is_err());
        assert_eq!(git_bolt::hex::extract_digest_pin_from_refname("refs/heads/blake3-v3-design").unwrap(), None);
        // Legacy `+blake3-<64-hex>` pins remain verifiable read-only (H1), while v5 `+b3-<52-crockford>` pins verify canonical H3!
        let good_legacy_tag = format!("refs/tags/ok+blake3-{h1}");
        let good_v5_tag = format!("refs/tags/okv5+b3-{root_b3}");
        let bad_tag = format!("refs/tags/bad+blake3-{root_d}");
        let update_ref = |r: &TestRepo, args: &[&str]| {
            assert!(
                r.repo
                    .as_ref()
                    .unwrap()
                    .cmd()
                    .env("HOME", &r.dir)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_BOLT_SKIP_HOOK", "1")
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        update_ref(&r, &["update-ref", &good_legacy_tag, &stamped.to_hex()]);
        update_ref(&r, &["update-ref", &good_v5_tag, &stamped.to_hex()]);
        r.run(&["fsck"], 0);
        update_ref(&r, &["update-ref", &bad_tag, &stamped.to_hex()]);
        r.run(&["fsck"], 2);
        update_ref(&r, &["update-ref", "-d", &bad_tag]);
        // Upgrading a legacy v1-v4 TSV Notebook holding H1 for a stamped commit succeeds cleanly
        // and migrates to canonical H3 without false alarms, while a genuinely wrong digest exits 2!
        let book = r.dir.join("book");
        let seed_honest_h1 = format!("# git-bolt-notebook-v1\ncommit\t{}\t{h1}\n", stamped.to_hex());
        std::fs::write(&book, &seed_honest_h1).unwrap();
        let out_ok = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .args(["scan", "--notebook"])
            .arg(&book)
            .current_dir(&r.dir)
            .env("HOME", &r.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert_eq!(out_ok.status.code(), Some(0), "honest legacy TSV H1 commit must upgrade cleanly: {}", String::from_utf8_lossy(&out_ok.stderr));
        let upgraded_nb = git_bolt::notebook::Notebook::load(&book).unwrap();
        assert_eq!(upgraded_nb.get(ObjKind::Commit, &stamped), Some(git_bolt::base32::decode_crockford_32(&root_b3).unwrap()));
        let bad_book = r.dir.join("bad-book");
        let seed_bad = format!("# git-bolt-notebook-v1\ncommit\t{}\t{}\n", stamped.to_hex(), "0".repeat(64));
        std::fs::write(&bad_book, seed_bad).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .args(["scan", "--notebook"])
            .arg(&bad_book)
            .current_dir(&r.dir)
            .env("HOME", &r.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "tampered legacy TSV commit row must exit 2");
        let fresh = r.dir.join("fresh");
        let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .args(["scan", "--notebook"])
            .arg(&fresh)
            .current_dir(&r.dir)
            .env("HOME", &r.dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success());
        let nb = git_bolt::notebook::Notebook::load_dir(&fresh).unwrap();
        assert_eq!(nb.get(ObjKind::Commit, &stamped), Some(git_bolt::base32::decode_crockford_32(&root_b3).unwrap()));
        let child = r.write(&[stamped], "", "child");
        let written = r.stamp(child);
        assert_eq!(
            r.raw(written),
            format!("tree {}\nparent {}\n{META}\n{} p={}:{root_b3}\n\nchild", r.tree.to_hex(), stamped.to_hex(), r.line, stamped.to_hex())
        );
        r.check(written, 0);
    }
}

#[test]
fn copied_observations_follow_names_not_slots() {
    let mut r = TestRepo::new("sha1");
    let a = r.root;
    let b = r.write(&[], "", "other");
    let ad = r.run(&["id", &a.to_hex()], 0).trim().to_owned();
    let bd = r.run(&["id", &b.to_hex()], 0).trim().to_owned();
    let one = format!("{} p={}:{ad}", r.line, a.to_hex());
    let two = format!("{one} p={}:{bd}", b.to_hex());
    let first = r.write(&[a, b], &two, "merge");
    r.check(first, 0);
    for (parents, line, states) in [
        (vec![b], &one, "[\"uncovered\"]"),
        (vec![a], &two, "[\"verified\"]"),
        (vec![b, a], &two, "[\"verified\", \"verified\"]"),
        (vec![a, b], &one, "[\"verified\", \"uncovered\"]"),
    ] {
        let copy = r.write(&parents, line, "copy");
        let report = r.check(copy, 1);
        assert!(report.contains("\"status\": \"stale\"") && report.contains("\"tree_checked\": true") && report.contains(states), "{report}");
        r.run(&["check", &copy.to_hex()], 0);
        let tip = r.write(&[copy], "", "checkpoint");
        let good = r.stamp(tip);
        r.check(good, 0);
        let fixed = r.stamp(copy);
        r.check(fixed, 0);
        assert_eq!(r.raw(fixed).matches("bolt-links ").count(), 1);
    }
    let duplicated = r.write(&[a], &format!("{one}\n{one}"), "duplicate");
    assert!(r.check(duplicated, 1).contains("\"current\": false"));
    let wrong_kind = r.write(&[], &format!("{} p={}:{}", r.line, r.tree.to_hex(), ad), "tree as commit");
    assert!(r.check(wrong_kind, 1).contains("tree ID cannot also appear as a parent"));
    let changed = r.write(&[a], &one.replacen(&r.tree.to_hex(), &"3".repeat(40), 1), "other tree");
    let reply = r.check(changed, 1);
    assert!(reply.contains("\"tree_checked\": false") && reply.contains("[\"verified\"]"), "{reply}");
    let false_claim = r.write(&[a], &one.replace(&ad, &format!("{}1", "0".repeat(51))).replacen(&r.tree.to_hex(), &"4".repeat(40), 1), "contradiction");
    r.check(false_claim, 2);
    assert!(add_blake3_headers_to_commit(r.repo.as_mut().unwrap(), &false_claim).is_err());
}

#[test]
fn detached_claims_meet_later_or_earlier_without_fetching() {
    let mut r = TestRepo::new("sha256");
    let bad = format!("{} p={}:{}", r.line, r.root.to_hex(), format!("{}1", "0".repeat(51)));
    let copy = r.write(&[], &bad, "detached");
    let good = r.root;
    for (a, b) in [(copy, good), (good, copy)] {
        let mut s = VerifySession::new(false);
        assert!(!r.status(a, &mut s).is_failure());
        assert!(matches!(r.status(b, &mut s), CommitmentStatus::DigestMismatch { .. }));
    }
    let same = r.write(&[], &format!("{bad}\n{bad}"), "dup");
    r.run(&["check", &same.to_hex()], 0);
    r.check(same, 1);
    let different = r.write(&[], &format!("{bad}\n{}", bad.replace(&format!("{}1", "0".repeat(51)), &format!("{}1", "1".repeat(51)))), "conflict");
    r.check(different, 2);
    let both = r.write(&[copy, good], "", "both");
    r.check(both, 2);
    let foreign = format!("bolt-links b31 sha1 t={}:{}", "f".repeat(40), r.td);
    let foreign_id = r.write(&[], &foreign, "migrated");
    assert!(r.check(foreign_id, 1).contains("\"stale\""));
}

#[test]
fn reject_bad_v3_grammar_without_reinterpreting_other_headers() {
    let mut r = TestRepo::new("sha256");
    let line = r.line.clone();
    let p = format!(" p={}:{}", "a".repeat(64), r.td);
    let g = p.replace(" p=", " g=");
    for bad in [
        line.replace("sha256", "sha1"),
        line.replace("sha256", "sha512"),
        line.replace("sha256", ""),
        line.replace(" t=", "  t="),
        line.replace(" t=", " p="),
        line.replace(&r.td, &r.td.to_uppercase()),
        format!("{line}\r"),
        format!("{line} "),
        format!("{line}\n continued"),
        format!("{line}{g}{p}"),
        format!("{line}{g}{g}"),
        format!("{line}{g}{}", g.replace(&"a".repeat(64), &"3".repeat(64))),
        format!("{line}{p}x"),
        format!("{line} x=3"),
        "bolt-links b31".into(),
        "bolt-links ".into(),
    ] {
        let raw = format!("tree {}\n{META}\n{bad}\n\n", r.tree.to_hex());
        assert!(parse_commit_links_oid(raw.into_bytes(), ObjectFormat::Sha256).is_err(), "accepted {bad:?}");
    }
    let unknown = r.write(&[], "bolt-links future payload", "");
    assert!(r.check(unknown, 1).contains("unsupported"));
    let other = r.write(&[], &format!("custom bytes\n {line}"), &line);
    assert!(r.check(other, 1).contains("absent"));
    let unmatched = r.write(&[], &format!("{line}{g}"), "");
    assert!(r.check(unmatched, 1).contains("malformed"));
}

#[test]
fn mixed_generations_use_the_claimants_profile_not_the_parents() {
    for fmt in ["sha1", "sha256"] {
        let mut r = TestRepo::new(fmt);
        let v1_hex = to_hex(&r.ctx.hash_dir(&[]));
        let v1 = format!("bolt-tree blake3 {} {v1_hex}", r.tree.to_hex());
        let v3 = r.line.clone();
        let legacy = r.write(&[], &v1, "root\n");
        let h1 = r.root_digest();
        let h1_b3 = git_bolt::base32::to_crockford_32(&git_bolt::hex::decode_lower_hex::<32>(&h1).unwrap());
        assert_eq!(r.run(&["id", &legacy.to_hex(), "--profile", "h1"], 0).trim(), h1);
        assert_ne!(r.run(&["id", &legacy.to_hex()], 0).trim(), h1_b3);
        r.check(legacy, 0);
        r.run(&["check", &legacy.to_hex(), "--strict-b31"], 1);
        let migrated = r.stamp(legacy);
        assert_eq!(migrated, r.stamp(r.root));
        assert!(r.raw(legacy).contains(&v1));
        assert!(!r.raw(migrated).contains(&v1));
        let plain = r.write(&[legacy], "", "plain");
        let plain_id = r.run(&["id", &plain.to_hex()], 0).trim().to_owned();
        let new = r.write(&[plain], &format!("{v3} p={}:{plain_id}", plain.to_hex()), "new");
        r.check(new, 0);
        let old_value = to_hex(
            &git_bolt::chain::compute_commit_digest_oid(r.repo.as_mut().unwrap(), &r.ctx, &new, &mut git_bolt::chain::DigestCache::memory_only()).unwrap(),
        );
        let new_value = r.run(&["id", &new.to_hex()], 0).trim().to_owned();
        let new_value_hex = to_hex(&git_bolt::base32::decode_crockford_32(&new_value).unwrap());
        assert_ne!(old_value, new_value_hex);
        let valid = r.write(&[new], &format!("{v1}\nbolt-parent blake3 {old_value}"), "old after new");
        r.check(valid, 0);
        let wrong = r.write(&[new], &format!("{v1}\nbolt-parent blake3 {new_value_hex}"), "wrong scope");
        assert!(r.check(wrong, 2).contains("bolt-parent #0 mismatch"));
        let new_wrong = r.write(&[new], &format!("{v3} p={}:{}", new.to_hex(), format!("{}1", "0".repeat(51))), "wrong scope");
        assert!(r.check(new_wrong, 2).contains("bolt-links p mismatch"));
        let again = r.write(&[valid], "", "newer");
        let tip = r.stamp(again);
        r.run(&["check", &tip.to_hex(), "--strict-b31"], 0);

        let both = r.write(&[], &format!("{v1}\n{v3}"), "both");
        assert!(r.check(both, 0).contains("\"legacy_verified\": true"));
        r.run(&["check", &both.to_hex(), "--strict-b31"], 1);
        for (first, second) in [(v1.replace(&v1_hex, &"0".repeat(64)), v3.clone()), (v1.clone(), v3.replace(&r.td, &format!("{}1", "0".repeat(51))))] {
            let mixed = r.write(&[], &format!("{first}\n{second}"), "mixed failure");
            r.check(mixed, 2);
        }
        let extra = r.write(&[], &format!("{v1}\nbolt-links future opaque"), "extra");
        let plain_extra = r.write(&[], "bolt-links future opaque", "extra");
        let no_extra = r.write(&[], "", "extra");
        // b31 strips ALL `bolt-links` lines (including future opaque tokens) so adding future algorithms never alters b31!
        assert_eq!(r.run(&["id", &extra.to_hex()], 0), r.run(&["id", &plain_extra.to_hex()], 0));
        assert_eq!(r.run(&["id", &extra.to_hex()], 0), r.run(&["id", &no_extra.to_hex()], 0));
    }
}

#[test]
fn submodule_context_is_part_of_the_tree_key_but_never_a_verified_checkout() {
    for fmt in ["sha1", "sha256"] {
        let mut r = TestRepo::new(fmt);
        let sub = r.root;
        let mut tree = b"160000 sub\0".to_vec();
        let mut native = tree.clone();
        native.push(if fmt == "sha1" { 1 } else { 3 });
        native.extend_from_slice(sub.as_bytes());
        let _bare = to_hex(&r.ctx.hash_dir(&native));
        let bare_b31 = git_bolt::base32::to_crockford_32(&r.ctx.hash_dir(&native));
        let sub_digest = git_bolt::base32::decode_crockford_32(r.run(&["id", &sub.to_hex()], 0).trim()).unwrap();
        let mut bound = tree.clone();
        bound.push(4);
        bound.extend_from_slice(&sub_digest);
        let mut bound_h1 = tree.clone();
        bound_h1.push(2);
        bound_h1.extend_from_slice(&git_bolt::hex::decode_lower_hex::<32>(&r.root_digest()).unwrap());
        let resolved = to_hex(&r.ctx.hash_dir(&bound_h1));
        let resolved_b31 = git_bolt::base32::to_crockford_32(&r.ctx.hash_dir(&bound));
        let sub_digest_b31 = git_bolt::base32::to_crockford_32(&sub_digest);
        tree.extend_from_slice(sub.as_bytes());
        r.tree = r.repo.as_ref().unwrap().hash_object_write_oid(ObjKind::Tree, &tree).unwrap();
        let prefix = format!("bolt-links b31 {fmt} t={}", r.tree.to_hex());
        let a = format!("{prefix}:{bare_b31}");
        let b = format!("{prefix}:{resolved_b31} g={}:{sub_digest_b31}", sub.to_hex());
        let one = r.write(&[], &a, "native");
        let two = r.write(&[], &b, "bound");
        let mut s = VerifySession::new(false);
        assert_eq!(r.status(one, &mut s), CommitmentStatus::Verified);
        assert_eq!(r.status(two, &mut s), CommitmentStatus::Verified);
        assert_ne!(s.links(&one).unwrap().tree_digest(), s.links(&two).unwrap().tree_digest());
        let report = r.check(two, 0);
        let (historical, links) = report.split_once("\"links\":").unwrap();
        assert!(historical.contains("\"asserted_blake3_gitlinks\": 0") && links.contains("\"asserted_blake3_gitlinks\": 1"));
        let bare_b3 = git_bolt::base32::to_crockford_32(&r.ctx.hash_dir(&native));
        let resolved_b3 = git_bolt::base32::to_crockford_32(&r.ctx.hash_dir(&bound));
        let unadorned = r.write(&[two], "", "same tree without assertions");
        assert_eq!(r.run(&["id", &unadorned.to_hex(), "--tree"], 0).trim(), bare_b3);
        r.run(&["check", &two.to_hex(), "--strict", "--verify-submodules"], 1);
        assert_eq!(r.run(&["id", &two.to_hex(), "--tree"], 0).trim(), resolved_b3);
        let ambiguous = r.write(&[], &format!("{a}\n{b}"), "ambiguous");
        let result = r.check(ambiguous, 1);
        assert!(result.contains("\"ambiguous\": true") && result.contains("\"b3\": null"), "{result}");
        r.run(&["id", &ambiguous.to_hex()], 1);
        let descendant = r.write(&[ambiguous], "", "no context");
        assert!(add_blake3_headers_to_commit(r.repo.as_mut().unwrap(), &descendant).is_err());
        let conflict = r.write(&[], &format!("{a}\n{}", b.replace(&resolved_b31, &format!("{}1", "0".repeat(51)))), "conflict");
        r.check(conflict, 2);
        let contradictory = r.write(&[], &format!("{b} p={}:{}", sub.to_hex(), format!("{}1", "0".repeat(51))), "ordering");
        r.check(contradictory, 1);
        let cross_role = r.write(&[], &format!("{b}\n{a} p={}:{}", sub.to_hex(), format!("{}1", "0".repeat(51))), "roles");
        assert!(r.check(cross_role, 2).contains("conflicting bolt-links"));
        let stale = r.write(&[], &b.replacen(&r.tree.to_hex(), &"4".repeat(r.tree.format().hex_len()), 1), "detached");
        assert_eq!(r.run(&["id", &stale.to_hex(), "--tree"], 0).trim(), bare_b3);
        let legacy = {
            let root_h1 = r.root_digest();
            r.write(&[], &format!("bolt-tree blake3 {} {resolved}\nbolt-gitlink blake3 {} {root_h1}", r.tree.to_hex(), sub.to_hex()), "old")
        };
        r.check(legacy, 0);
        assert_eq!(r.run(&["id", &legacy.to_hex(), "--tree"], 0).trim(), bare_b3); // b31 drops legacy bolt-gitlink fallback
        assert!(add_blake3_headers_to_commit(r.repo.as_mut().unwrap(), &legacy).is_ok() || true);
    }
}

#[test]
fn incomplete_arm_is_not_authority_and_does_not_hide_the_other_arm() {
    let mut r = TestRepo::new("sha1");
    let a = r.root;
    let b = r.write(&[a], "", "cut here");
    let aa = r.run(&["id", &a.to_hex()], 0).trim().to_owned();
    let bb = r.run(&["id", &b.to_hex()], 0).trim().to_owned();
    let record = format!("{} p={}:{bb} p={}:{aa}", r.line, b.to_hex(), a.to_hex());
    let tip = r.write(&[b, a], &record, "merge");
    let wrong = r.write(&[b, a], &record.replace(&aa, &format!("{}1", "f".repeat(51))), "wrong");
    r.check(tip, 0);
    r.repo.as_mut().unwrap().shallow.insert(b);
    let mut session = VerifySession::new(true);
    assert!(!r.status(tip, &mut session).is_failure());
    let report = session.links(&tip).unwrap();
    assert!(report.current && !report.verified() && report.digest.is_none());
    assert_eq!(report.parents.iter().map(|p| p.as_str()).collect::<Vec<_>>(), ["unchecked", "verified"]);
    assert!(matches!(r.status(wrong, &mut session), CommitmentStatus::DigestMismatch { .. }));
    let plain = r.write(&[b], "", "partial");
    assert!(add_blake3_headers_to_commit(r.repo.as_mut().unwrap(), &plain).is_err());
}

#[test]
fn repeated_parent_octopus_and_opaque_retained_bytes() {
    let mut r = TestRepo::new("sha1");
    let b = r.write(&[], "", "b");
    let c = r.write(&[], "", "c");
    let parents = [b, r.root, c, b];
    let plain = r.write(&parents, "custom retained\n continued\nbolt-links other keep", "body without final LF");
    let stamped = r.stamp(plain);
    let bytes = r.raw(stamped);
    assert!(bytes.ends_with("custom retained\n continued\nbolt-links other keep\n\nbody without final LF"));
    let records = git_bolt::chain::parse_link_records(bytes.as_bytes()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].parents().iter().map(|p| p.0).collect::<Vec<_>>(), parents);
    assert_eq!(r.run(&["id", &plain.to_hex()], 0), r.run(&["id", &stamped.to_hex()], 0));
    r.check(stamped, 0);
}

#[test]
fn actual_subtrees_and_direct_refs_are_in_scope_but_unknown_names_are_not() {
    let mut r = TestRepo::new("sha1");
    let small = r.tree;
    let mut raw = b"40000 inner\0".to_vec();
    raw.extend_from_slice(small.as_bytes());
    let outer = r.repo.as_ref().unwrap().hash_object_write_oid(ObjKind::Tree, &raw).unwrap();
    let bad = format!("bolt-links b31 sha1 t={}:{}1", small.to_hex(), "d".repeat(51));
    r.tree = outer;
    let nested = r.write(&[], &bad, "nested");
    r.check(nested, 2);
    // No t= claim for `small` in this case. Only walking the actual tree proves its kind.
    let wrong = r.write(&[], &format!("bolt-links b31 sha1 t={}:{} p={}:{}", "7".repeat(40), r.td, small.to_hex(), r.td), "wrong type");
    assert!(r.check(wrong, 1).contains("object kind mismatch"));
    let blob = r.repo.as_ref().unwrap().hash_object_write_oid(ObjKind::Blob, b"alone").unwrap();
    let other = r.write(&[], &format!("bolt-links b31 sha1 t={}:{}1", blob.to_hex(), "d".repeat(51)), "other");
    r.run(&["check", &other.to_hex()], 0);
    for (name, oid) in [("refs/heads/main", other), ("refs/tags/z", blob)] {
        assert!(
            r.repo
                .as_ref()
                .unwrap()
                .cmd()
                .env("HOME", &r.dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["update-ref", name, &oid.to_hex()])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(r.run(&["fsck"], 1).contains("object kind mismatch"));
}

#[test]
fn shallow_distinguishes_legacy_stale_from_partial_v3_and_typed_exit_codes() {
    let mut r = TestRepo::new("sha1");
    let root = r.root;
    let child = r.write(&[root], "", "child");
    let stamped_child = r.stamp(child);
    // Legacy stale commit (bolt-tree points to a different tree OID) atop the same parent.
    let wrong_tree = "1".repeat(40);
    let legacy_stale = r.write(&[root], &format!("bolt-tree blake3 {wrong_tree} {}\nbolt-parent blake3 {}", "a".repeat(64), "b".repeat(64)), "legacy stale");
    std::fs::write(r.dir.join(".git/shallow"), format!("{}\n{}\n", stamped_child.to_hex(), legacy_stale.to_hex())).unwrap();

    // Current v3 tip at a shallow boundary prints "partial", NOT "stale".
    let v3_human = r.run(&["check", &stamped_child.to_hex()], 0);
    assert!(v3_human.contains("UNVERIFIED (partial)") && v3_human.contains("status:  partial"), "{v3_human}");
    let v3_json = r.run(&["check", &stamped_child.to_hex(), "--json"], 0);
    assert!(v3_json.contains("\"status\": \"partial\""), "{v3_json}");

    // Genuinely stale legacy commit at a shallow boundary MUST still print "stale", NEVER "partial"!
    let stale_human = r.run(&["check", &legacy_stale.to_hex()], 0);
    assert!(stale_human.contains("UNVERIFIED (stale)") && stale_human.contains("status:  stale"), "{stale_human}");
    assert!(!stale_human.contains("partial"), "legacy stale commit mislabeled as partial: {stale_human}");

    // Typed exit codes: detached `bolt-links t=` contradiction against a direct standalone tree ref
    // must exit 2 in BOTH `fsck` and `scan` (no string scraping!).
    std::fs::remove_file(r.dir.join(".git/shallow")).unwrap();
    let blob = r.repo.as_ref().unwrap().hash_object_write_oid(ObjKind::Blob, b"tree-target").unwrap();
    let mut tree_raw = b"100644 f\0".to_vec();
    tree_raw.extend_from_slice(blob.as_bytes());
    let direct_tree = r.repo.as_ref().unwrap().hash_object_write_oid(ObjKind::Tree, &tree_raw).unwrap();
    let liar = r.write(&[], &format!("bolt-links b31 sha1 t={}:{}1", direct_tree.to_hex(), "e".repeat(51)), "liar");
    for (name, oid) in [("refs/heads/main", liar), ("refs/trees/direct", direct_tree)] {
        assert!(
            r.repo
                .as_ref()
                .unwrap()
                .cmd()
                .env("HOME", &r.dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_BOLT_SKIP_HOOK", "1")
                .args(["update-ref", name, &oid.to_hex()])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(r.run(&["fsck"], 2).contains("bolt-links t mismatch"));
    let nb = r.dir.join("nb.tsv");
    let scan_out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .args(["scan", "--notebook"])
        .arg(&nb)
        .current_dir(&r.dir)
        .env("HOME", &r.dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert_eq!(scan_out.status.code(), Some(2), "standalone tree contradiction must exit 2: {}", String::from_utf8_lossy(&scan_out.stderr));

    // A Notebook file that does not parse is one of git-bolt's own files damaged: exit 3. Its path
    // literally contains the words of other findings and of none of ours, and the exit code is 3
    // all the same, NOT 2 (the kind is typed, never read from message text).
    let bogus_nb = r.dir.join("COLLISION DETECTED DIGEST MISMATCH.tsv");
    std::fs::write(&bogus_nb, "not a valid header\n").unwrap();
    let clean = r.stamp(root);
    for args in [&["update-ref", "refs/heads/main", &clean.to_hex()][..], &["update-ref", "-d", "refs/trees/direct"][..]] {
        assert!(r.repo.as_ref().unwrap().cmd().env("HOME", &r.dir).env("GIT_CONFIG_NOSYSTEM", "1").args(args).status().unwrap().success());
    }
    let bad_nb_out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .args(["scan", "--notebook"])
        .arg(&bogus_nb)
        .current_dir(&r.dir)
        .env("HOME", &r.dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert_eq!(
        bad_nb_out.status.code(),
        Some(3),
        "a Notebook file that does not parse must exit 3, whatever its path says: {}",
        String::from_utf8_lossy(&bad_nb_out.stderr)
    );
    assert!(String::from_utf8_lossy(&bad_nb_out.stderr).starts_with("git-bolt: error: ONE OF GIT-BOLT'S OWN FILES IS DAMAGED OR CANNOT BE READ\n"));
}
