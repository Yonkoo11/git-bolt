//! End-to-end differential and work-count tests. Use real object stores and
//! isolated Notebooks. No wall-clock thresholds or production trace switches.
#![cfg(any(unix, windows))]
include!("../tools/require_nextest.rs");

#[path = "support/reference.rs"]
mod reference;

use git_bolt::git::resolve_real_git;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);
struct Repo {
    root: PathBuf,
    repo: PathBuf,
    git: PathBuf,
    book: PathBuf,
    request: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn success(out: Output) -> String {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn shards(path: &Path) -> BTreeMap<String, Vec<u8>> {
    if path.is_file() {
        return BTreeMap::from([("flat".into(), fs::read(path).unwrap())]);
    }
    if !path.exists() {
        return BTreeMap::new();
    }
    let all = git_bolt::notebook::Notebook::load_dir(path).unwrap();
    let mut by_shard: BTreeMap<u8, git_bolt::notebook::Notebook> = BTreeMap::new();
    for (kind, oid, dig) in all.iter() {
        let _ = by_shard.entry(oid.as_bytes()[0]).or_default().check_and_record(kind, oid, dig);
    }
    by_shard.into_iter().map(|(b, nb)| (format!("{b:02x}.nb"), nb.encode_binary().unwrap())).collect()
}

impl Repo {
    fn new(format: &str) -> Self {
        let root = std::env::temp_dir().join(format!("gb-frontier-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&root).unwrap();
        let r = Self { repo: root.join("repo"), book: root.join("book"), request: root.join("requests"), git: resolve_real_git().unwrap(), root };
        fs::create_dir(&r.repo).unwrap();
        r.git(&["init", "-q", "-b", "main", &format!("--object-format={format}")]);
        r.git(&["config", "bolt.notebook", "true"]);
        r.git(&["config", "gc.auto", "0"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Count Git batch requests, not implementation-specific cache hits.
            fs::create_dir(r.root.join("temp")).unwrap();
            let shim = r.root.join("count-git");
            fs::write(
                &shim,
                br#"#!/bin/sh
case "$*" in
  *'cat-file --batch-command')
    # A deterministic storage race: after discovery but before the first info request.
    if test -s "$GB_REQUESTS.move"; then
      IFS= read -r file < "$GB_REQUESTS.move" && mv "$file" "$GB_REQUESTS.moved" && rm "$GB_REQUESTS.move" || exit 2
    fi
    # Record before forwarding: the reader may exit as soon as it receives
    # the final reply, and a trailing asynchronous log write would race it.
    while IFS= read -r line; do
      printf '%s\n' "$line" >> "$GB_REQUESTS" || exit 2
      printf '%s\n' "$line"
    done | "$GB_REAL" "$@" ;;
  *'cat-file --batch')
    while IFS= read -r line; do
      printf 'contents %s\n' "$line" >> "$GB_REQUESTS" || exit 2
      printf '%s\n' "$line"
    done | "$GB_REAL" "$@" ;;
  *) exec "$GB_REAL" "$@" ;;
esac
"#,
            )
            .unwrap();
            fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
        }
        r
    }
    fn cmd(&self, program: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.repo)
            .env("HOME", &self.root)
            .env("USERPROFILE", &self.root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.root.join("no-global"))
            .env("GIT_AUTHOR_NAME", "Fixture")
            .env("GIT_COMMITTER_NAME", "Fixture")
            .env("GIT_AUTHOR_EMAIL", "test@example.org")
            .env("GIT_COMMITTER_EMAIL", "test@example.org");
        cmd
    }
    fn git(&self, args: &[&str]) -> String {
        success(self.cmd(&self.git).args(args).output().unwrap())
    }
    fn bolt(&self) -> Command {
        let mut c = self.cmd(Path::new(env!("CARGO_BIN_EXE_git-bolt")));
        c.env_remove("GIT_BOLT_SKIP_HOOK").env_remove("GIT_BOLT_NO_NOTEBOOK").env_remove("GIT_BOLT_NO_CACHE").env("GIT_BOLT_NOTEBOOK", &self.book);
        #[cfg(unix)]
        c.env("TMPDIR", self.root.join("temp"))
            .env("GIT_BOLT_REAL_GIT", self.root.join("count-git"))
            .env("GB_REAL", &self.git)
            .env("GB_REQUESTS", &self.request);
        c
    }
    fn head(&self) -> String {
        self.git(&["rev-parse", "HEAD"])
    }
    fn commit(&self, msg: &str) -> String {
        self.git(&["add", "."]);
        self.git(&["commit", "-q", "--allow-empty", "-m", msg]);
        self.head()
    }
    fn packed(&self) -> String {
        fs::write(self.repo.join("file"), "contents").unwrap();
        let first = self.commit("root");
        self.commit("plain");
        self.git(&["gc", "--quiet"]);
        first
    }
    fn hook(&self, refs: &[(&str, &str)], cold: bool) -> Output {
        fs::write(&self.request, []).unwrap();
        let mut c = self.bolt();
        if cold {
            c.env("GIT_BOLT_NO_CACHE", "1").env("GIT_BOLT_NOTEBOOK", self.root.join("oracle"));
        }
        let mut p = c.args(["__hook-reference-transaction", "prepared"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        for (id, name) in refs {
            writeln!(p.stdin.as_mut().unwrap(), "{} {id} {name}", "0".repeat(id.len())).unwrap();
        }
        p.wait_with_output().unwrap()
    }
    fn visit(&self, id: &str) {
        success(self.hook(&[(id, "refs/heads/probe")], false));
    }
    fn reads(&self, ids: &[&str]) {
        #[cfg(unix)]
        {
            let lines = fs::read_to_string(&self.request).unwrap();
            let mut actual: Vec<_> = lines.lines().filter_map(|s| s.strip_prefix("contents ")).collect();
            actual.sort_unstable();
            let mut expected = ids.to_vec();
            expected.sort_unstable();
            assert_eq!(actual, expected, "unexpected Git object-body requests");
        }
        #[cfg(not(unix))]
        let _ = ids;
    }
    fn read_once(&self, oid: &str) {
        #[cfg(unix)]
        assert_eq!(fs::read_to_string(&self.request).unwrap().matches(&format!("contents {oid}\n")).count(), 1, "object-body reads of {oid}");
        #[cfg(not(unix))]
        let _ = oid;
    }
    fn read_again(&self, oid: &str) {
        #[cfg(unix)]
        assert!(fs::read_to_string(&self.request).unwrap().lines().any(|s| s.strip_prefix("contents ") == Some(oid)), "expected a fresh read of {oid}");
        #[cfg(not(unix))]
        let _ = oid;
    }
    fn loose(&self, oid: &str) -> PathBuf {
        self.repo.join(".git/objects").join(&oid[..2]).join(&oid[2..])
    }
    fn pack_one(&self, oid: &str) -> PathBuf {
        let mut child =
            self.cmd(&self.git).args(["pack-objects", "--quiet", ".git/objects/pack/pack"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        writeln!(child.stdin.take().unwrap(), "{oid}").unwrap();
        let pack = success(child.wait_with_output().unwrap());
        self.repo.join(format!(".git/objects/pack/pack-{pack}.pack"))
    }
    fn import(&self, stream: &str) {
        let mut p = self.cmd(&self.git).args(["fast-import", "--quiet"]).stdin(Stdio::piped()).spawn().unwrap();
        p.stdin.take().unwrap().write_all(stream.as_bytes()).unwrap();
        assert!(p.wait().unwrap().success());
    }
    fn manifest(&self) -> PathBuf {
        self.repo.join(".git/bolt-frontier/manifest")
    }
    fn oracle(&self, refs: &[(&str, &str)]) {
        success(self.hook(refs, true));
        assert_eq!(shards(&self.book), shards(&self.root.join("oracle")), "Notebook differs from fresh verification");
    }
}

#[test]
fn same_tip_empty_commit_and_changed_path_do_only_new_work() {
    for fmt in ["sha1", "sha256"] {
        let r = Repo::new(fmt);
        let mut stream = String::from("blob\nmark :1\ndata 1\nx\n");
        for i in 0..600 {
            stream +=
                &format!("commit refs/heads/main\ncommitter T <t@example.org> {} +0000\ndata 3\nc{}\nM 100644 :1 d{}/f\n\n", 1700000000 + i, i % 10, i % 12);
        }
        r.import(&stream);
        r.git(&["reset", "--hard", "-q"]);
        let old = r.head();
        r.visit(&old);
        #[cfg(unix)]
        {
            let lines = fs::read_to_string(&r.request).unwrap();
            let mut requests = BTreeMap::new();
            for id in lines.lines().filter_map(|s| s.strip_prefix("contents ")) {
                *requests.entry(id).or_insert(0) += 1;
            }
            let history = r.git(&["rev-list", "HEAD"]);
            assert_eq!(history.lines().count(), 600);
            for id in history.lines() {
                assert_eq!(requests.get(id), Some(&1), "cold walk reread a commit");
            }
        }
        r.visit(&old);
        r.reads(&[]);
        // A torn page, or a single corrupt bit in an otherwise well-formed
        // leaf, must not supply answers. Check against the raw verifier's pin.
        let digest = success(r.bolt().args(["id", &old]).output().unwrap());
        let pin = format!("refs/tags/valid+b3-{digest}");
        let manifest = fs::read(r.manifest()).unwrap();
        let page = r.manifest().with_file_name("pages-0");
        let mut bytes = fs::read(&page).unwrap();
        fs::write(&page, &bytes[..bytes.len() - 1]).unwrap();
        r.visit(&old);
        r.read_again(&old);
        let key = git_bolt::base32::decode_crockford_32(&digest).unwrap();
        let i = bytes.windows(key.len()).position(|s| s == key).unwrap();
        bytes[i] ^= 1;
        fs::write(r.manifest(), manifest).unwrap();
        fs::write(&page, bytes).unwrap();
        success(r.hook(&[(&old, &pin)], false));
        r.read_again(&old);
        r.visit(&old);
        r.reads(&[]);
        let tip = r.commit("empty");
        r.visit(&tip);
        r.reads(&[&tip]);
        fs::write(r.repo.join("d7/f"), "changed").unwrap();
        let changed = r.commit("edit");
        r.visit(&changed);
        r.reads(&[&changed, &r.git(&["rev-parse", "HEAD^{tree}"]), &r.git(&["rev-parse", "HEAD:d7"]), &r.git(&["rev-parse", "HEAD:d7/f"])]);
        let id = success(r.bolt().args(["id", "HEAD"]).output().unwrap());
        let pin = format!("refs/tags/match+b3-{id}");
        let refs = [(changed.as_str(), pin.as_str()), (old.as_str(), "refs/heads/original")];
        success(r.hook(&refs, false));
        r.reads(&[]);
        r.oracle(&refs);
        // Every explicit audit still reads the raw history and uses no frontier.
        fs::write(&r.request, []).unwrap();
        success(r.bolt().args(["verify", "--read-only"]).output().unwrap());
        #[cfg(unix)]
        assert!(fs::read_to_string(&r.request).unwrap().contains(&old));
    }
}

#[test]
fn plain_is_not_stamped_policies_and_rejected_transactions_still_apply() {
    let r = Repo::new("sha1");
    r.packed();
    let tip = r.head();
    r.visit(&tip);
    let before = fs::read(r.manifest()).unwrap();
    let rows = shards(&r.book);
    r.git(&["config", "bolt.missing", "error"]);
    r.visit(&tip);
    r.reads(&[]);
    let after = fs::read(r.manifest()).unwrap();
    let remote = [(tip.as_str(), "refs/remotes/origin/main")];
    for cold in [false, true] {
        let p = r.hook(&remote, cold);
        assert!(!p.status.success());
        assert!(String::from_utf8_lossy(&p.stderr).contains("bolt.missing=error"));
    }
    let new = r.commit("not recorded yet");
    let bad = format!("refs/tags/bad+b3-{}", format!("{}1", "0".repeat(51)));
    let refs = [(new.as_str(), "refs/heads/new"), (tip.as_str(), bad.as_str())];
    for cold in [false, true] {
        let p = r.hook(&refs, cold);
        assert!(!p.status.success());
        assert!(String::from_utf8_lossy(&p.stderr).contains("digest mismatch"));
    }
    assert_eq!(after, fs::read(r.manifest()).unwrap());
    assert_eq!(rows, shards(&r.book));
    assert!(!before.is_empty());
}

#[test]
fn changed_notebook_is_replayed_and_a_previous_match_cannot_hide_a_conflict() {
    for flat in [false, true] {
        let mut r = Repo::new("sha1");
        if flat {
            r.book = r.root.join("file.nb");
        }
        let root = r.packed();
        let tip = r.head();
        r.visit(&tip);
        let rows = shards(&r.book);
        fs::rename(&r.book, r.root.join("previous")).unwrap();
        r.git(&["config", "bolt.missing", "warn"]);
        let replay = r.hook(&[(&tip, "refs/remotes/origin/main")], false);
        assert_eq!(String::from_utf8_lossy(&replay.stderr).matches("git-bolt: warning:").count(), 1, "replayed policy warning");
        success(replay);
        assert_eq!(shards(&r.book), rows, "replacement Notebook did not receive the full graph");
        if !flat {
            git_bolt::notebook::Notebook::compact_at(&r.book).unwrap();
        }
        let file = if flat { r.book.clone() } else { r.book.join(format!("{}.nb", &root[..2])) };
        let mut edited = fs::read(&file).unwrap();
        // Flip 1 bit in the stored 32-byte BLAKE3 digest of `root`'s SHA-1 record in GBNB v2!
        let root_raw = git_bolt::hex::decode_lower_hex::<20>(&root).unwrap();
        let pos = edited.windows(20).position(|w| w == root_raw).unwrap();
        edited[pos + 21] ^= 1;
        let payload_end = edited.len() - 32;
        let tag = git_bolt::canonical::hash_with_context_key("git-bolt notebook gbnb v3", &edited[..payload_end]);
        edited[payload_end..].copy_from_slice(&tag);
        fs::write(&file, &edited).unwrap();
        let before = fs::read(r.manifest()).unwrap();
        let p = r.hook(&[(&tip, "refs/heads/test")], false);
        assert!(!p.status.success());
        assert!(String::from_utf8_lossy(&p.stderr).starts_with("git-bolt: error: YOUR NOTEBOOK AND THESE BYTES DISAGREE\n"));
        assert_eq!(p.status.code(), Some(2));
        assert_eq!(fs::read(file).unwrap(), edited);
        assert_eq!(before, fs::read(r.manifest()).unwrap());
    }
}

/// `git bolt doctor --repair` rewrites a Notebook file, which is no append: the continuity
/// trail breaks, and the next hook does not trust its checkpoint. The record the damage
/// took is therefore recorded again. No hook runs between the damage and the repair, so
/// it is the repaired file that the hook finds changed (#181).
#[test]
fn a_repaired_notebook_is_replayed_and_gets_back_the_record_the_damage_took() {
    let r = Repo::new("sha1");
    let root = r.packed();
    let tip = r.head();
    r.visit(&tip);
    git_bolt::notebook::Notebook::compact_at(&r.book).unwrap();
    let rows = shards(&r.book);
    let file = r.book.join(format!("{}.nb", &root[..2]));
    let whole = fs::read(&file).unwrap();
    fs::write(&file, &whole[..whole.len() - 32 - 20]).unwrap();
    let repair = r.bolt().args(["doctor", "--repair"]).output().unwrap();
    assert!(String::from_utf8_lossy(&repair.stdout).contains("truncated trailing SHA-1 record"), "{repair:?}");
    success(repair);
    assert_ne!(shards(&r.book), rows, "the repaired file lacks the cut record");
    success(r.hook(&[(&tip, "refs/heads/again")], false));
    assert_eq!(shards(&r.book), rows, "the hook after the repair did not walk the graph again");
}

#[test]
fn sharing_a_notebook_preserves_coverage_but_a_different_one_starts_cold() {
    let mut a = Repo::new("sha1");
    let mut b = Repo::new("sha256");
    a.packed();
    b.packed();
    a.visit(&a.head());
    let hb = b.head();
    b.visit(&hb);
    // Both locations now have a valid trail. Neither covers the other.
    b.book = a.book.clone();
    b.visit(&hb);
    b.read_again(&hb);
    let hb_oid = git_bolt::git::GitOid::from_hex_auto(&hb).unwrap();
    assert!(git_bolt::notebook::Notebook::load_dir(&a.book).unwrap().get(git_bolt::git::ObjKind::Commit, &hb_oid).is_some());
    a.visit(&a.head());
    a.reads(&[]);
    // The next merge extends the Notebook. If its continuity file is
    // damaged, an older receipt must no longer excuse a fresh walk.
    let other_tip = b.commit("later");
    b.visit(&other_tip);
    let trail = a.book.join(".bolt-continuity");
    let mut bytes = fs::read(&trail).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(trail, bytes).unwrap();
    a.visit(&a.head());
    a.read_again(&a.head());
    let other = a.root.join("other");
    a.book = other;
    a.visit(&a.head());
    assert!(!shards(&a.book).is_empty());
    a.oracle(&[(&a.head(), "refs/heads/a")]);
}

#[test]
fn ineligible_and_scan_writers_still_extend_a_shared_notebook() {
    let a = Repo::new("sha1");
    let mut b = Repo::new("sha256");
    a.packed();
    b.packed();
    b.book = a.book.clone();
    let ha = a.head();
    a.visit(&ha);
    b.visit(&b.head());
    let hb = b.commit("fallback");
    b.pack_one(&hb); // loose and packed copies: no checkpoint for B
    b.visit(&hb);
    a.visit(&ha);
    a.reads(&[]);
    b.commit("explicit scan");
    success(b.bolt().arg("scan").output().unwrap());
    a.visit(&ha);
    a.reads(&[]);
}

#[test]
fn shallow_fallback_reobserves_a_cached_blob_without_skipping_its_tree() {
    let r = Repo::new("sha1");
    r.packed();
    let tip = r.head();
    let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
    let blob = r.git(&["rev-parse", "HEAD:file"]);
    fs::write(r.repo.join(".git/shallow"), format!("{tip}\n")).unwrap();
    r.visit(&tip);
    r.read_again(&blob);
    assert!(r.manifest().exists(), "unified Frontier handles shallow clones (tree/blob cuts only)");
    let mut bytes = fs::read(r.manifest()).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(r.manifest(), bytes).unwrap();
    r.visit(&tip);
    r.read_again(&blob);
    // Replacing the Notebook breaks continuity so even shallow Frontier starts cold and populates it completely.
    fs::rename(&r.book, r.root.join("old")).unwrap();
    r.visit(&tip);
    r.read_again(&tree);
    r.read_again(&blob);
    r.oracle(&[(&tip, "refs/heads/main")]);
    let blob_oid = git_bolt::git::GitOid::from_hex_auto(&blob).unwrap();
    assert!(git_bolt::notebook::Notebook::load_dir(&r.book).unwrap().get(git_bolt::git::ObjKind::Blob, &blob_oid).is_some());
}

#[test]
fn shallow_and_repacked_history_do_not_reuse_an_old_generation() {
    let r = Repo::new("sha1");
    let root = r.packed();
    let old = r.head();
    r.visit(&old);
    let manifest = fs::read(r.manifest()).unwrap();
    let shallow = r.repo.join(".git/shallow");
    fs::write(&shallow, format!("{old}\n")).unwrap();
    let id = success(r.bolt().args(["id", &root]).output().unwrap());
    let pin = format!("refs/tags/full+b3-{id}");
    for cold in [false, true] {
        let out = r.hook(&[(&old, &pin)], cold);
        assert!(!out.status.success());
        r.read_again(&old);
    }
    assert_eq!(manifest, fs::read(r.manifest()).unwrap());
    fs::remove_file(shallow).unwrap();
    let next = r.commit("new");
    r.git(&["repack", "-a", "-d", "-f"]);
    r.visit(&next);
    r.read_again(&root);
    r.oracle(&[(&next, "refs/heads/main")]);
    let mut bytes = fs::read(r.manifest()).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(r.manifest(), bytes).unwrap();
    r.visit(&next);
    r.read_again(&root);
    r.visit(&next);
    r.reads(&[]);
}

#[test]
fn added_loose_copy_of_packed_object_forces_full_verification() {
    for format in ["sha1", "sha256"] {
        let r = Repo::new(format);
        fs::write(r.repo.join("file"), "one").unwrap();
        let first = r.commit("first");
        let blob = r.git(&["rev-parse", "HEAD:file"]);
        let original = fs::read(r.loose(&blob)).unwrap();
        let tip = r.commit("next");
        r.git(&["gc", "--quiet"]);
        r.visit(&tip);
        let before = fs::read(r.manifest()).unwrap();
        // A duplicate even of a *blob* below the parent makes resolution ambiguous.
        let path = r.loose(&blob);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, original).unwrap();
        r.visit(&tip);
        r.read_again(&first);
        r.read_again(&blob);
        assert_eq!(before, fs::read(r.manifest()).unwrap());
    }
}

#[test]
fn disjoint_new_pack_reuses_history_but_overlapping_pack_does_not() {
    let r = Repo::new("sha1");
    let root = r.packed();
    let tip = r.head();
    r.visit(&tip);
    let more = r.commit("fetch");
    r.pack_one(&more);
    fs::remove_file(r.loose(&more)).unwrap();
    r.visit(&more);
    r.reads(&[&more]);
    let dup = r.commit("loose base");
    r.visit(&dup);
    r.pack_one(&dup); // new pack overlaps an OLD loose dependency
    r.visit(&dup);
    r.read_again(&root);
    fs::remove_file(r.loose(&dup)).unwrap();
    r.visit(&dup);
    // For a pack vs pack overlap both copies must actually be read.
    r.pack_one(&root);
    r.visit(&dup);
    r.read_again(&root);
    r.oracle(&[(&dup, "refs/heads/main")]);
}

#[test]
fn normal_thin_fetch_with_a_local_delta_base_does_not_disable_future_hits() {
    for fmt in ["sha1", "sha256"] {
        let origin = Repo::new(fmt);
        let r = Repo::new(fmt);
        let mut text: String = (0..800).map(|j| format!("different line {j:04} value {}\n", j * j)).collect();
        let file = origin.repo.join("file");
        fs::write(&file, &text).unwrap();
        let first = origin.commit("original");
        let base = origin.git(&["rev-parse", "HEAD:file"]);
        let fetch = || r.git(&["-c", "fetch.unpackLimit=1", "fetch", "-q", origin.repo.to_str().unwrap(), "main:refs/remotes/origin/main"]);
        fetch();
        r.visit(&first);
        text.push_str("one more line\n");
        fs::write(&file, text).unwrap();
        let next = origin.commit("later");
        fetch();
        // index-pack --fix-thin appends a copy of the old base, often
        // compressed differently. Verify our setup produced that layout.
        let copies = fs::read_dir(r.repo.join(".git/objects/pack"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "idx"))
            .filter(|p| r.git(&["verify-pack", "-v", p.to_str().unwrap()]).lines().any(|l| l.starts_with(&base)))
            .count();
        assert_eq!(copies, 2, "expected a thin fetch with a duplicated base");
        let refs = [(next.as_str(), "refs/remotes/origin/main")];
        #[cfg(unix)]
        {
            // If we cannot isolate and compare the copies, no reuse.
            let before = fs::read(r.manifest()).unwrap();
            fs::remove_dir(r.root.join("temp")).unwrap();
            success(r.hook(&refs, false));
            r.read_again(&first);
            assert_eq!(before, fs::read(r.manifest()).unwrap());
            fs::create_dir(r.root.join("temp")).unwrap();
        }
        success(r.hook(&refs, false));
        r.read_again(&base);
        #[cfg(unix)]
        {
            let requests = fs::read_to_string(&r.request).unwrap();
            assert_eq!(requests.matches(&format!("contents {base}\n")).count(), 2, "did not compare both copies");
            assert_eq!(fs::read_dir(r.root.join("temp")).unwrap().count(), 0);
        }
        success(r.hook(&refs, false));
        r.reads(&[]);
        r.oracle(&refs);
    }
}

#[test]
fn warm_loose_tree_missing_blob_cannot_hide_behind_commit() {
    let r = Repo::new("sha1");
    r.packed();
    fs::write(r.repo.join("new"), "new").unwrap();
    let tip = r.commit("change");
    let blob = r.git(&["rev-parse", "HEAD:new"]);
    r.visit(&tip);
    r.visit(&tip);
    r.reads(&[]);
    fs::remove_file(r.loose(&blob)).unwrap();
    for cold in [false, true] {
        assert!(!r.hook(&[(&tip, "refs/heads/other")], cold).status.success());
    }
}

#[test]
fn concurrent_notebook_writers_preserve_both_repositories() {
    let a = Repo::new("sha1");
    let mut b = Repo::new("sha256");
    b.book = a.book.clone();
    a.packed();
    b.packed();
    a.visit(&a.head());
    b.visit(&b.head());
    let ha = a.commit("later");
    let hb = b.commit("also later");
    std::thread::scope(|scope| {
        scope.spawn(|| a.visit(&ha));
        scope.spawn(|| b.visit(&hb));
    });
    let combined = git_bolt::notebook::Notebook::load_dir(&a.book).unwrap();
    for h in [&ha, &hb] {
        let oid = git_bolt::git::GitOid::from_hex_auto(h).unwrap();
        assert!(combined.get(git_bolt::git::ObjKind::Commit, &oid).is_some());
    }
    a.visit(&ha);
    a.reads(&[]);
    b.visit(&hb);
    b.reads(&[]);
}

#[test]
fn alternate_store_and_disabled_cache_ignore_prior_results() {
    let r = Repo::new("sha1");
    let root = r.packed();
    let tip = r.head();
    r.visit(&tip);
    let saved = fs::read(r.manifest()).unwrap();
    r.oracle(&[(&tip, "refs/heads/raw")]);
    r.read_again(&root);
    let other = Repo::new("sha1");
    let alt = r.repo.join(".git/objects/info/alternates");
    fs::write(&alt, format!("{}\n", other.repo.join(".git/objects").display())).unwrap();
    // Ineligible for cross-process reuse, but still a complete graph: a
    // single fresh pass must suffice and must not publish any checkpoints.
    r.visit(&tip);
    r.reads(&[&tip, &root, &r.git(&["rev-parse", "HEAD^{tree}"]), &r.git(&["rev-parse", "HEAD:file"])]);
    assert_eq!(fs::read(r.manifest()).unwrap(), saved);
    fs::remove_file(alt).unwrap();
    r.visit(&tip);
    r.reads(&[]);
}

#[test]
fn virtual_tree_not_in_the_sealed_store_is_not_published() {
    let r = Repo::new("sha1");
    let tip = r.commit("empty root");
    let tree = r.loose(&r.git(&["rev-parse", "HEAD^{tree}"]));
    let saved = r.root.join("tree");
    fs::rename(&tree, &saved).unwrap();
    // Git itself can supply the empty tree without a backing file. This
    // verified transaction is valid, but outside the storage certificate.
    r.visit(&tip);
    assert!(!r.manifest().exists(), "published an object without physical backing");
    fs::rename(saved, tree).unwrap();
    r.visit(&tip);
    assert!(r.manifest().exists());
    r.visit(&tip);
    r.reads(&[]);
}

#[cfg(unix)]
#[test]
fn changed_store_during_verification_replays_before_recording() {
    let r = Repo::new("sha1");
    fs::write(r.repo.join("file"), "original").unwrap();
    let root = r.commit("first");
    r.visit(&root);
    let rows = shards(&r.book);
    let before = fs::read(r.manifest()).unwrap();
    let next = r.commit("next");
    let blob = r.git(&["rev-parse", "HEAD:file"]);
    fs::write(r.request.with_extension("move"), format!("{}\n", r.loose(&blob).display())).unwrap();
    let out = r.hook(&[(&next, "refs/heads/probe")], false);
    assert!(!out.status.success());
    assert!(r.request.with_extension("moved").exists());
    // The fallback has to load the tree before it can descend to the parent.
    r.read_again(&blob);
    assert_eq!(fs::read_to_string(&r.request).unwrap().matches(&format!("contents {next}\n")).count(), 2);
    assert_eq!(rows, shards(&r.book));
    assert_eq!(before, fs::read(r.manifest()).unwrap());
}

#[test]
fn replacing_a_loose_blob_is_checked_even_with_the_same_length() {
    let r = Repo::new("sha1");
    fs::write(r.repo.join("file"), "v1").unwrap();
    let tip = r.commit("one");
    let refs = [(tip.as_str(), "refs/heads/main")];
    r.visit(&tip);
    r.oracle(&refs);
    let old = r.git(&["rev-parse", "HEAD:file"]);
    let blob = r.loose(&old);
    fs::write(r.repo.join("file"), "v2").unwrap();
    let other = r.loose(&r.git(&["hash-object", "-w", "file"]));
    assert_eq!(fs::metadata(&blob).unwrap().len(), fs::metadata(&other).unwrap().len());
    fs::rename(&blob, r.root.join("original")).unwrap();
    fs::copy(other, blob).unwrap();
    for cold in [false, true] {
        let out = r.hook(&refs, cold);
        assert!(!out.status.success(), "reused an obsolete loose object");
        r.read_again(&old);
    }
    assert_eq!(shards(&r.book), shards(&r.root.join("oracle")));
}

#[cfg(unix)]
#[test]
fn metadata_refresh_requires_unchanged_pack_bytes_and_index() {
    let r = Repo::new("sha1");
    let root = r.packed();
    let tip = r.head();
    // Use a separate pack not needed to read the tip. Damaging the tip's
    // own pack can make Git fail its initial type probe, masking whether
    // git-bolt actually discarded the checkpoint.
    fs::write(r.repo.join("extra"), "unreferenced contents").unwrap();
    let extra = r.git(&["hash-object", "-w", "extra"]);
    let pack = r.pack_one(&extra);
    fs::remove_file(r.loose(&extra)).unwrap();
    r.visit(&tip);
    let touch = |p: &Path| fs::File::open(p).unwrap().set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000)).unwrap();
    touch(&pack);
    r.visit(&tip);
    r.reads(&[]);
    touch(&pack.with_extension("idx"));
    r.visit(&tip);
    r.read_again(&root);
    let mut raw = fs::read(&pack).unwrap();
    raw[16] ^= 1;
    fs::rename(&pack, r.root.join("original.pack")).unwrap();
    fs::write(&pack, raw).unwrap();
    r.visit(&tip);
    r.read_again(&root);
    r.oracle(&[(&tip, "refs/heads/main")]);
}

#[test]
fn catalog_rotation_keeps_the_base_and_recent_work() {
    let r = Repo::new("sha1");
    let mut base = String::new();
    for batch in 0..6 {
        let mut stream = if batch == 0 { String::from("blob\nmark :1\ndata 1\nx\n") } else { String::new() };
        for i in 0..if batch == 0 { 400 } else { 260 } {
            stream += &format!("commit refs/heads/main\ncommitter T <t@example.org> {} +0000\ndata 2\nc\n", 1700000000 + batch * 1000 + i);
            if i == 0 {
                if batch == 0 {
                    stream += "M 100644 :1 file\n";
                } else {
                    stream += &format!("from {}\n", r.head());
                }
            }
            stream += "\n";
        }
        r.import(&stream);
        let tip = r.head();
        if batch == 0 {
            base = tip.clone();
        }
        r.visit(&tip);
        r.visit(&tip);
        r.reads(&[]);
    }
    let path = r.manifest().parent().unwrap().to_owned();
    assert_eq!(fs::read_dir(path).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().starts_with("pages-")).count(), 4);
    r.visit(&base);
    r.reads(&[]);
    let tip = r.head();
    r.oracle(&[(&tip, "refs/heads/main")]);
    r.git(&["multi-pack-index", "write"]);
    r.visit(&tip);
    r.read_again(&base);
    r.visit(&tip);
    r.reads(&[]);
}

#[test]
fn disabled_cache_and_explicit_audits_read_each_plain_commit_once() {
    for format in ["sha1", "sha256"] {
        let r = Repo::new(format);
        let root = r.packed();
        let tip = r.head();
        let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
        let blob = r.git(&["rev-parse", "HEAD:file"]);
        r.visit(&tip);
        let before = fs::read(r.manifest()).unwrap();
        r.oracle(&[(&tip, "refs/heads/probe")]);
        r.reads(&[&root, &tip, &tree, &blob]);
        for op in ["scan", "verify"] {
            fs::write(&r.request, []).unwrap();
            success(r.bolt().args([op, "--read-only"]).output().unwrap());
            r.reads(&[&root, &tip, &tree, &blob]);
        }
        assert_eq!(fs::read(r.manifest()).unwrap(), before);
    }
}

#[test]
fn storage_only_checkpoints_do_not_imply_notebook_coverage() {
    for format in ["sha1", "sha256"] {
        let r = Repo::new(format);
        r.git(&["config", "bolt.notebook", "false"]);
        let root = r.packed();
        let tip = r.head();
        let pin = format!("refs/tags/t+b3-{}", success(r.bolt().args(["id", "HEAD"]).output().unwrap()));
        let refs = [(tip.as_str(), pin.as_str())];
        success(r.hook(&refs, false));
        assert!(r.manifest().is_file());
        success(r.hook(&refs, false));
        r.reads(&[]);
        assert!(!r.book.exists());
        r.git(&["config", "bolt.notebook", "true"]);
        r.visit(&tip);
        r.read_again(&root);
        r.oracle(&refs);
        r.visit(&tip);
        r.reads(&[]);
        // A stamp may consume storage evidence, but it has no Notebook
        // observations to publish and must not replace the receipt.
        fs::write(r.repo.join("file"), "new data").unwrap();
        let next = r.commit("changed tree");
        let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
        let blob = r.git(&["rev-parse", "HEAD:file"]);
        let covered = fs::read(r.manifest()).unwrap();
        fs::write(&r.request, []).unwrap();
        success(r.bolt().arg("__hook-post-commit").output().unwrap());
        r.read_once(&next);
        r.read_again(&tree);
        r.read_once(&blob);
        assert_eq!(covered, fs::read(r.manifest()).unwrap());
        let stamp = r.head();
        r.visit(&stamp);
        r.reads(&[&stamp, &tree, &blob]);
        r.oracle(&[(&stamp, "refs/heads/main")]);
    }
}

#[test]
fn storage_only_coverage_keeps_the_seal_even_without_digests() {
    let r = Repo::new("sha1");
    r.git(&["config", "bolt.notebook", "false"]);
    let root = r.packed();
    let tip = r.head();
    let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
    r.visit(&tip);
    let manifest = fs::read(r.manifest()).expect("keep a seal for coverage-only walks");
    // A coverage-only walk has no digest facts. Don't read an entire
    // unchanged pack just to record an optional timestamp-refresh hash.
    let pack = fs::read_dir(r.repo.join(".git/objects/pack")).unwrap().map(|e| e.unwrap().path()).find(|p| p.extension().is_some_and(|e| e == "pack")).unwrap();
    blake3_servil_core::initialize();
    let digest = blake3_servil_core::convenience::hash_with(blake3_servil_core::Mode::DeriveKey("git-bolt physical file v1"), &fs::read(pack).unwrap());
    assert!(!manifest.windows(32).any(|w| w == digest.as_bytes()), "unneeded pack witness");
    r.visit(&tip);
    r.reads(&[&root, &tip, &tree]);
    assert!(fs::read(r.manifest()).unwrap().starts_with(&manifest[..40]));
    assert!(!r.book.exists());
    fs::write(r.repo.join(".git/shallow"), format!("{tip}\n")).unwrap();
    // Single-target --no-shallow walks to roots if they are actually available.
    success(r.bolt().args(["check", "--no-shallow", "HEAD"]).output().unwrap());
    r.read_again(&root);
    assert!(!r.bolt().args(["fsck", "--no-shallow"]).output().unwrap().status.success());
}

#[cfg(unix)]
#[test]
fn stamp_rechecks_prior_inputs_before_advancing_head() {
    let r = Repo::new("sha1");
    fs::write(r.repo.join("file"), "data").unwrap();
    let tip = r.commit("root");
    r.visit(&tip);
    let child = r.commit("next");
    let blob = r.git(&["rev-parse", "HEAD:file"]);
    fs::write(r.request.with_extension("move"), format!("{}\n", r.loose(&blob).display())).unwrap();
    let out = r.bolt().arg("__hook-post-commit").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("changed during stamping"), "{err}");
    assert_eq!(r.head(), child);
}

#[test]
fn stamping_the_same_commit_twice_with_a_cached_blob_is_idempotent() {
    let r = Repo::new("sha1");
    let root = r.packed();
    let tip = r.head();
    fs::write(r.repo.join(".git/shallow"), format!("{root}\n")).unwrap();
    r.visit(&tip);
    assert!(r.manifest().is_file(), "unified Frontier persists blob/tree cuts on shallow repos");
    fs::remove_file(r.repo.join(".git/shallow")).unwrap();
    // Stamping the same commit twice remains deterministic and idempotent.
    let stamp = || {
        fs::write(&r.request, []).unwrap();
        success(r.bolt().arg("__hook-post-commit").output().unwrap());
        r.head()
    };
    let first = stamp();
    assert_ne!(first, tip);
    r.git(&["update-ref", "refs/heads/main", &tip]);
    assert_eq!(first, stamp());
}

#[test]
fn shallow_storage_reuses_only_blobs_and_cannot_issue_an_unchecked_parent() {
    let r = Repo::new("sha1");
    r.git(&["config", "bolt.notebook", "false"]);
    r.packed();
    success(r.bolt().arg("__hook-post-commit").output().unwrap());
    let stamp = r.head();
    r.git(&["gc", "--quiet"]);
    r.visit(&stamp);
    r.visit(&stamp);
    r.reads(&[]);
    fs::write(r.repo.join(".git/shallow"), format!("{stamp}\n")).unwrap();
    let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
    r.visit(&stamp);
    // Unified Frontier forbids commit cuts on shallow clones (`stamp` MUST be re-read!),
    // and because `stamp` carries an open parent claim behind the shallow graft, `needs_replay()`
    // replays without cuts so an unchecked parent can never be issued.
    r.read_again(&stamp);
    r.visit(&stamp);
    r.read_again(&stamp);
    let plain = r.commit("new child");
    fs::write(&r.request, []).unwrap();
    // At a shallow boundary, the shallow parent still prevents issuing a complete H3 stamp.
    let result = r.bolt().arg("__hook-post-commit").output().unwrap();
    assert!(!result.status.success(), "a shallow parent is not an H3 measurement");
    assert_eq!(r.head(), plain);
    let _ = tree;
    r.git(&["config", "bolt.missing", "error"]);
    let missing = r.hook(&[(&stamp, "refs/remotes/origin/main")], false);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("current v3 record has incomplete coverage"));
}

#[test]
fn detached_v3_observation_replays_a_warm_checkpoint_and_catches_conflict() {
    let r = Repo::new("sha1");
    let root = r.packed();
    let tip = r.head();
    r.visit(&tip);
    r.visit(&tip);
    r.reads(&[]);
    let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
    let td_b3 = success(r.bolt().args(["id", "--tree", "HEAD"]).output().unwrap());
    // Point to an out-of-band parent behind the warm checkpoint with the wrong digest.
    let raw = format!(
        "tree {tree}\nparent {tip}\nauthor a <a@b> 1 +0000\ncommitter a <a@b> 1 +0000\nbolt-links b31 sha1 t={tree}:{td_b3} p={root}:{}\n\ncopy\n",
        format!("{}1", "0".repeat(51))
    );
    let repo = git_bolt::git::GitRepo::open(Some(&r.repo)).unwrap();
    let copy = repo.hash_object_write_oid(git_bolt::git::ObjKind::Commit, raw.as_bytes()).unwrap().to_hex();
    let out = r.hook(&[(&copy, "refs/heads/copied")], false);
    assert!(!out.status.success(), "detached contradiction behind a warm checkpoint must fail");
    assert!(String::from_utf8_lossy(&out.stderr).contains("bolt-links p mismatch"));
    // Without the contradiction, the warm checkpoint serves the exact matching copy cleanly.
    let good_b3 = success(r.bolt().args(["id", &root]).output().unwrap());
    let good = raw.replace(&format!("{}1", "0".repeat(51)), &good_b3);
    let ok = repo.hash_object_write_oid(git_bolt::git::ObjKind::Commit, good.as_bytes()).unwrap().to_hex();
    r.visit(&ok);
    r.read_again(&root);
}

#[test]
fn coverage_only_can_upgrade_but_does_not_require_unclaimed_blob_data() {
    use git_bolt::chain::{VerifySession, verify_commit_chain_in_session_oid};
    let r = Repo::new("sha1");
    fs::write(r.repo.join("file"), "contents").unwrap();
    let tip = r.commit("plain");
    let blob = r.git(&["rev-parse", "HEAD:file"]);
    let mut repo = git_bolt::git::GitRepo::open(Some(&r.repo)).unwrap();
    let oid = repo.rev_parse_oid("HEAD").unwrap();
    let mut session = VerifySession::new(true);
    let ctx = git_bolt::canonical::ContextKeys::new();
    for needed in [false, true] {
        let report = verify_commit_chain_in_session_oid(&mut repo, &ctx, &oid, None, needed, &mut session).unwrap();
        assert_eq!(report.digest.is_some(), needed);
    }
    // One walk reaches the plain tip twice: first for coverage, then
    // through a carrying sibling that needs its actual digest.
    r.commit("second");
    success(r.bolt().arg("__hook-post-commit").output().unwrap());
    let merge = r.git(&["commit-tree", "HEAD^{tree}", "-p", &tip, "-p", "HEAD", "-m", "merge"]);
    let merge_oid = repo.rev_parse_oid(&merge).unwrap();
    let report = verify_commit_chain_in_session_oid(&mut repo, &ctx, &merge_oid, None, false, &mut VerifySession::new(true)).unwrap();
    assert_eq!((report.carrying_commits, report.plain_commits, report.digest), (1, 2, None));
    fs::remove_file(r.loose(&blob)).unwrap();
    r.git(&["config", "bolt.notebook", "false"]);
    r.visit(&tip);
    r.reads(&[&tip, &r.git(&["rev-parse", "HEAD^{tree}"])]);
    r.git(&["config", "bolt.notebook", "true"]);
    assert!(!r.hook(&[(&tip, "refs/heads/x")], false).status.success());
}

#[test]
fn packed_carrying_results_do_not_imply_companion_status_or_notebook_coverage() {
    use git_bolt::git::{GitRepo, ObjKind};
    let r = Repo::new("sha1");
    r.git(&["config", "bolt.notebook", "false"]);
    fs::write(r.repo.join("file"), "data").unwrap();
    let plain = r.commit("plain");
    success(r.bolt().arg("__hook-post-commit").output().unwrap());
    let stamp = r.head();
    assert_ne!(stamp, plain);
    // Both commits have valid BLAKE3 headers. A cached carrying result
    // cannot represent the companion algorithm of the second one.
    let mut repo = GitRepo::open(Some(&r.repo)).unwrap();
    let (_, mut raw) = repo.read_object_oid(&repo.rev_parse_oid("HEAD").unwrap()).unwrap();
    let end = raw.windows(2).position(|s| s == b"\n\n").unwrap();
    raw.splice(end..end, b"\nbolt-tree future companion".iter().copied());
    let other = repo.hash_object_write_oid(ObjKind::Commit, &raw).unwrap().to_hex();
    drop(repo);
    r.git(&["update-ref", "refs/heads/companion", &other]);
    r.git(&["gc", "--quiet"]);
    r.visit(&stamp);
    r.visit(&stamp);
    r.reads(&[]);
    r.visit(&other);
    r.visit(&other);
    r.read_again(&other);
    assert!(shards(&r.book).is_empty());
    r.git(&["config", "bolt.notebook", "true"]);
    r.visit(&stamp);
    r.read_again(&stamp);
    r.oracle(&[(&stamp, "refs/heads/main")]);
}

#[test]
fn fresh_scan_shares_one_memo_with_direct_objects_in_either_ref_order() {
    for fmt in ["sha1", "sha256"] {
        for group in ["a", "z"] {
            // before or after refs/heads/main
            let r = Repo::new(fmt);
            fs::create_dir(r.repo.join("dir")).unwrap();
            fs::write(r.repo.join("dir/file"), "contents").unwrap();
            let tip = r.commit("root");
            let blob = r.git(&["rev-parse", "HEAD:dir/file"]);
            let dir = r.git(&["rev-parse", "HEAD:dir"]);
            let root = r.git(&["rev-parse", "HEAD^{tree}"]);
            for (name, oid) in [("blob", &blob), ("dir", &dir), ("root", &root)] {
                r.git(&["update-ref", &format!("refs/{group}/{name}"), oid]);
            }
            r.visit(&tip);
            let before = shards(&r.book);
            fs::write(&r.request, []).unwrap();
            let summary = success(r.bolt().args(["scan", "--read-only"]).output().unwrap());
            assert!(summary.contains("4 ref(s), 1 commit(s), 2 tree(s), 1 blob(s) checked (+0 new, 4 matched; 4 total"), "{summary}");
            assert_eq!(shards(&r.book), before);
            r.read_again(&tip); // the persistent checkpoint isn't the scan's memo
            r.read_once(&blob);
        }
    }
}

#[test]
fn hook_scan_and_peel_agree_on_the_sixty_four_tag_boundary() {
    use git_bolt::chain::{ChainErrorKind, peel_to_commit_oid};
    use git_bolt::git::{GitRepo, ObjKind};
    for fmt in ["sha1", "sha256"] {
        let r = Repo::new(fmt);
        fs::write(r.repo.join("file"), "contents").unwrap();
        let tip = r.commit("tagged");
        let mut repo = GitRepo::open(Some(&r.repo)).unwrap();
        for (target, mut kind) in [("HEAD", "commit"), ("HEAD^{tree}", "tree"), ("HEAD:file", "blob")] {
            let mut oid = repo.rev_parse_oid(target).unwrap();
            for depth in 1..=65 {
                let raw = format!("object {}\ntype {kind}\ntag t{depth}\ntagger T <t@example.org> 1700000000 +0000\n\nlayer\n", oid.to_hex());
                oid = repo.hash_object_write_oid(ObjKind::Tag, raw.as_bytes()).unwrap();
                kind = "tag";
                if depth < 63 {
                    continue;
                }
                let id = oid.to_hex();
                let peeled = peel_to_commit_oid(&mut repo, &oid);
                if depth > 64 {
                    assert_eq!(peeled.unwrap_err().kind, ChainErrorKind::Malformed);
                } else if target == "HEAD" {
                    assert_eq!(peeled.unwrap().to_hex(), tip);
                } else {
                    assert_eq!(peeled.unwrap_err().kind, ChainErrorKind::NotACommit);
                }
                // No anchor trailers: a ref name need not match the tag header.
                let hook = r.hook(&[(&id, "refs/tags/alias")], false);
                assert_eq!(hook.status.success(), depth <= 64, "hook: {target} at {depth}: {}", String::from_utf8_lossy(&hook.stderr));
                r.git(&["update-ref", "refs/tags/alias", &id]);
                let scan = r.bolt().args(["scan", "--read-only"]).output().unwrap();
                assert_eq!(scan.status.success(), depth <= 64, "scan: {target} at {depth}: {}", String::from_utf8_lossy(&scan.stderr));
            }
        }
    }
}

#[test]
fn direct_objects_and_anchors_keep_their_current_ref_semantics() {
    let r = Repo::new("sha1");
    r.packed();
    let tip = r.head();
    let tree = r.git(&["rev-parse", "HEAD^{tree}"]);
    let blob = r.git(&["rev-parse", "HEAD:file"]);
    let direct = [(tree.as_str(), "refs/trees/sample"), (blob.as_str(), "refs/blobs/sample")];
    success(r.hook(&direct, false));
    r.reads(&[&tree, &blob]);
    success(r.hook(&direct, false));
    r.reads(&[]);
    r.oracle(&direct);
    r.visit(&tip);
    let commitment = success(r.bolt().args(["id", "HEAD"]).output().unwrap());
    let digest = success(r.bolt().args(["id", "--tree", "HEAD"]).output().unwrap());
    for (name, value) in [("valid", digest), ("different", format!("{}1", "0".repeat(51)))] {
        let body = format!("release\n\nBolt-Tree: b3:{value}\nBolt-Commit: b3:{commitment}");
        r.git(&["tag", "-a", name, "-m", &body]);
        let tag = r.git(&["rev-parse", name]);
        let refname = format!("refs/tags/{name}");
        let refs = [(tag.as_str(), refname.as_str())];
        let out = r.hook(&refs, false);
        assert_eq!(out.status.success(), name == "valid", "{}", String::from_utf8_lossy(&out.stderr));
        r.read_once(&tag);
        #[cfg(unix)]
        assert!(!fs::read_to_string(&r.request).unwrap().contains(&blob), "anchor check re-read a verified subtree");
        if name == "valid" {
            r.oracle(&refs);
            let renamed = r.hook(&[(&tag, "refs/tags/renamed")], false);
            assert!(!renamed.status.success());
            assert!(String::from_utf8_lossy(&renamed.stderr).contains("tag rename mismatch"));
        } else {
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("A STATED DIGEST AND THESE BYTES DISAGREE\nref ")
                    && String::from_utf8_lossy(&out.stderr).contains(": Bolt-Tree expected ")
            );
            assert!(!r.hook(&refs, true).status.success());
        }
    }
}

#[test]
fn stamped_parent_checks_hold_across_a_plain_tip_and_a_warm_cut() {
    for fmt in ["sha1", "sha256"] {
        let r = Repo::new(fmt);
        r.packed();
        let base = r.head();
        r.visit(&base);
        let plain = r.commit("plain");
        r.visit(&plain);
        fs::write(&r.request, []).unwrap();
        success(r.bolt().arg("__hook-post-commit").output().unwrap());
        let stamp = r.head();
        r.reads(&[&plain, &stamp]); // input and mandatory read-back of the new object
        assert_ne!(stamp, plain);
        let refs = [(stamp.as_str(), "refs/remotes/origin/main"), (plain.as_str(), "refs/heads/orig")];
        r.git(&["config", "bolt.missing", "error"]);
        success(r.hook(&refs, false));
        r.reads(&[&stamp]);
        success(r.hook(&refs, false));
        r.reads(&[]);
        r.oracle(&refs);
        // A new carrying commit must check its claimed parent digest even
        // when that parent's entire history is already in the frontier.
        let mut repo = git_bolt::git::GitRepo::open(Some(&r.repo)).unwrap();
        let (_, mut raw) = repo.read_object_oid(&repo.rev_parse_oid("HEAD").unwrap()).unwrap();
        let marker = b" p=";
        let off = raw.windows(marker.len()).position(|s| s == marker).unwrap() + marker.len() + base.len() + 1;
        raw[off] = if raw[off] == b'0' { b'1' } else { b'0' };
        let bad = repo.hash_object_write_oid(git_bolt::git::ObjKind::Commit, &raw).unwrap().to_hex();
        let child = r.git(&["commit-tree", "HEAD^{tree}", "-p", &bad, "-m", "plain child"]);
        let before = fs::read(r.manifest()).unwrap();
        for cold in [false, true] {
            let out = r.hook(&[(&child, "refs/heads/data")], cold);
            assert!(!out.status.success(), "skipped a parent comparison");
            assert!(String::from_utf8_lossy(&out.stderr).contains("bolt-links p mismatch"));
        }
        assert_eq!(before, fs::read(r.manifest()).unwrap());
    }
}

#[test]
fn cached_legacy_coverage_still_resolves_checked_out_submodules_when_stamping() {
    let r = Repo::new("sha1");
    r.git(&["init", "-q", "-b", "main", "child"]);
    r.git(&["-C", "child", "commit", "-q", "--allow-empty", "-m", "sub"]);
    let sub = r.git(&["-C", "child", "rev-parse", "HEAD"]);
    let plain = r.commit("gitlink");
    r.visit(&plain);
    success(r.bolt().arg("__hook-post-commit").output().unwrap());
    let stamp = r.head();
    assert_ne!(stamp, plain);
    assert!(r.git(&["cat-file", "commit", "HEAD"]).contains(&format!(" g={sub}:")), "lost native gitlink count");
    let refs = [(plain.as_str(), "refs/heads/orig"), (stamp.as_str(), "refs/heads/main")];
    success(r.hook(&refs, false));
    success(r.hook(&refs, false));
    r.reads(&[]);
    r.oracle(&refs);
    success(r.bolt().args(["check", "HEAD", "--strict", "--verify-submodules"]).output().unwrap());

    // A child commit on top of the g=-stamped submodule commit hits the checkpoint
    // in O(1) without re-reading ancestors, yet STILL catches a contradicting g= claim!
    let mut repo = git_bolt::git::GitRepo::open(Some(&r.repo)).unwrap();
    let (_, raw_stamp) = repo.read_object_oid(&repo.rev_parse_oid(&stamp).unwrap()).unwrap();
    let stamp_text = String::from_utf8(raw_stamp).unwrap();
    let g_line = stamp_text.lines().find(|l| l.starts_with("bolt-links ")).unwrap().to_owned();
    let child_plain = r.git(&["commit-tree", "HEAD^{tree}", "-p", &stamp, "-m", "descendant"]);
    success(r.hook(&[(child_plain.as_str(), "refs/heads/desc")], false));
    success(r.hook(&[(child_plain.as_str(), "refs/heads/desc")], false));
    r.reads(&[]);

    // A new commit carrying the same g= assertion atop the warm checkpoint must NOT
    // trigger a full-history replay (it reads only the new commit itself, never `stamp`).
    let tree_hex = r.git(&["rev-parse", "HEAD^{tree}"]);
    let same_g_raw = format!(
        "tree {tree_hex}\nparent {child_plain}\nauthor T <t@example.org> 1700000099 +0000\ncommitter T <t@example.org> 1700000099 +0000\n{g_line}\n\nsame sub\n"
    );
    let same_g_oid = repo.hash_object_write_oid(git_bolt::git::ObjKind::Commit, same_g_raw.as_bytes()).unwrap().to_hex();
    success(r.hook(&[(same_g_oid.as_str(), "refs/heads/same-g")], false));
    // Must read only the new commit and its overlaid tree — never `stamp` or `child_plain` (zero replay!).
    r.reads(&[&same_g_oid, &tree_hex, &tree_hex]);

    // Forge a contradicting g= digest for the same submodule OID on a descendant commit:
    // must fail closed with exit 2 even when the parent is served from the warm checkpoint!
    let needle = format!(" g={sub}:");
    let pos = g_line.find(&needle).unwrap() + needle.len();
    let mut forged_line = g_line.into_bytes();
    forged_line[pos] = if forged_line[pos] == b'0' { b'1' } else { b'0' };
    let forged_line = String::from_utf8(forged_line).unwrap();
    let forged_raw = format!(
        "tree {tree_hex}\nparent {child_plain}\nauthor T <t@example.org> 1700000100 +0000\ncommitter T <t@example.org> 1700000100 +0000\n{forged_line}\n\nforged sub\n"
    );
    let forged_oid = repo.hash_object_write_oid(git_bolt::git::ObjKind::Commit, forged_raw.as_bytes()).unwrap().to_hex();
    let bad = r.hook(&[(forged_oid.as_str(), "refs/heads/forged-desc")], false);
    assert!(!bad.status.success(), "contradicting g= atop checkpointed submodule ancestor MUST fail");
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("conflicting bolt-links observations"),
        "expected conflicting bolt-links observations, got: {}",
        String::from_utf8_lossy(&bad.stderr)
    );
}

#[test]
fn merge_both_arms_and_multiple_refs_match_a_fresh_walk() {
    let r = Repo::new("sha1");
    r.packed();
    let base = r.head();
    r.visit(&base);
    r.git(&["checkout", "-q", "-b", "side"]);
    fs::write(r.repo.join("b"), "branch").unwrap();
    let b = r.commit("side");
    r.visit(&b);
    r.git(&["checkout", "-q", "main"]);
    fs::write(r.repo.join("c"), "main").unwrap();
    let c = r.commit("main");
    r.visit(&c);
    r.git(&["merge", "-q", "--no-ff", "side", "-m", "join"]);
    let merge = r.head();
    let refs = [(merge.as_str(), "refs/heads/main"), (b.as_str(), "refs/heads/side")];
    success(r.hook(&refs, false));
    r.reads(&[&merge, &r.git(&["rev-parse", "HEAD^{tree}"])]);
    r.oracle(&refs);
    // A change in an older loose dependency must not be hidden by the merge.
    fs::remove_file(r.loose(&b)).unwrap();
    for cold in [false, true] {
        assert!(!r.hook(&refs[..1], cold).status.success());
    }
}
