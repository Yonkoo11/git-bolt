//! `b31` `mergetag` omission tests (`SPEC.md §4`), frozen `5.1.0` `blake3-v3`
//! immutability check, and live differential parity against stock Git
//! `extensions.compatObjectFormat = sha256`.

include!("../tools/require_nextest.rs");

use git_bolt::canonical::{B31Digest, ContextKeys, H3Digest, build_canonical_commit, build_canonical_commit_b31, build_canonical_commit_v3};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

fn git_cmd(dir: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    let empty_cfg = home.join("empty-gitconfig");
    Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_SKIP_HOOK", "1")
        .output()
        .expect("git invocation")
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, home, args);
    assert!(
        out.status.success(),
        "git {:?} failed (code {:?}):\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn bolt_id(dir: &Path, home: &Path, rev: &str) -> String {
    let empty_cfg = home.join("empty-gitconfig");
    let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .args(["id", rev])
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_GLOBAL", &empty_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git-bolt id");
    assert!(
        out.status.success(),
        "git-bolt id {rev} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn b31_omits_mergetag_for_parity_and_frozen_v3_retains_verbatim() {
    let ctx = ContextKeys::new();
    let tree_b31 = B31Digest::from_bytes([0x11; 32]);
    let p1_b31 = B31Digest::from_bytes([0x22; 32]);
    let p2_b31 = B31Digest::from_bytes([0x33; 32]);
    let tree_h3 = H3Digest::from_hex(&"11".repeat(32)).unwrap();
    let p1_h3 = H3Digest::from_hex(&"22".repeat(32)).unwrap();
    let p2_h3 = H3Digest::from_hex(&"33".repeat(32)).unwrap();

    let sha1_t = "a".repeat(40);
    let sha1_p1 = "b".repeat(40);
    let sha1_p2 = "c".repeat(40);
    let sha256_t = "a".repeat(64);
    let sha256_p1 = "b".repeat(64);
    let sha256_p2 = "c".repeat(64);

    let bare_sha1 = format!(
        "tree {sha1_t}\nparent {sha1_p1}\nparent {sha1_p2}\n\
         author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\nmerge v1.0\n"
    );
    let raw_sha1 = format!(
        "tree {sha1_t}\nparent {sha1_p1}\nparent {sha1_p2}\n\
         author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\
         mergetag object {sha1_p2}\n type commit\n tag v1.0\n tagger Alice <a@e> 1795850000 +0000\n \n \
         release notes\n -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nmerge v1.0\n"
    );
    let raw_sha256 = format!(
        "tree {sha256_t}\nparent {sha256_p1}\nparent {sha256_p2}\n\
         author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\
         mergetag object {sha256_p2}\n type commit\n tag v1.0\n tagger Alice <a@e> 1795850000 +0000\n \
         gpgsig -----BEGIN SSH SIGNATURE-----\n  AAAA\n  -----END SSH SIGNATURE-----\n \n \
         release notes\n\nmerge v1.0\n"
    );
    let raw_sha256_dual = format!(
        "tree {sha256_t}\nparent {sha256_p1}\nparent {sha256_p2}\n\
         author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\
         mergetag object {sha256_p2}\n type commit\n tag v1.0\n tagger Alice <a@e> 1795850000 +0000\n \
         gpgsig -----BEGIN SSH SIGNATURE-----\n  AAAA\n  -----END SSH SIGNATURE-----\n \n \
         release notes\n -----BEGIN PGP SIGNATURE-----\n BBBB\n -----END PGP SIGNATURE-----\n\nmerge v1.0\n"
    );

    // b31 omits mergetag blocks completely: bare merge, SHA-1, SHA-256 compat, and dual-signed match byte-for-byte.
    let b0 = build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], bare_sha1.as_bytes());
    let b1 = build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], raw_sha1.as_bytes());
    let b2 = build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], raw_sha256.as_bytes());
    let b3 = build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], raw_sha256_dual.as_bytes());
    assert_eq!(b0, b1);
    assert_eq!(b1, b2);
    assert_eq!(b1, b3);
    assert_eq!(ctx.hash_commit_b31(&b1), ctx.hash_commit_b31(&b2));
    // Also differs from H3/H1 domain separation!
    let v3_1 = build_canonical_commit_v3(&tree_h3, &[p1_h3, p2_h3], raw_sha1.as_bytes());
    let v3_2 = build_canonical_commit_v3(&tree_h3, &[p1_h3, p2_h3], raw_sha256.as_bytes());
    assert_ne!(v3_1, v3_2, "frozen 5.1.0 blake3-v3 retains mergetag verbatim (never mutated in place)");
    assert_ne!(ctx.hash_commit_b31(&b1).as_bytes(), &ctx.hash_commit(&v3_1), "b31 commit context is distinct from v3");

    // Historical H1 MUST also remain unchanged (retains raw mergetag verbatim).
    let h1_1 = build_canonical_commit(tree_b31.as_bytes(), &[*p1_b31.as_bytes(), *p2_b31.as_bytes()], raw_sha1.as_bytes());
    let h1_2 = build_canonical_commit(tree_b31.as_bytes(), &[*p1_b31.as_bytes(), *p2_b31.as_bytes()], raw_sha256.as_bytes());
    assert_ne!(h1_1, h1_2, "H1 must stay unchanged for backward compatibility");

    // Quoted armor prose inside mergetag body can never confuse b31 because the entire mergetag block is dropped.
    let quoted_prose = format!(
        "tree {sha1_t}\nparent {sha1_p1}\nparent {sha1_p2}\n\
         author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\
         mergetag object {sha1_p2}\n type commit\n tag quoted\n tagger Alice <a@e> 1795850000 +0000\n \n \
         How to verify:\n -----BEGIN PGP SIGNATURE-----\n example\n -----END PGP SIGNATURE-----\n \
         Real trailing prose that must not matter.\n\nmerge v1.0\n"
    );
    assert_eq!(b0, build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], quoted_prose.as_bytes()));

    // Non-parent mergetag object (`type tag`) and arbitrary extra blank lines also produce identical b31!
    let inner1 = "d".repeat(40);
    let nested1 = format!(
        "tree {sha1_t}\nparent {sha1_p1}\nparent {sha1_p2}\n\
         author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\
         mergetag object {inner1}\n type tag\n tag outer\n tagger Alice <a@e> 1795850000 +0000\n \n outer\n\nmerge v1.0\n"
    );
    assert_eq!(b0, build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], nested1.as_bytes()));

    // Commit-level gpgsig / gpgsig-* and ALL bolt-links lines are stripped; commit message stays bound!
    let with_extra_sig = format!(
        "tree {sha1_t}\nparent {sha1_p1}\nparent {sha1_p2}\n\
         author Alice <a@e> 1795850000 +0000\ncommitter Alice <a@e> 1795850000 +0000\n\
         gpgsig-future -----BEGIN SIG-----\n ZZZ\n -----END SIG-----\n\
         bolt-links blake3-v3 sha1 t={sha1_t}:{}\n\nmerge v1.0\n",
        format!("{}1", "0".repeat(51))
    );
    assert_eq!(b0, build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], with_extra_sig.as_bytes()));
    let changed_msg = bare_sha1.replace("merge v1.0", "merge v2.0");
    assert_ne!(b0, build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], changed_msg.as_bytes()));
    let bad_empty = bare_sha1.replace("merge v1.0\n", "");
    assert_ne!(b0, build_canonical_commit_b31(&tree_b31, &[p1_b31, p2_b31], bad_empty.as_bytes()));
}

#[test]
fn b31_mergetag_live_git_compat_sha1_sha256_parity() {
    let tmp = std::env::temp_dir().join(format!("git-bolt-mergetag-compat-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let home = tmp.join("home");
    fs::create_dir_all(&home).unwrap();
    let empty_cfg = home.join("empty-gitconfig");
    fs::write(&empty_cfg, "").unwrap();

    // Generate throwaway SSH signing key.
    let key = tmp.join("id_ed25519");
    let kg = Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&key).output().expect("ssh-keygen");
    assert!(kg.status.success(), "ssh-keygen failed: {}", String::from_utf8_lossy(&kg.stderr));
    let key_pub = tmp.join("id_ed25519.pub");

    // 1. Build real SHA-1 repository with plain, SSH-signed, normal mergetag, empty mergetag, nested mergetag, and octopus mergetag commits + descendant.
    let orig = tmp.join("orig");
    fs::create_dir_all(&orig).unwrap();
    git_ok(&orig, &home, &["init", "-q", "--object-format=sha1", "-b", "main"]);
    git_ok(&orig, &home, &["config", "user.name", "Test"]);
    git_ok(&orig, &home, &["config", "user.email", "test@example.org"]);
    git_ok(&orig, &home, &["config", "gpg.format", "ssh"]);
    git_ok(&orig, &home, &["config", "user.signingkey", key_pub.to_str().unwrap()]);

    fs::write(orig.join("a.txt"), "a\n").unwrap();
    git_ok(&orig, &home, &["add", "a.txt"]);
    git_ok(&orig, &home, &["commit", "-q", "-m", "plain root"]);
    let root = git_ok(&orig, &home, &["rev-parse", "HEAD"]);

    fs::write(orig.join("b.txt"), "b\n").unwrap();
    git_ok(&orig, &home, &["add", "b.txt"]);
    git_ok(&orig, &home, &["commit", "-q", "-S", "-m", "ssh signed commit"]);
    let signed = git_ok(&orig, &home, &["rev-parse", "HEAD"]);

    // Side branch 1: normal signed tag.
    git_ok(&orig, &home, &["checkout", "-q", "-b", "s1", &root]);
    fs::write(orig.join("s1.txt"), "s1\n").unwrap();
    git_ok(&orig, &home, &["add", "s1.txt"]);
    git_ok(&orig, &home, &["commit", "-q", "-m", "s1"]);
    let s1 = git_ok(&orig, &home, &["rev-parse", "HEAD"]);
    git_ok(&orig, &home, &["tag", "-s", "-m", "normal signed tag", "t1", "HEAD"]);
    let t1 = git_ok(&orig, &home, &["rev-parse", "t1"]);

    // Side branch 2: empty-message signed tag.
    git_ok(&orig, &home, &["checkout", "-q", "-b", "s2", &root]);
    fs::write(orig.join("s2.txt"), "s2\n").unwrap();
    git_ok(&orig, &home, &["add", "s2.txt"]);
    git_ok(&orig, &home, &["commit", "-q", "-m", "s2"]);
    let s2 = git_ok(&orig, &home, &["rev-parse", "HEAD"]);
    git_ok(&orig, &home, &["tag", "-s", "-m", "", "t_empty", "HEAD"]);
    let t_empty = git_ok(&orig, &home, &["rev-parse", "t_empty"]);

    // Side branch 3: nested signed tag-of-tag.
    git_ok(&orig, &home, &["checkout", "-q", "-b", "s3", &root]);
    fs::write(orig.join("s3.txt"), "s3\n").unwrap();
    git_ok(&orig, &home, &["add", "s3.txt"]);
    git_ok(&orig, &home, &["commit", "-q", "-m", "s3"]);
    let s3 = git_ok(&orig, &home, &["rev-parse", "HEAD"]);
    git_ok(&orig, &home, &["tag", "-s", "-m", "inner", "t_inner", "HEAD"]);
    let t_inner = git_ok(&orig, &home, &["rev-parse", "t_inner"]);
    git_ok(&orig, &home, &["tag", "-s", "-m", "outer", "t_outer", "t_inner"]);
    let t_outer = git_ok(&orig, &home, &["rev-parse", "t_outer"]);

    // Merge all three tags sequentially on main + add a plain descendant commit!
    git_ok(&orig, &home, &["checkout", "-q", "main"]);
    git_ok(&orig, &home, &["merge", "-q", "--no-ff", "-m", "merge t1", "t1"]);
    let m1 = git_ok(&orig, &home, &["rev-parse", "HEAD"]);
    git_ok(&orig, &home, &["merge", "-q", "--no-ff", "-m", "merge t_empty", "t_empty"]);
    let m2 = git_ok(&orig, &home, &["rev-parse", "HEAD"]);
    git_ok(&orig, &home, &["merge", "-q", "--no-ff", "-m", "merge t_outer", "t_outer"]);
    let m3 = git_ok(&orig, &home, &["rev-parse", "HEAD"]);
    fs::write(orig.join("after.txt"), "after\n").unwrap();
    git_ok(&orig, &home, &["add", "after.txt"]);
    git_ok(&orig, &home, &["commit", "-q", "-m", "descendant after mergetags"]);
    let desc = git_ok(&orig, &home, &["rev-parse", "HEAD"]);

    // 2. Convert every object natively with stock Git's `extensions.compatObjectFormat = sha256`
    // when the host Git binary was compiled with Rust compat support (Linux/Windows CI & x86-workhorse;
    // Homebrew macOS Git 2.56.1 currently builds without `WITH_RUST=1` and emits
    // `fatal: compatibility hash algorithm support requires Rust`).
    let compat = tmp.join("compat.git");
    fs::create_dir_all(&compat).unwrap();
    git_ok(&compat, &home, &["init", "-q", "--bare", "--object-format=sha1"]);
    git_ok(&compat, &home, &["config", "core.repositoryFormatVersion", "1"]);
    git_ok(&compat, &home, &["config", "extensions.compatObjectFormat", "sha256"]);

    let probe_compat = {
        let mut child = Command::new("git")
            .args(["hash-object", "-w", "-t", "blob", "--stdin"])
            .current_dir(&compat)
            .env("HOME", &home)
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.take().unwrap().write_all(b"probe\n").unwrap();
        child.wait_with_output().unwrap()
    };
    let compat_err = String::from_utf8_lossy(&probe_compat.stderr);
    let host_has_compat = if probe_compat.status.success() {
        true
    } else if compat_err.contains("requires Rust") {
        assert!(
            cfg!(target_os = "macos") || std::env::var_os("CI").is_none(),
            "Linux/Windows CI Git must support extensions.compatObjectFormat=sha256: {compat_err}"
        );
        false
    } else {
        panic!("unexpected compatObjectFormat probe failure: {compat_err}");
    };

    if !host_has_compat {
        // Still exercise full SHA-1 vs SHA-256 `walk.rs` H3 parity end-to-end on macOS by
        // constructing the Git-compat SHA-256 mirror commit directly in a native SHA-256 repo!
        let plain256 = tmp.join("plain256-fallback.git");
        fs::create_dir_all(&plain256).unwrap();
        git_ok(&plain256, &home, &["init", "-q", "--object-format=sha256", "-b", "main"]);
        git_ok(&plain256, &home, &["config", "user.name", "Test"]);
        git_ok(&plain256, &home, &["config", "user.email", "test@example.org"]);
        git_ok(&plain256, &home, &["config", "gpg.format", "ssh"]);
        git_ok(&plain256, &home, &["config", "user.signingkey", key_pub.to_str().unwrap()]);
        fs::write(plain256.join("a.txt"), "a\n").unwrap();
        git_ok(&plain256, &home, &["add", "a.txt"]);
        let root_raw = git_cmd(&orig, &home, &["cat-file", "commit", &root]).stdout;
        let root_str = String::from_utf8(root_raw).unwrap();
        let root_tree256 = git_ok(&plain256, &home, &["write-tree"]);
        let root256_raw = root_str.replacen(&git_ok(&orig, &home, &["rev-parse", &format!("{root}^{{tree}}")]), &root_tree256, 1);
        let write_commit = |repo: &Path, raw: &[u8]| -> String {
            let mut ch = Command::new("git")
                .args(["hash-object", "-w", "-t", "commit", "--stdin"])
                .current_dir(repo)
                .env("HOME", &home)
                .env("GIT_CONFIG_GLOBAL", &empty_cfg)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            use std::io::Write;
            ch.stdin.take().unwrap().write_all(raw).unwrap();
            let o = ch.wait_with_output().unwrap();
            assert!(o.status.success(), "hash-object failed: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).trim().to_owned()
        };
        let r256 = write_commit(&plain256, root256_raw.as_bytes());
        assert_eq!(bolt_id(&orig, &home, &root), bolt_id(&plain256, &home, &r256));
        // Build a matching mergetag commit on SHA-1 and SHA-256 directly and prove H3 parity through `walk.rs`!
        let m_sha1_raw = format!(
            "tree {}\nparent {root}\nparent {root}\nauthor Test <test@example.org> 1 +0000\ncommitter Test <test@example.org> 1 +0000\n\
             mergetag object {root}\n type commit\n tag t1\n tagger Test <test@example.org> 1 +0000\n \n msg\n \
             -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nmerge\n",
            git_ok(&orig, &home, &["rev-parse", &format!("{root}^{{tree}}")])
        );
        let m_sha256_raw = format!(
            "tree {root_tree256}\nparent {r256}\nparent {r256}\nauthor Test <test@example.org> 1 +0000\ncommitter Test <test@example.org> 1 +0000\n\
             mergetag object {r256}\n type commit\n tag t1\n tagger Test <test@example.org> 1 +0000\n \
             gpgsig -----BEGIN SSH SIGNATURE-----\n  AAAA\n  -----END SSH SIGNATURE-----\n \n msg\n\nmerge\n"
        );
        let m1_oid = write_commit(&orig, m_sha1_raw.as_bytes());
        let m256_oid = write_commit(&plain256, m_sha256_raw.as_bytes());
        assert_eq!(bolt_id(&orig, &home, &m1_oid), bolt_id(&plain256, &home, &m256_oid));
        let _ = fs::remove_dir_all(&tmp);
        return;
    }

    let copy_obj = |src_repo: &Path, dst_repo: &Path, kind: &str, rev: &str| {
        let raw = Command::new("git")
            .args(["cat-file", kind, rev])
            .current_dir(src_repo)
            .env("HOME", &home)
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(raw.status.success(), "cat-file {kind} {rev} failed");
        let mut child = Command::new("git")
            .args(["hash-object", "-w", "-t", kind, "--stdin"])
            .current_dir(dst_repo)
            .env("HOME", &home)
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.take().unwrap().write_all(&raw.stdout).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "hash-object {kind} {rev} failed: {}", String::from_utf8_lossy(&out.stderr));
    };

    for blob in [
        format!("{root}:a.txt"),
        format!("{signed}:b.txt"),
        format!("{s1}:s1.txt"),
        format!("{s2}:s2.txt"),
        format!("{s3}:s3.txt"),
        format!("{desc}:after.txt"),
    ] {
        copy_obj(&orig, &compat, "blob", &blob);
    }
    let commits = [&root, &signed, &s1, &s2, &s3, &m1, &m2, &m3, &desc];
    for c in &commits {
        copy_obj(&orig, &compat, "tree", &format!("{c}^{{tree}}"));
    }
    for c in [&root, &signed, &s1, &s2, &s3] {
        copy_obj(&orig, &compat, "commit", c);
    }
    for t in [&t1, &t_empty, &t_inner, &t_outer] {
        copy_obj(&orig, &compat, "tag", t);
    }
    for c in [&m1, &m2, &m3, &desc] {
        copy_obj(&orig, &compat, "commit", c);
    }

    // 3. Export the Git-compat SHA-256 objects into a standalone plain SHA-256 repo!
    let plain256 = tmp.join("plain256.git");
    fs::create_dir_all(&plain256).unwrap();
    git_ok(&plain256, &home, &["init", "-q", "--bare", "--object-format=sha256"]);

    let to256 = |oid1: &str| git_ok(&compat, &home, &["rev-parse", "--output-object-format=sha256", oid1]);
    for blob in [
        format!("{root}:a.txt"),
        format!("{signed}:b.txt"),
        format!("{s1}:s1.txt"),
        format!("{s2}:s2.txt"),
        format!("{s3}:s3.txt"),
        format!("{desc}:after.txt"),
    ] {
        let o1 = git_ok(&orig, &home, &["rev-parse", &blob]);
        copy_obj(&compat, &plain256, "blob", &to256(&o1));
    }
    for c in &commits {
        let t1_oid = git_ok(&orig, &home, &["rev-parse", &format!("{c}^{{tree}}")]);
        copy_obj(&compat, &plain256, "tree", &to256(&t1_oid));
    }
    for c in &commits {
        copy_obj(&compat, &plain256, "commit", &to256(c));
    }
    git_ok(&plain256, &home, &["update-ref", "refs/heads/main", &to256(&desc)]);

    // 4. Verify `git fsck --strict` and `git log --show-signature` have ZERO `malformed mergetag` errors,
    // AND assert `git-bolt id` produces 100% IDENTICAL `b3:` H3 IDs for EVERY SINGLE COMMIT across SHA-1 & SHA-256!
    git_ok(&plain256, &home, &["fsck", "--strict"]);
    let log_out = git_cmd(&plain256, &home, &["log", "--show-signature", "refs/heads/main"]);
    assert!(log_out.status.success());
    let log_combined = format!("{}{}", String::from_utf8_lossy(&log_out.stdout), String::from_utf8_lossy(&log_out.stderr));
    assert!(!log_combined.contains("malformed mergetag"), "plain SHA-256 repo must not report malformed mergetag:\n{log_combined}");

    for (label, c1) in [
        ("root", &root),
        ("signed", &signed),
        ("s1", &s1),
        ("s2", &s2),
        ("s3", &s3),
        ("m1 (normal mergetag)", &m1),
        ("m2 (empty mergetag)", &m2),
        ("m3 (nested mergetag)", &m3),
        ("desc (descendant)", &desc),
    ] {
        let c256 = to256(c1);
        let id1 = bolt_id(&orig, &home, c1);
        let id256 = bolt_id(&plain256, &home, &c256);
        assert_eq!(id1, id256, "{label}: SHA-1 ({c1}) and Git-compat SHA-256 ({c256}) must share identical b3: H3 ID");
    }

    // Verify `git bolt check` succeeds cleanly on both SHA-1 and Git-compat SHA-256 tips.
    for (label, repo_dir, rev) in [("sha1", &orig, desc.as_str()), ("sha256", &plain256, "refs/heads/main")] {
        let chk = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .args(["check", rev, "--no-shallow"])
            .current_dir(repo_dir)
            .env("HOME", &home)
            .env("GIT_CONFIG_GLOBAL", &empty_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("git-bolt check");
        assert!(
            chk.status.success(),
            "git-bolt check failed on {label}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&chk.stdout),
            String::from_utf8_lossy(&chk.stderr),
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
