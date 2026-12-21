include!("../tools/require_nextest.rs");

use git_bolt::anchor::{AnchorTagOptions, VerifyTagMode, VerifyTagOpts, create_anchor_tag, parse_anchor_tag_object, verify_anchor_tag};
use git_bolt::canonical::{B31Digest, ContextKeys, sanitize_for_tty};
use git_bolt::chain::{B31GitlinkMap, CommitmentStatus, LinkRecord, insert_link_record, inspect_commit_chain_oid, parse_commit_oid};
use git_bolt::error::FailureKind;
use git_bolt::git::{GitOid, GitRepo, ObjKind, ObjectFormat, resolve_real_git};
use git_bolt::hex::{extract_digest_pin_from_refname, to_hex};
use git_bolt::notebook::{Notebook, RecordOutcome};
use git_bolt::pins::{
    LockEntry, PinOptions, PinScope, PolicyLayer, UnlistedPolicy, collect_workflow_files, lock_pins, parse_lockfile, parse_workflow_file, verify_pins,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-prereg-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git_cmd(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Audit Tester")
        .env("GIT_AUTHOR_EMAIL", "audit@example.org")
        .env("GIT_COMMITTER_NAME", "Audit Tester")
        .env("GIT_COMMITTER_EMAIL", "audit@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git_cmd(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Audit Tester")
        .env("GIT_AUTHOR_EMAIL", "audit@example.org")
        .env("GIT_COMMITTER_NAME", "Audit Tester")
        .env("GIT_COMMITTER_EMAIL", "audit@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn file_url(p: &Path) -> String {
    let s = p.to_str().unwrap().replace('\\', "/");
    if s.starts_with('/') { format!("file://{s}") } else { format!("file:///{s}") }
}

fn git_supports_config_hooks() -> bool {
    let out = Command::new(resolve_real_git().unwrap()).arg("--version").output().unwrap();
    let s = String::from_utf8_lossy(&out.stdout);
    let mut parts = s.split_whitespace().nth(2).unwrap_or("0.0").split('.');
    let major: u32 = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    (major, minor) >= (2, 56)
}

#[test]
fn p1_yaml_scanner_blocks_sequence_block_scalars_flow_collections_cr_and_expressions() {
    let dir = temp_dir("wf-scanner");
    let wf = dir.join("ci.yml");
    let parse_str = |content: &str| {
        fs::write(&wf, content).unwrap();
        parse_workflow_file(&wf)
    };

    // P1-01 (Critical): sequence-item block scalar `- name: |` must NOT hide sibling `uses:`.
    let seq_block = "\
jobs:
  build:
    steps:
      - name: |
          multi-line step title
          uses: ignored/inside-scalar@v1
        uses: evil/action@main
";
    let pins = parse_str(seq_block).unwrap();
    assert_eq!(pins.len(), 1, "sibling uses: after sequence block scalar must be detected");
    assert_eq!(pins[0].repo, "evil/action");
    assert_eq!(pins[0].git_ref, "main");

    // P1-02 (High): flow sequences, multi-line flow mappings, escaped quotes before #,
    // quoted keys, explicit `? uses`, and anchored/tagged `uses:` MUST fail closed.
    let bad_yamls = [
        "steps: [ { uses: evil/action@main } ]\n",
        "steps:\n  - {\n      name: ok,\n      uses: evil/action@main\n    }\n",
        "jobs:\n  build:\n    steps:\n      - run: \"hello \\\" # not a comment\" \n      - { uses: evil/action@main }\n",
        "steps:\n  - \"uses\": evil/action@main\n",
        "steps:\n  - 'uses': evil/action@main\n",
        "steps:\n  - ? uses\n    : evil/action@main\n",
        "steps:\n  - &a uses: evil/action@main\n",
        "steps:\n  - !str uses: evil/action@main\n",
        // P1-03 (High): bare CR, Unicode line separators, and C0 control chars fail closed.
        "# comment\r      - uses: evil/action@main\n",
        "steps:\n  - name: ok\u{2028}    uses: evil/action@main\n",
        "steps:\n  - name: ok\u{0085}    uses: evil/action@main\n",
        "steps:\n  - name: ok\x00\n",
        // P1-15: `${{` expression inside `uses:` must fail closed, never silently skip.
        "steps:\n  - uses: evil/action@v1${{ inputs.x }}\n",
    ];
    for sample in bad_yamls {
        assert!(parse_str(sample).is_err(), "malicious/unsupported YAML must fail closed:\n{sample}");
    }

    // P1-F02: innocent flow mapping value containing the word "uses" must NOT false-positive.
    let innocent = "\
jobs:
  build:
    env: { MESSAGE: \"this step uses rust\" }
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
";
    let ok_pins = parse_str(innocent).unwrap();
    assert_eq!(ok_pins.len(), 1);
    assert_eq!(ok_pins[0].repo, "actions/checkout");

    // P1-F04: overlapping workflow paths must be deduplicated cleanly.
    let dedup_dir = temp_dir("wf-dedup");
    let wf_dir = dedup_dir.join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let f1 = wf_dir.join("ci.yml");
    fs::write(&f1, innocent).unwrap();
    let collected = collect_workflow_files(&[wf_dir.clone(), f1.clone(), f1]).unwrap();
    assert_eq!(collected.len(), 1, "duplicate workflow path inputs must be deduplicated");
}

#[test]
fn p1_lock_and_verify_scope_upgrade_downgrade_standalone_and_collision_precedence() {
    let dir = temp_dir("lock-scope");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();

    let act1 = dir.join("act1");
    fs::create_dir_all(&act1).unwrap();
    git_ok(&act1, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(act1.join("a.txt"), "hello\n").unwrap();
    git_ok(&act1, &home, &["add", "."]);
    git_ok(&act1, &home, &["commit", "--quiet", "-m", "init"]);
    let sha1 = git_ok(&act1, &home, &["rev-parse", "HEAD"]).trim().to_owned();

    let act2 = dir.join("act2");
    fs::create_dir_all(&act2).unwrap();
    git_ok(&act2, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(act2.join("b.txt"), "world\n").unwrap();
    git_ok(&act2, &home, &["add", "."]);
    git_ok(&act2, &home, &["commit", "--quiet", "-m", "init"]);
    let sha2 = git_ok(&act2, &home, &["rev-parse", "HEAD"]).trim().to_owned();

    let wf_path = dir.join("ci.yml");
    fs::write(&wf_path, format!("steps:\n  - uses: org/act1@{sha1}\n")).unwrap();
    let lock_path = dir.join("pins.lock");

    let mut opts = PinOptions::default();
    opts.remote_map.insert("org/act1".into(), file_url(&act1));
    opts.remote_map.insert("org/act2".into(), file_url(&act2));

    let tree_layer = PolicyLayer {
        label: "test".into(),
        unlisted: UnlistedPolicy::Error,
        signed_tags: BTreeMap::new(),
        required_pins: BTreeMap::from([("org/act1".into(), PinScope::Tree)]),
    };
    let (checked, added, pruned) = lock_pins(&[wf_path.clone()], &[tree_layer.clone()], &lock_path, false, &opts, None).unwrap();
    assert_eq!((checked, added, pruned), (1, 1, 0));

    let mut act2_repo = GitRepo::open(Some(&act2)).unwrap();
    let ctx = ContextKeys::new();
    let act2_oid = GitOid::from_hex_auto(&sha2).unwrap();
    let act2_tree = git_bolt::chain::compute_commit_tree_digest_oid(&mut act2_repo, &ctx, &act2_oid).unwrap();
    let mut raw_lock = fs::read_to_string(&lock_path).unwrap();
    raw_lock.push_str(&format!("org/act2\t{sha2}\ttree\tb3:{}\n", git_bolt::base32::to_crockford_32(&act2_tree)));
    fs::write(&lock_path, &raw_lock).unwrap();

    // P1-10: re-running `lock_pins` MUST preserve standalone entries.
    let (_, _, pruned2) = lock_pins(&[wf_path.clone()], &[tree_layer.clone()], &lock_path, false, &opts, None).unwrap();
    assert_eq!(pruned2, 0);
    let after = parse_lockfile(&lock_path).unwrap();
    assert!(after.contains_key(&("org/act2".into(), act2_oid)), "standalone lockfile entry must be preserved");

    // P1-04 (High): corrupt org/act1's recorded tree digest, then upgrade policy scope tree -> commit.
    let bad_lock = format!(
        "# git-bolt-pins-v4\norg/act1\t{sha1}\ttree\tb3:{}\norg/act2\t{sha2}\ttree\tb3:{}\n",
        format!("{}1", "0".repeat(51)),
        git_bolt::base32::to_crockford_32(&act2_tree)
    );
    fs::write(&lock_path, &bad_lock).unwrap();
    let commit_layer = PolicyLayer {
        label: "test".into(),
        unlisted: UnlistedPolicy::Error,
        signed_tags: BTreeMap::new(),
        required_pins: BTreeMap::from([("org/act1".into(), PinScope::Commit)]),
    };
    let col_err = lock_pins(&[wf_path.clone()], &[commit_layer.clone()], &lock_path, false, &opts, None).unwrap_err();
    assert_eq!(col_err.kind(), FailureKind::StatedDigest, "scope upgrade over mismatched digest must be StatedDigest: {col_err:?}");

    fs::write(&lock_path, &raw_lock).unwrap();
    let (_, upgraded, _) = lock_pins(&[wf_path.clone()], &[commit_layer], &lock_path, false, &opts, None).unwrap();
    assert_eq!(upgraded, 1);
    let locks_commit = parse_lockfile(&lock_path).unwrap();
    assert_eq!(locks_commit.get(&("org/act1".into(), GitOid::from_hex_auto(&sha1).unwrap())).unwrap().scope, PinScope::Commit);

    // P1-04: attempting to downgrade commit -> tree MUST fail closed.
    let down_err = lock_pins(&[wf_path.clone()], &[tree_layer], &lock_path, false, &opts, None).unwrap_err();
    assert_eq!(down_err.kind(), FailureKind::PolicyOrInvalid);
    assert!(down_err.message().contains("downgrade"), "err={}", down_err.message());

    // P1-12 / P1-F01: `signed-tag org/act1 commit` + `pin org/act1` agrees on Commit in lock_pins.
    let combined_layer = PolicyLayer {
        label: "test".into(),
        unlisted: UnlistedPolicy::Error,
        signed_tags: BTreeMap::from([("org/act1".into(), PinScope::Commit)]),
        required_pins: BTreeMap::from([("org/act1".into(), PinScope::Tree)]),
    };
    let lock_combined = dir.join("combined.lock");
    lock_pins(&[wf_path], &[combined_layer], &lock_combined, false, &opts, None).unwrap();
    let combined_map = parse_lockfile(&lock_combined).unwrap();
    assert_eq!(combined_map.get(&("org/act1".into(), GitOid::from_hex_auto(&sha1).unwrap())).unwrap().scope, PinScope::Commit);

    // P1-04 (Gemini): standalone lockfile entry MUST enforce `signed-tag` policy.
    let st_layer = PolicyLayer {
        label: "test".into(),
        unlisted: UnlistedPolicy::Error,
        signed_tags: BTreeMap::from([("org/act2".into(), PinScope::Tree)]),
        required_pins: BTreeMap::new(),
    };
    let standalone_only = BTreeMap::from([(
        ("org/act2".into(), act2_oid),
        LockEntry { scope: PinScope::Tree, digest: act2_tree, profile: git_bolt::canonical::DigestProfile::B31 },
    )]);
    let st_err = verify_pins(&[], &[st_layer], &standalone_only, &opts, None).unwrap_err();
    assert_eq!(st_err.kind(), FailureKind::PolicyOrInvalid);
    assert!(st_err.message().contains("signed"), "standalone entry must enforce signed-tag policy: {}", st_err.message());

    // P1-05: StatedDigest error MUST take precedence over an earlier PolicyOrInvalid error in verify_pins.
    let two_pin_wf = dir.join("two.yml");
    fs::write(&two_pin_wf, format!("steps:\n  - uses: org/missing@main\n  - uses: org/act1@{sha1}\n")).unwrap();
    let bad_entry = BTreeMap::from([(
        ("org/act1".into(), GitOid::from_hex_auto(&sha1).unwrap()),
        LockEntry { scope: PinScope::Tree, digest: [0x11; 32], profile: git_bolt::canonical::DigestProfile::B31 },
    )]);
    let err = verify_pins(&[two_pin_wf], &[], &bad_entry, &opts, None).unwrap_err();
    assert_eq!(err.kind(), FailureKind::StatedDigest, "stated-digest failure must not be masked by policy error: {err:?}");
}

#[test]
fn p1_anchor_tag_strictness_ref_prefix_and_case_pins() {
    let h = "aa".repeat(32);
    let make_tag = |body: &str| format!("object {}\ntype commit\ntag v1\ntagger A <a@b> 1 +0000\n\n{body}", "11".repeat(20));
    assert!(parse_anchor_tag_object(make_tag(&format!("Bolt-Tree:blake3:{h}\n")).as_bytes()).is_err());
    assert!(parse_anchor_tag_object(make_tag(&format!("Bolt-Tree:  blake3:{h}\n")).as_bytes()).is_err());
    assert!(parse_anchor_tag_object(make_tag(&format!("Bolt-Tree: blake3:{h} \n")).as_bytes()).is_err());
    assert!(parse_anchor_tag_object(make_tag(&format!("Bolt-Tree: blake3:{h}\n")).as_bytes()).is_ok());

    assert!(extract_digest_pin_from_refname(&format!("v1.0+BLAKE3-{h}")).is_err());
    assert!(extract_digest_pin_from_refname(&format!("v1.0+Blake3-{h}")).is_err());

    let dir = temp_dir("anchor-strict");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();
    git_ok(&dir, &home, &["init", "--quiet", "-b", "main"]);
    git_ok(&dir, &home, &["config", "user.name", "Audit Tester"]);
    git_ok(&dir, &home, &["config", "user.email", "audit@example.org"]);
    fs::write(dir.join("x.txt"), "data\n").unwrap();
    git_ok(&dir, &home, &["add", "."]);
    git_ok(&dir, &home, &["commit", "--quiet", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    create_anchor_tag(&mut repo, "v1.0", "HEAD", &AnchorTagOptions { sign: false, digest_name: false, message: Some("rel".into()), allow_shallow: false })
        .unwrap();
    let cli_conflict = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&dir)
        .env("HOME", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["verify", "tag", "v1.0", "--allow-unsigned", "--tree-only", "--strict"])
        .output()
        .unwrap();
    assert!(!cli_conflict.status.success());
    let err = String::from_utf8_lossy(&cli_conflict.stderr);
    assert!(err.contains("--tree-only") && err.contains("--strict"), "err={err}");

    let tree_v = verify_anchor_tag(&mut repo, "v1.0", VerifyTagOpts { verify_sig: false, mode: VerifyTagMode::TreeOnly, allow_shallow: true }).unwrap();
    assert!(tree_v.commit_digest.is_none());

    let head_oid = repo.rev_parse_oid("HEAD").unwrap();
    let ctx = ContextKeys::new();
    let head_tree = git_bolt::chain::compute_commit_tree_digest_oid(&mut repo, &ctx, &head_oid).unwrap();
    let head_commit = inspect_commit_chain_oid(&mut repo, &ctx, &head_oid, None, true, true).unwrap().digest.unwrap();
    let weird_msg = format!("Bolt-Tree: blake3:{}\nBolt-Commit: blake3:{}\n", to_hex(&head_tree), to_hex(&head_commit));
    git_ok(&dir, &home, &["tag", "-a", "refs/tags/weird", "-m", &weird_msg]);
    let v_weird = verify_anchor_tag(
        &mut repo,
        "refs/tags/refs/tags/weird",
        VerifyTagOpts { verify_sig: false, mode: VerifyTagMode::Commit { require_carrying: false }, allow_shallow: true },
    )
    .unwrap();
    assert_eq!(v_weird.tag, "refs/tags/weird");
}

#[test]
fn p2_notebook_zero_byte_cross_type_intra_batch_and_hook_ancestor_collision() {
    let dir = temp_dir("nb-hardening");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();

    let empty_nb = dir.join("empty.tsv");
    fs::write(&empty_nb, "").unwrap();
    assert!(Notebook::load(&empty_nb).is_err());
    assert!(Notebook::parse("").is_err());

    let oid = GitOid::Sha1([0x42; 20]);
    let mut nb = Notebook::default();
    assert_eq!(nb.check_and_record(ObjKind::Blob, oid, [0x01; 32]).unwrap(), RecordOutcome::Added);
    assert!(nb.check_and_record(ObjKind::Tree, oid, [0x02; 32]).is_err(), "cross-type OID collision must fail");

    let mut nb2 = Notebook::default();
    let batch = vec![(ObjKind::Commit, oid, [0xaa; 32]), (ObjKind::Commit, oid, [0xbb; 32])];
    assert!(nb2.merge_observations(&batch).is_err(), "intra-batch collision must fail");

    if !git_supports_config_hooks() {
        return;
    }
    let up = dir.join("upstream");
    let local = dir.join("local");
    fs::create_dir_all(&up).unwrap();
    git_ok(&up, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(up.join("f.txt"), "v1\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "--quiet", "-m", "c1"]);
    let c1_sha = git_ok(&up, &home, &["rev-parse", "HEAD"]).trim().to_owned();

    git_ok(&dir, &home, &["clone", "--quiet", &file_url(&up), local.to_str().unwrap()]);
    assert!(bolt(&local, &home, &["enable", "--local"]).status.success());

    fs::write(up.join("f.txt"), "v2\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "--quiet", "-m", "c2"]);
    let c2_sha = git_ok(&up, &home, &["rev-parse", "HEAD"]).trim().to_owned();

    fs::write(up.join("f.txt"), "v3\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "--quiet", "-m", "c3"]);

    let f1 = git_cmd(&local, &home, &["fetch", "origin"]);
    assert!(f1.status.success(), "first fetch failed: {}", String::from_utf8_lossy(&f1.stderr));

    let nb_dir = home.join(".local/share/git-bolt/notebook/b31");
    Notebook::compact_at(&nb_dir).unwrap();
    let c2_oid = GitOid::from_hex_auto(&c2_sha).unwrap();
    let shard_c2 = nb_dir.join(format!("{}.nb", &c2_sha[..2]));
    let nb_c2 = Notebook::load(&shard_c2).unwrap();
    assert!(nb_c2.get(ObjKind::Commit, &c2_oid).is_some(), "ancestor commit c2 must be recorded in shard");

    let c1_oid = GitOid::from_hex_auto(&c1_sha).unwrap();
    let shard_c1 = nb_dir.join(format!("{}.nb", &c1_sha[..2]));
    let mut raw_c1 = fs::read(&shard_c1).unwrap();
    let pos = raw_c1.windows(c1_oid.as_bytes().len()).position(|w| w == c1_oid.as_bytes()).unwrap();
    raw_c1[pos + c1_oid.as_bytes().len() + 1] ^= 0xff;
    let payload_end = raw_c1.len() - 32;
    let tag = git_bolt::canonical::hash_with_context_key("git-bolt notebook gbnb v3", &raw_c1[..payload_end]);
    raw_c1[payload_end..].copy_from_slice(&tag);
    fs::write(&shard_c1, raw_c1).unwrap();

    fs::write(up.join("f.txt"), "v4\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "--quiet", "-m", "c4"]);

    let bad_fetch = git_cmd(&local, &home, &["fetch", "origin"]);
    assert!(!bad_fetch.status.success(), "git fetch MUST abort on ancestor commit collision in local notebook!");
    assert!(String::from_utf8_lossy(&bad_fetch.stderr).contains("YOUR NOTEBOOK AND THESE BYTES DISAGREE"));
}

#[test]
fn p2_cli_subdir_verify_symlinks_all_refs_invalid_missing_fetch_flags_and_version_args() {
    let dir = temp_dir("cli-hardening");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &home, &["init", "--quiet", "-b", "main"]);
    fs::create_dir_all(repo.join("sub")).unwrap();
    fs::write(repo.join("sub/file.txt"), "hi\n").unwrap();
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    fs::write(repo.join(".github/workflows/ci.yml"), "steps:\n  - uses: evil/action@main\n").unwrap();
    fs::create_dir_all(repo.join(".bolt")).unwrap();
    fs::write(repo.join(".bolt/policy"), "# git-bolt-policy-v2\nunlisted = error\n").unwrap();
    git_ok(&repo, &home, &["add", "."]);
    git_ok(&repo, &home, &["commit", "--quiet", "-m", "init"]);

    let sub_out = bolt(&repo.join("sub"), &home, &["verify"]);
    assert!(!sub_out.status.success(), "verify from subdirectory must not skip workflow pins");
    assert!(String::from_utf8_lossy(&sub_out.stderr).contains("UNPINNED"));
    fs::remove_file(repo.join(".bolt/policy")).unwrap();

    #[cfg(unix)]
    {
        fs::create_dir_all(repo.join(".bolt")).unwrap();
        let target = dir.join("outside-policy");
        fs::write(&target, "# git-bolt-policy-v2\nunlisted = ignore\n").unwrap();
        std::os::unix::fs::symlink(&target, repo.join(".bolt/policy")).unwrap();
        let sym_out = bolt(&repo, &home, &["verify"]);
        assert!(!sym_out.status.success(), "symlinked .bolt/policy must fail closed");
        assert!(String::from_utf8_lossy(&sym_out.stderr).contains("symlink"));
        fs::remove_file(repo.join(".bolt/policy")).unwrap();
    }

    for args in [
        &["verify", "history", "--all-refs", "--json"][..],
        &["verify", "history", "--all-refs", "--strict"][..],
        &["verify", "history", "--all-refs", "HEAD"][..],
    ] {
        assert!(!bolt(&repo, &home, args).status.success(), "{args:?} must fail closed");
    }

    let bad_en = bolt(&repo, &home, &["enable", "--local", "--missing", "bogus"]);
    assert!(!bad_en.status.success());
    assert!(!git_cmd(&repo, &home, &["config", "--local", "--get", "bolt.notebook"]).status.success());

    for bad_flag in ["--upload=evil", "--filter=blob:none", "--recurse-submodules=yes", "-cfoo=bar"] {
        let out = bolt(&repo, &home, &["fetch", bad_flag, "origin"]);
        assert!(!out.status.success(), "fetch {bad_flag} must be rejected");
        assert!(String::from_utf8_lossy(&out.stderr).contains("refusing"));
    }

    assert!(!bolt(&repo, &home, &["version", "--bogus"]).status.success());

    let vh = bolt(&repo, &home, &["verify", "history", "--help"]);
    assert!(vh.status.success());
    assert!(String::from_utf8_lossy(&vh.stdout).contains("git bolt verify history"));

    assert!(!bolt(&repo, &home, &["tag", "--verify", "v1", "extra"]).status.success());
    assert!(!bolt(&repo, &home, &["tag", "--verify-all", "--unsigned"]).status.success());

    let mut r = GitRepo::open(Some(&repo)).unwrap();
    let head = r.rev_parse_oid("HEAD").unwrap();
    let (_, raw) = r.read_object_oid(&head).unwrap();
    let parsed = parse_commit_oid(raw, ObjectFormat::Sha1).unwrap();
    let forged = format!(
        "tree {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree blake3 {} {}\n\nforged\n",
        parsed.tree.to_hex(),
        parsed.tree.to_hex(),
        "ff".repeat(32)
    );
    let forged_oid = r.hash_object_write_oid(ObjKind::Commit, forged.as_bytes()).unwrap();
    let id_out = bolt(&repo, &home, &["id", &forged_oid.to_hex()]);
    assert_eq!(id_out.status.code(), Some(2), "git bolt id on forged commit must exit 2");
}

#[test]
fn p3_p4_continuation_headers_companion_preservation_uppercase_loose_and_tty_sanitize() {
    let dir = temp_dir("p3-p4");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();
    git_ok(&dir, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(dir.join("a.txt"), "hello\n").unwrap();
    git_ok(&dir, &home, &["add", "."]);
    git_ok(&dir, &home, &["commit", "--quiet", "-m", "c1"]);

    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let (_, raw) = repo.read_object_oid(&head).unwrap();
    let parsed = parse_commit_oid(raw, ObjectFormat::Sha1).unwrap();

    let cont_commit = format!(
        "tree {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree blake3 {} {}\n smuggled-continuation\n\nmsg\n",
        parsed.tree.to_hex(),
        parsed.tree.to_hex(),
        "aa".repeat(32)
    );
    let err = parse_commit_oid(cont_commit.into_bytes(), ObjectFormat::Sha1).unwrap_err();
    assert!(err.message.contains("multi-line"), "continuation on bolt-* blake3 must fail closed: {err:?}");

    let with_companion = format!(
        "tree {}\nauthor A <a@b> 1 +0000\ncommitter A <a@b> 1 +0000\nbolt-tree sha3-512 {} {}\n\nmsg\n",
        parsed.tree.to_hex(),
        parsed.tree.to_hex(),
        "bb".repeat(32)
    );
    let rec = LinkRecord::new((parsed.tree, B31Digest::from_hex(&"11".repeat(32)).unwrap()), vec![], B31GitlinkMap::new()).unwrap();
    let stamped = insert_link_record(with_companion.as_bytes(), &rec).unwrap();
    let stamped_s = String::from_utf8(stamped).unwrap();
    assert!(stamped_s.contains("bolt-tree sha3-512 "));
    assert!(stamped_s.contains("bolt-links b31 sha1 t="));
    assert!(!stamped_s.contains("bolt-tree blake3 "));

    let blob_oid = repo.hash_object_write_oid(ObjKind::Blob, b"just a blob").unwrap();
    let ctx = ContextKeys::new();
    let rep = inspect_commit_chain_oid(&mut repo, &ctx, &blob_oid, None, true, true).unwrap();
    assert!(matches!(rep.status, CommitmentStatus::Malformed { .. }));
    let req_err = rep.require_verified().unwrap_err();
    assert!(req_err.contains("encountered malformed data"), "err={req_err}");
    assert!(!req_err.contains("malformed bolt headers"), "err={req_err}");

    let nasty = "a\u{061C}b\u{200B}c\u{2028}d\u{2029}e\u{FEFF}f";
    assert_eq!(sanitize_for_tty(nasty), "a?b?c?d?e?f");
}

#[test]
fn ux_polish_doctor_prefers_bin_git_over_git_core_and_tag_errors_preserve_readability() {
    let dir = temp_dir("ux-polish");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();
    let repo = dir.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(repo.join("a.txt"), "hello\n").unwrap();
    git_ok(&repo, &home, &["add", "."]);
    git_ok(&repo, &home, &["commit", "--quiet", "-m", "init"]);

    // 1. When invoked as `git bolt ...`, Git prepends `.../libexec/git-core` to PATH.
    //    `git bolt doctor` must still prefer user-facing `bin/git` over `libexec/git-core/git`.
    #[cfg(unix)]
    {
        let real_git = resolve_real_git().unwrap();
        let fake_core = dir.join("libexec/git-core");
        let fake_bin = dir.join("bin");
        fs::create_dir_all(&fake_core).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        // Copy or symlink a distinct file inside `libexec/git-core/git` and `bin/git`.
        let core_git = fake_core.join("git");
        let bin_git = fake_bin.join("git");
        let script = format!("#!/bin/sh\nexec '{}' \"$@\"\n", real_git.display());
        fs::write(&core_git, &script).unwrap();
        fs::write(&bin_git, &script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&core_git, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin_git, fs::Permissions::from_mode(0o755)).unwrap();

        let combined_path = format!("{}:{}:{}", fake_core.display(), fake_bin.display(), std::env::var("PATH").unwrap_or_default());
        let out = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&repo)
            .env("HOME", &home)
            .env("PATH", &combined_path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["doctor"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(&bin_git.file_name().unwrap().to_string_lossy().as_ref()), "stdout={stdout}");
        assert!(!stdout.contains("libexec/git-core/git"), "doctor must not recommend internal git-core path:\n{stdout}");
    }

    // 2. Multi-line `git tag -s` signing failure must join lines with ` | ` (no `?` newline garble)
    //    and include a helpful `--unsigned` hint.
    let tag_fail = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("GNUPGHOME", home.join(".gnupg"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["tag", "v1.0.0"])
        .output()
        .unwrap();
    assert!(!tag_fail.status.success());
    let stderr = String::from_utf8_lossy(&tag_fail.stderr);
    assert!(!stderr.contains("??"), "multi-line git stderr must not be garbled with ??: {stderr}");
    assert!(stderr.contains("--unsigned"), "signed tag failure should mention --unsigned hint: {stderr}");
}

#[test]
fn dogfood_fixes_bare_verify_lock_unpinned_git_exec_path_and_pin_stderr() {
    let dir = temp_dir("dogfood-fixes");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();
    let repo = dir.join("repo");
    fs::create_dir_all(repo.join(".github/workflows")).unwrap();
    git_ok(&repo, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(repo.join(".github/workflows/ci.yml"), "steps:\n  - uses: actions/checkout@v4\n").unwrap();
    git_ok(&repo, &home, &["add", "."]);
    git_ok(&repo, &home, &["commit", "--quiet", "-m", "init"]);

    // 1. Bare `git bolt verify` on an ordinary GitHub repo WITHOUT `.bolt/policy` or `.bolt/pins.lock`
    //    must verify Notebook + anchor tags cleanly and exit 0 (while `verify pins` still fails closed!).
    let bare = bolt(&repo, &home, &["verify"]);
    assert!(bare.status.success(), "bare verify without .bolt/ must succeed: {}", String::from_utf8_lossy(&bare.stderr));
    let bare_out = String::from_utf8_lossy(&bare.stdout);
    assert!(bare_out.contains("pins not configured"), "expected opt-in note: {bare_out}");
    let vp = bolt(&repo, &home, &["verify", "pins"]);
    assert_eq!(vp.status.code(), Some(1), "explicit verify pins must still fail closed on unpinned ref");

    // 2. `git bolt lock` must fail closed on unpinned floating refs under default `unlisted = error`
    //    (never silently exiting 0 with +0 entries!).
    let lock_out = bolt(&repo, &home, &["lock"]);
    assert_eq!(lock_out.status.code(), Some(1), "lock must fail closed on unpinned @v4 ref");
    let lock_err = String::from_utf8_lossy(&lock_out.stderr);
    assert!(lock_err.contains("UNPINNED REF"), "expected UNPINNED REF error: {lock_err}");
    assert!(!repo.join(".bolt/pins.lock").exists(), "failed lock must not write partial pins.lock");

    // 3. `scrubbed_git_cmd` must remove poisoned `GIT_EXEC_PATH` so child git binaries never load
    //    mismatched helpers from an invoking git installation.
    let bad_exec_path = dir.join("nonexistent-git-core");
    let sub = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(&repo)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_EXEC_PATH", &bad_exec_path)
        .args(["scan"])
        .output()
        .unwrap();
    assert!(sub.status.success(), "poisoned GIT_EXEC_PATH must be scrubbed by git-bolt: {}", String::from_utf8_lossy(&sub.stderr));

    // 4. Multi-line `git fetch` stderr in `pins` is joined with ` | ` instead of garbling `\n` into `?`.
    let bad_wf = dir.join("bad-remote-repo");
    fs::create_dir_all(bad_wf.join(".github/workflows")).unwrap();
    git_ok(&bad_wf, &home, &["init", "--quiet", "-b", "main"]);
    let fake_sha = "a".repeat(40);
    fs::write(bad_wf.join(".github/workflows/ci.yml"), format!("steps:\n  - uses: org/missing@{fake_sha}\n")).unwrap();
    let missing_url = format!("file://{}", dir.join("no-such-remote").display());
    let fetch_fail = bolt(&bad_wf, &home, &["lock", "--allow-custom-remotes", "--map", &format!("org/missing={missing_url}")]);
    assert_eq!(fetch_fail.status.code(), Some(1));
    let ferr = String::from_utf8_lossy(&fetch_fail.stderr);
    assert!(!ferr.contains('?'), "multi-line git fetch stderr must not garble newlines into '?': {ferr}");
}

#[test]
fn r2_p1_yaml_flow_colon_no_infinite_loop_and_bypass_rejections() {
    let dir = temp_dir("r2-p1-yaml");
    let sha = "a".repeat(40);

    // P1-01 (Critical): colons inside flow values (URLs, Docker images, JSON `"a":"b"`)
    // MUST terminate immediately (no infinite loop!) and still parse normal `uses:` lines.
    // Guard with a 2-second channel timeout so causal BASE tests fail fast instead of hanging!
    let safe_flow = dir.join("safe-flow.yml");
    fs::write(
        &safe_flow,
        format!(
            "env: {{ URL: https://example.com, TAG: ubuntu:22.04 }}\n\
             outputs: {{\"a\":\"b\"}}\n\
             steps:\n\
               - name: Build [linux\n\
                 uses: actions/checkout@{sha}\n"
        ),
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let safe_clone = safe_flow.clone();
    std::thread::spawn(move || {
        let _ = tx.send(parse_workflow_file(&safe_clone));
    });
    let pins = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("P1-01: parse_workflow_file hung (>2s) on colon inside flow collection")
        .expect("safe flow values + unbalanced `[` in plain block scalar must parse cleanly");
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].repo, "actions/checkout");

    // P1-02 & P1-03 (High): all exotic YAML structural `uses:` forms must fail closed!
    let evil_cases = [
        ("explicit-qmark-multiline.yml", "steps:\n  - ?\n      uses\n    : evil/a@v1\n"),
        ("flow-multiline-uses.yml", "steps:\n  - {\n      uses\n      : evil/a@v1\n    }\n"),
        ("escaped-multiline-quote.yml", "steps:\n  - \"us\\\n    es\": evil/a@v1\n"),
        ("alias-key.yml", "x-k: &k uses\nsteps:\n  - *k : evil/a@v1\n"),
        ("anchored-flow-seq.yml", "steps: &s [{ uses: evil/a@v1 }]\n"),
        ("tagged-flow-seq.yml", "steps: !!seq [{ uses: evil/a@v1 }]\n"),
        ("anchored-flow-item.yml", "steps:\n  - &s { uses: evil/a@v1 }\n"),
        ("doc-start-flow.yml", "--- { steps: [{ uses: evil/a@v1 }] }\n"),
        ("flow-anchored-uses.yml", "steps:\n  - { &a uses: evil/a@v1 }\n"),
        ("flow-tagged-uses.yml", "steps:\n  - { !!str uses: evil/a@v1 }\n"),
        ("double-prop-block-uses.yml", "steps:\n  - &a !!str uses: evil/a@v1\n"),
    ];
    for (name, body) in evil_cases {
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        assert!(parse_workflow_file(&p).is_err(), "{name} must fail closed instead of silently returning 0 pins");
    }
}

#[test]
fn r2_p2_fetch_rollback_symref_anchor_order_empty_lock_tag_flags_and_issue_141() {
    let dir = temp_dir("r2-p2-all");
    let home = dir.join("home");
    fs::create_dir_all(&home).unwrap();

    // 1. Cloned repo with `refs/remotes/origin/HEAD -> refs/remotes/origin/main` (F1 + Neon-P2-1 + Neon-P2-2):
    //    when remote advances default branch with a mismatched anchor tag, `git bolt fetch` MUST
    //    (a) fail closed, (b) roll back `origin/main` AND clean `FETCH_HEAD` cleanly, and
    //    (c) NOT poison the local notebook with the rejected commit!
    let upstream = dir.join("upstream");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(&upstream, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(upstream.join("a.txt"), "v1\n").unwrap();
    git_ok(&upstream, &home, &["add", "."]);
    git_ok(&upstream, &home, &["commit", "--quiet", "-m", "v1"]);

    let clone_dir = dir.join("clone");
    git_ok(&dir, &home, &["clone", "--quiet", upstream.to_str().unwrap(), clone_dir.to_str().unwrap()]);
    let orig_origin_main = git_ok(&clone_dir, &home, &["rev-parse", "refs/remotes/origin/main"]);
    // Confirm symref `refs/remotes/origin/HEAD` exists on the standard clone!
    assert!(git_ok(&clone_dir, &home, &["symbolic-ref", "refs/remotes/origin/HEAD"]).contains("origin/main"));

    let nb_dir = dir.join("nb");
    assert!(bolt(&clone_dir, &home, &["scan", "--notebook", nb_dir.to_str().unwrap()]).status.success());

    // Advance upstream with a new commit + forged anchor tag carrying a wrong Bolt-Commit digest!
    fs::write(upstream.join("a.txt"), "v2-forged-tag\n").unwrap();
    git_ok(&upstream, &home, &["add", "."]);
    git_ok(&upstream, &home, &["commit", "--quiet", "-m", "v2"]);
    let bad_c2 = git_ok(&upstream, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let fake_b3 = "f".repeat(64);
    git_ok(&upstream, &home, &["tag", "-a", "v2.0.0", "-m", &format!("bad\n\nBolt-Commit: blake3:{fake_b3}\n")]);

    let fetch_bad = bolt(&clone_dir, &home, &["fetch", "--notebook", nb_dir.to_str().unwrap(), "origin", "--tags"]);
    assert_eq!(fetch_bad.status.code(), Some(2), "forged anchor tag must exit 2: {}", String::from_utf8_lossy(&fetch_bad.stderr));
    let ferr = String::from_utf8_lossy(&fetch_bad.stderr);
    assert!(!ferr.contains("WARNING: failed to restore pre-fetch refs"), "symref rollback must succeed cleanly: {ferr}");
    assert_eq!(git_ok(&clone_dir, &home, &["rev-parse", "refs/remotes/origin/main"]), orig_origin_main, "origin/main must roll back");
    assert!(!clone_dir.join(".git/FETCH_HEAD").exists(), "FETCH_HEAD must be removed on rollback");
    let shard = nb_dir.join(format!("{}.tsv", &bad_c2[..2]));
    let nb = git_bolt::notebook::Notebook::load(&shard).unwrap();
    let bad_oid = GitOid::from_hex_auto(&bad_c2).unwrap();
    assert!(nb.get(git_bolt::git::ObjKind::Commit, &bad_oid).is_none(), "rejected commit must NOT poison notebook");

    // 2. Present-but-empty `.bolt/pins.lock` must NOT be treated as "pins not configured" (F5)!
    fs::create_dir_all(clone_dir.join(".github/workflows")).unwrap();
    fs::write(clone_dir.join(".github/workflows/ci.yml"), format!("steps:\n  - uses: actions/checkout@{}\n", "b".repeat(40))).unwrap();
    fs::create_dir_all(clone_dir.join(".bolt")).unwrap();
    fs::write(clone_dir.join(".bolt/pins.lock"), "# git-bolt-pins-v2\n").unwrap();
    let empty_lock_ver = bolt(&clone_dir, &home, &["verify", "--notebook", nb_dir.to_str().unwrap()]);
    assert_eq!(empty_lock_ver.status.code(), Some(1), "empty pins.lock must fail closed on bare verify");

    // 3. Non-collision error on a branch containing "collision" in its name must exit 1, NOT 2 (F3)!
    git_ok(&clone_dir, &home, &["checkout", "--quiet", "-b", "fix-collision-test"]);
    let bad_opt = bolt(&clone_dir, &home, &["scan", "--collision-flag"]);
    assert_eq!(bad_opt.status.code(), Some(1), "unknown flag containing 'collision' must exit 1, not 2");

    // 4. `git bolt tag --unsigned` succeeds even when `tag.gpgSign=true`, preserves `#` Markdown headings,
    //    and conflicting `-s --unsigned` / `-s --format` / `-s --lightweight` fail closed (P1-C02/C03, P2-C05)!
    git_ok(&clone_dir, &home, &["config", "tag.gpgSign", "true"]);
    let utag = bolt(&clone_dir, &home, &["tag", "v1.0.0-md", "--unsigned", "-m", "# Release 1.0\n\nBody text"]);
    assert!(utag.status.success(), "--unsigned must override tag.gpgSign=true: {}", String::from_utf8_lossy(&utag.stderr));
    let raw_tag = git_ok(&clone_dir, &home, &["cat-file", "-p", "refs/tags/v1.0.0-md"]);
    assert!(raw_tag.contains("# Release 1.0"), "tag message must preserve Markdown headings verbatim:\n{raw_tag}");
    for conflict in [&["tag", "v1.0.1", "-s", "--unsigned"][..], &["tag", "v1.0.1", "--unsigned", "-s"][..]] {
        let out = bolt(&clone_dir, &home, conflict);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && stderr.contains("cannot combine"), "expected flag conflict error for {conflict:?}, got: {stderr}");
    }
    assert!(!bolt(&clone_dir, &home, &["tag", "v1.0.1", "-s", "--lightweight"]).status.success());
    assert!(!bolt(&clone_dir, &home, &["tag", "v1.0.1", "-s", "--format"]).status.success());

    // 5. Non-boundary blake3 pin (`v2.0.0-blake3-<64hex>`) and `:` / `@{` walk ops fail closed (P3-01)!
    let h64 = "c".repeat(64);
    assert!(git_bolt::hex::extract_digest_pin_from_refname(&format!("refs/tags/v2.0.0-blake3-{h64}")).is_err());
    assert!(git_bolt::hex::extract_digest_pin_from_refname(&format!("HEAD:dir/x+blake3-{h64}")).is_err());

    // 6. Notebook::save rejects ObjKind::Tag (P2-C03)!
    let mut bad_nb = git_bolt::notebook::Notebook::default();
    bad_nb.check_and_record(git_bolt::git::ObjKind::Tag, bad_oid, [0x11; 32]).unwrap();
    assert!(bad_nb.save(&dir.join("bad-tag.tsv")).is_err());

    // 7. Issue #141 (@Yonkoo11): unwritable Notebook prints recovery hint AND `doctor` flags FAIL notebook!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_dir = dir.join("ro-nb");
        fs::create_dir_all(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_scan = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&clone_dir)
            .env("HOME", &home)
            .env("GIT_BOLT_NOTEBOOK", &ro_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["scan"])
            .output()
            .unwrap();
        assert!(!ro_scan.status.success());
        let ro_err = String::from_utf8_lossy(&ro_scan.stderr);
        assert!(ro_err.contains("GIT_BOLT_NOTEBOOK") && ro_err.contains("git bolt disable"), "missing #141 recovery hint: {ro_err}");

        let doc = Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&clone_dir)
            .env("HOME", &home)
            .env("GIT_BOLT_NOTEBOOK", &ro_dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["doctor"])
            .output()
            .unwrap();
        let doc_out = String::from_utf8_lossy(&doc.stdout);
        assert!(!doc.status.success() && doc_out.contains("FAIL notebook:"), "doctor must flag unwritable notebook:\n{doc_out}");
        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
    }
}
