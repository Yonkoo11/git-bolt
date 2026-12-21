include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-pins-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Pins User")
        .env("GIT_AUTHOR_EMAIL", "pins@example.org")
        .env("GIT_COMMITTER_NAME", "Pins User")
        .env("GIT_COMMITTER_EMAIL", "pins@example.org")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Pins User")
        .env("GIT_AUTHOR_EMAIL", "pins@example.org")
        .env("GIT_COMMITTER_NAME", "Pins User")
        .env("GIT_COMMITTER_EMAIL", "pins@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn file_url(p: &Path) -> String {
    let s = p.to_str().unwrap().replace('\\', "/");
    if s.starts_with('/') { format!("file://{s}") } else { format!("file:///{s}") }
}

fn make_remote_repo(root: &Path, home: &Path, name: &str, sha256: bool) -> (PathBuf, PathBuf, String) {
    let work = root.join(format!("{name}-work"));
    let bare = root.join(format!("{name}.git"));
    fs::create_dir_all(&work).unwrap();
    if sha256 {
        git_ok(&work, home, &["init", "--object-format=sha256", "-b", "main"]);
    } else {
        git_ok(&work, home, &["init", "-b", "main"]);
    }
    fs::write(work.join("action.yml"), format!("name: {name}\n")).unwrap();
    git_ok(&work, home, &["add", "."]);
    git_ok(&work, home, &["commit", "-m", "v1"]);
    let sha = git_ok(&work, home, &["rev-parse", "HEAD"]).trim().to_owned();
    git_ok(root, home, &["clone", "--bare", "--quiet", work.to_str().unwrap(), bare.to_str().unwrap()]);
    (work, bare, sha)
}

#[test]
fn lock_and_verify_pins_keep_workflow_yaml_untouched_and_distinguish_missing_vs_collision() {
    let root = temp_dir("lock-roundtrip");
    let home = root.join("home");
    let consumer = root.join("consumer");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&consumer).unwrap();

    let (act_work, act_bare, sha1) = make_remote_repo(&root, &home, "act", false);
    let map_arg = format!("acme/checkout={}", file_url(&act_bare));

    // Create consumer repo with stock Dependabot-friendly workflow YAML (NO `# blake3:` comments!).
    git_ok(&consumer, &home, &["init", "-b", "main"]);
    let wf_dir = consumer.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let wf_path = wf_dir.join("ci.yml");
    let wf_v1 = format!(
        "jobs:\n  build:\n    steps:\n      - run: echo \"uses\"\n      - run: |\n          uses: fake/inside-block-scalar@v1\n      - uses: acme/checkout@{sha1} # v1.0.0\n"
    );
    fs::write(&wf_path, &wf_v1).unwrap();

    // 1. Before `git bolt lock`, `verify pins` fails with exit code 1 (UNLISTED / MISSING PIN, NOT collision 2!).
    let unpinned = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert_eq!(unpinned.status.code(), Some(1), "missing pin must exit 1: stderr={}", String::from_utf8_lossy(&unpinned.stderr));
    let unpinned_err = String::from_utf8_lossy(&unpinned.stderr);
    assert!(unpinned_err.contains("MISSING PIN"), "stderr={unpinned_err}");
    let expected_rel = format!("{}:7:", Path::new(".github").join("workflows").join("ci.yml").display());
    assert!(
        unpinned_err.contains(&expected_rel) && !unpinned_err.contains(consumer.to_str().unwrap()),
        "verify pins errors should print concise repo-relative paths ({expected_rel}): {unpinned_err}"
    );

    // 2. `git bolt lock` creates `.bolt/pins.lock` (`# git-bolt-pins-v4`, `tree:b3:...`) without touching YAML!
    let lk = bolt(&consumer, &home, &["lock", "--map", &map_arg]);
    assert!(lk.status.success(), "lock failed: {}", String::from_utf8_lossy(&lk.stderr));
    assert_eq!(fs::read_to_string(&wf_path).unwrap(), wf_v1, "workflow YAML must stay byte-for-byte untouched");
    let lock_txt = fs::read_to_string(consumer.join(".bolt/pins.lock")).unwrap();
    assert!(lock_txt.starts_with("# git-bolt-pins-v4\n") && lock_txt.contains(&format!("acme/checkout\t{sha1}\ttree\tb3:")), "lock={lock_txt}");

    // 3. `verify pins` and `lock --check` both pass cleanly!
    let ok = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert!(ok.status.success(), "verify pins failed: {}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("OK acme/checkout@"));
    assert!(bolt(&consumer, &home, &["lock", "--check", "--map", &map_arg]).status.success());

    // 4. Simulate a routine Dependabot SHA bump (v1 -> v2): `verify pins` exits 1 (MISSING PIN), then `git bolt lock`
    //    adds sha2 and prunes sha1 cleanly without touching YAML!
    fs::write(act_work.join("action.yml"), b"name: act v2\n").unwrap();
    git_ok(&act_work, &home, &["add", "."]);
    git_ok(&act_work, &home, &["commit", "-m", "v2"]);
    let sha2 = git_ok(&act_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    git_ok(&act_work, &home, &["push", "--quiet", act_bare.to_str().unwrap(), "main"]);
    let wf_v2 = wf_v1.replace(&sha1, &sha2).replace("# v1.0.0", "# v2.0.0");
    fs::write(&wf_path, &wf_v2).unwrap();

    let dep_fail = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert_eq!(dep_fail.status.code(), Some(1), "routine Dependabot bump must exit 1 (MISSING PIN)");
    assert!(String::from_utf8_lossy(&dep_fail.stderr).contains("MISSING PIN"));
    assert_eq!(bolt(&consumer, &home, &["lock", "--check", "--map", &map_arg]).status.code(), Some(1));

    let lk2 = bolt(&consumer, &home, &["lock", "--map", &map_arg]);
    assert!(lk2.status.success(), "lock v2 failed: {}", String::from_utf8_lossy(&lk2.stderr));
    let lock_txt2 = fs::read_to_string(consumer.join(".bolt/pins.lock")).unwrap();
    assert!(lock_txt2.contains(&sha2) && !lock_txt2.contains(&sha1), "lock2 must add sha2 & prune sha1: {lock_txt2}");
    assert!(bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]).status.success());

    // 5. Corrupt the recorded digest in `.bolt/pins.lock` (simulated SHA-1 collision):
    //    BOTH `verify pins` AND `git bolt lock` MUST FAIL CLOSED WITH EXIT CODE 2 (never silently overwrite)!
    fs::write(consumer.join(".bolt/pins.lock"), format!("# git-bolt-pins-v4\nacme/checkout\t{sha2}\ttree\tb3:{}\n", format!("{}1", "0".repeat(51)))).unwrap();
    let col_ver = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert_eq!(col_ver.status.code(), Some(2), "digest mismatch must exit 2: stderr={}", String::from_utf8_lossy(&col_ver.stderr));
    assert!(String::from_utf8_lossy(&col_ver.stderr).contains("A STATED DIGEST AND THESE BYTES DISAGREE"));

    let col_lk = bolt(&consumer, &home, &["lock", "--map", &map_arg]);
    assert_eq!(col_lk.status.code(), Some(2), "`git bolt lock` must refuse to overwrite mismatched digest with exit 2");

    // 6. Floating tag ref (`@v2`) fails closed with UNPINNED REF (exit 1); flow-mapping `{ uses: ... }` rejected!
    // Restore valid lockfile first so the floating-ref test isn't masked by step 5's simulated collision (exit 2).
    fs::write(consumer.join(".bolt/pins.lock"), &lock_txt2).unwrap();
    fs::write(&wf_path, "jobs:\n  b:\n    steps:\n      - uses: acme/checkout@v2\n").unwrap();
    let fl = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert_eq!(fl.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&fl.stderr).contains("UNPINNED REF"));

    fs::write(&wf_path, &format!("jobs:\n  b:\n    steps:\n      - {{ uses: acme/checkout@{sha2} }}\n")).unwrap();
    assert!(!bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]).status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn signed_tag_policy_uses_git_native_verify_tag_and_additive_personal_overlay() {
    if Command::new("ssh-keygen").arg("-V").output().is_err() {
        return;
    }
    let root = temp_dir("signed-policy");
    let home = root.join("home");
    let consumer = root.join("consumer");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&consumer).unwrap();

    // Configure Git's own native SSH signing/verification in user's `$HOME/.gitconfig` (NOT in `.bolt/`!).
    let pub_key_path = root.join("pub_ed25519");
    let evil_key_path = root.join("evil_ed25519");
    assert!(Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-f", pub_key_path.to_str().unwrap()]).output().unwrap().status.success());
    assert!(Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-f", evil_key_path.to_str().unwrap()]).output().unwrap().status.success());
    let pub_line = format!("release@acme.org {}\n", fs::read_to_string(root.join("pub_ed25519.pub")).unwrap().trim());
    let allowed_file = home.join("allowed_signers");
    fs::write(&allowed_file, &pub_line).unwrap();
    git_ok(&root, &home, &["config", "--global", "gpg.format", "ssh"]);
    git_ok(&root, &home, &["config", "--global", "gpg.ssh.allowedSignersFile", allowed_file.to_str().unwrap()]);

    // Build publisher repo with signed v0.1.0 + signed v0.2.0 (`Bolt-Tree` + `Bolt-Commit`) + unsigned decoy tag!
    let (pub_work, pub_bare, sha1) = make_remote_repo(&root, &home, "pub", false);
    git_ok(&pub_work, &home, &["config", "user.signingkey", pub_key_path.to_str().unwrap()]);
    let t1 = bolt(&pub_work, &home, &["tag", "v0.1.0", "-m", "v0.1.0"]);
    assert!(t1.status.success(), "signed tag v0.1.0 failed: {}", String::from_utf8_lossy(&t1.stderr));
    // Add unsigned decoy tag with a conflicting Bolt-Tree on the exact same commit — must NEVER DoS consumer!
    git_ok(&pub_work, &home, &["tag", "-a", "v0-decoy", "-m", &format!("decoy\n\nBolt-Tree: blake3:{}", "0".repeat(64)), "HEAD"]);
    git_ok(&pub_work, &home, &["push", "--quiet", "--tags", pub_bare.to_str().unwrap(), "main"]);

    let map_arg = format!("acme/publisher={}", file_url(&pub_bare));

    // Set up consumer repo with pure `.bolt/policy` (zero key files inside `.bolt/`!).
    git_ok(&consumer, &home, &["init", "-b", "main"]);
    let bolt_dir = consumer.join(".bolt");
    fs::create_dir_all(&bolt_dir).unwrap();
    fs::write(bolt_dir.join("policy"), "# git-bolt-policy-v2\nunlisted = error\nsigned-tag acme/publisher\n").unwrap();

    let wf_dir = consumer.join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(wf_dir.join("ci.yml"), format!("jobs:\n  b:\n    steps:\n      - uses: acme/publisher@{sha1} # v0.1.0\n")).unwrap();

    // 1. Default `--depth=1` Bolt-Tree signed-tag verification delegates to Git's `verify-tag` & ignores unsigned decoy!
    let ok1 = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert!(ok1.status.success(), "verify pins v0.1.0 failed: {}", String::from_utf8_lossy(&ok1.stderr));
    assert!(String::from_utf8_lossy(&ok1.stdout).contains("tag v0.1.0"), "stdout={}", String::from_utf8_lossy(&ok1.stdout));

    // 2. `--full-history` verifies Bolt-Commit back to root too!
    let ok_full = bolt(&consumer, &home, &["verify", "pins", "--full-history", "--map", &map_arg]);
    assert!(ok_full.status.success(), "--full-history failed: {}", String::from_utf8_lossy(&ok_full.stderr));

    // 3. Dependabot bumps publisher to signed v0.2.0 -> passes with ZERO edits to `.bolt/policy` or `.bolt/pins.lock`!
    fs::write(pub_work.join("action.yml"), b"name: pub v0.2.0\n").unwrap();
    git_ok(&pub_work, &home, &["add", "."]);
    git_ok(&pub_work, &home, &["commit", "-m", "v0.2.0"]);
    let sha2 = git_ok(&pub_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    assert!(bolt(&pub_work, &home, &["tag", "v0.2.0", "-m", "v0.2.0"]).status.success());
    git_ok(&pub_work, &home, &["push", "--quiet", "--tags", pub_bare.to_str().unwrap(), "main"]);
    fs::write(wf_dir.join("ci.yml"), format!("jobs:\n  b:\n    steps:\n      - uses: acme/publisher@{sha2} # v0.2.0\n")).unwrap();

    let ok2 = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert!(ok2.status.success(), "Dependabot bump to signed v0.2.0 must pass: {}", String::from_utf8_lossy(&ok2.stderr));

    // 4. Unauthorized signer (signed by evil key not in Git's allowedSignersFile) FAILS CLOSED!
    fs::write(pub_work.join("action.yml"), b"name: pub evil\n").unwrap();
    git_ok(&pub_work, &home, &["add", "."]);
    git_ok(&pub_work, &home, &["commit", "-m", "evil"]);
    let sha_evil = git_ok(&pub_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    git_ok(&pub_work, &home, &["config", "user.signingkey", evil_key_path.to_str().unwrap()]);
    assert!(bolt(&pub_work, &home, &["tag", "v0.3.0-evil", "-m", "evil"]).status.success());
    git_ok(&pub_work, &home, &["push", "--quiet", "--tags", pub_bare.to_str().unwrap(), "main"]);
    fs::write(wf_dir.join("ci.yml"), format!("jobs:\n  b:\n    steps:\n      - uses: acme/publisher@{sha_evil} # v0.3.0\n")).unwrap();

    let bad_sig = bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]);
    assert!(!bad_sig.status.success(), "unauthorized signer must fail closed");
    assert!(String::from_utf8_lossy(&bad_sig.stderr).contains("SIGNED TAG VERIFICATION FAILED"));

    // Restore valid v0.2.0 workflow and test additive `--personal` overlay:
    // Repo policy allows `unlisted = ignore`, while personal policy adds `pin acme/publisher commit` ->
    // default `verify pins` passes, while `verify pins --personal` requires a commit pin in `.bolt/pins.lock`!
    fs::write(wf_dir.join("ci.yml"), format!("jobs:\n  b:\n    steps:\n      - uses: acme/publisher@{sha2} # v0.2.0\n")).unwrap();
    let user_pol_dir = home.join(".config/git-bolt");
    fs::create_dir_all(&user_pol_dir).unwrap();
    fs::write(user_pol_dir.join("policy"), "# git-bolt-policy-v2\npin acme/publisher commit\n").unwrap();

    assert!(bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]).status.success());
    let pers_fail = bolt(&consumer, &home, &["verify", "pins", "--personal", "--map", &map_arg]);
    assert!(!pers_fail.status.success(), "--personal must AND user policy with repo policy");
    assert!(String::from_utf8_lossy(&pers_fail.stderr).contains("MISSING PIN"), "stderr={}", String::from_utf8_lossy(&pers_fail.stderr));

    // Reject obsolete 3-arg `signed-tag <repo> <signers-path>` syntax cleanly!
    fs::write(bolt_dir.join("policy"), "# git-bolt-policy-v2\nsigned-tag acme/publisher signers/acme.allowed\n").unwrap();
    assert!(!bolt(&consumer, &home, &["verify", "pins", "--map", &map_arg]).status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn standalone_lockfile_verifies_sha1_and_sha256_remotes() {
    let root = temp_dir("lock-sha256");
    let home = root.join("home");
    let consumer = root.join("consumer");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&consumer).unwrap();

    let (w1, b1, sha1) = make_remote_repo(&root, &home, "r1", false);
    let (w2, b2, sha256) = make_remote_repo(&root, &home, "r2", true);
    let b3_tree1 = String::from_utf8_lossy(&bolt(&w1, &home, &["id", "--tree", "HEAD"]).stdout).trim().to_owned();
    let b3_commit2 = String::from_utf8_lossy(&bolt(&w2, &home, &["id", "--commit", "HEAD"]).stdout).trim().to_owned();

    let lf = consumer.join(".bolt/pins.lock");
    fs::create_dir_all(lf.parent().unwrap()).unwrap();
    fs::write(&lf, format!("# git-bolt-pins-v4\nacme/r1\t{sha1}\ttree\tb3:{b3_tree1}\nacme/r2\t{sha256}\tcommit\tb3:{b3_commit2}\n")).unwrap();

    let m1 = format!("acme/r1={}", file_url(&b1));
    let m2 = format!("acme/r2={}", file_url(&b2));
    let ok = bolt(&consumer, &home, &["verify", "pins", "--map", &m1, "--map", &m2]);
    assert!(ok.status.success(), "sha1+sha256 lockfile failed: {}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("2 pin(s) verified"));

    let _ = fs::remove_dir_all(&root);
}
