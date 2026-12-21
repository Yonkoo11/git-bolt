include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-ignore-paths-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_git_env(dir: &Path, home: &Path, global_cfg: &Path, nb_dir: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_GLOBAL", global_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_NOTEBOOK", nb_dir)
        .env("GIT_AUTHOR_NAME", "Ignore Test")
        .env("GIT_AUTHOR_EMAIL", "ignore@example.org")
        .env("GIT_COMMITTER_NAME", "Ignore Test")
        .env("GIT_COMMITTER_EMAIL", "ignore@example.org")
        .args(args)
        .output()
        .expect("spawn git")
}

fn run_bolt_env(dir: &Path, home: &Path, global_cfg: &Path, nb_dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_GLOBAL", global_cfg)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_NOTEBOOK", nb_dir)
        .args(args)
        .output()
        .expect("spawn git-bolt")
}

#[test]
fn global_ignore_paths_skips_hooks_and_notebook_writes_without_affecting_other_repos() {
    let root = temp_dir("basic");
    let home = root.join("home");
    let global_cfg = home.join(".gitconfig");
    let nb_dir = root.join("notebook");
    let ignored_parent = root.join("ephemeral");
    let ignored_repo = ignored_parent.join("throwaway");
    let sibling_repo = root.join("ephemeral2").join("kept");
    let victim = root.join("victim");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ignored_repo).unwrap();
    fs::create_dir_all(&sibling_repo).unwrap();
    fs::create_dir_all(&victim).unwrap();

    // Enable global stamp-commits + notebook recording AND add `ignored_parent` to global bolt.ignorePaths.
    let en = run_bolt_env(&home, &home, &global_cfg, &nb_dir, &["enable", "--global", "--stamp-commits"]);
    assert!(en.status.success(), "enable failed: {}", String::from_utf8_lossy(&en.stderr));
    let cfg = run_git_env(&home, &home, &global_cfg, &nb_dir, &["config", "--global", "--add", "bolt.ignorePaths", ignored_parent.to_str().unwrap()]);
    assert!(cfg.status.success(), "git config failed: {}", String::from_utf8_lossy(&cfg.stderr));

    // 1. Commit in ignored repo: hooks skip cleanly (plain commit, NO notebook dir/lock created).
    assert!(run_git_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["init", "-q"]).status.success());
    assert!(run_git_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["config", "commit.gpgsign", "false"]).status.success());
    fs::write(ignored_repo.join("a.txt"), "hello\n").unwrap();
    assert!(run_git_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["add", "a.txt"]).status.success());
    let c1 = run_git_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["commit", "-q", "-m", "throwaway"]);
    assert!(c1.status.success(), "commit in ignored repo failed: {}", String::from_utf8_lossy(&c1.stderr));
    assert!(!nb_dir.exists(), "ignored repo must not create notebook or contend on .notebook.lock");
    let raw_ignored = run_git_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["cat-file", "-p", "HEAD"]);
    assert!(raw_ignored.status.success(), "cat-file failed: {}", String::from_utf8_lossy(&raw_ignored.stderr));
    assert!(!String::from_utf8_lossy(&raw_ignored.stdout).contains("bolt-links"), "ignored repo must not be stamped by hooks");

    // `git bolt status`, `status --json`, and `doctor` inside ignored repo must make skip visible!
    let st = run_bolt_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["status"]);
    assert!(st.status.success());
    let st_out = String::from_utf8_lossy(&st.stdout);
    assert!(st_out.contains("hooks ignored via bolt.ignorePaths"), "status should note ignorePaths: {st_out}");
    let st_j = run_bolt_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["status", "--json"]);
    assert!(st_j.status.success());
    assert!(String::from_utf8_lossy(&st_j.stdout).contains(r#""hooks_ignored":true"#), "status --json must expose hooks_ignored:true");
    let doc_ign = run_bolt_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["doctor"]);
    assert!(
        String::from_utf8_lossy(&doc_ign.stdout).contains("git-bolt hooks are skipped via bolt.ignorePaths"),
        "doctor must warn when current repo matches bolt.ignorePaths: {}",
        String::from_utf8_lossy(&doc_ign.stdout)
    );

    // Explicit `git bolt scan` still works when invoked directly by the user.
    let scan = run_bolt_env(&ignored_repo, &home, &global_cfg, &nb_dir, &["scan", "--read-only"]);
    assert!(scan.status.success(), "explicit scan failed: {}", String::from_utf8_lossy(&scan.stderr));
    let scan_out = String::from_utf8_lossy(&scan.stdout);
    assert!(scan_out.contains("1 commit"), "explicit scan must actually scan commits: {scan_out}");

    // 2. Sibling path with shared string prefix (`ephemeral2` vs `ephemeral`) MUST NOT be ignored!
    assert!(run_git_env(&sibling_repo, &home, &global_cfg, &nb_dir, &["init", "-q"]).status.success());
    assert!(run_git_env(&sibling_repo, &home, &global_cfg, &nb_dir, &["config", "commit.gpgsign", "false"]).status.success());
    fs::write(sibling_repo.join("b.txt"), "kept\n").unwrap();
    assert!(run_git_env(&sibling_repo, &home, &global_cfg, &nb_dir, &["add", "b.txt"]).status.success());
    let c2 = run_git_env(&sibling_repo, &home, &global_cfg, &nb_dir, &["commit", "-q", "-m", "kept"]);
    assert!(c2.status.success(), "commit in sibling repo failed: {}", String::from_utf8_lossy(&c2.stderr));
    let raw_kept = run_git_env(&sibling_repo, &home, &global_cfg, &nb_dir, &["cat-file", "-p", "HEAD"]);
    assert!(String::from_utf8_lossy(&raw_kept.stdout).contains("bolt-links"), "sibling repo ephemeral2 must still be stamped");
    assert!(nb_dir.exists(), "sibling repo must still record to notebook");

    // 3. Security boundary: repo-local `.git/config` bolt.ignorePaths MUST NEVER disable hooks,
    //    and `git bolt doctor` must warn explicitly about it.
    assert!(run_git_env(&victim, &home, &global_cfg, &nb_dir, &["init", "-q"]).status.success());
    assert!(run_git_env(&victim, &home, &global_cfg, &nb_dir, &["config", "commit.gpgsign", "false"]).status.success());
    assert!(run_git_env(&victim, &home, &global_cfg, &nb_dir, &["config", "--local", "bolt.ignorePaths", victim.to_str().unwrap()]).status.success());
    fs::write(victim.join("v1.txt"), "v1\n").unwrap();
    assert!(run_git_env(&victim, &home, &global_cfg, &nb_dir, &["add", "v1.txt"]).status.success());
    let c3 = run_git_env(&victim, &home, &global_cfg, &nb_dir, &["commit", "-q", "-m", "must still run hooks"]);
    assert!(c3.status.success(), "commit in victim failed: {}", String::from_utf8_lossy(&c3.stderr));
    let raw_victim = run_git_env(&victim, &home, &global_cfg, &nb_dir, &["cat-file", "-p", "HEAD"]);
    assert!(raw_victim.status.success(), "cat-file failed: {}", String::from_utf8_lossy(&raw_victim.stderr));
    assert!(String::from_utf8_lossy(&raw_victim.stdout).contains("bolt-links"), "non-global bolt.ignorePaths must NEVER disable hooks!");

    // Also test ~/ expansion and doctor warning on invalid relative entries.
    assert!(run_git_env(&home, &home, &global_cfg, &nb_dir, &["config", "--global", "--add", "bolt.ignorePaths", "relative/bad"]).status.success());
    assert!(run_git_env(&home, &home, &global_cfg, &nb_dir, &["config", "--global", "--add", "bolt.ignorePaths", "~/scratch"]).status.success());
    let tilde_repo = home.join("scratch").join("tmp-repo");
    fs::create_dir_all(&tilde_repo).unwrap();
    assert!(run_git_env(&tilde_repo, &home, &global_cfg, &nb_dir, &["init", "-q"]).status.success());
    assert!(run_git_env(&tilde_repo, &home, &global_cfg, &nb_dir, &["config", "commit.gpgsign", "false"]).status.success());
    fs::write(tilde_repo.join("t.txt"), "tilde\n").unwrap();
    assert!(run_git_env(&tilde_repo, &home, &global_cfg, &nb_dir, &["add", "t.txt"]).status.success());
    assert!(run_git_env(&tilde_repo, &home, &global_cfg, &nb_dir, &["commit", "-q", "-m", "tilde ignored"]).status.success());
    let raw_tilde = run_git_env(&tilde_repo, &home, &global_cfg, &nb_dir, &["cat-file", "-p", "HEAD"]);
    assert!(raw_tilde.status.success());
    assert!(!String::from_utf8_lossy(&raw_tilde.stdout).contains("bolt-links"), "~/scratch repo must be ignored");

    // Audit remediation (Claude F-02, Gemini F1/F5/P03-01/P03-02):
    // (a) Filesystem root `/` and `~//` MUST be rejected (never silently disarm hooks globally).
    // (b) Symlink inside an ignored prefix pointing to a protected repo MUST NOT disable hooks.
    // (c) User-owned symlink AT a configured ignore prefix pointing to a parent of protected repos
    //     MUST NOT disable hooks.
    #[cfg(unix)]
    {
        assert!(run_git_env(&home, &home, &global_cfg, &nb_dir, &["config", "--global", "--add", "bolt.ignorePaths", "/"]).status.success());
        assert!(run_git_env(&home, &home, &global_cfg, &nb_dir, &["config", "--global", "--add", "bolt.ignorePaths", "~//"]).status.success());
        let evil_prefix = root.join("evil-prefix-link");
        std::os::unix::fs::symlink(&root, &evil_prefix).unwrap();
        use std::os::unix::fs::MetadataExt;
        if fs::symlink_metadata(&evil_prefix).unwrap().uid() != 0 {
            assert!(
                run_git_env(&home, &home, &global_cfg, &nb_dir, &["config", "--global", "--add", "bolt.ignorePaths", evil_prefix.to_str().unwrap()])
                    .status
                    .success()
            );
        }
        let link_in_ephem = ignored_parent.join("link-to-victim");
        std::os::unix::fs::symlink(&victim, &link_in_ephem).unwrap();
        fs::write(link_in_ephem.join("v2.txt"), "v2\n").unwrap();
        assert!(run_git_env(&link_in_ephem, &home, &global_cfg, &nb_dir, &["add", "v2.txt"]).status.success());
        let c4 = run_git_env(&link_in_ephem, &home, &global_cfg, &nb_dir, &["commit", "-q", "-m", "symlink bypass blocked"]);
        assert!(c4.status.success(), "commit via symlink in ignored dir failed: {}", String::from_utf8_lossy(&c4.stderr));
        let raw_v2 = run_git_env(&victim, &home, &global_cfg, &nb_dir, &["cat-file", "-p", "HEAD"]);
        assert!(
            String::from_utf8_lossy(&raw_v2.stdout).contains("bolt-links"),
            "symlink inside ignored prefix or user-owned symlink prefix or `/` MUST NEVER disable hooks!"
        );
    }
    let st_vic_j = run_bolt_env(&victim, &home, &global_cfg, &nb_dir, &["status", "--json"]);
    assert!(st_vic_j.status.success());
    assert!(String::from_utf8_lossy(&st_vic_j.stdout).contains(r#""hooks_ignored":false"#), "protected repo must report hooks_ignored:false");

    let doc = run_bolt_env(&victim, &home, &global_cfg, &nb_dir, &["doctor"]);
    let doc_out = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_out.contains("non-global bolt.ignorePaths is ignored for security"), "doctor should warn on non-global bolt.ignorePaths: {doc_out}");
    assert!(doc_out.contains("contains relative or empty entry"), "doctor should warn on relative bolt.ignorePaths entry: {doc_out}");
    assert!(doc_out.contains("policy: bolt.ignorePaths ="), "doctor should display global bolt.ignorePaths: {doc_out}");

    // #216: `git bolt help enable` documents bolt.ignorePaths, and `git bolt policy --ignore-path` /
    // `--unignore-path` manage global exclusions cleanly while rejecting `--local` and relative paths!
    let help_en = run_bolt_env(&home, &home, &global_cfg, &nb_dir, &["help", "enable"]);
    assert!(String::from_utf8_lossy(&help_en.stdout).contains("--ignore-path"), "help enable should mention --ignore-path");

    let bad_local = run_bolt_env(&victim, &home, &global_cfg, &nb_dir, &["policy", "--local", "--ignore-path", ignored_parent.to_str().unwrap()]);
    assert!(!bad_local.status.success(), "policy --local --ignore-path must fail closed");
    let bad_rel = run_bolt_env(&home, &home, &global_cfg, &nb_dir, &["policy", "--ignore-path", "relative/dir"]);
    assert!(!bad_rel.status.success(), "policy --ignore-path with relative dir must fail closed");

    let extra_ign = root.join("extra-ephemeral");
    fs::create_dir_all(&extra_ign).unwrap();
    let add_ok = run_bolt_env(&home, &home, &global_cfg, &nb_dir, &["policy", "--ignore-path", extra_ign.to_str().unwrap()]);
    assert!(add_ok.status.success(), "policy --ignore-path failed: {}", String::from_utf8_lossy(&add_ok.stderr));
    let add_dup = run_bolt_env(&home, &home, &global_cfg, &nb_dir, &["policy", "--ignore-path", extra_ign.to_str().unwrap()]);
    assert!(add_dup.status.success() && String::from_utf8_lossy(&add_dup.stdout).contains("already contains"));
    let rm_ok = run_bolt_env(&home, &home, &global_cfg, &nb_dir, &["policy", "--unignore-path", extra_ign.to_str().unwrap()]);
    assert!(rm_ok.status.success() && String::from_utf8_lossy(&rm_ok.stdout).contains("Removed global bolt.ignorePaths"));

    let _ = fs::remove_dir_all(&root);
}
