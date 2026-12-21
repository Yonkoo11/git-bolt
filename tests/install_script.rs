#![cfg(unix)]
include!("../tools/require_nextest.rs");

use std::path::Path;
use std::process::Command;

#[test]
fn install_script_offline_tests_pass() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/test_install.sh");
    let out = Command::new("sh").arg(script).output().expect("run sh tools/test_install.sh");
    assert!(out.status.success(), "tools/test_install.sh failed, got {:?}: stderr={}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn gen_ver_and_crates_release_check_b3_versions_and_reject_mismatches() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bolt = env!("CARGO_BIN_EXE_git-bolt");
    let tmp = std::env::temp_dir().join(format!("git-bolt-genver-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("tools")).unwrap();
    for f in ["tools/gen-ver.py", "tools/crates-release.sh"] {
        std::fs::copy(root.join(f), tmp.join(f)).unwrap();
    }
    std::fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"git-bolt\"\nversion = \"5.0.0\"\nedition = \"2024\"\n").unwrap();
    std::fs::write(tmp.join("Cargo.lock"), "version = 4\n\n[[package]]\nname = \"git-bolt\"\nversion = \"5.0.0\"\n").unwrap();
    std::fs::write(tmp.join("tools/git-bolt-release.toolchain"), "rustc 0.0.0-mismatch-sentinel\n").unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git").current_dir(&tmp).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["add", "."]);
    git(&["commit", "-q", "--no-verify", "-m", "base"]);

    let stamp = Command::new("python3")
        .current_dir(&tmp)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_BIN", bolt)
        .args(["tools/gen-ver.py", "5.0.0"])
        .output()
        .unwrap();
    assert!(stamp.status.success(), "gen-ver.py 5.0.0 failed: {}", String::from_utf8_lossy(&stamp.stderr));
    let out_s = String::from_utf8_lossy(&stamp.stdout);
    assert!(out_s.contains("version=5.0.0+b3-"), "unexpected gen-ver output: {out_s}");

    let check_ok = Command::new("python3")
        .current_dir(&tmp)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_BIN", bolt)
        .args(["tools/gen-ver.py", "--check"])
        .output()
        .unwrap();
    assert!(check_ok.status.success(), "gen-ver.py --check failed: {}", String::from_utf8_lossy(&check_ok.stderr));

    // crates-release.sh must accept the +b3- version commit (proceeding past the version check to the toolchain mismatch sentinel).
    let cr_ok = Command::new("sh")
        .current_dir(&tmp)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_BIN", bolt)
        .args(["tools/crates-release.sh", "--no-verify"])
        .output()
        .unwrap();
    let cr_ok_err = String::from_utf8_lossy(&cr_ok.stderr);
    assert!(cr_ok_err.contains("tools/git-bolt-release.toolchain pins"), "expected version check pass to reach toolchain check, got: {cr_ok_err}");

    // Mutating the b3 digest must fail both gen-ver.py --check and crates-release.sh BEFORE toolchain check.
    let bad_ver = format!("5.0.0+b3-{}", format!("{}1", "0".repeat(51)));
    std::fs::write(tmp.join("Cargo.toml"), format!("[package]\nname = \"git-bolt\"\nversion = \"{bad_ver}\"\nedition = \"2024\"\n")).unwrap();
    std::fs::write(tmp.join("Cargo.lock"), format!("version = 4\n\n[[package]]\nname = \"git-bolt\"\nversion = \"{bad_ver}\"\n")).unwrap();
    git(&["commit", "-q", "--no-verify", "-am", "forged b3 version"]);

    let check_bad = Command::new("python3")
        .current_dir(&tmp)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_BIN", bolt)
        .args(["tools/gen-ver.py", "--check"])
        .output()
        .unwrap();
    assert!(!check_bad.status.success(), "gen-ver.py --check must reject mismatched parent b3 digest");

    let cr_bad = Command::new("sh")
        .current_dir(&tmp)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_BOLT_BIN", bolt)
        .args(["tools/crates-release.sh", "--no-verify"])
        .output()
        .unwrap();
    let cr_bad_err = String::from_utf8_lossy(&cr_bad.stderr);
    assert!(!cr_bad.status.success() && !cr_bad_err.contains("toolchain pins"), "crates-release.sh must fail version check on forged b3 digest: {cr_bad_err}");

    let _ = std::fs::remove_dir_all(&tmp);
}
