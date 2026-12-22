//! The scripts with which a release is made and installed.
#![cfg(unix)]

mod support;
use std::fs;
use std::path::Path;
use support::*;

fn top() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn the_tests_of_install_sh_pass() {
    let sandbox = Sandbox::new();
    let temp = sandbox.root.join("a name with blanks");
    fs::create_dir(&temp).unwrap();
    Said::by(sandbox.command("sh", top()).env("TMPDIR", temp).arg("tools/test_install.sh")).ok();
}

/// The version in `Cargo.toml` has the digest of the commit before it, and the scripts compare it.
#[test]
fn a_version_names_the_commit_that_it_was_made_from() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    for file in ["tools/gen-ver.py", "tools/crates-release.sh"] {
        repo.write(file, fs::read(top().join(file)).unwrap());
    }
    repo.write("tools/git-bolt-release.toolchain", "rustc 0.0.0\n");
    let set = |version: &str| {
        repo.write("Cargo.toml", format!("[package]\nname = \"git-bolt\"\nversion = \"{version}\"\nedition = \"2024\"\n"));
        repo.write("Cargo.lock", format!("version = 4\n\n[[package]]\nname = \"git-bolt\"\nversion = \"{version}\"\n"));
    };
    set("5.0.0");
    repo.write("README.md", "Run `cargo install git-bolt@5.0.0 --locked`.\n");
    let code = repo.commit_all("code");
    let run = |program: &str, args: &[&str]| Said::by(repo.command(program).env("GIT_BOLT_BIN", BOLT).args(args));
    let tag = run("python3", &["tools/gen-ver.py", "6.0.0"]).ok();
    assert_eq!(tag, format!("v6.0.0+b3-{}", repo.digest("HEAD").text()));
    assert_eq!(repo.git(&["diff", "--name-only", &code]), "Cargo.lock\nCargo.toml\nREADME.md");
    assert_eq!(fs::read_to_string(repo.join("README.md")).unwrap(), "Run `cargo install git-bolt@6.0.0 --locked`.\n");
    let check = ["tools/gen-ver.py", "--check"];
    assert_eq!(run("python3", &check).ok(), format!("6.0.0+b3-{}", repo.digest(&code).text()));
    // This one comes as far as the compiler, which is another one here.
    let make_crate = ["tools/crates-release.sh"];
    assert_has(&run("sh", &make_crate).fails(1), &[", and tools/git-bolt-release.toolchain names 0.0.0"]);
    // The same from a shallow detached-HEAD checkout (as in `workflow_dispatch` with a commit SHA).
    let shallow = sandbox.root.join("shallow");
    fs::create_dir(&shallow).unwrap();
    sandbox.git(&shallow, &["init", "-q"]).ok();
    let url = format!("file://{}", repo.dir.display());
    sandbox.git(&shallow, &["fetch", "-q", "--depth=1", &url, &repo.id("HEAD")]).ok();
    sandbox.git(&shallow, &["checkout", "-q", "--detach", "FETCH_HEAD"]).ok();
    assert!(shallow.join(".git/shallow").exists(), "must actually be shallow");
    let said = Said::by(sandbox.command("sh", &shallow).env("RELEASE_ANY_COMMIT", "1").arg("tools/crates-release.sh"));
    assert_has(&said.fails(1), &[", and tools/git-bolt-release.toolchain names 0.0.0"]);

    let other = format!("6.0.0+b3-{}", &wrong_digest()[3..]);
    set(&other);
    repo.git(&["commit", "-q", "-a", "-m", "a version that names another commit"]);
    let refused = format!("this is not the commit of a release: the version is {other}, and the digest of HEAD^ is {}", repo.digest("HEAD^").text());
    for said in [run("python3", &check), run("sh", &make_crate)] {
        assert_has(&said.fails(1), &[&refused]);
    }
    run("python3", &["tools/gen-ver.py", "--dev"]).ok();
    assert_has(&run("python3", &check).fails(1), &["the version is 6.0.0+dev"]);

    // Cargo does not take a version like the first. With the others, a file lacks what is to be written, so none is changed.
    assert_has(&run("python3", &["tools/gen-ver.py", "06.0.1"]).fails(1), &["python3 tools/gen-ver.py X.Y.Z"]);
    for (file, content, why) in [
        ("README.md", "Run `cargo install git-bolt --locked`.\n", "README.md has no version of git-bolt"),
        ("Cargo.lock", "version = 4\n", "Cargo.lock has no version of git-bolt"),
    ] {
        repo.write(file, content);
        repo.commit_all("something is missing");
        assert_has(&run("python3", &["tools/gen-ver.py", "6.0.1"]).fails(1), &[why]);
        assert_eq!(repo.git(&["status", "--porcelain"]), "", "{file}");
    }
    assert_has(&run("python3", &check).fails(1), &["Cargo.lock has git-bolt 0 times, not once"]);
}

#[test]
fn the_scripts_refuse_what_they_do_not_know() {
    let sandbox = Sandbox::new();
    let run = |args: &[&str]| Said::by(sandbox.command("sh", top()).args(args));
    for file in [
        "install.sh",
        "tools/git-bolt-release.sh",
        "tools/git-bolt-release-container.sh",
        "tools/crates-release.sh",
        "tools/ci-tools.sh",
        "tools/empty-home.sh",
    ] {
        run(&["-n", file]).ok();
    }
    assert_has(&run(&["tools/git-bolt-release.sh", "sparc64-unknown-none"]).fails(2), &["no release has a binary for sparc64-unknown-none"]);
    assert_has(&run(&["tools/git-bolt-release.sh", "x86_64-pc-windows-gnu", "x86_64-unknown-linux-gnu"]).fails(2), &["give one target, or none"]);
    assert_has(&run(&["tools/crates-release.sh", "--other"]).fails(2), &["this takes no arguments"]);
    // Everything that a release is built with is named with its version or digest.
    let pinned = fs::read_to_string(top().join("tools/git-bolt-release.toolchain")).unwrap();
    for start in ["rustc ", "libc6-dev ", "apt-snapshot ", "image ubuntu:26.04@sha256:"] {
        assert!(pinned.lines().any(|line| line.starts_with(start)), "{start}");
    }
}
