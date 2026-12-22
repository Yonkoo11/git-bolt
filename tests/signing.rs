//! A signed commit is signed again after it was stamped, with the same key or not at all.

mod support;
use support::*;

const HOOK: &str = "__hook-post-commit";

/// Commits with a signature, and without the hook. Returns the ID.
#[track_caller]
fn commit_signed(repo: &Repo<'_>, args: &[&str]) -> String {
    let args = [&["commit", "-q", "--allow-empty", "-m", "signed"], args].concat();
    Said::by(repo.command(git_program()).env("GIT_BOLT_SKIP_HOOK", "1").args(args)).ok();
    repo.id("HEAD")
}

#[track_caller]
fn is_signed_and_stamped(repo: &Repo<'_>, rev: &str) {
    repo.git(&["verify-commit", rev]);
    repo.bolt(&["check", "--strict", rev]).ok();
}

/// The hook says why, and leaves the commit as it was.
#[track_caller]
fn stays(repo: &Repo<'_>, said: Said, why: &str) {
    assert_has(&said.err, &["gets no stamp, ", why]);
    let head = repo.id("HEAD");
    assert!(!repo.raw(&head).contains("bolt-links") && said.err.contains(&head[..7]), "{}", said.err);
    said.ok();
}

#[test]
fn a_commit_is_signed_again_with_an_ssh_key() {
    let sandbox = Sandbox::new();
    let key = sandbox.ssh_key("key", "a@example.org");
    for format in ["sha1", "sha256"] {
        let repo = sandbox.repo_in(format, format);
        repo.sign_with(key.to_str().unwrap());
        repo.git(&["config", "commit.gpgSign", "true"]);
        let before = commit_signed(&repo, &[]);
        let said = repo.bolt(&[HOOK]);
        assert_has(&said.err, &[&format!("git-bolt: {} ({format} ", repo.digest(&before)), ", signed again)"]);
        said.ok();
        assert_ne!(repo.id("HEAD"), before);
        assert_eq!(repo.digest("HEAD"), repo.digest(&before), "neither the stamp nor the signature is a part of the digest");
        is_signed_and_stamped(&repo, "HEAD");
        repo.git(&["fsck", "--strict"]);

        // And when Git runs the hooks.
        if !runs_configured_hooks() {
            continue;
        }
        repo.bolt(&["enable", "--local", "--stamp-commits"]).ok();
        repo.commit("a.txt", "one\n");
        repo.git(&["commit", "-q", "--amend", "-m", "amended"]);
        is_signed_and_stamped(&repo, "HEAD");
        repo.git(&["checkout", "-q", "-b", "side", "HEAD~1"]);
        repo.commit("b.txt", "one\n");
        repo.commit("b.txt", "two\n");
        repo.git(&["checkout", "-q", "main"]);
        repo.git(&["merge", "-q", "--no-ff", "-m", "merge", "side"]);
        is_signed_and_stamped(&repo, "HEAD");
        repo.git(&["checkout", "-q", "side"]);
        repo.git(&["rebase", "-q", "main~1"]);
        for rev in ["HEAD", "HEAD~1"] {
            is_signed_and_stamped(&repo, rev);
        }
        repo.bolt(&["verify"]).ok();
    }
}

#[test]
fn a_commit_that_cannot_be_signed_again_stays_as_it_is() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let (key, other) = (sandbox.ssh_key("key", "a@example.org"), sandbox.ssh_key("other", "b@example.org"));
    repo.sign_with(key.to_str().unwrap());
    let set = |name: &str, value: &str| repo.git(&["config", name, value]);
    let signed = commit_signed(&repo, &["-S"]);

    set("bolt.resign", "false");
    assert_has(&repo.bolt(&[HOOK]).err, &[&format!("commit {} is signed, so it gets no stamp (bolt.resign=false)", &signed[..7])]);
    set("bolt.resign", "maybe");
    assert_has(&repo.bolt(&[HOOK]).fails(1), &["the setting bolt.resign cannot be used"]);
    set("bolt.resign", "true");

    // The hook must not give a good signature to what the owner of the key has not signed.
    set("user.signingkey", other.to_str().unwrap());
    stays(&repo, repo.bolt(&[HOOK]), "the configured key is another one than the one that signed it");
    set("user.signingkey", key.to_str().unwrap());
    let changed = repo.write_object("commit", repo.raw(&signed).replace("\n\nsigned\n", "\n\nsomething else\n").as_bytes());
    repo.git(&["update-ref", "HEAD", &changed]);
    stays(&repo, repo.bolt(&[HOOK]), "its signature was not found good: ");
    let raw = repo.raw(&signed);
    for (from, to, why) in [
        ("\ngpgsig ", "\ngpgsig-sha256 ", "it has a signature of its form in another format"),
        ("BEGIN SSH SIGNATURE", "BEGIN SOMETHING", "its signature is of an unknown kind"),
    ] {
        repo.git(&["update-ref", "HEAD", &repo.write_object("commit", raw.replace(from, to).as_bytes())]);
        stays(&repo, repo.bolt(&[HOOK]), why);
    }
    repo.git(&["update-ref", "HEAD", &signed]);
    for (name, value, why) in [
        ("gpg.format", "openpgp", "it is signed in another way than gpg.format says"),
        ("gpg.format", "new", "gpg.format is \"new\""),
        ("user.signingkey", "", "no SSH key is configured (user.signingkey)"),
        ("user.signingkey", "/nonexistent/key", "ssh-keygen failed: "),
        ("gpg.ssh.program", "~/bin/none", "spawn "),
    ] {
        let before = repo.try_git(&["config", name]).out;
        set(name, value);
        stays(&repo, repo.bolt(&[HOOK]), why);
        if before.is_empty() {
            repo.git(&["config", "--unset", name])
        } else {
            set(name, before.trim_end())
        };
    }
    repo.bolt(&[HOOK]).ok();
    is_signed_and_stamped(&repo, "HEAD");
}

/// All that Git takes for a key: a file with any name, the public key itself, for an agent, and a command
/// that prints that. The command runs without a shell.
#[cfg(unix)]
#[test]
fn git_finds_the_key() {
    let sandbox = Sandbox::new();
    let repo = sandbox.repo("repo");
    let key = sandbox.ssh_key("home/ key ", "a@example.org");
    let public = std::fs::read_to_string(sandbox.root.join("home/ key .pub")).unwrap().trim().to_owned();
    let made = sandbox.root.join("made-by-a-shell");
    let command = format!("printf 'key::%s\\n' '{public}' ; touch '{}'", made.display());
    // A program that signs only, as those of some password managers do.
    let only_signs =
        script(&sandbox.root.join("home/bin/only-signs"), "case \"$*\" in *'-Y sign'*) exec ssh-keygen \"$@\";; esac\necho 'no such option' >&2; exit 1");
    // An old Git does not know what `~` is in the path of a program.
    let from_home = if runs_configured_hooks() { "~/bin/only-signs" } else { only_signs.to_str().unwrap() };
    for (name, value, program) in [
        ("user.signingkey", key.to_str().unwrap(), "ssh-keygen"),
        ("user.signingkey", "~/ key ", "ssh-keygen"),
        ("user.signingkey", &format!("key::{public}"), "ssh-keygen"),
        ("user.signingkey", &public, only_signs.to_str().unwrap()),
        ("user.signingkey", key.to_str().unwrap(), from_home),
        ("gpg.ssh.defaultKeyCommand", &command, "ssh-keygen"),
    ] {
        repo.sign_with("");
        repo.git(&["config", "--unset", "user.signingkey"]);
        repo.git(&["config", name, value]);
        repo.git(&["config", "gpg.ssh.program", program]);
        let run = "ssh-add -q \"$1\" && \"$2\" commit -q --allow-empty -S -m signed && exec \"$3\" __hook-post-commit";
        // The path of a socket has to be short, also in the temporary directory of a Mac.
        let said =
            Said::by(repo.command("ssh-agent").arg("-a").arg(sandbox.root.join("a")).args(["sh", "-c", run, "sh"]).arg(&key).arg(git_program()).arg(BOLT));
        assert_has(&said.err, &[", signed again)"]);
        said.ok();
        // Git itself has no use for a program that only signs when it verifies.
        repo.git(&["config", "gpg.ssh.program", "ssh-keygen"]);
        is_signed_and_stamped(&repo, "HEAD");
        repo.git(&["update-ref", "-d", "HEAD"]);
        std::fs::remove_file(sandbox.root.join("a")).unwrap();
    }
    assert!(!made.exists());
}

/// A program that signs as `gpg` and `gpgsm` do. Its signatures name a key, and have a checksum of what was
/// signed. `SAYS` adds a line to what it says about one, and `FAILS` lets it fail to make one.
#[cfg(unix)]
fn signer(sandbox: &Sandbox, name: &str, begin: &str) -> String {
    let text = r#"sum=$(cksum)
case "$*" in *--verify*)
  while [ $# -gt 2 ]; do shift; done
  echo "[GNUPG:] NEWSIG"
  [ -z "$SAYS" ] || echo "[GNUPG:] $SAYS"
  sed -n 's/^key //p' "$1" | while read -r key signed; do
    if [ "$signed" = "$sum" ]; then echo "[GNUPG:] GOODSIG $key x"; echo "[GNUPG:] VALIDSIG $key x"; else echo "[GNUPG:] BADSIG $key x"; fi
  done
  exit;;
esac
[ "$FAILS" != 1 ] || { echo "no secret key" >&2; echo "in here" >&2; exit 2; }
[ "$FAILS" = 2 ] || echo '[GNUPG:] SIG_CREATED D' >&2
for key in "$@"; do :; done
printf '%s\n\nkey %s %s\n%s\n' '-----BEGIN KIND-----' "$(echo "$key" | tr ' ' _)" "$sum" '-----END KIND-----'"#;
    script(&sandbox.root.join(name), &text.replace("KIND", begin)).to_str().unwrap().to_owned()
}

#[cfg(unix)]
#[test]
fn what_gpg_says_about_a_signature_counts() {
    let sandbox = Sandbox::new();
    for (n, (format, setting, begin)) in
        [("openpgp", "gpg.program", "PGP SIGNATURE"), ("openpgp", "gpg.openpgp.program", "PGP SIGNATURE"), ("x509", "gpg.x509.program", "SIGNED MESSAGE")]
            .into_iter()
            .enumerate()
    {
        let repo = sandbox.repo(&n.to_string());
        let program = signer(&sandbox, &format!("signer {n}"), begin);
        repo.git(&["config", "gpg.format", format]);
        if format == "openpgp" {
            // Of two names for one setting, the last counts. The global ones come first.
            repo.git(&["config", "--global", if setting == "gpg.program" { "gpg.openpgp.program" } else { "gpg.program" }, "/nonexistent"]);
        }
        repo.git(&["config", setting, &program]);
        let with = |name: &str, value: &str| Said::by(repo.command(BOLT).env(name, value).arg(HOOK));
        // Without a key in the configuration, it is that of the committer.
        for key in [None, Some("KEY")] {
            key.map(|key| repo.git(&["config", "user.signingkey", key]));
            commit_signed(&repo, &["-S"]);
            assert_has(&repo.bolt(&[HOOK]).err, &[", signed again)"]);
            is_signed_and_stamped(&repo, "HEAD");
            assert_has(&repo.raw(&repo.id("HEAD")), &[&format!("\ngpgsig -----BEGIN {begin}-----\n \n key {} ", key.unwrap_or("A_U_Thor_<a@example.org>"))]);
        }
        commit_signed(&repo, &["-SOTHER"]);
        stays(&repo, repo.bolt(&[HOOK]), "the configured key is another one than the one that signed it");

        let signed = commit_signed(&repo, &["-S"]);
        stays(&repo, with("FAILS", "1"), &format!("{program} failed: no secret key | in here"));
        stays(&repo, with("FAILS", "2"), "did not say that it has signed");
        for says in ["EXPSIG KEY x", "EXPKEYSIG KEY x", "REVKEYSIG KEY x", "ERRSIG KEY x"] {
            stays(&repo, with("SAYS", says), &format!("its signature was not found good: {program} says: {says}"));
        }
        stays(&repo, with("SAYS", "VALIDSIG KEY x"), "found 2 good signatures");
        let raw = repo.raw(&signed);
        let line = raw.lines().find(|line| line.starts_with(" key ")).unwrap();
        for (from, to, why) in [
            ("\n\nsigned\n".to_owned(), "\n\nsomething else\n".to_owned(), " says: BADSIG KEY x"),
            (line.to_owned(), format!("{line}\n{line}"), "found 2 good signatures"),
            (line.to_owned(), " nothing".to_owned(), "found 0 good signatures"),
        ] {
            repo.git(&["update-ref", "HEAD", &repo.write_object("commit", raw.replace(&from, &to).as_bytes())]);
            stays(&repo, repo.bolt(&[HOOK]), why);
        }
        repo.git(&["config", "user.signingkey", "--option"]);
        repo.git(&["update-ref", "HEAD", &signed]);
        stays(&repo, repo.bolt(&[HOOK]), "\"--option\" is no key");
    }
}

/// The same with the real one, which every Linux has.
#[cfg(target_os = "linux")]
#[test]
fn a_commit_is_signed_again_with_gpg() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();
    let (repo, keys) = (sandbox.repo("repo"), sandbox.root.join("keys"));
    std::fs::create_dir(&keys).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    let gpg = script(&sandbox.root.join("gpg"), &format!("GNUPGHOME='{}' exec gpg --batch --pinentry-mode loopback --passphrase '' \"$@\"", keys.display()));
    let run = |args: &[&str]| Said::by(repo.command(&gpg).args(args)).ok();
    for who in ["A U Thor <a@example.org>", "Other <b@example.org>"] {
        run(&["--quick-generate-key", who, "ed25519", "sign", "never"]);
    }
    repo.git(&["config", "gpg.program", gpg.to_str().unwrap()]);
    commit_signed(&repo, &["-S"]);
    assert_has(&repo.bolt(&[HOOK]).err, &[", signed again)"]);
    is_signed_and_stamped(&repo, "HEAD");
    commit_signed(&repo, &["-Sb@example.org"]);
    stays(&repo, repo.bolt(&[HOOK]), "the configured key is another one than the one that signed it");
    // A tag that is signed with it, and who has signed it.
    repo.bolt(&["tag", "v1"]).ok();
    let said = repo.bolt(&["verify", "tag", "v1"]).ok();
    assert!(said.ends_with("\n  signature: good, by A U Thor <a@example.org>"), "{said}");
    let _ = std::process::Command::new("gpgconf").arg("--homedir").arg(&keys).args(["--kill", "all"]).status();
}
