### Partition `p10-evidence-error` Audit Findings

---

#### [P10-01] High — `GitHasher::for_repo` / `GitHasher::hash_file` runs `git hash-object` against the repository's `git_dir` with global/system config disabled, breaking exit-4 proofs on `safe.directory` repos and reading untrusted `.git/config`

- **Location:** `src/evidence.rs`, `GitHasher::for_repo` and `ObjectHasher::hash_file` for `GitHasher`:
  ```rust
  pub fn for_repo(repo: &GitRepo) -> Self {
      Self { real_git: repo.real_git.clone(), git_dir: Some((repo.git_dir.clone(), repo.object_format)) }
  }
  ```
  ```rust
  let _tmp_repo;
  let git_dir: &Path = match &self.git_dir {
      Some((dir, fmt)) if *fmt == format => dir.as_path(),
      _ => {
          _tmp_repo = TempDirGuard::create("evidence-hash")?;
          init_bare_temp(&self.real_git, _tmp_repo.path(), format)?;
          _tmp_repo.path()
      }
  };

  let mut child = scrubbed_git_cmd(&self.real_git, Some(git_dir))
      .env("LC_ALL", "C")
      .env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" })
      .env("GIT_CONFIG_NOSYSTEM", "1")
      .env("GIT_TERMINAL_PROMPT", "0")
      .args(["hash-object", "--stdin", "--no-filters", "--literally", "-t", kind.as_str()])
  ```
- **Concrete Failure Mode:**
  1. **Silent loss of exit-4 collision proof / exit-code misclassification on `safe.directory` repositories:** On any repository owned by a different UID than the running process where the user relies on a `safe.directory` entry in `~/.gitconfig` or `/etc/gitconfig` (standard in Docker containers, GitHub Actions/CI runners, `sudo`, and shared build servers), `GitRepo::open` succeeds, evidence is captured, and `GitHasher::for_repo(repo)` then invokes `git --git-dir <repo.git_dir> hash-object ...` with `GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1`. Git's explicit-`GIT_DIR` ownership check ignores the user/system `safe.directory` config and aborts with `fatal: detected dubious ownership in repository at '...'`.
     - In `check_watched_in_repo` and `capture_disagreeing_objects_in_dir`, `compare_against_saved_best_effort` swallows this error as a stderr warning — **silently failing to issue exit 4 (`PROOF OF A HASH COLLISION`) even when both colliding objects are saved**.
     - In `find_in_repos` (`git bolt evidence find`), `compare_against_saved_strict` converts this into `BoltError::own_files`, **wrongly exiting 3 (`ONE OF GIT-BOLT'S OWN FILES IS DAMAGED`) instead of proving the collision (exit 4)**.
  2. **Untrusted `.git/config` exposure during proof verification:** When verifying or running `git bolt evidence find <untrusted-repo>`, `git hash-object` parses `<untrusted-repo>/.git/config` (including `include.path` directives, which can point to a FIFO to hang proof verification or produce attacker-influenced config errors) and echoes the repository's path in stderr (which combines with `[P10-02]` to forge `DetectorWitness`).
- **Minimal Defensive Fix:**
  Never pass a repository's `git_dir` to `git hash-object`. Always hash inside a clean, current-user-owned bare temporary repository initialized via `init_bare_temp` (for performance across repeated calls on one `GitHasher`, lazily initialize and cache one `TempDirGuard` per `ObjectFormat`, e.g., `sha1_dir: OnceLock<TempDirGuard>` / `sha256_dir: OnceLock<TempDirGuard>`). Keep `GitHasher::for_repo(repo)` constructing a repo-independent `GitHasher` using `repo.real_git.clone()`.

---

#### [P10-02] Medium — `is_detector_refusal` matches unanchored substrings in stderr, allowing forged `DetectorWitness` (exit 2) from paths or unrelated Git errors

- **Location:** `src/evidence.rs`, `is_detector_refusal`:
  ```rust
  /// True when English (`LC_ALL=C`) `stderr` from `git hash-object` reports Git's SHA1DC detector.
  pub fn is_detector_refusal(stderr: &str) -> bool {
      let lower = stderr.to_ascii_lowercase();
      lower.contains("sha1 collision found with ") || lower.contains("appears to be part of a collision attack")
  }
  ```
- **Concrete Failure Mode:**
  `is_detector_refusal` gates construction of `FailureKind::DetectorRefused(DetectorWitness(()))` (rank 6, outranking `SeenTwice`, `NotebookRecord`, `StatedDigest`, `OwnFiles`, and `PolicyOrInvalid`, exiting 2 with `GIT'S COLLISION DETECTOR REFUSED THESE BYTES`). Neither substring is anchored to a `fatal:` / `error:` line prefix, and the second clause does not require a `sha-1`/`sha1` prefix. If `git hash-object` fails on a benign object with any diagnostic quoting an attacker-controlled repository path or config line containing `"appears to be part of a collision attack"` or `"sha1 collision found with "` (e.g. `fatal: detected dubious ownership in repository at '/tmp/appears to be part of a collision attack'` or `fatal: unable to read '/tmp/appears to be part of a collision attack/.git/config': Permission denied`), `is_detector_refusal` returns `true` and forges a `DetectorWitness`, misreporting a normal config/permission/ownership error as a SHA-1 collision detector refusal.
- **Minimal Defensive Fix:**
  Anchor matching per line to Git's diagnostic prefixes and require `sha-1`/`sha1` in the second pattern (in addition to isolating `git hash-object` in a clean temp repo per `[P10-01]`):
  ```rust
  pub fn is_detector_refusal(stderr: &str) -> bool {
      stderr.lines().any(|line| {
          let lower = line.trim().to_ascii_lowercase();
          lower.starts_with("fatal: sha1 collision found with ")
              || lower.starts_with("error: sha-1 appears to be part of a collision attack")
              || lower.starts_with("fatal: sha-1 appears to be part of a collision attack")
              || lower.starts_with("error: sha1 appears to be part of a collision attack")
              || lower.starts_with("fatal: sha1 appears to be part of a collision attack")
      })
  }
  ```

---

#### [P10-03] Medium — `EvidenceSink::capture_stated_tag` and `capture_stated_rev` discard annotated tag OIDs after peeling, losing colliding tag objects and missing exit-4 proofs

- **Location:** `src/evidence.rs`, `EvidenceSink::capture_stated_rev` and `EvidenceSink::capture_stated_tag`:
  ```rust
  let target = crate::chain::peel_to_commit_oid(repo, &raw_oid).unwrap_or(raw_oid);
  self.capture_stated_oid(repo, target, err)
  ```
- **Concrete Failure Mode:**
  Suppose an annotated tag `refs/tags/v1.0+b3-<H3_C1>` originally pointed to tag object `T` (targeting commit `C1`), and an attacker crafts a colliding annotated tag object `T' != T` with `sha1(T') == sha1(T)` targeting a distinct malicious commit `C2` (`C2 != C1`, no commit collision). When verification peels `T'` to `C2`, computes `H3(C2) != H3_C1`, and calls `capture_stated_tag` (or `capture_stated_rev` on the tag), `raw_oid` (`T'`) is discarded after peeling and only `[C2, tree(C2)]` are captured. As a result:
  1. The sole colliding object `T'` is never saved to `<notebook>/evidence/` (and may be lost on subsequent GC/prune despite the note claiming `"The disagreeing bytes are saved above"`).
  2. Even if `T` was already saved in `<notebook>/evidence/`, `(T, T')` is never compared and the collision proof (exit 4) is missed.
- **Minimal Defensive Fix:**
  When `raw_oid != target`, capture `raw_oid` (the unpeeled tag object) alongside `commit_and_root_tree_oids(repo, target)`:
  ```rust
  let target = crate::chain::peel_to_commit_oid(repo, &raw_oid).unwrap_or(raw_oid);
  let mut oids = commit_and_root_tree_oids(repo, target);
  if raw_oid != target {
      oids.insert(0, raw_oid);
  }
  self.capture_disagreeing_objects(repo, err, &oids)
  ```
  (Applied to both `capture_stated_rev` and `capture_stated_tag`.)

---

#### [P10-04] Low — `format_side_line` interpolates `ObjectLocation` `reason` without TTY sanitization

- **Location:** `src/evidence.rs`, `format_side_line`:
  ```rust
  ObjectLocation::UnsavedInRepo { git_dir, oid, reason } => {
      format!("[NOT saved to evidence dir: {reason}; still in git dir {} as {}]", sanitize_for_tty(&git_dir.to_string_lossy()), oid.to_hex())
  }
  ObjectLocation::UnsavedEphemeral { oid, reason } => format!("[NOT saved to evidence dir: {reason}; ephemeral object {}]", oid.to_hex()),
  ```
- **Concrete Failure Mode:**
  While `p` and `git_dir` are explicitly sanitized with `sanitize_for_tty`, `reason` (which originates from `SaveError::Io` / `git cat-file` stderr or OS path errors and may contain control characters, newlines, or ANSI escape sequences) is interpolated directly into `CollisionProof` and `DetectorRefusal` reports, allowing terminal escape injection or forged lines in proof output.
- **Minimal Defensive Fix:**
  Sanitize `reason` via `sanitize_single_line(reason)` in both `UnsavedInRepo` and `UnsavedEphemeral` arms.

---

*`src/error.rs` review:* No concrete defects found; exit-code mapping (`1`/`2`/`3`/`4`), severity ranking (`CollisionProof > DetectorRefused > SeenTwice > NotebookRecord > StatedDigest > TwoRecords > OwnFiles > PolicyOrInvalid`), witness gating, and `BoltError::join` deduplication/formatting conform to specification.