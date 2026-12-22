### Direct Answer

**No.** An independent engineer who has never seen `git-bolt`'s Rust code **cannot** write a byte-for-byte compatible, conformant, secure implementation from `SPEC.md` and `vectors/b31-kats.json` alone.

The underlying cryptographic design (260-bit versioned Crockford Base32, BLAKE3 `derive_key` domain separation, complete `mergetag` / `gpgsig*` / `bolt-links` omission, and versioned binary containers) is clean, and all existing KAT bytes in `vectors/b31-kats.json` are mathematically consistent with `SPEC.md`. However, `SPEC.md` has **multiple critical ambiguities, unspecified invariants, and missing protocol rules**—several of which force an implementer to guess on details that directly change object hashes, file paths, or verification outcomes (including subtree mode bytes, gitlink `H_tree` context vs. Notebook caching, cross-format `compatObjectFormat` `bolt-links`, `pins.lock` `tree` OID semantics, and Notebook shard routing).

*(Note: `SPEC.md` also requires `6.0.0` implementations to support read-only `v0` / `H1` / `GBNB` v2 / `GBWF` v1 / `pins` v2–v3, which are deferred to `LEGACY.md`—not present here. The findings below focus strictly on `b31` (`v1`) itself, which still cannot be implemented cleanly from these two files alone.)*

---

### Findings (Sorted by Severity)

#### 1. [CRITICAL] Ambiguous `<mode-ascii>` for subtrees (`40000` vs `040000`) and non-canonical Git modes
* **Spec quote (`SPEC.md`, §3.2):**
  > `Parse Git tree entries (<mode> <name>\0<oid-bytes>) in raw Git order. For each entry emit:`
  > `<mode-ascii> <name-bytes>\0<tag-byte><target-bytes>`
  > `- regular/exec/symlink blob: tag = 0x00, target = H_blob(raw) (32 B)`
  > `- subtree (040000): tag = 0x00, target = H_tree(subtree) (32 B)`
* **Why this breaks clean-room compatibility:** In raw Git tree objects, directories are stored as the 5-byte ASCII string `"40000"` (no leading zero), whereas `git ls-tree` prints `"040000"`. `SPEC.md` writes `subtree (040000)` and `<mode-ascii>` without specifying whether `<mode-ascii>` is the **verbatim raw mode bytes from the Git tree object** (`"40000"`) or **zero-padded/normalized** (`"040000"`). If an implementer guesses wrong, **every tree containing a subdirectory hashes differently**. `vectors/b31-kats.json` has no subtree or blob tree KAT to disambiguate this. In addition, §3.2 does not specify how legacy/unusual Git modes (`100664`, `040000`, `0100644`, unknown modes) are classified, normalized, or rejected.
* **Concrete fix:** Explicitly specify: (1) whether `<mode-ascii>` emits raw tree-object bytes verbatim (e.g., `b"40000"`) or a canonicalized string; (2) the exact set of allowed raw modes (or octal mask classification) and the exit code for invalid modes; (3) add a multi-entry tree KAT to `vectors/b31-kats.json` containing a blob (`100644`), executable (`100755`), symlink (`120000`), subdirectory (`40000`), and unasserted SHA-1/SHA-256 gitlinks (`0x01`/`0x03`).

---

#### 2. [CRITICAL] Undefined gitlink "verified `b31` assertion" semantics and contradiction with Notebook caching & migration
* **Spec quotes (`SPEC.md`, §3.2, §8.1, §10):**
  > `- gitlink (160000) with a verified b31 assertion d in the commit's bolt-links b31 g= map: tag = 0x04, target = d (32 B)`
  > `Sorted unique SHA-1 rows (53 B): oid[20] || kind(1) || digest[32]` *(§8.1, `kind = 2` is `tree`)*
  > `git bolt migrate [<repo>...] reads <data_dir>/git-bolt/notebook/ without modifying it, merges blob/tree digests into notebook/b31/` *(§10)*
* **Why this breaks compatibility and integrity:**
  1. **"Verified `b31` assertion `d`"** is never defined. In Git, a gitlink OID points to a commit in a submodule repository that is usually absent from the superproject's ODB. If the submodule is not locally checked out, does `H_tree(T, G)` still emit `tag = 0x04, target = d` (treating the `bolt-links b31` `g=` assertion as the commit's asserted binding), fall back to `tag = 0x01`/`0x03`, or fail closed? Different choices produce completely different `H_tree` and `H_commit` digests.
  2. **Context-dependent `H_tree(T, G)` vs. context-free Notebook key `(oid, kind=2)`:** Two commits can point to the exact same tree OID `T` where commit `C1` has no `g=` entry (`tag = 0x01`) and commit `C2` has a `g=` entry (`tag = 0x04`), producing `H_tree(T, ∅) != H_tree(T, G)`. Standalone tree hashing (e.g., `Bolt-Tree:` or `pins.lock` `tree`) also has no `G` map unless specified. Yet `GBNB` v3 keys tree digests solely by `(oid, kind=2)` with no `G` context! Caching a `G`-dependent `H_tree(T, G)` under `(oid, kind=2)` will collide with `H_tree(T, ∅)` and trigger false exit `2` / exit `4` errors.
  3. **Migration hazard (§10):** Merging `kind = 2` tree rows from legacy `notebook/` (`5.x`) into `notebook/b31/` is unsafe if `5.x` ever stored a tree digest whose gitlink used a `5.x` (`v0`) gitlink assertion rather than raw OID (`0x01`/`0x03`).
* **Concrete fix:**
  * Define precisely what makes a `g=` assertion active during `H_tree(T, G)` computation vs. what submodule verification checks when the submodule is present/absent.
  * State normatively the Notebook invariant: e.g., only `G = ∅` tree digests (or trees containing no `b31`-asserted gitlinks) may be stored in `GBNB`/`GBWF` under `kind = 2`, and `git bolt migrate` must skip any tree that cannot be proven `G = ∅`-equivalent (or document the `5.x` invariant guaranteeing `notebook/` only contains `G = ∅` trees).

---

#### 3. [CRITICAL] Cross-format `extensions.compatObjectFormat` (`sha1` ↔ `sha256`) is unspecified for `bolt-links b31` and breaks gitlink parity
* **Spec quotes (`SPEC.md`, §1, §4):**
  > `1. Matches stock Git extensions.compatObjectFormat = sha256|sha1 seamlessly...`
  > `bolt-links b31 <sha1|sha256> t=<tree-oid>:<b3-v1> [p=<parent-oid>:<b3-v1> ...] [g=<sub-oid>:<b3-v1> ...]`
  > `- All native OIDs share one object format (sha1 40 lowercase hex or sha256 64 lowercase hex).`
* **Why this breaks compatibility:** When Git mirrors a commit between SHA-1 and SHA-256 via `extensions.compatObjectFormat`, Git rewrites `tree` and `parent` headers to the target object format, **but does not rewrite custom `bolt-links` headers**. Thus a SHA-256 repo can legitimately contain commits carrying `bolt-links b31 sha1 ...` (and vice versa). `SPEC.md` does not say:
  1. Whether a `bolt-links b31` record whose `<sha1|sha256>` differs from the current repo's native object format is **rejected**, **ignored**, or **verified against compat OIDs**.
  2. Whether a commit may carry **both** `bolt-links b31 sha1 ...` and `bolt-links b31 sha256 ...` headers.
  3. How a `g=<sha1-oid>:<b3-v1>` assertion maps to a 32-byte SHA-256 gitlink OID in the mirrored tree! If it fails to match, the SHA-1 repo hashes the gitlink with `tag = 0x04` while the SHA-256 repo hashes it with `tag = 0x03`, **breaking `H_tree` and `H_commit` parity across `compatObjectFormat`**.
* **Concrete fix:** Normatively specify multi-format `bolt-links b31` semantics: whether two `bolt-links b31` lines (one `sha1`, one `sha256`) are allowed per commit, how a record whose format does not match the local repository format is handled (ignored vs. translated via Git's compat OID mapping vs. rejected), and how gitlink assertions maintain `H_tree` parity across SHA-1/SHA-256 mirrors.

---

#### 4. [CRITICAL] `.bolt/pins.lock` v4 `<oid>` semantics for `tree` rows (commit OID vs. tree OID) are unspecified
* **Spec quotes (`SPEC.md`, §7; `vectors/b31-kats.json`):**
  > `<repo>\t<oid>\t<tree|commit>\tb3:<52-crockford>`
  > `"pins_lock_v4_row": "# git-bolt-pins-v4\nacme/demo\t1111111111111111111111111111111111111111\ttree\tb3:0ca2adj7b1mqn2wwnpzczr7h089j8da6axm7k2mvnjywxqzg0491\n"`
* **Why this breaks compatibility:** Workflow pins (e.g., GitHub Actions `uses: acme/demo@<40-hex-commit-sha>`) reference a **commit OID**, yet column 3 is `<tree|commit>`. `SPEC.md` never states whether `<oid>` in a `tree` row is:
  * the **commit OID** whose root tree must hash to `<b3>` (and if so, whether `H_tree` uses that commit's `bolt-links b31` `g=` map or `G = ∅`), **OR**
  * a **raw tree OID** directly.
  An independent implementer has no way to know which object `<oid>` identifies when column 3 is `tree`, nor whether one `(repo, oid)` may have both a `tree` and a `commit` row.
* **Concrete fix:** Explicitly state what Git object type `<oid>` refers to for `tree` vs. `commit` rows, how `tree` verification resolves the tree (including `G` map rules if `<oid>` is a commit), and whether `(repo, oid)` must be unique across the file.

---

#### 5. [CRITICAL] Local Notebook (`GBNB` v3) shard routing (`oid[0]` vs. `digest[0]`) is completely unspecified
* **Spec quotes (`SPEC.md`, §8.1; `vectors/b31-kats.json` `gbnb_v3`):**
  > `### 8.1 Binary shard (<00..ff>.nb, GBNB v3)`
  > `- Sorted unique SHA-1 rows (53 B): oid[20] || kind(1) || digest[32]`
  > `"oid_hex": "1111...1111", "digest_hex": "ab10...0077"` *(no shard filename specified)*
* **Why this breaks compatibility:** `SPEC.md` never states which byte determines the `<00..ff>.nb` filename (`oid[0]` vs. `digest[0]`), and the `gbnb_v3` KAT has different leading bytes (`0x11` vs. `0xab`) without naming the file (`11.nb` vs. `ab.nb`). Unlike `GBIX` v3 (which stores `shard_byte` in the header and requires `digest[0] == shard_byte`), `GBNB` v3 has no `shard_byte` header field.
* **Concrete fix:** Normatively state the shard selection rule (presumably `oid[0]` formatted as 2 lowercase hex chars), require readers to verify every row in `<xx>.nb` matches `0xxx` (failing closed with exit `3` otherwise), and add `"shard_file": "11.nb"` (and `"kind": 3`) to the `gbnb_v3` KAT.

---

#### 6. [HIGH] Commit canonicalization edge cases and imprecise header-omission predicates
* **Spec quotes (`SPEC.md`, §3.3):**
  > `Given raw commit bytes raw, split at the first \n\n into (header_bytes, body_bytes) (recording whether \n\n was present). Group header_bytes lines into header blocks (a non-space-leading line plus all immediately following lines beginning with ASCII space 0x20).`
  > `3. Each remaining non-empty header block verbatim (each line followed by \n), omitting any block whose first line is:`
  > `- tree or tree ...`
  > `- bolt-tree, bolt-parent, bolt-gitlink, signet-tree, signet-parent (exact or followed by space)`
  > `- bolt-links, bolt-links ..., bolt-links\t..., or bolt-links\r...`
  > `- gpgsig, gpgsig ..., or gpgsig-...`
* **Ambiguities:**
  1. **Line splitting & raw bytes:** Must explicitly specify splitting strictly on `0x0a` (`\n`) over raw bytes `&[u8]` (preserving `\r` verbatim and supporting non-UTF-8 commit headers/bodies—never using language `splitlines()`).
  2. **Boundary/malformed lines:** Unspecified behavior for: (a) a trailing `\n` in `header_bytes` when `\n\n` is absent; (b) leading empty line(s) if `raw` begins with `\n`; (c) orphan space-leading (`0x20`) line(s) at the start of `header_bytes` before any header key; (d) missing, duplicate, or invalid-OID `tree` headers (or `tree`/`parent` headers with continuation lines).
  3. **Imprecise `...` notation:** Does `tree ...` mean `starts_with(b"tree ")` (ASCII `0x20`), or also `\t`/`\r`? Why do `bolt-links` explicitly list `\t` and `\r` while `tree`, `parent`, `mergetag`, `gpgsig` do not? Does `gpgsig-...` match bare `b"gpgsig-"` with nothing following?
* **Concrete fix:** Express every omission rule as an exact byte-slice predicate (`line == b"X" || line.starts_with(b"X ")`, etc.), specify strict `0x0a` splitting and exact handling of trailing/empty/orphan lines and malformed/missing `tree`/`parent` headers, and add KATs covering header-only commits (no `\n\n`), non-UTF-8 bytes, duplicate parents, and `bolt-links\t`/`\r`.

---

#### 7. [HIGH] `bolt-links b31` verification rules, header multiplicity, and Rust-ism (`tree.0`)
* **Spec quotes (`SPEC.md`, §4):**
  > `Single header line (no continuation lines, no trailing spaces, no CRLF):`
  > `bolt-links b31 <sha1|sha256> t=<tree-oid>:<b3-v1> [p=<parent-oid>:<b3-v1> ...] [g=<sub-oid>:<b3-v1> ...]`
  > `- A single record MUST NOT reuse tree.0 as a parent or gitlink, MUST NOT assign conflicting digests to duplicate parents, and MUST NOT disagree between a parent and gitlink sharing one OID.`
  > `- Frozen bolt-links blake3-v3 ... lines are skipped by the b31 record parser...`
* **Ambiguities:**
  1. **No verification rules specified:** §4 specifies syntax, but never states what a verifier MUST check when `bolt-links b31` is present on a commit: must `t=<tree-oid>` equal the commit's native `tree` OID and `<b3-v1>` equal `H_tree`? Must `p=` pairs match native `parent` headers in exact order and count (including duplicates)? Must every `g=` OID actually appear as a `160000` gitlink in the commit's tree (or are unused `g=` entries allowed/rejected)? What exit code on malformed syntax (`1` vs `2`) vs digest mismatch (`2`)?
  2. **Header multiplicity & unknown tokens:** What if a commit has two `bolt-links b31` lines (same format)? What does the `b31` record parser do with unknown tokens like `bolt-links pqc1 ...` (shown in the `commit_mergetag_parity` KAT) or bare `bolt-links` / `bolt-links\t...`? (§4 only mentions skipping `blake3-v3`, not unknown future tokens!)
  3. **Field separator & Rust leak:** Specify strictly single ASCII space `0x20` between tokens (rejecting double spaces/tabs), explicitly state `g=` forbids duplicate OIDs ("strictly sorted"), and replace the Rust tuple-index leak `tree.0` with `<tree-oid>`.
* **Concrete fix:** Add a normative "Verification of `bolt-links b31`" subsection specifying exact token splitting, header cardinality, unknown-algorithm skipping, native OID/digest cross-checks, unused `g=` handling, and exit codes, plus valid/invalid KATs.

---

#### 8. [HIGH] Digest-bound tag name grammar (`"uppercase prefixes"`), invalid suffixes, and target object rules
* **Spec quote (`SPEC.md`, §5.1):**
  > `<prefix>+b3-<52-crockford> (plus read-only legacy <prefix>+blake3-<64-hex>).`
  > `- Walk operators (^, ~, .., :, @{), uppercase prefixes, and conflicting pins on one refname fail closed.`
* **Ambiguities:**
  1. **`"uppercase prefixes"` is critically ambiguous:** Does it forbid uppercase digest-scheme markers (`+B3-`, `+BLAKE3-`), OR uppercase characters inside `<prefix>` (which would reject real-world tags like `RELEASE-1.0+b3-...`)?
  2. **Target object & peeling:** §5.1 never explicitly states that `<prefix>+b3-<52-crockford>` verifies `H_commit` of the commit reached by peeling the tag (nor whether lightweight tags, tag-to-tag chains, or tree/blob targets are allowed or rejected).
  3. **Boundary & error rules:** Can `<prefix>` be empty (`+b3-<52>`) or contain `/` (`v1/rc1+b3-<52>`)? How is `refs/tags/` stripped? Does a tag containing `+b3-` with a non-52-char or invalid-alphabet suffix (e.g., `v1+b3-oops` or `v1+b3-<52>-extra`) fail closed with exit `1`, or get treated as an ordinary non-digest-bound tag? Are duplicate *identical* pins on one refname (`v1+b3-<d>+b3-<d>`) allowed or rejected?
* **Concrete fix:** Define the exact refname grammar with ABNF/regex, clarify that `"uppercase prefixes"` means uppercase scheme tokens (`+B3-`, `+BLAKE3-`, `B3:`, `BLAKE3:`) rather than `<prefix>`, state exact peeling/target-type rules, and define exact failure behavior (exit `1`) for malformed `+b3-` tokens and multiple pins.

---

#### 9. [HIGH] Anchor tag trailer parsing rules, `tag <inner>` scope, and `Bolt-Tree:` gitlink context
* **Spec quotes (`SPEC.md`, §5.2):**
  > `1. Truncate body bytes at the first line beginning with -----BEGIN  (signature armor).`
  > `2. Inspect strictly the trailing non-empty paragraph (Git trailer block) before signature armor, stripping optional trailing \r.`
  > `3. Supported trailers (at most one of each): Bolt-Tree: b3:<52-crockford> ... Bolt-Commit: b3:<52-crockford> ...`
  > `4. Signed tag header tag <inner> MUST match the bare refname under refs/tags/.`
* **Ambiguities:**
  1. **Paragraph & blank-line definition:** Is a blank line strictly `""` (after stripping one optional trailing `\r`) or also whitespace-only (`"  "`, `"\t"`)? If the trailing paragraph mixes prose lines and `Bolt-Commit:` lines (no blank line separating prose from trailer), is `Bolt-Commit:` accepted or ignored?
  2. **Trailer syntax:** Are trailer keys strictly case-sensitive (`Bolt-Tree:` only) or case-insensitive (`bolt-tree:`)? Is the separator strictly `": "` (single space) with no trailing spaces? Must malformed values on `Bolt-Tree:` / `Bolt-Commit:` lines fail closed (exit `1` or `2`)? Are mixed profiles (`Bolt-Tree:` in `v1` + `Bolt-Commit:` in `v0`/`H1`) allowed or forbidden?
  3. **`tag <inner>` and signatures:** Does rule 4 apply to **all** annotated tags or only signed ones? Is cryptographic verification of the GPG/SSH/X.509 signature required by `git-bolt` or delegated to Git?
  4. **`Bolt-Tree:` on commit-targeting tags:** When an annotated tag points to a commit `C` and carries `Bolt-Tree:`, is `H_tree` computed with `G = ∅` or with `C`'s `bolt-links b31` `g=` map?
* **Concrete fix:** Specify exact byte-level paragraph splitting, trailer key/value syntax, mixed-paragraph and mixed-profile rules, unsigned vs. signed `tag <inner>` checking, signature verification scope, `Bolt-Tree:` `G`-map rules, and add an annotated/signed tag KAT.

---

#### 10. [HIGH] Exit code semantics and precedence (`1` vs `2` vs `3` vs `4`) are underspecified
* **Spec quote (`SPEC.md`, §1):**
  > `- 1 — policy refusal, missing pin, unsupported format version, or usage error`
  > `- 2 — a stated digest or local Notebook record disagrees with the bytes`
  > `- 3 — one of git-bolt's own files is damaged or unreadable`
  > `- 4 — proof of a Git hash collision (two distinct verified byte strings with one Git OID)`
* **Ambiguities:**
  1. **Exit `2` vs. Exit `4`:** The Notebook stores only `(oid, kind, digest)`—**not** the original object bytes. `SPEC.md` never defines what constitutes "proof of a Git hash collision" (exit `4`) vs. "local Notebook record disagrees with the bytes" (exit `2`). Does a mismatch between a valid checksummed Notebook entry and live Git object bytes return `2` or `4`? Does a conflict between two valid WAL frames or between loose and packed Git objects return `4`?
  2. **Unmapped error conditions:** No exit code is specified for: malformed `bolt-links b31` header, malformed `GBIX` v3 shard or `refs/bolt/index` tree, malformed `.bolt/pins.lock`, malformed tag trailer, conflicting tag name vs. `Bolt-Commit:` trailer, corrupt Git objects, or corrupted `GBWF` v2 WAL frames.
  3. **Multi-error precedence:** If an operation encounters multiple failure classes (e.g., damaged file `3` and collision `4`, or missing pin `1` and digest mismatch `2`), precedence is undefined.
* **Concrete fix:** Add a normative exit-code matrix mapping every error condition in §§2–8 to an exact exit code, explicitly define the exact trigger condition for exit `4` vs. exit `2`, and define exit-code precedence (e.g., `4 > 2 > 3 > 1`).

---

#### 11. [HIGH] `GBNB` v3 and `GBWF` v2 validation, uniqueness, crash-recovery, and `kind = 4` (`legacy_h1_commit`)
* **Spec quotes (`SPEC.md`, §8.1–§8.2):**
  > `- 32-byte header: b"GBNB" || ver = 3 || flags = 0,0,0 || profile = b"b31\0" || reserved = 0,0,0,0 || n1: u64 LE || n256: u64 LE`
  > `where kind ∈ {1=blob, 2=tree, 3=commit, 4=legacy_h1_commit}.`
  > `### 8.2 Write-ahead log (wal.nb, GBWF v2)`
* **Ambiguities:**
  1. **Uniqueness & conflict semantics:** Are rows unique by `(oid, kind)` (so the same commit OID can hold both `kind = 3` and `kind = 4`), sorted by `(oid, kind)` ascending? What happens if two entries for the same `(oid, kind)` have different `digest`s within a shard, within `wal.nb`, or between shard and `wal.nb` (exit `3`, exit `4`, or last-write-wins)?
  2. **Torn/corrupted `wal.nb` frames:** A WAL exists for crash safety, yet §8.2 does not specify whether a truncated trailing frame or checksum mismatch in `wal.nb` fails closed with exit `3` or truncates the torn tail.
  3. **Strict header/body validation:** Must non-zero `flags`/`reserved`, unknown `kind` (`0`, `5..=255`), trailing bytes (`len != 32 + n1*53 + n256*65 + 32`), unsorted rows, or empty (`n1 == 0 && n256 == 0`) shards/frames be rejected with exit `3`? Must `GBWF` v2 frame rows be sorted/unique?
  4. **Orphan `kind = 4 (legacy_h1_commit)`:** `SPEC.md` includes `kind = 4` inside `profile = b"b31\0"` without defining `legacy_h1_commit` or stating whether `6.0.0` writes it into `notebook/b31/`.
  5. **Platform `<data_dir>` & locking:** `<data_dir>` resolution across Linux/macOS/Windows (and any env-var override) and inter-process locking for `wal.nb`/shard compaction are unspecified.
* **Concrete fix:** Specify exact validation rules (checked length arithmetic, strict zero flags/reserved, `(oid, kind)` uniqueness and sort order, conflict exit codes), torn WAL handling, platform `<data_dir>` paths, whether `kind = 4` is written or reserved-only in `b31`, and add a `GBWF` v2 KAT.

---

#### 12. [MEDIUM] `.bolt/pins.lock` v4 `repo` normalization, line syntax, and read-side validation are incomplete
* **Spec quote (`SPEC.md`, §7):**
  > `Body rows (4 tab-separated columns, sorted lexicographically by (repo, oid)):`
  > `- repo: normalized lowercase GitHub owner/repo slug, or URL with lowercased scheme and host.`
* **Ambiguities:**
  * Does `https://github.com/Owner/Repo.git` (or `git@github.com:Owner/Repo.git`) normalize to `owner/repo` or remain a URL? Are trailing `.git` or `/` stripped? Is URL path case preserved while scheme/host are lowercased?
  * Are `<oid>` values strictly lowercase 40-hex or 64-hex? Can SHA-1 and SHA-256 rows coexist in one file?
  * Are comments, blank lines, CRLF (`\r\n`), or missing final `\n` allowed or rejected? Must readers reject unsorted files or non-`v1` digests inside a `v4` file (and with what exit code)?
* **Concrete fix:** Provide the exact `repo` normalization algorithm (with examples including `.git`, SSH, and non-GitHub URLs), exact file grammar (LF-only vs. optional CR, no comments/blank lines), strict read-side sorting/uniqueness checks, and exit codes.

---

#### 13. [MEDIUM] `GBIX` v3 (`refs/bolt/index`) validation rules, commit structure, and `v2` compatibility
* **Spec quotes (`SPEC.md`, §6, §10):**
  > `Flat root tree with entries 100644 blob <oid>\t<00..ff> only (no extension entries; non-<00..ff> entries are rejected).`
  > `- 1 or more strictly ascending, unique rows of fixed width 32 + oid_len (52 B for SHA-1, 64 B for SHA-256): digest[32] || native_oid[oid_len]`
* **Ambiguities:**
  * Missing normative checks: `<00..ff>` must be strictly lowercase hex; blob header `shard_byte` must match the tree filename; `oid_len` must match the repository's native object format (`20` or `32`); `profile_id` must be `1`; `(blob_len - 8) % (32 + oid_len) == 0`.
  * Sort order should explicitly state unsigned bytewise comparison of `(digest, native_oid)`, explicitly clarifying that **multiple distinct `native_oid`s may share one `digest`** (e.g., signed vs. unsigned or `mergetag` vs. bare commits).
  * Unspecified whether the index commit has 0 parents (orphan commit, required for deterministic commit OID), whether an empty root tree (0 shards) is valid, and whether `6.0.0` still reads `GBIX` v2 read-only (§10 mentions `refs/bolt/index` v2 reminders without stating read support).
* **Concrete fix:** Add the missing normative validation bullets, explicitly state 0-parent commit and duplicate-digest allowance, and clarify `GBIX` v2 read behavior in `6.x`.

---

#### 14. [MEDIUM] Local Frontier Cache (`GBFR` v7) is neither specified nor marked non-normative
* **Spec quote (`SPEC.md`, §9):**
  > `Repository-local cache under .git/bolt-frontier/manifest uses magic b"GBFR\0\0\0\x07" and context "git-bolt verified frontier v7 b31" (page context "git-bolt frontier page v7 b31").`
* **Issue:** §9 gives a path, magic bytes, and two BLAKE3 contexts, but zero binary layout for the manifest or pages. An independent implementation cannot read or write compatible cache files, and §9 does not state whether implementing `GBFR` v7 is optional.
* **Concrete fix:** Either mark §9 explicitly **Non-normative / implementation-specific** (stating conformant implementations need not read/write `.git/bolt-frontier` and may ignore or delete it), or specify the full binary format + KATs.

---

#### 15. [MEDIUM] Unspecified object payload framing, tree validation limits, and prefix-lookup rules
* **Spec quotes (`SPEC.md`, §2.1, §3.1–§3.2):**
  > `prefix lookups of length 2..=51 map cleanly to [lo, hi] ranges on the raw 32-byte digest (unaffected by v).`
  > `H_blob(raw) = derive_key("git-bolt 2026-11-28 file", raw).`
* **Ambiguities:**
  * §3.1–§3.3 never explicitly state that `raw` is the Git object payload **excluding** Git's loose object `<type> <size>\0` header (only inferable from `bare_raw_hex` in the KAT).
  * §3.2 does not specify whether tree traversal must verify the referenced Git object's type (e.g., rejecting a `100644` entry pointing to a tree object or `040000` pointing to a blob), reject malformed/truncated tree entries or names containing `/` or `\0`, or enforce recursion/cycle limits.
  * §2.1 mentions prefix lookups of length `2..=51` without specifying where abbreviated `b3:` prefixes are accepted vs. forbidden (e.g., allowed in CLI `lookup` only; forbidden in `bolt-links`, tags, trailers, `pins.lock`) or what happens on ambiguous prefix matches.
* **Concrete fix:** Explicitly state raw Git object payloads exclude `<type> <size>\0`; specify tree entry structural/type/cycle validation; and normatively define where `2..=51` prefixes are permitted and how ambiguous matches fail.

---

#### 16. [LOW] KAT coverage gaps in `vectors/b31-kats.json`
* **Missing vectors needed for clean-room verification:**
  * Blobs (empty blob `""` and non-empty blob).
  * Empty tree, multi-entry tree with `100644`, `100755`, `120000`, subtree (`40000`/`040000`), and unasserted SHA-1 (`0x01`) + SHA-256 (`0x03`) gitlinks.
  * Commit without `\n\n`, with `gpgsig` / `gpgsig-sha256`, `bolt-links\t`/`\r`, duplicate parents, and non-UTF-8 bytes.
  * Valid `bolt-links b31` header lines (`sha1` and `sha256` with `t=`, `p=`, `g=`).
  * Annotated/signed tag object with prose paragraph + trailing `Bolt-Tree:` / `Bolt-Commit:` trailers + signature armor.
  * `GBWF` v2 WAL frame (with SHA-1 and SHA-256 rows + checksum) and SHA-256 `GBIX` v3 / `GBNB` v3 blobs.
  * Negative/rejection vectors (invalid Crockford chars, uppercase, version `2..15`, unsorted `g=`, malformed trailers/shards).

---

### Verdict: **BLOCK**

`SPEC.md` + `vectors/b31-kats.json` is **not yet sufficient for an independent, byte-for-byte compatible, secure implementation of `git-bolt 6.0.0` (`b31`)**. Resolve Critical findings #1–#5 and High findings #6–#11 (and add the missing KATs in #16) before freezing `SPEC.md` as normative for `6.0.0`.