# Why `git-bolt` needs another format change: `b31` and the road from `6.0.0` to `7.0.0`

*A design note for contributors and authors of compatible tools. December 21, 2026.*

*`git-bolt 6.0.0` is in progress and hasn't been tagged. This note is public so maintainers of compatible tools, integrations, and forks can review the design and push back before we freeze `b31`. We're sharing the link directly, not posting it to social media or release feeds.*

*Update (December 21, 2026): To keep digest-bound tags clean and brand-stable, `git-bolt 6.0.0` keeps **`+b3-<52>`** on digest-bound tags and **`b3:<52>`** in user-facing output, encoding the 4-bit format version (`0` = `'0'`/`'g'` frozen Dec 20 `5.0`/`5.1`; `1` = `'1'`/`'h'` canonical `b31`) inside the 4 previously unused trailing bits of char #52. Commit headers still use `bolt-links b31 ...`. See [`SPEC.md`](SPEC.md) for the normative layout.*

We had a merge commit whose `git-bolt 5.x` ID was identical in a SHA-1 repository and its SHA-256 counterpart. As far as `git-bolt` was concerned, the conversion was perfect.

Here's what Git had to say about it:

    error: bogus tag object

Our first fix introduced a different problem. Install the new build on a repository containing a merge of a signed tag, and an ordinary software upgrade could look like an attempt to tamper with the repository. Not just with the merge commit, but with **every commit descended from it**.

Fortunately, that fix never shipped.

Unfortunately, it established that we couldn't fix the Git compatibility problem without changing the meaning of an ID we'd already published.

That's why we're revising the format again, right after `5.0.0` and `5.1.0`. We know how recently many of you finished that work — see [`jj-bolt#35`](https://github.com/servil-software-factory/jj-bolt/pull/35), [`git-bolt-app#35`](https://github.com/servil-software-factory/git-bolt-app/pull/35), and `bolt-bridge`.

**If you maintain a compatible tool, here's what we're asking you to do: implement `b31` directly.** You don't need to maintain three hash profiles or write a migration bridge of your own.

We'll do that part in `git-bolt`:

- **`6.0.0` is the migration bridge.** It reads the old formats under their original rules, verifies existing records, and writes `b31` only.
- **`7.0.0` is the clean slate.** It removes all pre-`b31` support.

The rest of this note explains why a new format is necessary, what we've taken out of the implementation, what else we're changing while we have the opportunity, and exactly where the migration boundary falls.

## 1. How we got matching IDs for a commit Git wouldn't accept

The first report came from [@erenyegit](https://github.com/erenyegit) in [`bolt-bridge#10`](https://github.com/servil-software-factory/bolt-bridge/issues/10).

The test was straightforward: convert the same repository with `bolt-bridge` and with Git 2.56's own `extensions.compatObjectFormat = sha256`, then compare the results.

| Input | What happened |
|---|---|
| Plain commits | The two conversions matched byte-for-byte. |
| Signed commits | `bolt-bridge` stripped `gpgsig`/`gpgsig-sha256`. Git kept them verbatim. |
| Merges of signed tags | Keeping the original SHA-1 `mergetag` inside the SHA-256 commit preserved the `git-bolt 5.x` ID but produced a commit Git couldn't properly handle. |

That last case isn't obscure. Repositories such as `torvalds/linux` make heavy use of `mergetag` headers.

On the converted commit, `git log --show-signature` printed `malformed mergetag`. Ask Git to convert back with `compatObjectFormat = sha1`, and it rejected the commit with `error: bogus tag object`.

We'd preserved our own notion of commit identity at the expense of Git's ability to read and convert the commit.

### Why the first fix couldn't ship

Our first attempt was [`git-bolt#218`](https://github.com/servil-software-factory/git-bolt/pull/218), commit `54eee875` on `main`, unreleased.

In [`bolt-bridge#11`](https://github.com/servil-software-factory/bolt-bridge/issues/11), @erenyegit helped us establish three things in the space of a day.

**First, we'd changed what an existing ID meant.**

`54eee875` changed how we hashed `mergetag` without changing the profile name (`blake3-v3`) or the external prefix (`b3:`).

On a repository containing a signed-tag merge, existing `5.0`/`5.1` records — a local Notebook, a stamped commit, a `+b3-` tag, or a commit lookup index — immediately disagreed with the new calculation.

That's **exit 2**, the disagreement or tampering alarm.

And because commit digests chain through their parents, the disagreement propagates to every descendant of the merge. A change to the treatment of one header in one old commit can invalidate years of subsequent records.

There is no way for a reader seeing `b3:` to tell which calculation the writer used.

**Second, stripping a signature from an embedded tag is a surprisingly bad job for a hash function.**

Suppose the author of a tag quotes a `-----BEGIN ...-----` armor marker in the message and writes some more prose below it.

Cut at the first marker, as our first attempt did, and that prose disappears from the hash.

Use Git's own "last marker" rule instead, and you get a subtler failure. When Git converts a signed SHA-1 tag to SHA-256, it moves the real trailing signature into a `gpgsig` header inside the embedded tag. The quoted marker in the body is now the last marker on one side of the conversion but not the other.

The two sides no longer hash the same bytes.

**Third, we couldn't safely discard or follow an embedded tag's target.**

Dropping non-parent `object <oid>` lines from `mergetag` left the target unbound. Two commits whose embedded tags pointed to different trees, blobs, or nested tags-of-tags could get exactly the same `b3:` ID.

Why not look up the target in `.git/objects` and hash it properly?

Because Git's reachability walk doesn't follow `mergetag` `object` pointers. `git clone`, `git fetch`, and `git gc` need not preserve a non-parent target. An object available to the original writer can legitimately be missing from a fresh clone.

A commit ID has to be computable in both repositories.

We stopped before cutting `5.2.0`. We had two structural problems: the canonicalizer was trying to interpret information it couldn't reliably normalize, and the external format gave us no unambiguous way to introduce a different calculation.

## 2. The most important change in `b31` is what we don't hash

**`b31` omits the entire `mergetag ` block from the canonical commit bytes.**

Git keeps the original header. Git converts it. Git validates the signature. `git-bolt` doesn't need to understand the embedded tag to compute a commit ID.

That distinction matters: we're removing the header from the input to our hash function, not from the Git commit.

Here's the complete set of header blocks the `b31` commit canonicalizer strips:

- `mergetag `
- `gpgsig `
- `gpgsig-* `
- `bolt-links `, regardless of the token that follows it

The new commit derive-key context is `"git-bolt 2026-12-21 commit b31"`.

Under `v3`, we stripped only `gpgsig ` and `gpgsig-sha256 `. A future Git object format with a `gpgsig-<algo>` header would have broken cross-format parity again.

We also stripped only the specific token `bolt-links blake3-v3`. Adding a future `bolt-links` token to a commit would therefore have changed its old digest. The new rule covers the whole header family from the outset.

For `mergetag`, the implementation change in another language comes down to **one constant, `"mergetag "`, in place of roughly 100 lines of embedded-tag parsing and signature-armor heuristics.**

Quoted armor markers, CRLF armor, non-parent nested tags, and future Git signature formats need no special cases.

Stock Git can validate the raw `mergetag` signatures and perform its `compatObjectFormat` conversions normally. `git log --show-signature` no longer reports `malformed mergetag`, and `compatObjectFormat = sha1` no longer produces `error: bogus tag object` from this conversion.

## 3. What else we're changing, and why we're doing it now

Once we knew we needed a new profile, we had a choice. We could change the commit calculation alone, or we could examine the other formats we'd be asking independent implementations to live with for the next five years.

We chose the latter.

We ran a dedicated 12-part design audit of every wire and on-disk format, separate from routine bug hunting. The audit focused on simplicity and cross-tool interoperability and used three independent model families: `anthropic/claude-fable-5.2`, `google/gemini-4-neon`, and `openai/gpt-6.3-astra`.

The following changes are all going into `b31`. Each would be relatively cheap to make now and considerably more expensive to introduce separately later.

### One versioned name, wherever an ID appears

In `5.0`/`5.1`, a commit header told you the profile was `blake3-v3`. But a tag name (`+b3-<52>`), an anchor trailer (`Bolt-Commit: b3:<52>`), or a line of CLI output (`b3:<52>`) didn't tell you the version at all.

As soon as `v3` needed a successor, we had nowhere to put that distinction without changing the external syntax or introducing ambiguity.

The new token is **`b31`**:

- `b3` identifies BLAKE3.
- `1` identifies the format version.

The next versions can be `b32`, `b33`, and so on, without colliding with the name of a hypothetical BLAKE4.

Here's the spelling in each context.

**Commit header:**

    bolt-links b31 <sha1|sha256> t=<oid-hex>:<52> p=<oid-hex>:<52> [g=<oid-hex>:<52> ...]

**CLI, JSON, and lockfiles:**

    b31:<52>

**Anchor trailers:**

    Bolt-Tree: b31:<52>
    Bolt-Commit: b31:<52>

**Digest-bound ref and tag pins:**

    +b31-<52>

### One text encoding for a BLAKE3 digest

The old `bolt-links` header used 64-character lowercase hex. Tags, trailers, and CLI output used 52-character lowercase Crockford Base32.

In a SHA-256 repository, that gave us pairs of the form `<64-hex>:<64-hex>`. The Git OID and the BLAKE3 digest were visually and syntactically indistinguishable.

In `b31`, Git OIDs stay hex. BLAKE3 digests are always 52-character lowercase Crockford Base32. The two fields are distinguishable even in SHA-256 repositories, and each pair takes 12 fewer bytes.

`SPEC-v3.md` didn't fully specify the Base32 bit layout. The new `SPEC.md` makes it normative:

- Alphabet: `0123456789abcdefghjkmnpqrstvwxyz`
- Strictly lowercase
- No `i`/`l`/`o`/`u` aliases
- No hyphens
- 260-bit MSB-first packing, with four trailing zero bits
- Final character must be `'0'` or `'g'`

The spec includes golden vectors for all-zeros, all-`0xff`, and non-palindromic ramp bytes. That last case is there to catch implementations that agree on the alphabet but disagree on byte order or bit packing.

### No legacy parser required to compute a modern commit ID

Under `v3`, a tool that wanted nothing more than commit IDs still had to understand the legacy `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers. The old `bolt-gitlink` fallback had survived inside the modern hashing rules.

`b31` ignores those legacy assertions completely and uses a fresh gitlink tag, `0x04`, for `b31` assertions.

An independent `b31` implementation needs no v1/v2 parser code.

We also found that `parse_line` bypassed the intra-record contradiction checks in `LinkRecord::new`. It now routes through `LinkRecord::new`, so readers and writers enforce the same well-formedness rules.

### A branch name isn't a pin unless it says so

Under `5.0`/`5.1`, this perfectly ordinary Git branch name could be rejected:

    refs/heads/b3-20260401

`looks_like_b3_pin` split refnames on `/`, `.`, and `+`, then guessed whether a token looked like a digest. Its guesses also diverged from `parse_digest_bound_tag_name` in `src/anchor.rs`.

In `b31`, only a `+b31-` SemVer build-metadata segment introduces a pin. Its complete form is `+b31-<52>`.

A malformed `+b31-...` fails closed. An ordinary branch such as `refs/heads/b31-20260401` is just a branch.

There are no `looks_like_*` heuristics in `b31`.

### Release notes aren't anchor trailers

`parse_anchor_tag_object` used to look for `Bolt-Tree:` and `Bolt-Commit:` on every line of a tag message.

That meant an upstream project could quote `Bolt-Tree:` at the beginning of a line in its release notes and break someone else's `git fetch`.

In `b31`, we scan the raw bytes and recognize those fields only in the final trailer paragraph before any trailing signature block.

### Binary files identify the profile that wrote them

Neither the commit lookup index nor the local Notebook shards carried an explicit profile ID byte. That's an awkward omission in a file containing digests whose interpretation depends on the profile.

We've also taken the opportunity to fix several problems specific to each store.

#### Commit lookup index (`refs/bolt/index`)

The old parser advertised unknown entries in the root tree as a forward-compatibility extension point. But `update_index` treated those same entries as a reason to rebuild the index, silently erasing them.

The old row layout also omitted digest byte 0. That saved less than 1.9% and left us with unaligned rows of `51` or `63` bytes.

The new index has:

- An 8-byte header carrying `[magic, version=3, profile_id=b31, oid_len, shard_byte]`
- Aligned rows containing the full 32-byte digest (`52 B` for SHA-1, `64 B` for SHA-256)
- Flat `<00..ff>` shards only, with the misleading extension point removed

The index remains strictly an untrusted hint. Its contents are verified locally.

#### Local Notebook (`notebook/b31/`)

The Notebook is a private local store. Its write-ahead log already had a keyed 32-byte BLAKE3 checksum, but its long-term `.nb` shards didn't.

Consider a single bit flip in the digest bytes of an old shard. Without a checksum, the reader could mistake a damaged local file for evidence that the repository disagreed with a trusted record.

Those are different failures, and they deserve different exit codes.

Every `b31` shard carries an explicit `profile_id` in its header and a trailing 32-byte keyed BLAKE3 checksum. Disk corruption reports **exit 3** (damaged local file), rather than a false **exit 2** (disagreement or tampering).

#### Local Frontier cache

The Frontier is a private, disposable cache. We fold the profile constant directly into the manifest/page derivation key. A profile change automatically invalidates the old cache.

### Four lockfile fields, four columns

The third tab-separated column of `.bolt/pins.lock` used to contain `<scope>:b3:<52>`. Every reader had to split the row on tabs, then split that column again on colons.

The new lockfile, `# git-bolt-pins-v4`, has four tab-separated columns:

    <repo>\t<oid>\t<tree|commit>\tb31:<52>

URL scheme and host keys are normalized to lowercase.

### One specification

Until now, an independent implementer had to reconcile `SPEC.md` (still carrying `2.0` status text), `SPEC-v3.md` (labeled "development specification"), and the Rust source.

We're merging the current rules into one self-contained, normative `SPEC.md` and keeping the frozen historical specifications separate.

You should be able to implement `b31` from that document and check your work against its golden vectors, including negative rejection cases. You shouldn't have to diff two generations of the spec or read Rust to settle a question about the wire format.

## 4. Who has to migrate what?

There are two different jobs here.

One is to implement the new format. The other is to verify and migrate records written under old formats. We're deliberately keeping those jobs separate so every compatible tool doesn't have to take on both.

### `git-bolt 6.0.0`: the migration bridge

`6.0.0` is where the old and new profiles coexist.

**It restores the original meaning of the old IDs.** We revert `54eee875`'s in-place change to `blake3-v3`. The frozen `5.1.0` definitions of `v3` (`b3:`) and the historical `H1` (`blake3:`) remain available, strictly read-only.

That means upgrading won't turn something already tagged or recorded under `5.0`/`5.1` into a false exit-2 alarm or a broken fetch.

**It writes only `b31`.** This applies to every new commit stamp, tag, anchor trailer, lockfile, commit lookup index, and local Notebook.

**It migrates mutable data by verifying the old record before writing the new one.** That rule applies to all of the migration paths:

- `git bolt migrate`
- Lockfile upgrades in `git bolt lock`
- Index upgrades in `git bolt index update`
- Automatic on-sight promotion into `notebook/b31/`

The old record is checked under the frozen profile that produced it. Only then do we write the corresponding `b31` state.

The release notes and `git bolt doctor` will give the same instruction:

> Run `git-bolt 6.0.0` and migrate your local data, lockfiles, and indexes before upgrading to `7.0.0+`.

### `git-bolt 7.0.0`: the clean slate

`7.0.0` removes all pre-`b31` code, including `H1`, `v3`, and the `.tsv` overlay.

It reads and writes `b31+` only.

The point of having a bridge release is that we can support people who just tagged repositories with `5.1.0` without making every future contributor maintain three generations of hashing and parsing code.

### `bolt-bridge`, `jj-bolt`, `git-bolt-app`, and independent implementations

**Our recommendation is to go straight to `b31` only.** Leave the `H1` + `v3` + `b31` transition to `git-bolt 6.0.0`.

Once `git-bolt 6.0.0` lands and is published, we'll handle the companion PRs, or work closely with you on them, across `bolt-bridge`, `jj-bolt`, `git-bolt-app`, and the `.github` reusable workflows.

For `bolt-bridge` specifically, the compatibility target is Git 2.56's official `extensions.compatObjectFormat` conversion, byte-for-byte, for signed commits, signed tags, and `mergetag` merges.

`bolt-bridge` will depend directly on `b31`. The acceptance criteria are exact round-trip parity with Git in both directions, no `malformed mergetag`, and no `error: bogus tag object`.

That's the test that started this whole change.

## 5. What we're committing to for the next format change

The most important lesson from `54eee875` isn't about `mergetag`. It's about what it means to publish a hash profile.

**Once we've published an ID, an upgrade must not change what that ID means.**

We're adopting four rules:

1. **Never change the meaning of a published profile identifier, prefix, or container in place.** If a change alters the canonical bytes for *any* accepted input, it gets a new versioned token (`b32`, etc.).
2. **Test interoperability with stock Git before freezing a canonical profile.** That includes `extensions.compatObjectFormat = sha256` and `sha1`, signed commits, signed tags, and `mergetag` merges.
3. **Run the data-format simplicity and interoperability audit before release.** That's when we can still remove unnecessary parsing rules and resolve ambiguities without asking every implementation to migrate.
4. **Publish one self-contained normative `SPEC.md` with golden vectors.** Include non-palindromic endianness and bit-packing cases, as well as inputs a conforming reader must reject. Independent implementations should be tested against the specification, not against the behavior of our Rust internals.

We can't promise we'll never need another format version. We can make sure that when we do, a reader can tell which rules produced an ID, and that those rules still mean what they meant on the day we published them.

## Before we freeze `b31`

Thanks to **@erenyegit** for catching both [`bolt-bridge#10`](https://github.com/servil-software-factory/bolt-bridge/issues/10) and [`bolt-bridge#11`](https://github.com/servil-software-factory/bolt-bridge/issues/11) just before we would have shipped `5.2.0`, and to **@lamb356** for the `5.1.0` field feedback ([`git-bolt#216`](https://github.com/servil-software-factory/git-bolt/issues/216) / [`git-bolt#217`](https://github.com/servil-software-factory/git-bolt/pull/217)) that's also going into `6.0.0`.

If you maintain a compatible tool, we'd particularly like your judgment on:

- The `bolt-links b31` line grammar
- The `b31:<52>` Crockford Base32 encoding
- The `+b31-` tag pins
- The `refs/bolt/index` v3 layout
- The `6.0.0` → `7.0.0` migration contract

If a rule is ambiguous, a field is awkward to parse, or the migration plan leaves your tool in a bind, please open an issue on [`servil-software-factory/git-bolt`](https://github.com/servil-software-factory/git-bolt/issues) or reply directly to the thread where you got this link.

The time to change any of these rules is before we tag `6.0.0`.
