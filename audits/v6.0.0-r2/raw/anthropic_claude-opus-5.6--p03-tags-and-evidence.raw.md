I found three mistakes that can be followed in the files shown. The first matters most, because users reach it by following `SECURITY.md` after an alarm.

## 1. `evidence find` says "the same" about objects that it did not compare

**Where:** `src/evidence.rs`
- `below`: `.filter(|e| e.kind != ChainErrorKind::Mismatch)` and `verifier.computed()`
- `Evidence::find`: `report.0.push((path.clone(), here.len(), shared))`
- `Display for FindReport`: "Every object that is in more than one of them is the same there. There is no hash collision."

**How it happens:**
1. Two clones have the history `A – C – D`, and `HEAD` is `D`. The stamp of `C` is for its real parent `A`, but states a wrong digest for it, for example because a faulty program wrote it. `C` is the same in both clones.
2. `D` is a different object in each clone, under the same ID. `.git/bolt-evidence` has no copy of it. This is normal in the new clone of an action, where `SECURITY.md` says to run this command.
3. The user runs `git bolt evidence find /path/to/other.git`.
4. In both clones, `verifier.commit(D)` fails with `Mismatch` because of `C`. By SPEC §4.1, neither `C` nor `D` then has a digest, so neither is in `computed()`.
5. `below` drops exactly this error, so `why` is `None`. `D` never gets into `first` or `different`, and nothing is added to `found`.
6. The command succeeds and prints the sentence above.

The numbers do not reveal this. `here.len()` also counts only objects with a digest, so the output can read "120 objects, compared: 120". `SECURITY.md` says of this case: "If everything was compared, the two clones are the same. Then it is the digest that is wrong".

A shallow clone probably has the same problem. `Verifier::new(repo, true)` accepts it, but its commits have no digest. I would have to see `commit` and `computed` in `src/chain.rs` to confirm that no error comes back there. The same file would show whether the directories and files of `D` are also left out. The commit itself is left out in any case.

**What it means for a user:** `High`. The command that is meant to find a collision denies that there is one, although it skipped the object.

**The smallest correction:** Have `below` also return whether it left something out because of a `Mismatch` or missing history. If so, print that the comparison is incomplete, name the commit where it stopped, and leave out both final sentences. A full correction would walk the objects and compare their raw bytes or plain hashes, whether or not the stamps are right.

**How sure I am:** Very sure for the wrong stamp (about 95%). Less sure for the shallow clone (about 75%).

## 2. A digest in an unsigned inner tag counts as stated by the signed outer tag

**Where:** `src/tag.rs`
- `peel`: `stated` collects the digests of all tags on the way, but `signed` comes only from `path.tags.first()`
- `verify_tag` and `find_signed_tag`: both check only the signature of the outer tag, then accept any digest in `stated`

**How it happens:**
```sh
git tag -a inner -m "Bolt-Commit: b3:<right digest of C>" C
git tag -s v1 -m "Release" inner
```
1. The signed tag `v1` states no digest. Only the unsigned tag `inner` does.
2. `peel(v1)` returns `signed = true` and the digest from `inner`.
3. With `signature: true`, `verify_tag` reports the digest "as the tag says" and `signature: good, by ...`. `find_signed_tag` accepts the tag for a `signed-tag` rule with the scope `commit`. A `Bolt-Tree` line in `inner` has the same effect for `tree`.

SPEC §7.2 requires that a tag with a good signature "has to state a right digest". Here the signature covers only the Git ID of `inner`. Suppose an attacker makes two inner tags with one SHA-1 ID and gets a maintainer to sign a tag on the first. The attacker can then deliver the second, with another commit and the right digest for that commit. The signature stays good and every check passes. `SECURITY.md` assumes that attackers can make such pairs.

**What it means for a user:** `Medium`. The result rests on SHA-1 alone, although it is shown as a signed BLAKE3 digest. It needs a signed tag on another tag, which is rare.

**The smallest correction:** Record in `Stated` whether the digest comes from the outermost tag object. A digest in the name of the ref counts too, because the name is compared with that object. Go on checking all digests, but when a signature is required, let only these count as stated. Otherwise refuse with "the signed tag itself states no digest".

**How sure I am:** Very sure about what the program does (about 95%).

## 3. The name of an outer tag is not checked if only an inner tag states a digest

**Where:** `src/tag.rs`, `peel`: `if !states_digest && in_name.is_none() { continue; }` comes before the comparison of names, which is only done for `depth == 0`.

**How it happens:**
1. A publisher has a signed tag object named `v1.0` without a digest. It leads to an inner tag that states the right digest of its commit.
2. A server offers the same outer tag object as `refs/tags/v2.0`.
3. At depth 0, `states_digest` is false and the ref name has no digest, so `continue` skips the comparison of `v1.0` with `v2.0`.
4. At depth 1 the digest is accepted, but the name is not compared because `depth != 0`.
5. `git bolt verify tag v2.0` prints `tag v2.0`, a right digest and a good signature, although the signed object says `v1.0`.

This contradicts the comment on `peel` ("a tag object has to have the name of its ref, so that nobody can present one release as another") and SPEC §5.2. No collision is needed.

**What it means for a user:** `Medium`. An old release can be presented as a new one, with a good signature. As in finding 2, it needs a tag on a tag.

**The smallest correction:** Before the loop, determine whether anything is stated anywhere on the way:
```rust
let any = in_name.is_some() || path.tags.iter().any(|(states, _)| *states);
```
Then skip a tag only if `!states_digest && in_name.is_none() && !(depth == 0 && any)`.

Read literally, SPEC §5.2 also requires an inner tag that states a digest to have the name of the ref. The code does not require this, and it would refuse ordinary tags on tags. The SPEC should say that the rule is about the outermost tag object.

**How sure I am:** Very sure (about 95%).

## One thing to check, not a confirmed mistake

In `verify_tag`, `rules.stamp` is read only in the branch for `Scope::Commit`. With `Scope::Tree` and `stamp: true`, the tag is accepted without looking at the stamp and without saying so. Whether a user can reach this depends on whether the command line refuses the combination. I would have to see the code that builds `TagRules`.

I found no mistake in `src/error.rs` that I could confirm.