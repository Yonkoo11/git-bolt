I found three mistakes. The first is the most certain. I followed all three by reading the code and have not run anything.

## 1. A damaged part of `base` stops hooks and is not put aside

**Where:** `src/notebook.rs`, `Writer::record`, the line `self.book.add(&new)?;`, together with `Notebook::add` and `Notebook::rewrite` (`let mut records = self.section(n)?;`)

**How it happens:**
1. The Notebook has a `base`, and one byte in the section for IDs starting with, say, `7f` is damaged. The header is intact, so `Notebook::open` succeeds.
2. A hook records objects, none of which starts with `7f`. `compare` reads only the sections it needs, so it succeeds.
3. The log and the new records together exceed 4096, so `add` calls `rewrite`, which reads all 256 sections. Section `7f` fails.
4. `record` recovers from an `OwnFiles` error only if it comes from `compare`. This one comes from `add`, so it is returned. Nothing is put aside, and the log stays as full as before.

Every later hook that would push the log over the limit fails in the same way, unless it happens to look up an ID starting with `7f`. With a nearly full log, that can be nearly every commit.

`SECURITY.md` ("Exit code 3") says that `git bolt verify` puts the Notebook aside. That works if the verified objects include one from the damaged section. If that section has only records of objects that are gone (after a rebase and `git gc`, for example), `verify` does not reach it through `record` either. To know whether it is reached another way, I would have to see whether `verify` calls `Notebook::check`.

The existing test says "A section that nobody asks for does not keep anyone from working", but it tests only `compare`, not a rewrite.

**What it means for a user:** `Medium`. Git is stopped although nothing in the repository is wrong. It would be `High` if `verify` does not call `check`.

**The smallest correction:** Check all sections before a rewrite, inside the `match` that already recovers:

```rust
let compared = self.book.compare(seen).and_then(|(new, wrong)| {
    if wrong.is_empty() && !new.is_empty() && self.book.log.len() + new.len() > MAX_LOG_RECORDS {
        self.book.check()?;
    }
    Ok((new, wrong))
});
let new = match compared { /* as before */ };
```

Do not simply treat every error from `add` as damage. A full disk also gives `OwnFiles` there, and would then put a good Notebook aside.

**How sure:** Very sure about the failing hook. Whether `verify` always repairs it depends on code that is not shown.

## 2. Damage in `log` silently erases records, and `check` does not report it

**Where:** `src/notebook.rs`, `Notebook::read_log` (the `while let` loop and the `else { break }`), `Notebook::append` (`file.set_len(self.log_len)?`), and `Notebook::check`

**How it happens:**
1. A repository has 3000 objects. The first `git bolt verify` writes them as one entry in `log`. There is no `base` yet.
2. One byte of that entry is later damaged on the disk.
3. `split_entry` returns `None`. `read_log` returns `Ok` with `log_len = 0`, so the Notebook looks empty. `check()` succeeds too, because it reads only the sections of `base`.
4. The next `record` treats every object as new. `append` cuts the file to `log_len`, which destroys the old records, and writes the present digests. The result is `Recorded::New(3000)`, and `damage()` is `None`.

If an object has changed since it was first recorded, its new digest is now recorded as the right one, with no alarm. With several entries, damage in one also discards every good entry after it.

An unfinished last entry after a crash is meant to be ignored, as the module comment says. But the code treats damage to old, complete entries in the same way. This contradicts:
- the module comment: "when it is damaged, it is put aside"
- the comment on `check`: "Reads all of it, and says what is damaged"
- `SECURITY.md`, which says that a damaged Notebook gives exit code 3 or is put aside

**What it means for a user:** `Medium`. Up to 4096 records are lost without a word. In a small repository, that is the whole Notebook.

**The smallest correction:** Remember in `read_log` whether bytes were left over. If so, let `Writer` keep a copy of the log before the first `append` or `rewrite`, and say so through `damage`. `check` should report it too. A log left by a crash between writing a new `base` and deleting the old log also has leftover bytes, so the message should say that this can be the harmless remains of a crash. It should not refuse the operation.

**How sure:** Very sure about the behaviour. You may have accepted part of it on purpose, but then `check` and the documents need to say so.

## 3. The comparison with the version 5 Notebook silently skips commits whose digest cannot be computed

**Where:** `src/notebook/v5.rs`, `compare`:

```rust
// A part of the history can be missing here.
let Ok(digest) = verifier.digest(&now.oid, Scope::Commit, old.commit_format) else { return };
```

**How it happens:** The comment gives missing history as the reason, but the line discards every error. `LEGACY.md` §2 names others: a `bolt-links blake3-v3` record that cannot be read, several records for the directory whose `g=` parts differ, a malformed `bolt-tree` field, and wrong digests in old stamps, which should be exit code 2.

For example:
1. The old Notebook has a `blake3-v3` digest for commit X.
2. The repository now has another commit object under the same ID, with a `bolt-links blake3-v3` record that cannot be read.
3. By `LEGACY.md` §2.2, that commit has no `blake3-v3` digest, so `verifier.digest` should fail.
4. The closure returns before `compared += 1` and before `wrong.add`. `compare` can then return `Ok`, although the old Notebook had a digest for this commit and the object no longer has one. That is itself a sign that it has changed.

The caller gets only the number of records compared, and cannot tell that any were skipped.

**What it means for a user:** `Medium`. This is the one comparison that `git bolt migrate` makes with the old Notebook, and it can pass over exactly the kind of change it is there to find. The check of old stamps in `migrate` may report some of these cases separately, but it computes `blake3` digests, so it need not notice an unreadable `blake3-v3` record.

**The smallest correction:** Skip only if the error is that history is missing. Collect all other errors and return them with `errors`. Also return the number of skipped records, so that `migrate` can say how many it did not compare.

**How sure:** Sure that all errors are discarded and that the caller is not told. Fairly sure about the example. To follow it to the end, I would have to see `Verifier::digest` in `src/chain.rs` and the code of `git bolt migrate`.

## No mistakes found elsewhere

I found nothing that I am sure enough of to report in `src/sign.rs` or `src/fsutil.rs`, or in how `Notebook::open` reads without the lock.