I found **four concrete correctness and availability problems** in the supplied files. Two can prevent an otherwise legitimate operation from completing, one concerns unintended file deletion, and one concerns reporting previous Notebook damage.

This is a static review; I have not compiled or executed the program. I have confined the findings to ordinary functional correctness and reliability, rather than identifying ways to bypass the integrity protections. Where a command's eventual behavior depends on code outside the supplied files, I have identified that dependency.

## Summary

| # | Finding | Severity | Confidence |
|---|---|---|---|
| 1 | Notebook compaction can repeatedly fail instead of recovering a damaged Notebook | Medium | High |
| 2 | Migration mistakes unrelated `.tsv` and `.nb` files for legacy Notebook files | Medium | Very high |
| 3 | Temporary-file cleanup deletes unrelated files | Low | Very high |
| 4 | Deleting one archived Notebook hides later archives from the listing function | Low | Very high |

---

## 1. Notebook compaction can repeatedly fail instead of recovering a damaged Notebook

**Where:** `src/notebook.rs`

- `Notebook::add`, lines 276–283
- `Notebook::rewrite`, lines 312–347, particularly line 326
- `Writer::record`, lines 447–462

**How it happens**

`Writer::record` handles a damaged Notebook specially when the error comes from `compare`:

```rust
Err(e) if e.kind() == FailureKind::OwnFiles => {
    // Windows does not rename a directory with an open file in it.
    self.book.base = None;
    self.damage = Some(Self::begin_anew(&self.common_dir, &e)?);
    self.book = Notebook::open(&self.common_dir, self.book.format)?;
    return Ok(Recorded::BegunAnew);
}
```

But immediately afterwards, it handles errors from adding records differently:

```rust
self.book.add(&new)?;
```

Adding records can itself discover damage to an existing Notebook. In particular, `rewrite` reads **every** section of the old base, whereas `compare` reads only the sections occupied by the supplied records.

A reproducible unit-test scenario, using the existing test helpers:

1. Create a Notebook containing `many(5000, 1)`. This produces a `base` file.
2. Damage one byte in its final section, as the existing damage test already does with `flipped(good.len() - 1)`.
3. Supply 4,097 new, sorted records, all belonging to an undamaged section. For example:

   ```rust
   let new: Vec<_> =
       (5000..9097).map(|i| record(9, i, 1)).collect();
   ```

4. Open a `Writer` and call `writer.record(&new)`.

The resulting sequence is:

- `Notebook::open` succeeds because the header is intact.
- `compare` succeeds because section `09` is intact.
- `add` selects `rewrite` because 4,097 exceeds `MAX_LOG_RECORDS`.
- `rewrite` eventually reads section `ff` and discovers the damaged section.
- `Writer::record` returns an error rather than `Recorded::BegunAnew`.

The original damaged base remains in place. Repeating the same operation produces the same error.

This is also a natural situation when the damaged section belongs exclusively to objects that are no longer reachable from any current ref.

The existing test `a_damaged_notebook_is_put_aside_and_a_new_one_begun` covers damage encountered during comparison, but not damage encountered exclusively during compaction.

**What it means for a user — Medium**

The automatic recovery promised in the module documentation and in `SECURITY.md`, under *Exit code 3*, does not work through this path. A perfectly healthy set of Git objects can cause repeated recording failures.

I would need the callers of `Writer::record`, particularly the implementation of `git bolt verify`, to establish whether another layer independently recovers from this error.

**The smallest correction**

Distinguish errors reading the existing base during compaction from errors creating or writing the replacement base. Route the former through the same recovery path as damaged sections encountered during `compare`.

Do not indiscriminately begin a new Notebook on every `add` error: a full disk or an unsuccessful rename is not grounds for putting aside a healthy Notebook.

**How sure I am:** High. The failure and absence of recovery inside `Writer::record` follow directly from the supplied code. Only the final command-level behavior is unconfirmed.

---

## 2. Migration mistakes unrelated `.tsv` and `.nb` files for legacy Notebook files

**Where:** `src/notebook/v5.rs`

- `is_notebook_file`, lines 36–38
- `exists_at`, lines 41–43
- `for_each_record`, lines 70–88
- `compare`, lines 64–66

Also `LEGACY.md`, §6, particularly its final paragraph.

**How it happens**

The documentation specifies these legacy Notebook filenames:

- `<00..ff>.nb`
- `<00..ff>.tsv`
- `wal.nb`

The implementation instead accepts any filename with either suffix:

```rust
fn is_notebook_file(name: &str) -> bool {
    name.ends_with(".nb") || name.ends_with(".tsv")
}
```

For example, take an otherwise healthy legacy Notebook directory containing:

```text
01.nb
0a.tsv
wal.nb
notes.tsv
```

Suppose `notes.tsv` is an unrelated spreadsheet export containing:

```text
date	note
2026-01-01	migration completed
```

Then:

1. `for_each_record` includes `notes.tsv` in `files`.
2. `read_regular_file` reads it successfully.
3. `read_file` rejects it because it lacks a recognized Notebook header.
4. The error is added to `wrong`.
5. `compare` turns that error into a `BoltError::own_files` error and passes it to `BoltError::all`.

The resulting diagnostic includes:

```text
Notebook of git-bolt 5, .../notes.tsv: this is no Notebook of git-bolt 5
```

Even a directory containing **only** `notes.tsv` is identified by `exists_at` as containing a legacy Notebook.

The existing test expressly includes `notes.txt` as an unrelated file, but does not test an unrelated filename with a recognized extension.

**What it means for a user — Medium**

Migration can report Notebook damage when every actual Notebook file is healthy. The user must move or rename unrelated files to complete the comparison without this error.

The exact final exit code depends on `BoltError::all` and the migration command implementation, neither of which is supplied.

**The smallest correction**

Match the documented directory-entry names, rather than the extensions alone. For example:

```rust
fn is_notebook_file(name: &str) -> bool {
    if name == "wal.nb" {
        return true;
    }

    let Some(shard) = name.strip_suffix(".nb")
        .or_else(|| name.strip_suffix(".tsv"))
    else {
        return false;
    };

    shard.len() == 2
        && shard.bytes().all(|b| b.is_ascii_hexdigit())
}
```

Keep the existing separate handling of a directly specified single-file Notebook.

Add `notes.tsv`, `backup.nb` and `000.nb` to the existing unrelated-file test cases.

**How sure I am:** Very high. Both the documented filename set and the incorrect selection predicate are present in the supplied files.

---

## 3. Temporary-file cleanup deletes unrelated files

**Where:**

- `src/fsutil.rs`, `Unfinished::create`, lines 126–130
- `src/fsutil.rs`, `Unfinished::remove_all`, lines 139–146
- `src/notebook.rs`, `Notebook::rewrite`, lines 312–314

**How it happens**

The program creates unfinished files with names of a particular form:

```rust
let path = dir.join(format!(".{name}{UNFINISHED}{}", unique()));
```

For a Notebook base, this produces a name resembling:

```text
.base.bolt.tmp.0123456789abcdef0123456789abcdef
```

However, cleanup does not check for that form. It checks only whether the filename contains the substring `.bolt.tmp.`:

```rust
if entry.file_name().to_string_lossy().contains(UNFINISHED) {
    let _ = fs::remove_file(entry.path());
}
```

A straightforward reproduction:

1. Create a Notebook.
2. Save an unrelated file named `my.bolt.tmp.notes` inside its directory.
3. Perform an operation that calls `Notebook::rewrite`, for example by recording more than 4,096 new objects.
4. Inspect the directory afterwards.

`my.bolt.tmp.notes` is deleted, although `Unfinished::create` did not create it and the file does not even begin with a dot.

Cleanup happens before the replacement base is written. Consequently, the unrelated file is deleted even if the subsequent rewrite fails.

**What it means for a user — Low**

An unrelated file saved in the program's private state directory can be permanently deleted during ordinary Notebook maintenance.

I rate this Low because users are not normally expected to keep independent files in `.git/bolt-notebook`. Nevertheless, the implementation does more than its comment promises:

> Deletes what a crash left in this directory.

**The smallest correction**

Restrict cleanup to the temporary filenames the program actually produces. For the Notebook, at least require the `.base.bolt.tmp.` prefix. If older temporary-name formats need to be supported, recognize those formats explicitly.

The existing `a_file_is_there_as_a_whole_or_not_at_all` test can be extended with:

```rust
fs::write(dir.path().join("my.bolt.tmp.notes"), "keep").unwrap();
```

and an assertion that this file survives cleanup.

**How sure I am:** Very high. The deletion follows directly from the substring predicate and the unconditional cleanup at the start of `rewrite`.

---

## 4. Deleting one archived Notebook hides later archives from the listing function

**Where:** `src/notebook.rs`

- `Notebook::places_aside`, lines 367–370
- `Notebook::put_aside_earlier`, lines 372–374

Also `SECURITY.md`, *What it keeps in a repository*, which says that archived damaged Notebooks may be deleted.

**How it happens**

The function enumerates previously archived Notebooks using:

```rust
Self::places_aside(common_dir)
    .take_while(|path| fs::symlink_metadata(path).is_ok())
    .collect()
```

`take_while` stops at the first missing path. It does not continue looking for higher numbers.

For example, suppose three damaged Notebooks have previously been archived:

```text
bolt-notebook.damaged-1/
bolt-notebook.damaged-2/
bolt-notebook.damaged-3/
```

The user examines and deletes `bolt-notebook.damaged-1`, as the documentation permits.

The next invocation of `put_aside_earlier`:

1. Checks `bolt-notebook.damaged-1`.
2. Receives `NotFound`.
3. Stops the iterator.
4. Returns an empty vector.

Both remaining archived Notebooks are omitted.

Deleting only number 2 similarly causes number 3 to disappear from the returned list.

**What it means for a user — Low**

Any diagnostic that relies on this function to enumerate previous damaged Notebooks can give an incomplete account of what remains on disk.

The archives themselves are neither deleted nor overwritten by this function. I would need to see the callers of `put_aside_earlier` to identify exactly which user-facing messages or commands are affected.

**The smallest correction**

Use `fs::read_dir(common_dir)` to enumerate the existing entries, recognize names of the form `bolt-notebook.damaged-<positive integer>`, and sort them numerically.

The existing first-unused-number behavior of `put_aside` can remain separate. Finding a free name and enumerating existing names are different operations.

**How sure I am:** Very high about the incorrect enumeration; the user-facing consequence depends on the omitted caller.

---

## Release recommendation

I would prioritize **finding 1** before releasing 6.0.0. It concerns the recovery mechanism for the new Notebook format, and the existing damage tests are close to covering it. The additional regression test should specifically arrange for damage in a section that the incoming records do not touch.

**Finding 2** is also worth correcting before release because version 6 is the transition release for the old Notebook, and `LEGACY.md` says version 7 will no longer support that migration.

Findings 3 and 4 are smaller, independent corrections. I have not included speculative platform-specific failures or signing-program compatibility issues that would require assumptions about the omitted Git and process-execution code.