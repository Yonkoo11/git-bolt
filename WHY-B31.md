# Why version 6 has another format

*For people who maintain a program that reads or writes `git-bolt` digests. [The first version of this note](https://github.com/servil-software-factory/git-bolt/blob/6287c845680ca3a85563d9118d48251deb2eac78/WHY-B31.md), from December 21, 2026, asked for comments. This one says what is final.*

**What to do: follow [SPEC.md](SPEC.md), and test with [`vectors/b31.json`](vectors/b31.json).** You need nothing from [LEGACY.md](LEGACY.md), unless you want to check tags that `git-bolt` 5 or an earlier version made.

## What was wrong

**Signed tags inside of merge commits.** When you merge a signed tag, Git puts the whole tag in a field called `mergetag` in the merge commit. If Git converts this commit from SHA-1 to SHA-256, it changes that field. So in version 5, such a commit had a different digest after the conversion. [@erenyegit](https://github.com/erenyegit) found this by comparing [bolt-bridge](https://github.com/servil-software-factory/bolt-bridge/issues/10) with Git's own conversion.

**We could not fix it.** Our first attempt changed how the field was hashed. Then the same `b3:` would have meant two things, and everybody with such a merge in their history would have seen an alarm after the upgrade. The text of a digest did not say which rules were used to compute it.

So there is a new format, called `b31`. We also checked everything else that other programs have to read and fixed problems that would have lasted for years.

## What is different

| | Version 5 | Version 6 |
| --- | --- | --- |
| Fields of a commit that the digest leaves out | signatures, and our own fields | also `mergetag`, every field whose name begins with `gpgsig-`, and stamps in future formats |
| Hash context for commits | `git-bolt 2026-11-28 commit` | `git-bolt 2026-12-21 commit b31` |
| Last character of a digest | `0` or `g` | `1` or `h`. It holds a version number. Fourteen values are still available. |
| Digests in a stamp | 64 hexadecimal digits | the same 52 characters as everywhere else |
| What a stamp is compared with | every object in the history that it names | only the directory and the parents of its own commit |
| Submodules | if a stamp gave a digest for a submodule, that digest was hashed | only the ID of its commit is hashed |
| `Bolt-Tree` and `Bolt-Commit` in the message of a tag | on any line | only in the last paragraph |
| A digest in the name of a ref | in several places, and ordinary names containing `b3-` were often refused | only after `+` and at the end of the name |
| Fields `signet-tree` and `signet-parent` | left out | hashed like all others |
| `.bolt/pins.lock` | three columns, and URLs in place of `owner/name` | four columns, `# git-bolt-pins-v4`, no URLs |
| `refs/bolt/index` | version 2, which leaves out the first byte of each digest | version 3, with complete digests |

**Why a stamp says nothing about submodules any more.** In version 5, the digest of a commit depended on its stamp. Stamping a commit changed its digest, but only if its submodules were checked out at the time. So two people could stamp the same commit and get two digests. A submodule is a repository of its own, and its commits have digests of their own.

Every commit has a different digest than in version 5 because the context has changed. The digests of files and directories are the same as before except for the last character of the text.

## What you can count on

1. **A digest that was published keeps its meaning.** If a rule has to change, the new digests get another version number.
2. **We compare our results with Git's before a format becomes final.** This includes signed commits, merges of signed tags and conversions in both directions.
3. **The specification stands alone.** If you have to read our code to understand it, that is an error in the specification. Please tell us.

Thanks to [@erenyegit](https://github.com/erenyegit) for finding the problem and two holes in our first fix, and to [@lamb356](https://github.com/lamb356) for a long list of things that got in the way in daily use.
