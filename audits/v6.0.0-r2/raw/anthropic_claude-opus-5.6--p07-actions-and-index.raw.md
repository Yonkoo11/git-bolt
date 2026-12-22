I found one mistake that I am sure enough of to report. In `scan_workflow` itself I found none.

## 1. A workflow file named `.yml` or `.yaml` is silently skipped

**Where:** `src/pins/workflow.rs`, `first_files`, the closure `is_yaml`:

```rust
let is_yaml = |path: &PathBuf| path.extension().is_some_and(|end| end.eq_ignore_ascii_case("yml") || end.eq_ignore_ascii_case("yaml"));
```

**How it happens:** Rust's `Path::extension()` returns `None` for a file name that starts with a dot and has no other dot. So `.github/workflows/.yml` has no extension here, and the filter drops it.

1. Add `.github/workflows/.yml` to a repository, for example in a pull request:

   ```yaml
   on: push
   jobs:
     a:
       runs-on: ubuntu-latest
       steps:
         - uses: evil/a@main
   ```

2. Run `git bolt verify pins`.
3. `first_files` does not return the file, so `scan_workflow` never sees it. `verify_pins` gets no action from it, and reports neither `UNPINNED REF` nor `MISSING PIN`. If everything else is right, it returns `Ok`. The file is also missing from `Report::files`, and nothing says that it was skipped.

`git bolt lock` uses the same function. It leaves the action out, or says "there are no workflows" if this is the only file.

This contradicts `SPEC.md` §7, which says that the workflows are `.github/workflows/*.yml` and `*.yaml`. It also contradicts `SECURITY.md`: "If `git-bolt` does not understand a workflow, it reports an error instead of skipping it." (A shell does not expand `*.yml` to a name with a leading dot, but neither document makes that exception.)

**What it means for a user:** `High`. If GitHub runs this file, an action runs that nobody has checked, which is the result you call the worst. The file is visible in the diff, but the check stays green.

**The smallest correction:** compare the end of the file name instead of the extension:

```rust
let is_yaml = |path: &PathBuf| {
    path.file_name().is_some_and(|name| {
        let name = name.to_string_lossy().to_ascii_lowercase();
        name.ends_with(".yml") || name.ends_with(".yaml")
    })
};
```

For a test, write `.github/workflows/.yml` with `uses: evil/d@main` in `follows_local_actions_to_the_outside_actions_they_use`, and expect the action to be found.

**How sure I am:** I am certain that the file is skipped, because this is the documented behaviour of `Path::extension()`. I am fairly sure, but have not tested, that GitHub accepts a workflow with this name. You can check that by pushing such a file to a test repository. If GitHub ignores it, this is only a `Low` difference from the specification.

## What I checked without finding a mistake

I did this by reading. I ran nothing, and I compared the code with YamlDotNet 5.3 from memory, not with its source.

**`scan_workflow`:** I looked for input that it accepts although YamlDotNet would find a `uses:` in it that is not reported. I found none in these areas:

- **Blocks of text:** explicit indentation (`|9`), leading blank lines that are deeper than the text, and lines between the parent's column and the text's column. Where YamlDotNet ends the block earlier than the scanner, the next token is a syntax error for its parser.
- **Plain text over several lines:** also with a comment in between, and inside brackets.
- **Brackets:** `?` and `:` without spaces, keys and their `:` on different lines, missing commas, and comments directly after a token.
- **Quotes, anchors and aliases:** including escaped keys, and an alias or anchor on a key.
- **Tabs, `---` and `...`:** including a tab before a marker, and markers inside brackets.
- **Unusual characters:** a byte order mark, NEL, U+2028, U+2029, a lone CR, and a no-break space.

**`policy.rs`, `mod.rs` and `index.rs`:** I found nothing there that I am sure enough of to report. Some of their behaviour depends on parts that are not shown, mainly `Verifier`, `find_signed_tag`, `run_remote`, `scrubbed_git_cmd`, `Notebook` and `fsutil`. I cannot say anything about those.