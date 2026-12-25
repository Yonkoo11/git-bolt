//! Finds the `uses:` lines of a GitHub Actions workflow, or refuses the file.
//!
//! A `uses:` that is overlooked here is an action that runs unchecked. So this does not try to
//! read all of YAML: it reads the plain style that workflows are written in, and refuses whatever
//! it cannot read with certainty, naming the line. Where YAML parsers disagree with each other,
//! it refuses too. Workflow files are only read, never written, which keeps Dependabot bumps clean.

use super::policy::github_repo_url;
use crate::canonical::is_dir_mode;
use crate::fsutil::{read_text_file, refuse_symlink};
use crate::git::{GitOid, GitRepo, ObjKind, parse_commit, tree_entry_at};
use crate::text::sanitize_for_tty;
use std::collections::{BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::{fs, io};

/// The only white space YAML has inside a line. Rust's `trim` would also take a no-break space,
/// which YAML reads as text.
const BLANK: [char; 2] = [' ', '\t'];

/// What ends a plain scalar inside `{ }` and `[ ]`.
const FLOW: [char; 5] = [',', '[', ']', '{', '}'];

const ONE_LINE_USES: &str = "write the action on one line, as `uses: owner/repo@<sha>`";
const PLAIN_USES_KEY: &str = "write `uses:` in lower case, without quotes, and on a line of its own: `uses: owner/repo@<sha>`";

/// An action or workflow that a `uses:` line takes from another repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    /// The file and the line.
    pub place: String,
    /// `https://github.com/<owner>/<name>`, in lowercase.
    pub repo: String,
    /// Optional subpath within the repository (e.g. `.github/workflows/ci.yml` or `sub/dir`).
    pub(crate) subpath: Option<String>,
    /// What follows the `@`, and the ID in it, if it is one.
    pub git_ref: String,
    pub oid: Option<GitOid>,
}

/// What the `uses:` lines of one file name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Uses {
    pub actions: Vec<Action>,
    /// `./...` and `$/...`: an action or workflow of the same repository, with the place that names it.
    pub local: Vec<(String, String)>,
}

/// The start of a YAML value.
#[derive(Clone, Copy)]
enum Node<'a> {
    Plain(&'a str),
    Quoted {
        text: &'a str,
        escaped: bool,
    },
    /// A quoted non-`uses:` block value that continues onto deeper indented lines.
    OpenQuote(u8),
    Alias,
    /// `|` or `>`: the deeper lines below are text.
    BlockText,
    /// `{` or `[`.
    Open,
    /// A `{ }` or `[ ]` that has ended.
    Closed,
}

/// Text of an earlier line that runs on through the deeper lines below it.
#[derive(Clone, Copy)]
enum Text {
    /// Under `|` or `>`, where anything goes.
    Block,
    /// A plain scalar.
    Plain,
    /// An indented multi-line quoted scalar (never a key or a `uses:` value).
    Quoted { quote: u8 },
    /// The value of a `uses:`, which has to fit on its line.
    Uses,
}

/// In any case of letters: GitHub refuses `Uses:` today, and nothing here relies on that. Only the last
/// word counts, whatever marks are around it, so that a `uses:` is caught wherever it turns up.
fn is_uses(key: &str) -> bool {
    let last_word = key.rsplit(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_'))).find(|word| !word.is_empty());
    last_word.is_some_and(|word| word.chars().flat_map(char::to_uppercase).eq("USES".chars()))
}

/// Refuses a key that is `uses`, or that this scanner cannot rule out to be.
fn check_key(key: Option<Node<'_>>) -> Result<(), String> {
    match key {
        Some(Node::Plain(text) | Node::Quoted { text, escaped: false }) if is_uses(text) => Err(PLAIN_USES_KEY.to_owned()),
        Some(Node::Plain(_) | Node::Quoted { escaped: false, .. }) => Ok(()),
        _ => Err("a key has to be plain or quoted text without escapes, on the same line as its `:`".to_owned()),
    }
}

/// After a finished value, only a comment may follow on the line.
fn only_comment(after: &str) -> Result<(), String> {
    let rest = after.trim_start_matches(BLANK);
    if rest.is_empty() || (rest.starts_with('#') && rest.len() < after.len()) {
        return Ok(());
    }
    let shown: String = rest.chars().take(40).collect();
    Err(format!("unexpected `{}`; put the whole value in quotes", sanitize_for_tty(&shown)))
}

/// True when `rest` cannot belong to the token before it.
fn ends_token(rest: &str, in_flow: bool) -> bool {
    rest.is_empty() || rest.starts_with(BLANK) || (in_flow && rest.starts_with(FLOW))
}

/// Reads the name after `&` or `*` and returns what follows it.
fn skip_name(s: &str, in_flow: bool) -> Result<&str, String> {
    let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))).unwrap_or(s.len());
    let rest = &s[end..];
    if end == 0 || !ends_token(rest, in_flow) {
        return Err("a value that starts with `&` or `*` has to be in quotes".to_owned());
    }
    Ok(rest)
}

/// Steps over `&name`, which names the value after it and changes nothing else about it.
fn skip_anchor(s: &str, in_flow: bool) -> Result<&str, String> {
    match s.strip_prefix('&') {
        Some(rest) => Ok(skip_name(rest, in_flow)?.trim_start_matches(BLANK)),
        None => Ok(s),
    }
}

/// Splits a plain scalar from what follows it: a `:` that ends a key, a comment, or, inside
/// `{ }` and `[ ]`, one of [`FLOW`].
fn plain(s: &str, in_flow: bool) -> (&str, &str) {
    let mut before = None;
    let end = s
        .char_indices()
        .find(|&(i, c)| {
            let after_blank = before.replace(c).is_some_and(|b| BLANK.contains(&b));
            match c {
                '#' => after_blank,
                ':' => ends_token(&s[i + 1..], in_flow),
                _ => in_flow && FLOW.contains(&c),
            }
        })
        .map_or(s.len(), |(i, _)| i);
    let text = s[..end].trim_end_matches(BLANK);
    (text, &s[text.len()..])
}

fn plain_node(s: &str, in_flow: bool) -> Result<(Node<'_>, &str), String> {
    let (text, after) = plain(s, in_flow);
    // Inside `{ }`, some parsers end the key of `{uses:x}` at the `:` and others do not.
    if in_flow && text.split_once(':').is_some_and(|(key, _)| is_uses(key)) {
        return Err(PLAIN_USES_KEY.to_owned());
    }
    Ok((Node::Plain(text), after))
}

fn quoted(s: &str, allow_multiline: bool) -> Result<(Node<'_>, &str), String> {
    let bytes = s.as_bytes();
    let quote = bytes[0];
    let mut escaped = false;
    let mut i = 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' && quote == b'"' {
            escaped = true;
            if i + 1 >= bytes.len() {
                return Err("quoted text cannot end with a trailing backslash escape".to_owned());
            }
            i += 1;
        } else if bytes[i] == quote {
            if quote == b'"' || bytes.get(i + 1) != Some(&b'\'') {
                return Ok((Node::Quoted { text: &s[1..i], escaped }, &s[i + 1..]));
            }
            escaped = true;
            i += 1;
        }
        i += 1;
    }
    if allow_multiline {
        return Ok((Node::OpenQuote(quote), ""));
    }
    Err("quoted text has to end on its own line; use a `|` or `>` block for longer text".to_owned())
}

/// Scans a continuation line of an indented multi-line quoted scalar value.
/// Returns `Ok(true)` if the quote closed on this line (and only a comment followed),
/// or `Ok(false)` if the quoted scalar stays open onto the next line.
fn continue_quoted(s: &str, quote: u8) -> Result<bool, String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && quote == b'"' {
            if i + 1 >= bytes.len() {
                return Err("quoted text cannot end with a trailing backslash escape".to_owned());
            }
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            if quote == b'"' || bytes.get(i + 1) != Some(&b'\'') {
                only_comment(&s[i + 1..])?;
                return Ok(true);
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    Ok(false)
}

fn block_text(s: &str) -> Result<(Node<'_>, &str), String> {
    let end = s.find(BLANK).unwrap_or(s.len());
    match &s.as_bytes()[1..end] {
        [] | [b'+' | b'-' | b'1'..=b'9'] | [b'+' | b'-', b'1'..=b'9'] | [b'1'..=b'9', b'+' | b'-'] => Ok((Node::BlockText, &s[end..])),
        _ => Err("a value that starts with `|` or `>` has to be in quotes".to_owned()),
    }
}

/// Reads the value that starts at `s`, which is not empty, up to its end or its opening bracket.
fn node(s: &str, in_flow: bool, allow_multiline: bool) -> Result<(Node<'_>, &str), String> {
    let first = s.chars().next().unwrap_or(' ');
    let rest = &s[first.len_utf8()..];
    match first {
        '"' | '\'' => quoted(s, allow_multiline && !in_flow),
        '{' | '[' => Ok((Node::Open, rest)),
        '*' => Ok((Node::Alias, skip_name(rest, in_flow)?)),
        '|' | '>' if !in_flow => block_text(s),
        '!' => Err("YAML reads a leading `!` as a tag; put the value in quotes or in `${{ }}`".to_owned()),
        '|' | '>' | '&' | '%' | '@' | '`' | '#' | ',' | ']' | '}' => Err(format!("a value that starts with `{first}` has to be in quotes")),
        // Inside `{ }`, parsers take a `?` as the mark of a key even with no space after it.
        '?' if in_flow => Err("`?` is not supported here".to_owned()),
        '?' | '-' | ':' if ends_token(rest, in_flow) => Err(format!("`{first}` is not supported here")),
        _ => plain_node(s, in_flow),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Document {
    NotStarted,
    Open,
    Ended,
}

struct Scanner<'a> {
    file: &'a str,
    line_no: usize,
    document: Document,
    /// The last line was a key or a dash in this column with no value, so the value comes next.
    awaits: Option<usize>,
    /// The column that lines have to be deeper than to be more of `Text`.
    text: Option<(usize, Text)>,
    /// How many `{` and `[` are open.
    depth: usize,
    /// Inside `{ }` or `[ ]`, the last line ended within a plain scalar.
    in_plain: bool,
    found: Uses,
}

impl Scanner<'_> {
    fn line(&mut self, line: &str) -> Result<(), String> {
        if line.chars().any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}')) {
            return Err("contains a control character or an unusual line break".to_owned());
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        let text = line.trim_matches(BLANK);
        if text.is_empty() {
            return Ok(());
        }
        if let Some((column, kind)) = self.text {
            if let Text::Quoted { quote } = kind {
                if indent <= column {
                    return Err("quoted text has to end on its own line or stay indented deeper than its key".to_owned());
                }
                if continue_quoted(text, quote)? {
                    self.text = None;
                }
                return Ok(());
            }
            if indent > column {
                return match kind {
                    Text::Block => Ok(()),
                    _ if text.starts_with('#') => Ok(()),
                    Text::Plain => only_comment(plain(text, false).1),
                    Text::Uses => Err(ONE_LINE_USES.to_owned()),
                    Text::Quoted { .. } => unreachable!(),
                };
            }
            self.text = None;
        }
        if text.starts_with('#') {
            self.in_plain = false;
            return Ok(());
        }
        let ends = text.starts_with("...");
        let is_marker = indent == 0 && (ends || text.starts_with("---"));
        let before = std::mem::replace(&mut self.document, if is_marker && ends { Document::Ended } else { Document::Open });
        let misplaced = is_marker && (ends != (before == Document::Open) || only_comment(&text[3..]).is_err());
        if misplaced || before == Document::Ended {
            return Err("a workflow has to be one YAML document, starting on the line after `---`".to_owned());
        }
        if is_marker {
            return Ok(());
        }
        if self.depth > 0 {
            return self.flow(text);
        }
        if line[indent..].starts_with('\t') {
            return Err("indent with spaces, not with a tab".to_owned());
        }
        self.block(indent, text)
    }

    /// Reads a line outside `{ }` and `[ ]`: list dashes, then a key with its value, or a value.
    fn block(&mut self, indent: usize, text: &str) -> Result<(), String> {
        let (mut column, mut rest) = (indent, text);
        // The key or the dash that a value on this line belongs to, and is deeper than.
        let mut parent = self.awaits.take().filter(|&column| indent > column);
        while let Some(after) = rest.strip_prefix('-').filter(|r| ends_token(r, false)) {
            parent = Some(column);
            let next = after.trim_start_matches(BLANK);
            column += rest.len() - next.len();
            rest = next;
        }
        let start = skip_anchor(rest, false)?;
        let anchored = start.len() < rest.len();
        if start.is_empty() || start.starts_with('#') {
            self.awaits = parent;
            return Ok(());
        }
        let (first, after) = node(start, false, false)?;
        if matches!(first, Node::Open) {
            return self.flow(start);
        }
        let Some(value) = after.trim_start_matches(BLANK).strip_prefix(':').filter(|v| ends_token(v, false)) else {
            let parent = parent.ok_or("expected a `key: value` here")?;
            self.text_below(parent, first);
            return only_comment(after);
        };
        let value = value.trim_start_matches(BLANK);
        if matches!(first, Node::Plain("uses")) && !anchored {
            return self.uses(column, value);
        }
        check_key(Some(first))?;
        let value = skip_anchor(value, false)?;
        if value.is_empty() || value.starts_with('#') {
            self.awaits = Some(column);
            return Ok(());
        }
        let (kind, after) = node(value, false, true)?;
        if matches!(kind, Node::Open) {
            return self.flow(value);
        }
        self.text_below(column, kind);
        only_comment(after)
    }

    /// Remembers that the lines deeper than `column` are more of `value`, if it can have more.
    fn text_below(&mut self, column: usize, value: Node<'_>) {
        self.text = match value {
            Node::BlockText => Some((column, Text::Block)),
            Node::Plain(_) => Some((column, Text::Plain)),
            Node::OpenQuote(quote) => Some((column, Text::Quoted { quote })),
            _ => None,
        };
    }

    /// Reads a line, or the rest of one, inside `{ }` or `[ ]`, where `uses:` is refused.
    fn flow(&mut self, text: &str) -> Result<(), String> {
        let mut rest = text;
        // The value read since the last separator on this line.
        let mut last: Option<Node<'_>> = None;
        loop {
            let from = rest;
            rest = rest.trim_start_matches(BLANK);
            let Some(first) = rest.chars().next() else {
                return Ok(());
            };
            match first {
                '#' if rest.len() < from.len() => {
                    self.in_plain = false;
                    return Ok(());
                }
                ',' | ':' => {
                    if first == ':' {
                        check_key(last)?;
                    }
                    last = None;
                    self.in_plain = false;
                    rest = &rest[1..];
                }
                '}' | ']' => {
                    self.depth -= 1;
                    last = Some(Node::Closed);
                    self.in_plain = false;
                    rest = &rest[1..];
                    if self.depth == 0 {
                        return only_comment(rest);
                    }
                }
                _ if last.is_some() => return Err("a `,` is missing between two values".to_owned()),
                _ if self.in_plain => {
                    let (more, after) = plain_node(rest, true)?;
                    last = Some(more);
                    rest = after;
                }
                '&' => rest = skip_anchor(rest, true)?,
                _ => {
                    let (value, after) = node(rest, true, false)?;
                    rest = after;
                    if matches!(value, Node::Open) {
                        self.depth += 1;
                    } else {
                        self.in_plain = matches!(value, Node::Plain(_));
                        last = Some(value);
                    }
                }
            }
        }
    }

    fn uses(&mut self, column: usize, value: &str) -> Result<(), String> {
        if value.is_empty() {
            return Err(ONE_LINE_USES.to_owned());
        }
        let (Node::Plain(target) | Node::Quoted { text: target, escaped: false }, after) = node(value, false, false)? else {
            return Err(ONE_LINE_USES.to_owned());
        };
        only_comment(after)?;
        self.text = Some((column, Text::Uses));
        if target.starts_with("docker://") {
            return Ok(());
        }
        let place = format!("{}:{}", self.file, self.line_no);
        if ["./", ".\\", "$/"].iter().any(|here| target.starts_with(here)) {
            if target.contains('\\') {
                return Err(format!("`uses: {}` contains `\\`; use `/` for a local path", sanitize_for_tty(target)));
            }
            self.found.local.push((place, target.to_owned()));
            return Ok(());
        }
        let action = target.rsplit_once('@').and_then(|(path, git_ref)| {
            let mut parts = path.splitn(3, '/');
            let repo = github_repo_url(&format!("{}/{}", parts.next()?, parts.next()?)).ok()?;
            let subpath = match parts.next() {
                None => None,
                Some(raw) => Some(normalize_remote_subpath(raw)?),
            };
            Some(Action { place, repo, subpath, git_ref: git_ref.to_owned(), oid: GitOid::from_hex_auto(git_ref).ok() })
        });
        self.found.actions.push(action.ok_or_else(|| format!("`uses: {}` does not name an action as `owner/repo@<sha>`", sanitize_for_tty(target)))?);
        Ok(())
    }
}

/// Validates a repository-relative subpath inside `owner/repo/<subpath>@<ref>`.
fn normalize_remote_subpath(raw: &str) -> Option<String> {
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.contains('\\') {
        return None;
    }
    for seg in trimmed.split('/') {
        if matches!(seg, "" | "." | "..") {
            return None;
        }
    }
    Some(trimmed.to_owned())
}

/// Finds every `uses:` in the text of a workflow or of an `action.yml`. `file` is how messages name it.
pub fn scan_workflow(file: &str, raw: &str) -> Result<Uses, String> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut scanner = Scanner { file, line_no: 0, document: Document::NotStarted, awaits: None, text: None, depth: 0, in_plain: false, found: Uses::default() };
    for line in text.split('\n') {
        scanner.line_no += 1;
        scanner.line(line.strip_suffix('\r').unwrap_or(line)).map_err(|why| format!("{file}:{}: {why}", scanner.line_no))?;
    }
    if scanner.depth > 0 {
        return Err(format!("{file}: a `{{` or `[` is never closed"));
    }
    if matches!(scanner.text, Some((_, Text::Quoted { .. }))) {
        return Err(format!("{file}: quoted text is never closed"));
    }
    Ok(scanner.found)
}

/// The outside actions that the workflows of a checkout use, directly or through local actions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionsUsed {
    /// How many files were read.
    pub files: usize,
    pub actions: Vec<Action>,
    /// Local actions that are not in the checkout, each as `file:line: ./dir`. A workflow can check
    /// out another repository and then use an action from it, which nothing here can look into.
    pub not_here: Vec<String>,
}

/// Reads the workflows of a checkout, its own `action.yml`, and every local action and workflow that
/// these lead to. An action of this repository can use outside actions of its own, so a workflow that
/// names only `./dir` still runs those.
pub fn actions_used(checkout: &Path) -> Result<ActionsUsed, String> {
    let top = fs::canonicalize(checkout).map_err(|e| format!("{}: {e}", checkout.display()))?;
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let queue = VecDeque::from(first_files(&top)?);
    scan_checkout_queue(&top, checkout, queue, &mut seen)
}

/// Scans `./...` references emitted by a fetched remote action against the caller's checkout
/// (`$GITHUB_WORKSPACE`). Each tuple is `(place, local, found_in_remote)`: if `local` is present
/// in `checkout`, it is always scanned; if absent from both the remote tree and `checkout`, it is
/// recorded in `not_here`.
pub(super) fn scan_checkout_locals(checkout: &Path, locals: &[(String, String, bool)], seen: &mut BTreeSet<PathBuf>) -> Result<ActionsUsed, String> {
    if locals.is_empty() {
        return Ok(ActionsUsed::default());
    }
    let top = fs::canonicalize(checkout).map_err(|e| format!("{}: {e}", checkout.display()))?;
    let mut queue = VecDeque::new();
    let mut not_here = Vec::new();
    for (place, local, found_in_remote) in locals {
        match local_files(&top, checkout, local).map_err(|why| format!("{place}: {why}"))? {
            Some(files) => queue.extend(files),
            None if !found_in_remote => not_here.push(format!("{place}: {}", sanitize_for_tty(local))),
            None => {}
        }
    }
    let mut found = scan_checkout_queue(&top, checkout, queue, seen)?;
    found.not_here.splice(0..0, not_here);
    Ok(found)
}

fn scan_checkout_queue(top: &Path, checkout: &Path, mut queue: VecDeque<PathBuf>, seen: &mut BTreeSet<PathBuf>) -> Result<ActionsUsed, String> {
    let mut found = ActionsUsed::default();
    while let Some(file) = queue.pop_front() {
        if !seen.insert(file.clone()) {
            continue;
        }
        let uses = scan_workflow(&name_in(top, &file), &read_text_file(&file)?)?;
        found.files += 1;
        found.actions.extend(uses.actions);
        for (place, local) in uses.local {
            match local_files(top, checkout, &local).map_err(|why| format!("{place}: {why}"))? {
                Some(files) => queue.extend(files),
                None => found.not_here.push(format!("{place}: {}", sanitize_for_tty(&local))),
            }
        }
    }
    Ok(found)
}

/// How messages name a file of the checkout: from its top, and on Windows with `/` too.
fn name_in(top: &Path, file: &Path) -> String {
    let parts = file.strip_prefix(top).unwrap_or(file).components();
    parts.map(|part| part.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/")
}

/// The files that GitHub starts from: `.github/workflows/*.yml`, and the `action.yml` of a repository
/// that is an action itself.
fn first_files(top: &Path) -> Result<Vec<PathBuf>, String> {
    let dot_github = top.join(".github");
    refuse_symlink(&dot_github)?;
    let dir = dot_github.join("workflows");
    refuse_symlink(&dir)?;
    // GitHub also runs a file that is called `.yml`, which has no extension for Rust.
    let is_workflow = |entry: &fs::DirEntry| {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        (name.ends_with(".yml") || name.ends_with(".yaml")) && !entry.file_type().is_ok_and(|kind| kind.is_dir())
    };
    let mut files: Vec<PathBuf> = match fs::read_dir(&dir).and_then(Iterator::collect::<io::Result<Vec<_>>>) {
        Ok(entries) => entries.iter().filter(|entry| is_workflow(entry)).map(fs::DirEntry::path).collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("read directory {}: {e}", dir.display())),
    };
    files.sort();
    files.extend(["action.yml", "action.yaml"].map(|name| top.join(name)).into_iter().filter(|path| fs::symlink_metadata(path).is_ok()));
    Ok(files)
}

/// Finds the files behind a local `uses:`, or `None` if there are none. GitHub looks up `./dir` in
/// what the job has checked out, and `$/dir` in the repository of the file that names it.
fn local_files(top: &Path, checkout: &Path, local: &str) -> Result<Option<Vec<PathBuf>>, String> {
    let path = &local[2..];
    let Ok(target) = fs::canonicalize(checkout.join(path.trim_start_matches('/'))) else {
        return if local.starts_with('$') { Err(format!("`uses: {}` is not in this repository", sanitize_for_tty(local))) } else { Ok(None) };
    };
    let present = |names: [&str; 2]| names.iter().filter_map(|name| fs::canonicalize(target.join(name)).ok()).collect::<Vec<_>>();
    let is_dir = target.is_dir();
    let files = if is_dir { present(["action.yml", "action.yaml"]) } else { vec![target.clone()] };
    if !target.starts_with(top) || files.iter().any(|file| !file.starts_with(top)) {
        return Err(format!("`uses: {}` leads out of the repository", sanitize_for_tty(local)));
    }
    // An action can also be a bare Dockerfile, which has no `uses:` to read.
    let known = !files.is_empty() || !present(["Dockerfile", "dockerfile"]).is_empty();
    if !known && local.starts_with('$') {
        return Err(format!("`uses: {}` has no action.yml", sanitize_for_tty(local)));
    }
    Ok(known.then_some(files))
}

/// Actions discovered by scanning workflow or `action.yml` files inside a fetched remote commit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RemoteUses {
    pub(super) actions: Vec<Action>,
    /// `./...` references inside the remote action `(place, local, found_in_remote)`; always also
    /// checked against the caller's checkout (`$GITHUB_WORKSPACE`) since composite actions resolve
    /// `./` in `$GITHUB_WORKSPACE` even if a same-named path exists in the remote tree.
    pub(super) caller_locals: Vec<(String, String, bool)>,
}

/// Resolves a normalized repository-relative path inside `root_tree` directly from Git tree objects,
/// refusing symlinks and submodules. Returns `Ok(Some((oid, is_dir)))` or `Ok(None)` if absent.
fn lookup_in_tree(repo: &mut GitRepo, root_tree: GitOid, rel_path: &str) -> Result<Option<(GitOid, bool)>, String> {
    if rel_path.is_empty() {
        return Ok(Some((root_tree, true)));
    }
    let fmt = repo.object_format;
    let mut cur_tree = root_tree;
    let segments: Vec<&str> = rel_path.split('/').collect();
    for (idx, seg) in segments.iter().enumerate() {
        let (kind, raw) = repo.read_object(&cur_tree)?;
        if kind != ObjKind::Tree {
            return Err(format!("`{rel_path}`: expected a directory tree, found {}", kind.as_str()));
        }
        let mut at = 0;
        let mut found = None;
        while let Some(entry) = tree_entry_at(&raw, at, fmt)? {
            if entry.name == seg.as_bytes() {
                found = Some((entry.mode_val, entry.oid));
                break;
            }
            at = entry.end;
        }
        let Some((mode_val, oid)) = found else {
            return Ok(None);
        };
        if (mode_val & 0o170000) == 0o120000 {
            return Err(format!("`{}` is a symbolic link", sanitize_for_tty(rel_path)));
        }
        if mode_val == 0o160000 {
            return Err(format!("`{}` is a submodule", sanitize_for_tty(rel_path)));
        }
        let is_dir = is_dir_mode(mode_val);
        if idx + 1 == segments.len() {
            return Ok(Some((oid, is_dir)));
        }
        if !is_dir {
            return Ok(None);
        }
        cur_tree = oid;
    }
    unreachable!("non-empty rel_path always has at least one segment")
}

/// Looks up `action.yml`/`action.yaml` (and `Dockerfile`/`dockerfile`) inside one remote tree directory.
fn remote_dir_action_files(repo: &mut GitRepo, dir_oid: GitOid, prefix: &str) -> Result<(Vec<(String, GitOid)>, bool), String> {
    let join = |name: &str| if prefix.is_empty() { name.to_owned() } else { format!("{prefix}/{name}") };
    let mut files = Vec::new();
    for name in ["action.yml", "action.yaml"] {
        let full = join(name);
        if let Some((oid, is_dir)) = lookup_in_tree(repo, dir_oid, name)? {
            if is_dir {
                return Err(format!("`{}` is a directory, not an action file", sanitize_for_tty(&full)));
            }
            files.push((full, oid));
        }
    }
    let mut has_dockerfile = false;
    if files.is_empty() {
        for name in ["Dockerfile", "dockerfile"] {
            if let Some((_, false)) = lookup_in_tree(repo, dir_oid, name)? {
                has_dockerfile = true;
            }
        }
    }
    Ok((files, has_dockerfile))
}

/// Normalizes a `./...` or `$/...` path inside a remote repository, refusing any `..` escape.
fn normalize_remote_local_path(local: &str) -> Result<String, String> {
    let raw = local[2..].trim_start_matches('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(format!("`uses: {}` leads out of the repository", sanitize_for_tty(local)));
                }
            }
            other => stack.push(other),
        }
    }
    Ok(stack.join("/"))
}

/// Reads a UTF-8 blob from a fetched remote commit's object store.
fn read_tree_blob_text(repo: &mut GitRepo, oid: &GitOid, label: &str) -> Result<String, String> {
    let (kind, raw) = repo.read_object(oid).map_err(|e| format!("{label}: {}", e.message))?;
    if kind != ObjKind::Blob {
        return Err(format!("{label}: expected a file blob, found {}", kind.as_str()));
    }
    String::from_utf8(raw).map_err(|_| format!("{label}: file is not UTF-8"))
}

/// Scans every referenced action or reusable workflow inside a fetched remote commit's Git tree,
/// following in-repo `$/...` and `./...` references without checking files out to disk.
pub(super) fn scan_remote_tree(repo: &mut GitRepo, commit: &GitOid, origin: &str, subpaths: &BTreeSet<Option<String>>) -> Result<RemoteUses, String> {
    let (kind, raw_commit) = repo.read_object(commit)?;
    if kind != ObjKind::Commit {
        return Err(format!("expected commit, found {}", kind.as_str()));
    }
    let (root_tree, _) = parse_commit(&raw_commit, repo.object_format)?;
    let mut queue: VecDeque<(String, GitOid)> = VecDeque::new();
    for sub in subpaths {
        match sub {
            None => {
                let (files, _) = remote_dir_action_files(repo, root_tree, "")?;
                queue.extend(files);
            }
            Some(path) => match lookup_in_tree(repo, root_tree, path)? {
                Some((dir_oid, true)) => {
                    let (files, has_dockerfile) = remote_dir_action_files(repo, dir_oid, path)?;
                    if files.is_empty() && !has_dockerfile {
                        return Err(format!("`{}` has no action.yml", sanitize_for_tty(path)));
                    }
                    queue.extend(files);
                }
                Some((blob_oid, false)) => queue.push_back((path.clone(), blob_oid)),
                None => return Err(format!("`{}` is not in this commit", sanitize_for_tty(path))),
            },
        }
    }

    let mut found = RemoteUses::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    while let Some((rel_path, blob_oid)) = queue.pop_front() {
        if !seen.insert(rel_path.clone()) {
            continue;
        }
        let label = format!("{origin} ({rel_path})");
        let text = read_tree_blob_text(repo, &blob_oid, &label)?;
        let uses = scan_workflow(&label, &text)?;
        found.actions.extend(uses.actions);
        for (place, local) in uses.local {
            let norm = normalize_remote_local_path(&local).map_err(|why| format!("{place}: {why}"))?;
            let is_dollar = local.starts_with('$');
            let found_in_remote = match lookup_in_tree(repo, root_tree, &norm).map_err(|why| format!("{place}: {why}"))? {
                Some((dir_oid, true)) => {
                    let (files, has_dockerfile) = remote_dir_action_files(repo, dir_oid, &norm).map_err(|why| format!("{place}: {why}"))?;
                    if !files.is_empty() || has_dockerfile {
                        queue.extend(files);
                        true
                    } else if is_dollar {
                        return Err(format!("{place}: `uses: {}` has no action.yml", sanitize_for_tty(&local)));
                    } else {
                        false
                    }
                }
                Some((oid, false)) => {
                    queue.push_back((norm, oid));
                    true
                }
                None if is_dollar => return Err(format!("{place}: `uses: {}` is not in this repository", sanitize_for_tty(&local))),
                None => false,
            };
            if !is_dollar {
                found.caller_locals.push((place, local, found_in_remote));
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn scan(text: &str) -> Result<Uses, String> {
        scan_workflow("ci.yml", text)
    }

    #[test]
    fn reads_pins_and_leaves_other_text_alone() {
        let text = r#"# uses: old/action@v1
--- # start
name: "Document uses: [example]"
"on":
  push: { branches: [main, 'v*'] }
env: { URL: https://example.com, JSON: {"a":"b # c"}, NOTE: It's here, A: &my_name-1 b, C: [*my_name-1] }
.hidden: 'C:\'
jobs: # all of them
  build:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [
          ubuntu-latest, # uses: not/this@v1
          windows-latest
        ]
    steps: &steps
    - name: |-  # a title
        uses: in/title@v1
      uses: Actions/Checkout@SHA # v4.2.2
      with:
        max-uses: 5
    - uses: 'my-org/shared/.github/workflows/ci.yml@SHA'
    - uses: actions/cache@v4
    - uses: ./local
    - uses: docker://alpine:3.20
    - run: echo "uses" https://x.y/#z
        && echo more
        | tee log # done
    - |
      uses: in/item@v1
    - # nothing but a comment on this line
      uses: $/self
    - name:\t"tab"
      run: echo uses:x
...
"#
        .replace("SHA", SHA)
        .replace(r"\t", "\t");
        for text in [text.clone(), format!("\u{feff}{text}"), text.replace('\n', "\r\n")] {
            let found = scan(&text).unwrap();
            let actions: Vec<_> =
                found.actions.iter().map(|a| (a.place.as_str(), a.repo.as_str(), a.subpath.as_deref(), a.git_ref.as_str(), a.oid.is_some())).collect();
            assert_eq!(
                actions,
                [
                    ("ci.yml:20", "https://github.com/actions/checkout", None, SHA, true),
                    ("ci.yml:23", "https://github.com/my-org/shared", Some(".github/workflows/ci.yml"), SHA, true),
                    ("ci.yml:24", "https://github.com/actions/cache", None, "v4", false),
                ]
            );
            assert_eq!(found.local, [("ci.yml:25".to_owned(), "./local".to_owned()), ("ci.yml:33".to_owned(), "$/self".to_owned())]);
        }
    }

    /// Each of these runs `evil/a` on GitHub, or would with some YAML parser.
    #[test]
    fn refuses_every_other_way_to_write_uses() {
        for text in [
            // GitHub refuses these today. Nothing here relies on that.
            "steps:\n  - Uses: evil/a@main\n",
            "steps:\n  - \"USES\": evil/a@main\n",
            "steps:\n  - { Uses: evil/a@main }\n",
            // After a quoted key, `:` needs no space before a bracket or a quote.
            "\"steps\":[{\n  name: s, uses: evil/a@main\n}]\n",
            "steps: [{\"name\":\"x # y\", uses: evil/a@main}]\n",
            // A comment has to follow a space, but some parsers take one right after a quote.
            "steps: [{\"name\":\"b\"#}]\n  , uses: evil/a@main}]\n",
            // A tag may contain brackets.
            "steps: !<x]]> [{\n  name: s, uses: evil/a@main\n}]\n",
            // A no-break space is text, so its line is not a comment.
            "steps: [{env: {a: b,\n\u{a0}# : 1}, uses: evil/a@main}]\n",
            // Keys that are spelled, named or marked in another way.
            "steps:\n  - \"\\x75ses\": evil/a@main\n",
            "steps:\n  - &a uses: evil/a@main\n",
            "steps:\n  - {?uses: evil/a@main}\n",
            "steps:\n  - {uses:evil/a@main}\n",
            "steps:\n  - {?\"uses\": evil/a@main}\n",
            "--- {steps: [{uses: evil/a@main}]}\n",
            // Lines that look like YAML but are more of the text before them.
            "a:\n  text\n    - { b\n\"\\x75ses\": evil/a@main}\n",
            "text\n  - {\n---\n'uses': evil/a@main}\n",
            "a: b\n---\nuses: evil/a@main\n",
            "a: b\n...\nuses: evil/a@main\n",
            // Values that are not on the line of their key.
            "steps:\n  - uses: evil/a@main\n      more\n",
            "steps:\n  - uses: |\n      evil/a@main\n",
            "steps:\n  - uses: *evil\n",
            "steps:\n  - uses: -evil/a@main\n",
            "steps:\n  - uses: 'evil/a@main''x'\n",
            "steps:\n  - uses:\n      evil/a@main\n",
            "steps:\n  - uses: \"evil/a@main\" x\n",
            // Marks with nothing behind them, or in a place where they mean something else.
            "a: & b\n",
            "a: &b\"c\"\n",
            // The name of an anchor goes on until the comma, so this is no quoted text.
            "steps: [{a: &b\"c, uses: evil/a@main, d: x\"}]\n",
            "a: *b*c\n",
            "a: *b]\n",
            "a: {?b: c}\n",
            "a: ? b\n",
            "a: - b\n",
            "a: : b\n",
            // Files that this scanner and YAML could read differently.
            "  ---\na: b\n",
            "a: \"b\"#c\n",
            "a: \"b\"'\"\n",
            "a: [\"b\" \"c\"]\n",
            "a: [b\n  [c]]\n",
            "steps: [\n",
            "a: b\u{feff}\n",
            "steps:\n\t- uses: evil/a@main\n",
        ] {
            assert!(scan(text).is_err(), "must be refused:\n{text}");
        }
    }

    /// A mark before the first line must not make the whole file look like the text of its first
    /// key, and `--- |` as a value is plain text, not the start of a block.
    #[test]
    fn blocks_of_text_end_where_yaml_ends_them() {
        for text in [
            "\u{feff}    name: |\n      CI\n    jobs:\n      a:\n        uses: evil/a@main\n",
            "name: --- |\njobs:\n  a:\n    uses: evil/a@main\n",
            "a:\n  - |\n    text\n  - uses: evil/a@main\n",
            "a:\n  - uses: evil/a@main\n      # a comment\n    with: { b: one\n      'two }\n",
        ] {
            assert_eq!(scan(text).unwrap().actions.len(), 1, "the action must be found:\n{text}");
        }
    }

    #[test]
    fn follows_local_actions_to_the_outside_actions_they_use() {
        let tmp = crate::fsutil::TempDir::create("local-actions").unwrap();
        let top = tmp.path().join("repo");
        let write = |rel: &str, text: &str| {
            let path = top.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
        };
        write("README.md", "no workflow\n");
        assert_eq!(actions_used(&top).unwrap(), ActionsUsed::default());
        write(".github/workflows/ci.YML", "jobs:\n  a:\n    steps:\n      - uses: ./.github/actions/one\n      - uses: ./docker\n      - uses: ./gone\n");
        write(".github/workflows/more.yaml", "jobs:\n  a:\n    steps:\n      - uses: evil/c@main\n      - uses: ./empty\n");
        write("empty/README.md", "no action\n");
        write(".github/workflows/notes.txt", "- uses: not/a-workflow@main\n");
        write(".github/actions/one/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: $/.github/actions/two\n");
        write(".github/actions/two/action.yaml", "runs:\n  using: composite\n  steps:\n    - uses: evil/a@main\n    - uses: ./.github/actions/one\n");
        write("docker/Dockerfile", "FROM scratch\n");
        write("action.yml", "runs:\n  using: composite\n  steps:\n    - uses: evil/b@main\n");
        // GitHub runs the first two of these, and not the third.
        write(".github/workflows/.yml", "jobs:\n  a:\n    steps:\n      - uses: evil/d@main\n");
        write(".github/workflows/.hidden.yaml", "jobs:\n  a:\n    steps:\n      - uses: evil/e@main\n");
        write(".github/workflows/archive.yml/README.md", "- uses: not/a-workflow@main\n");
        let used = actions_used(&top).unwrap();
        assert_eq!(used.files, 7);
        let places: Vec<_> = used.actions.iter().map(|action| (action.place.as_str(), action.repo.as_str())).collect();
        let hidden = [(".github/workflows/.hidden.yaml:4", "https://github.com/evil/e"), (".github/workflows/.yml:4", "https://github.com/evil/d")];
        assert_eq!(places[..2], hidden);
        assert_eq!(
            places[2..],
            [
                (".github/workflows/more.yaml:4", "https://github.com/evil/c"),
                ("action.yml:4", "https://github.com/evil/b"),
                (".github/actions/two/action.yaml:4", "https://github.com/evil/a"),
            ]
        );
        assert_eq!(used.not_here, [".github/workflows/ci.YML:6: ./gone", ".github/workflows/more.yaml:5: ./empty"]);

        write(".github/workflows/ci.YML", "jobs:\n  a:\n    uses: $/gone.yml\n");
        assert!(actions_used(&top).unwrap_err().contains("not in this repository"));
        write(".github/workflows/ci.YML", "jobs:\n  a:\n    steps:\n      - uses: $/empty\n");
        assert!(actions_used(&top).unwrap_err().contains("`uses: $/empty` has no action.yml"));

        fs::write(tmp.path().join("outside.yml"), "a: b\n").unwrap();
        #[cfg(unix)]
        fs::create_dir(top.join("linked")).and_then(|()| std::os::unix::fs::symlink("../../outside.yml", top.join("linked/action.yml"))).unwrap();
        for outside in ["../outside.yml", "..", "linked"] {
            if cfg!(unix) || outside != "linked" {
                write(".github/workflows/ci.YML", &format!("jobs:\n  a:\n    uses: ./{outside}\n"));
                assert!(actions_used(&top).unwrap_err().contains("out of the repository"), "{outside}");
            }
        }
    }
}
