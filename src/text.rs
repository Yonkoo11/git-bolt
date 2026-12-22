//! Text for terminals, shells and JSON.

use std::io::Write;
use std::path::Path;

/// Puts `?` for every character that could make a terminal show something else than what is there:
/// control characters, line separators, and those without a width or that turn the direction.
pub fn sanitize_for_tty(text: &str) -> String {
    let unsafe_to_show = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}'
            )
    };
    text.chars().map(|c| if unsafe_to_show(c) { '?' } else { c }).collect()
}

/// What another program wrote to stderr, on one line.
pub(crate) fn stderr_line(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    sanitize_for_tty(&lines.join(" | "))
}

/// A path with `/` on every system, as Git prints it. In Git Bash, a `\` that is not in quotes gets lost.
pub fn show_path(path: &Path) -> String {
    let text = path.display().to_string();
    if cfg!(windows) { text.replace('\\', "/") } else { text }
}

/// The text as one word for `sh`.
pub(crate) fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The first few of these, and how many more there are.
pub(crate) fn first_few(all: &[String], max: usize) -> String {
    let more = if all.len() > max { format!(" and {} more", all.len() - max) } else { String::new() };
    all[..all.len().min(max)].join(", ") + &more
}

/// Writes a line to stderr. `eprintln!` would panic if nobody can read it any more, and so change the exit code.
pub fn say(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "git-bolt: {}", sanitize_for_tty(line));
}

/// `1 commit`, `2 commits`, `3 copies`.
pub fn count(n: impl std::fmt::Display, what: &str) -> String {
    let n = n.to_string();
    match what.strip_suffix('y') {
        _ if n == "1" => format!("1 {what}"),
        Some(stem) => format!("{n} {stem}ies"),
        None => format!("{n} {what}s"),
    }
}

/// The text as a string in JSON.
pub fn json_string(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            '\n' => out.push_str("\\n"),
            '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}' => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

#[test]
fn nothing_can_make_a_line_look_like_another_one() {
    // An escape sequence, a letter that goes back, one that turns the direction, and one that is not seen.
    assert_eq!(sanitize_for_tty("a\x1b[2K\rb\u{8}c\u{202e}d\u{200b}e \u{e9}\u{4e2d}"), "a?[2K?b?c?d?e \u{e9}\u{4e2d}");
}

#[test]
fn one_is_not_many() {
    assert_eq!([0, 1, 2].map(|n| count(n, "commit")), ["0 commits", "1 commit", "2 commits"]);
    assert_eq!([1, 2].map(|n| count(n, "directory")), ["1 directory", "2 directories"]);
}
