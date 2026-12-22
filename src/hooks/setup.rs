//! The hooks in the configuration of Git, which Git runs since version 2.54: how they get there, and
//! whether they run.

use crate::fsutil::plain_path;
use crate::git::{resolve_real_git, scrubbed_git_cmd};
use crate::text::{shell_quote, stderr_line};
use std::path::{Path, PathBuf};
use std::{env, fs, io};

/// The hook that verifies. The others stamp new commits.
const VERIFY: &str = "reference-transaction";
const EVENTS: [&str; 4] = ["post-commit", "post-merge", "post-rewrite", VERIFY];

/// This program, by the name that it keeps when it is upgraded: the one in `PATH`, if that leads here.
/// A package manager may give each version a directory of its own, and a link to it in `PATH`.
fn this_program() -> io::Result<PathBuf> {
    let exe = fs::canonicalize(env::current_exe()?)?;
    let name = if cfg!(windows) { "git-bolt.exe" } else { "git-bolt" };
    let in_path: Vec<PathBuf> = env::var_os("PATH").iter().flat_map(env::split_paths).map(|dir| dir.join(name)).collect();
    let same = in_path.into_iter().find(|path| path.is_absolute() && fs::canonicalize(path).is_ok_and(|found| found == exe));
    Ok(same.unwrap_or(exe))
}

/// The same for a command that `sh` runs, on Windows too.
pub(super) fn this_program_for_sh() -> Result<String, String> {
    let exe = this_program().map_err(|e| format!("cannot find out where this program is: {e}"))?;
    let exe = plain_path(exe.to_str().ok_or("the path of this program is not UTF-8")?);
    Ok(if cfg!(windows) { exe.replace('\\', "/") } else { exe })
}

/// The command of a hook. Git appends the arguments of the hook, so the `exec` has to be the last thing
/// in it. If the program is gone, nothing would be verified any more. So Git is stopped, and told how to
/// take the hooks out: `git bolt disable` cannot do that then.
fn command(exe: &str, event: &str, global: bool, events: &[&str]) -> String {
    let (exe, scope) = (shell_quote(exe), if global { "--global" } else { "--local" });
    let remove = match events {
        [one] => format!("git config {scope} --remove-section hook.bolt-{one}"),
        _ => format!("for e in {}; do git config {scope} --remove-section hook.bolt-$e; done", events.join(" ")),
    };
    // The path is an argument of `printf`, so that no character in it can change the message.
    let hint = format!(
        "printf 'git-bolt: %s is missing, so this Git operation is stopped. Install git-bolt again, or take its hooks out with: {remove}\\n' {exe} >&2"
    );
    format!("[ -x {exe} ] || {{ {hint}; exit 1; }}; exec {exe} __hook-{event}")
}

/// The program that the command of a hook runs in the end, if that is what `git bolt enable` of any
/// version writes.
fn program_of(command: &str, event: &str) -> Option<String> {
    let before = command.trim().strip_suffix(&format!(" __hook-{event}"))?;
    let starts_here = |at: usize| {
        let front = before[..at].strip_suffix("exec ").unwrap_or(&before[..at]);
        front.is_empty() || front.ends_with("; ")
    };
    // A path in quotes can have everything in it that is between two commands elsewhere.
    let quoted = before.match_indices('\'').filter(|(at, _)| starts_here(*at)).find_map(|(at, _)| {
        let path = before[at..].strip_prefix('\'')?.strip_suffix('\'')?;
        (!path.replace("'\\''", "").contains('\'')).then(|| path.replace("'\\''", "'"))
    });
    quoted.or_else(|| {
        let program = before.rsplit_once("; ").map_or(before, |(_, last)| last);
        let program = program.strip_prefix("exec ").unwrap_or(program);
        (!program.contains(|c: char| c.is_whitespace() || c == '\'')).then(|| program.to_owned())
    })
}

pub(super) fn runs_configured_hooks(git: &Path) -> bool {
    let help = scrubbed_git_cmd(git, None).args(["hook", "list", "-h"]).output();
    help.is_ok_and(|out| [out.stdout, out.stderr].iter().any(|text| String::from_utf8_lossy(text).contains("git hook list")))
}

/// A hook that is configured, as Git takes it: of several settings, the last counts.
pub(super) struct Hook {
    pub(super) event: &'static str,
    /// Where the setting is: `global`, `local` and so on.
    pub(super) scope: String,
    pub(super) program: Option<String>,
    /// Whether Git runs it. A setting can turn it off.
    pub(super) runs: bool,
    /// Whether that setting is in the configuration of this repository, like after `git bolt disable --local`.
    pub(super) off_here: bool,
}

pub(super) fn configured(git: &Path) -> Result<Vec<Hook>, String> {
    let run = |args: &[&str]| scrubbed_git_cmd(git, None).args(args).output().map_err(|e| format!("run git {}: {e}", args[0]));
    let out = run(&["config", "--null", "--show-scope", "--get-regexp", r"^hook\.bolt-.*\.command$"])?;
    if !out.status.success() && out.status.code() != Some(1) {
        return Err(format!("cannot read the configuration of the hooks: {}", stderr_line(&out.stderr)));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let fields: Vec<&str> = text.split_terminator('\0').collect();
    let mut hooks: Vec<Hook> = Vec::new();
    for pair in fields.chunks_exact(2) {
        let (key, command) = pair[1].split_once('\n').unwrap_or((pair[1], ""));
        let Some(event) = EVENTS.into_iter().find(|event| key == format!("hook.bolt-{event}.command")) else { continue };
        hooks.retain(|hook| hook.event != event);
        hooks.push(Hook { event, scope: pair[0].to_owned(), program: program_of(command, event), runs: false, off_here: false });
    }
    for hook in &mut hooks {
        // Git puts a word in front of the name of a hook that it does not run.
        let name = format!("bolt-{}", hook.event);
        hook.runs = String::from_utf8_lossy(&run(&["hook", "list", hook.event])?.stdout).lines().any(|line| line == name);
        let setting = run(&["config", "--show-scope", "--type=bool", "--get", &format!("hook.{name}.enabled")])?;
        hook.off_here = matches!(String::from_utf8_lossy(&setting.stdout).trim_end(), "local\tfalse" | "worktree\tfalse");
    }
    Ok(hooks)
}

/// What the hooks do in the current directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookState {
    Off,
    /// They verify.
    Verify,
    /// They also stamp new commits.
    Stamp,
    /// They are configured for all repositories, and turned off in this one.
    OffHere,
    /// They are configured, but Git does not run the one that verifies.
    NotRun,
    /// These run something else than `git-bolt`.
    Changed(Vec<&'static str>),
    /// These are missing, or Git does not run them.
    Partial(Vec<&'static str>),
}

impl HookState {
    pub(super) fn of(hooks: &[Hook]) -> Self {
        let run = |event: &str| hooks.iter().any(|hook| hook.event == event && hook.runs);
        let changed: Vec<&'static str> = hooks.iter().filter(|hook| hook.runs && hook.program.is_none()).map(|hook| hook.event).collect();
        let missing: Vec<&'static str> = EVENTS.into_iter().filter(|event| !run(event)).collect();
        match missing.len() {
            _ if hooks.is_empty() => Self::Off,
            _ if !changed.is_empty() => Self::Changed(changed),
            4 if hooks.iter().any(|hook| hook.off_here) => Self::OffHere,
            _ if !run(VERIFY) && hooks.iter().any(|hook| hook.event == VERIFY) => Self::NotRun,
            0 => Self::Stamp,
            3 if run(VERIFY) => Self::Verify,
            _ => Self::Partial(missing),
        }
    }

    pub fn here() -> Result<Self, String> {
        Ok(Self::of(&configured(&resolve_real_git()?)?))
    }
}

/// Changes the configuration, or takes something out that need not be there: that has an exit code of its own.
fn set(git: &Path, global: bool, args: &[&str], not_there: i32) -> Result<(), String> {
    let mut cmd = scrubbed_git_cmd(git, None);
    cmd.args(["config", if global { "--global" } else { "--local" }]).args(args);
    let out = cmd.output().map_err(|e| format!("run git config: {e}"))?;
    if [Some(0), Some(not_there)].contains(&out.status.code()) {
        return Ok(());
    }
    Err(format!("git config {} failed: {}", args.join(" "), stderr_line(&out.stderr)))
}

fn configure(global: bool, events: &[&str]) -> Result<HookState, String> {
    let git = resolve_real_git()?;
    if !events.is_empty() && !runs_configured_hooks(&git) {
        return Err("`git bolt enable` needs Git 2.54+. With an older Git, `git bolt fetch` in place of `git fetch` verifies the same.".to_owned());
    }
    for event in EVENTS {
        // All of it, so that nothing that turns the hook off stays there.
        set(&git, global, &["--remove-section", &format!("hook.bolt-{event}")], 128)?;
    }
    // Version 5 had this setting. Now the hooks always record what they verify.
    set(&git, global, &["--unset-all", "bolt.notebook"], 5)?;
    for event in events {
        set(&git, global, &[&format!("hook.bolt-{event}.event"), event], 0)?;
        set(&git, global, &[&format!("hook.bolt-{event}.command"), &command(&this_program_for_sh()?, event, global, events)], 0)?;
    }
    let mut hooks = configured(&git)?;
    if !global {
        // Only these run in this repository, whatever is configured for all.
        for hook in hooks.iter().filter(|hook| !events.contains(&hook.event)) {
            set(&git, global, &[&format!("hook.bolt-{}.enabled", hook.event), "false"], 0)?;
        }
        hooks = configured(&git)?;
    }
    Ok(HookState::of(&hooks))
}

/// Puts the hooks into the global configuration, or into that of this repository, and returns what they
/// do here then. With `stamp`, they also stamp new commits.
pub fn enable(global: bool, stamp: bool) -> Result<HookState, String> {
    configure(global, if stamp { &EVENTS } else { &[VERIFY] })
}

/// Takes them out again. In this repository they are off then, also if they are on for all.
pub fn disable(global: bool) -> Result<HookState, String> {
    configure(global, &[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_is_found_in_the_command_of_every_version() {
        for exe in ["/opt/my 'dir'/git-bolt", "/opt/Build; Tools/git-bolt", "/opt/a'; exec 'b/git-bolt", "/usr/bin/git-bolt"] {
            for (global, events) in [(true, &EVENTS[..]), (false, &[VERIFY])] {
                assert_eq!(program_of(&command(exe, VERIFY, global, events), VERIFY).as_deref(), Some(exe));
            }
        }
        for (old, program) in
            [("'/usr/bin/git-bolt' __hook-post-commit", "/usr/bin/git-bolt"), ("exec /usr/bin/git-bolt __hook-post-commit", "/usr/bin/git-bolt")]
        {
            assert_eq!(program_of(old, "post-commit").as_deref(), Some(program));
            assert_eq!(program_of(old, VERIFY), None);
        }
        let right = command("/usr/bin/git-bolt", VERIFY, false, &EVENTS);
        let not_ours = ["env A=1 git-bolt", "/usr/bin/'git'-bolt", "'/usr/bin/'my' git-bolt'"].map(|program| format!("{program} __hook-{VERIFY}"));
        for changed in [format!("{right} || true"), right.replace("; exec '", "; exec true '"), right.replace(" __hook-", " ")].iter().chain(&not_ours) {
            assert_eq!(program_of(changed, VERIFY), None, "{changed}");
        }
    }

    #[test]
    fn what_the_hooks_do_is_seen_from_those_that_git_runs() {
        let hook = |event, runs| Hook { event, scope: "global".to_owned(), program: Some("/x".to_owned()), runs, off_here: false };
        let state = |hooks: &[Hook]| HookState::of(hooks);
        let all = |stamps, verifies| EVENTS.map(|event| hook(event, if event == VERIFY { verifies } else { stamps }));
        assert_eq!(state(&[]), HookState::Off);
        assert_eq!(state(&[hook(VERIFY, true)]), HookState::Verify);
        assert_eq!(state(&all(true, true)), HookState::Stamp);
        assert_eq!(state(&all(false, true)), HookState::Verify, "stamping is turned off here");
        assert_eq!(state(&all(true, false)), HookState::NotRun);
        assert_eq!(state(&[hook(VERIFY, false)]), HookState::NotRun);
        assert_eq!(state(&[Hook { off_here: true, ..hook(VERIFY, false) }]), HookState::OffHere);
        assert_eq!(state(&all(true, true)[1..]), HookState::Partial(vec!["post-commit"]));
        assert_eq!(state(&all(true, true)[..3]), HookState::Partial(vec![VERIFY]));
        for (n, verifies, expected) in [(3, true, HookState::Changed(vec![VERIFY])), (0, false, HookState::Verify)] {
            let mut hooks = all(verifies, true);
            hooks[n].program = None;
            assert_eq!(state(&hooks), expected, "one that does not run does no harm");
        }
    }
}
