//! What `git-bolt` finds in workflows, for `../fuzz.py`. It reads one per line, in hexadecimal, and answers each with
//! `refused`, or with `read` and what each `uses:` names. A line `.` asks for the answers to those before it.

use std::io::{BufRead, Write, stdin, stdout};

fn main() {
    let mut out = std::io::BufWriter::new(stdout().lock());
    for line in stdin().lock().lines().map(Result::unwrap) {
        if line == "." {
            writeln!(out, ".").unwrap();
            out.flush().unwrap();
            continue;
        }
        let bytes = line.as_bytes().chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()).collect();
        match git_bolt::pins::scan_workflow("workflow", &String::from_utf8(bytes).unwrap()) {
            Err(_) => writeln!(out, "refused").unwrap(),
            Ok(uses) => {
                let actions = uses.actions.iter().map(|action| format!("{}@{}", action.repo, action.git_ref));
                let all = actions.chain(uses.local.into_iter().map(|(_, path)| path));
                let hex = |text: String| text.bytes().map(|byte| format!("{byte:02x}")).collect::<String>();
                writeln!(out, "read {}", all.map(hex).collect::<Vec<_>>().join(" ")).unwrap();
            }
        }
    }
}
