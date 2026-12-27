// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Names of this process's ancestors, read through each OS's native API.
//!
//! - Linux: `/proc/<pid>/stat` and `/proc/<pid>/cmdline`.
//! - macOS: `proc_pidinfo(PROC_PIDTBSDINFO)` and `sysctl(KERN_PROCARGS2)`.
//! - Windows: a ToolHelp process snapshot and
//!   `NtQueryInformationProcess(ProcessCommandLineInformation)`.
//!
//! An ancestor that is a script interpreter (`node`, `python`) also goes by
//! the name of the script it runs. Only interpreters' arguments are read, and
//! only file names leave this module: arguments can hold secrets.
//!
//! Any lookup that fails yields a shorter chain or an empty one. Callers treat
//! an empty chain as "no evidence", never as an error.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as os;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
use windows as os;

/// Deepest ancestor chain walked: a guard against PID reuse forming a cycle.
const MAX_DEPTH: usize = 64;

/// Names of this process's ancestors, nearest first. An interpreter
/// contributes its own name, then those of the script it runs.
#[must_use]
pub fn process_ancestry() -> Vec<String> {
    ancestry_with(std::process::id(), os::process_lookup(), os::process_args)
}

/// Walk up from `pid` with `lookup`, which maps a PID to its parent PID and
/// command name, and `args`, which reads a PID's argument vector. `pid`
/// itself is not part of the result.
fn ancestry_with<F, A>(pid: u32, lookup: F, args: A) -> Vec<String>
where
    F: Fn(u32) -> Option<(u32, String)>,
    A: Fn(u32) -> Option<Vec<String>>,
{
    let mut ancestors = Vec::new();
    let mut current = lookup(pid)
        .map(|(ppid, _)| ppid)
        .filter(|ppid| *ppid != pid);
    for _ in 0..MAX_DEPTH {
        let Some(ancestor) = current else { break };
        let Some((ppid, name)) = lookup(ancestor) else {
            break;
        };
        let interpreter = is_interpreter(&name);
        ancestors.push(name);
        if interpreter && let Some(argv) = args(ancestor) {
            ancestors.extend(script_names(&argv));
        }
        current = (ppid != ancestor).then_some(ppid);
    }
    ancestors
}

/// The last component of a path in either separator style.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Whether a command name is a script interpreter that agents ship on.
/// Linux reports Node by its main thread's name, `node-MainThread`, and
/// Python installs under versioned names such as `python3.15`.
fn is_interpreter(name: &str) -> bool {
    let name = file_name(name).to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    ["node", "node-mainthread", "bun", "deno"].contains(&stem) || stem.starts_with("python")
}

/// File names an interpreter's arguments give it: `argv[0]`, which Node
/// rewrites when a script sets `process.title`, and the script, the first
/// argument that is neither an option nor the `run` of `bun run` and
/// `deno run`. Inline code (`-c`, `-e`, `-p`) is not a script.
fn script_names(argv: &[String]) -> Vec<String> {
    let mut args = argv.iter();
    let mut names: Vec<String> = args
        .next()
        .map(|argv0| file_name(argv0).to_string())
        .into_iter()
        .collect();
    for arg in args {
        if ["-c", "-e", "-p", "--eval", "--print"].contains(&arg.as_str()) {
            break;
        }
        if arg.is_empty() || arg.starts_with('-') || arg == "run" {
            continue;
        }
        names.push(file_name(arg).to_string());
        break;
    }
    names
}

/// NUL-terminated strings packed one after another.
#[cfg(unix)]
fn nul_separated(bytes: &[u8]) -> impl Iterator<Item = String> {
    bytes
        .split(|b| *b == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test assertions")]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn table(rows: &[(u32, u32, &str)]) -> impl Fn(u32) -> Option<(u32, String)> {
        let map: HashMap<u32, (u32, String)> = rows
            .iter()
            .map(|(pid, ppid, name)| (*pid, (*ppid, (*name).to_string())))
            .collect();
        move |pid| map.get(&pid).cloned()
    }

    fn no_args(_pid: u32) -> Option<Vec<String>> {
        None
    }

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    /// Only an interpreter's arguments are read; when they cannot be, it keeps
    /// just its own name and the walk goes on.
    #[test]
    fn interpreters_also_go_by_their_script() {
        let rows = [
            (1, 0, "launchd"),
            (600, 1, "zsh"),
            (700, 600, "node"),
            (800, 700, "zsh"),
            (900, 800, "vouch"),
        ];
        let read = std::cell::RefCell::new(Vec::new());
        let args = |pid| {
            read.borrow_mut().push(pid);
            Some(argv(&["node", "/opt/homebrew/bin/codex", "--token=secret"]))
        };
        assert_eq!(
            ancestry_with(900, table(&rows), args),
            ["zsh", "node", "node", "codex", "zsh", "launchd"]
        );
        assert_eq!(*read.borrow(), [700]);
        assert_eq!(
            ancestry_with(900, table(&rows), no_args),
            ["zsh", "node", "zsh", "launchd"]
        );
    }

    #[test]
    fn recognizes_interpreters() {
        for name in [
            "node",
            "node-MainThread",
            "bun",
            "deno",
            "Python",
            "python3.15",
            "python.exe",
            "C:\\nodejs\\node.exe",
        ] {
            assert!(is_interpreter(name), "{name}");
        }
        for name in ["zsh", "claude", "nodemon", "bundle", ""] {
            assert!(!is_interpreter(name), "{name}");
        }
    }

    #[test]
    fn script_names_skip_options_and_inline_code() {
        for (args, want) in [
            (
                &["node", "/usr/bin/codex", "claude"][..],
                &["node", "codex"][..],
            ),
            (&["node", "--inspect", "/x/gemini"], &["node", "gemini"]),
            (&["/usr/bin/python3", "-m", "goose"], &["python3", "goose"]),
            (&["bun", "run", "/x/opencode"], &["bun", "opencode"]),
            (&["node.exe", "C:\\npm\\codex"], &["node.exe", "codex"]),
            (&["python3", "-c", "open('/tmp/claude"], &["python3"]),
            (&["node", "-e", "x/claude"], &["node"]),
            // `process.title = "claude"` on Linux: Node overwrites argv.
            (&["claude", "", ""], &["claude"]),
            (&["node"], &["node"]),
            (&[], &[]),
        ] {
            assert_eq!(script_names(&argv(args)), want, "{args:?}");
        }
    }

    /// The live reader returns this test process's own arguments.
    #[test]
    fn live_process_args_match_this_process() {
        use os::process_args;
        let own = process_args(std::process::id()).unwrap();
        let want: Vec<String> = std::env::args().collect();
        assert!(own.starts_with(&want), "{own:?}");
        assert_eq!(process_args(u32::MAX), None);
    }

    #[test]
    fn walks_parents_nearest_first() {
        let lookup = table(&[
            (1, 0, "launchd"),
            (500, 1, "Code"),
            (600, 500, "zsh"),
            (700, 600, "claude"),
            (800, 700, "zsh"),
            (900, 800, "vouch"),
            (999, 1, "unrelated"),
        ]);
        assert_eq!(
            ancestry_with(900, lookup, no_args),
            ["zsh", "claude", "zsh", "Code", "launchd"]
        );
    }

    /// An unknown PID, a self-parented row, or a PID-reuse cycle yields a
    /// finite, possibly empty, chain rather than a loop.
    #[test]
    fn tolerates_missing_and_cyclic_tables() {
        assert!(ancestry_with(42, table(&[]), no_args).is_empty());
        assert!(ancestry_with(1, table(&[(1, 1, "init")]), no_args).is_empty());
        assert_eq!(
            ancestry_with(5, table(&[(5, 7, "me"), (7, 7, "loop")]), no_args),
            ["loop"]
        );
        let cycle = table(&[(5, 6, "me"), (6, 7, "a"), (7, 6, "b")]);
        assert_eq!(ancestry_with(5, cycle, no_args).len(), MAX_DEPTH);
    }

    /// The live lookup finds this test process's parent: `cargo test` runs it
    /// as a child, so the chain is never empty where a native lookup exists.
    #[test]
    fn live_ancestry_is_not_empty() {
        assert!(!process_ancestry().is_empty());
    }
}
