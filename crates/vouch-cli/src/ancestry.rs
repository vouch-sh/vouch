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
//! Every other platform, and any lookup that fails, yields a shorter chain or
//! an empty one. Callers treat an empty chain as "no evidence", never as an
//! error.

/// Deepest ancestor chain walked: a guard against PID reuse forming a cycle.
const MAX_DEPTH: usize = 64;

/// Names of this process's ancestors, nearest first. An interpreter
/// contributes its own name, then those of the script it runs.
pub(crate) fn process_ancestry() -> Vec<String> {
    let pid = std::process::id();
    #[cfg(target_os = "windows")]
    {
        let table = win::process_table();
        ancestry_with(pid, |p| table.get(&p).cloned(), win::process_args)
    }
    #[cfg(not(target_os = "windows"))]
    {
        ancestry_with(pid, parent_and_name, process_args)
    }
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

/// `proc_pid_cmdline(5)`: "The command-line arguments appear in this file as
/// a set of strings separated by null bytes".
/// (<https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html>)
#[cfg(target_os = "linux")]
fn process_args(pid: u32) -> Option<Vec<String>> {
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    Some(nul_separated(&cmdline).collect())
}

/// NUL-terminated strings packed one after another.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn nul_separated(bytes: &[u8]) -> impl Iterator<Item = String> {
    bytes
        .split(|b| *b == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
}

/// The argument vector from `sysctl(KERN_PROCARGS2)`. The kernel appends the
/// process's environment to it, so the buffer is wiped on drop.
#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "sysctl fills a caller-owned buffer; safety documented inline"
)]
fn process_args(pid: u32) -> Option<Vec<String>> {
    let mut mib = [
        libc::CTL_KERN,
        libc::KERN_PROCARGS2,
        libc::c_int::try_from(pid).ok()?,
    ];
    let mib_len = libc::c_uint::try_from(mib.len()).ok()?;
    let mut size: libc::size_t = 0;
    // SAFETY: `mib` is live for the call and `mib_len` is its exact length; a
    // null output buffer asks only for the size, written to a live `size_t`.
    let sized = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib_len,
            std::ptr::null_mut(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if sized != 0 {
        return None;
    }
    let mut buf = zeroize::Zeroizing::new(vec![0_u8; size]);
    // SAFETY: as above, with an exclusively borrowed output buffer of exactly
    // `size` bytes, so the kernel writes only within it.
    let filled = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib_len,
            buf.as_mut_ptr().cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if filled != 0 {
        return None;
    }
    parse_procargs2(buf.get(..size)?)
}

/// `KERN_PROCARGS2` layout: the argument count as a native `int`, the
/// executable's path, NUL padding, the arguments, then the environment. Only
/// the counted arguments are returned.
#[cfg(any(target_os = "macos", test))]
fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    let (argc, rest) = buf.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let path_end = rest.iter().position(|b| *b == 0)?;
    let padded = rest.get(path_end..)?;
    let args = padded.get(padded.iter().position(|b| *b != 0)?..)?;
    Some(nul_separated(args).take(argc).collect())
}

/// Parent PID and command name from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn parent_and_name(pid: u32) -> Option<(u32, String)> {
    parse_proc_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// `proc_pid_stat(5)`: field 2 is "The filename of the executable, in
/// parentheses." and field 4 is "The PID of the parent of this process."
/// (<https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html>). The page
/// is silent on a name holding `)`, and the kernel copies the name verbatim,
/// so it ends at the line's last `)`.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat(stat: &str) -> Option<(u32, String)> {
    let (head, tail) = stat.rsplit_once(')')?;
    let (_, name) = head.split_once('(')?;
    let mut fields = tail.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse().ok()?;
    Some((ppid, name.to_string()))
}

/// Parent PID and command name from `proc_pidinfo(PROC_PIDTBSDINFO)`.
#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "proc_pidinfo fills a caller-owned proc_bsdinfo; safety documented inline"
)]
fn parent_and_name(pid: u32) -> Option<(u32, String)> {
    let size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: `proc_bsdinfo` is plain integers and byte arrays, for which
    // all-zero bytes are a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    // SAFETY: the buffer is a live, exclusively borrowed `proc_bsdinfo` and
    // `size` is its exact length, so the kernel writes only within it.
    let written = unsafe {
        libc::proc_pidinfo(
            libc::c_int::try_from(pid).ok()?,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // `pbi_name` holds up to 2 * MAXCOMLEN characters; `pbi_comm` is the
    // truncated fallback the kernel always fills.
    let name = c_chars_to_string(&info.pbi_name)
        .filter(|n| !n.is_empty())
        .or_else(|| c_chars_to_string(&info.pbi_comm))?;
    Some((info.pbi_ppid, name))
}

/// A NUL-terminated `c_char` array as a `String`.
#[cfg(target_os = "macos")]
fn c_chars_to_string(chars: &[libc::c_char]) -> Option<String> {
    let bytes: Vec<u8> = chars
        .iter()
        .map(|c| c.to_ne_bytes()[0])
        .take_while(|b| *b != 0)
        .collect();
    String::from_utf8(bytes).ok()
}

/// Platforms with no native lookup: detection stays environment-only.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn parent_and_name(_pid: u32) -> Option<(u32, String)> {
    None
}

/// See [`parent_and_name`].
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn process_args(_pid: u32) -> Option<Vec<String>> {
    None
}

#[cfg(target_os = "windows")]
mod win {
    use std::collections::HashMap;

    use windows::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessCommandLineInformation,
    };
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree, UNICODE_STRING};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows::Win32::UI::Shell::CommandLineToArgvW;
    use windows::core::PCWSTR;

    /// A snapshot or process handle, closed on drop.
    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        #[expect(unsafe_code, reason = "closing a handle this guard owns")]
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid handle owned by this guard
            // and closed exactly once, here.
            if let Err(e) = unsafe { CloseHandle(self.0) } {
                tracing::debug!(error = %e, "failed to close process handle");
            }
        }
    }

    /// Every process's parent PID and executable name, from one snapshot.
    /// Windows has no per-PID parent query, so the whole table is read once.
    #[expect(
        unsafe_code,
        reason = "ToolHelp snapshot iteration into a caller-owned entry; safety documented inline"
    )]
    pub(super) fn process_table() -> HashMap<u32, (u32, String)> {
        let mut table = HashMap::new();
        // SAFETY: a process snapshot takes no pointers; the guard closes it.
        let Ok(handle) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
            return table;
        };
        let snapshot = OwnedHandle(handle);
        let Ok(size) = u32::try_from(std::mem::size_of::<PROCESSENTRY32W>()) else {
            return table;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size,
            ..PROCESSENTRY32W::default()
        };
        // SAFETY: `entry` is a live, exclusively borrowed PROCESSENTRY32W
        // whose `dwSize` is set, as the API requires.
        let mut next = unsafe { Process32FirstW(snapshot.0, &raw mut entry) };
        while next.is_ok() {
            let len = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(entry.szExeFile.get(..len).unwrap_or_default());
            table.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));
            // SAFETY: as for `Process32FirstW` above.
            next = unsafe { Process32NextW(snapshot.0, &raw mut entry) };
        }
        table
    }

    /// The argument vector of `pid`, split the way Windows itself splits it.
    #[expect(
        unsafe_code,
        reason = "process query into a caller-owned buffer; safety documented inline"
    )]
    pub(super) fn process_args(pid: u32) -> Option<Vec<String>> {
        // SAFETY: opening a process takes no pointers; the guard closes it.
        let process = OwnedHandle(
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?,
        );
        let mut size = 0_u32;
        // SAFETY: a null buffer of length zero asks only for the size, written
        // to a live `u32`. The status says "too small", which is expected.
        let _too_small = unsafe {
            NtQueryInformationProcess(
                process.0,
                ProcessCommandLineInformation,
                std::ptr::null_mut(),
                0,
                &raw mut size,
            )
        };
        let words = usize::try_from(size).ok()?.div_ceil(size_of::<u64>());
        if size_of::<u64>().checked_mul(words)? < size_of::<UNICODE_STRING>() {
            return None;
        }
        // `u64` elements keep the buffer aligned for `UNICODE_STRING`.
        let mut buf = vec![0_u64; words];
        // SAFETY: `buf` is live, exclusively borrowed and at least `size`
        // bytes, so the kernel writes only within it.
        unsafe {
            NtQueryInformationProcess(
                process.0,
                ProcessCommandLineInformation,
                buf.as_mut_ptr().cast(),
                size,
                &raw mut size,
            )
        }
        .ok()
        .ok()?;
        // SAFETY: on success the buffer starts with an initialized
        // `UNICODE_STRING`; it is aligned and large enough, checked above.
        let header = unsafe { buf.as_ptr().cast::<UNICODE_STRING>().read() };
        if header.Buffer.is_null() || header.Length == 0 {
            return None;
        }
        // SAFETY: `Buffer` points at `Length` bytes of UTF-16 inside `buf`,
        // which outlives this borrow.
        let text = unsafe {
            std::slice::from_raw_parts(
                header.Buffer.as_ptr(),
                usize::from(header.Length).div_euclid(size_of::<u16>()),
            )
        };
        let mut command_line = text.to_vec();
        command_line.push(0);

        let mut argc = 0_i32;
        // SAFETY: `command_line` is NUL-terminated and live for the call.
        let argv = unsafe { CommandLineToArgvW(PCWSTR(command_line.as_ptr()), &raw mut argc) };
        if argv.is_null() {
            return None;
        }
        let args = usize::try_from(argc).ok().map(|argc| {
            // SAFETY: on success `argv` points at `argc` NUL-terminated
            // strings, valid until the `LocalFree` below.
            let argv = unsafe { std::slice::from_raw_parts(argv, argc) };
            argv.iter()
                // SAFETY: as above.
                .map(|arg| String::from_utf16_lossy(unsafe { arg.as_wide() }))
                .collect()
        });
        // SAFETY: `CommandLineToArgvW` allocated `argv` for the caller to free
        // with `LocalFree`; nothing borrows it any more.
        unsafe { LocalFree(Some(HLOCAL(argv.cast()))) };
        args
    }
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

    /// The environment that follows the arguments is never returned.
    #[test]
    fn procargs2_returns_only_the_arguments() {
        let mut buf = 2_i32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"/usr/bin/node\0\0\0\0node\0/x/codex\0SECRET=1\0");
        assert_eq!(parse_procargs2(&buf).unwrap(), ["node", "/x/codex"]);
        assert_eq!(parse_procargs2(&[]), None);
        assert_eq!(parse_procargs2(buf.first_chunk::<10>().unwrap()), None);
        assert_eq!(parse_procargs2(&(-1_i32).to_ne_bytes()), None);
    }

    /// The live reader returns this test process's own arguments.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn live_process_args_match_this_process() {
        #[cfg(target_os = "windows")]
        use super::win::process_args;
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

    // proc_pid_stat(5): field 2 is "The filename of the executable, in
    // parentheses."; field 4 is "The PID of the parent of this process."
    #[test]
    fn parses_proc_stat_lines() {
        assert_eq!(
            parse_proc_stat("4242 (claude) S 4100 4242 4100 0 -1 4194560 ...").unwrap(),
            (4100, "claude".to_string())
        );
        assert_eq!(
            parse_proc_stat("7 (a) b (c)) R 3 7 7 0").unwrap(),
            (3, "a) b (c)".to_string())
        );
        assert_eq!(parse_proc_stat(""), None);
        assert_eq!(parse_proc_stat("7 (x) R notanumber"), None);
    }

    /// The live lookup finds this test process's parent: `cargo test` runs it
    /// as a child, so the chain is never empty where a native lookup exists.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn live_ancestry_is_not_empty() {
        assert!(!process_ancestry().is_empty());
    }
}
