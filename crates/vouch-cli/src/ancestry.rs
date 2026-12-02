// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Names of this process's ancestors, read through each OS's native API.
//!
//! - Linux: `/proc/<pid>/stat`.
//! - macOS: `proc_pidinfo(PROC_PIDTBSDINFO)`.
//! - Windows: a ToolHelp process snapshot.
//!
//! Every other platform, and any lookup that fails, yields a shorter chain or
//! an empty one. Callers treat an empty chain as "no evidence", never as an
//! error.

/// Deepest ancestor chain walked: a guard against PID reuse forming a cycle.
const MAX_DEPTH: usize = 64;

/// Command names of this process's ancestors, nearest first.
pub(crate) fn process_ancestry() -> Vec<String> {
    let pid = std::process::id();
    #[cfg(target_os = "windows")]
    {
        let table = win::process_table();
        ancestry_with(pid, |p| table.get(&p).cloned())
    }
    #[cfg(not(target_os = "windows"))]
    {
        ancestry_with(pid, parent_and_name)
    }
}

/// Walk up from `pid` with `lookup`, which maps a PID to its parent PID and
/// command name. `pid` itself is not part of the result.
fn ancestry_with<F>(pid: u32, lookup: F) -> Vec<String>
where
    F: Fn(u32) -> Option<(u32, String)>,
{
    let mut ancestors = Vec::new();
    let mut current = lookup(pid)
        .map(|(ppid, _)| ppid)
        .filter(|ppid| *ppid != pid);
    while let Some(ancestor) = current
        && ancestors.len() < MAX_DEPTH
    {
        let Some((ppid, name)) = lookup(ancestor) else {
            break;
        };
        ancestors.push(name);
        current = (ppid != ancestor).then_some(ppid);
    }
    ancestors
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

#[cfg(target_os = "windows")]
mod win {
    use std::collections::HashMap;

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    /// A ToolHelp snapshot handle, closed on drop.
    struct Snapshot(HANDLE);

    impl Drop for Snapshot {
        #[expect(unsafe_code, reason = "closing a handle this guard owns")]
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid snapshot handle owned by this guard
            // and closed exactly once, here.
            if let Err(e) = unsafe { CloseHandle(self.0) } {
                tracing::debug!(error = %e, "failed to close process snapshot");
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
        let snapshot = Snapshot(handle);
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
            ancestry_with(900, lookup),
            ["zsh", "claude", "zsh", "Code", "launchd"]
        );
    }

    /// An unknown PID, a self-parented row, or a PID-reuse cycle yields a
    /// finite, possibly empty, chain rather than a loop.
    #[test]
    fn tolerates_missing_and_cyclic_tables() {
        assert!(ancestry_with(42, table(&[])).is_empty());
        assert!(ancestry_with(1, table(&[(1, 1, "init")])).is_empty());
        assert_eq!(
            ancestry_with(5, table(&[(5, 7, "me"), (7, 7, "loop")])),
            ["loop"]
        );
        let cycle = table(&[(5, 6, "me"), (6, 7, "a"), (7, 6, "b")]);
        assert_eq!(ancestry_with(5, cycle).len(), MAX_DEPTH);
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
