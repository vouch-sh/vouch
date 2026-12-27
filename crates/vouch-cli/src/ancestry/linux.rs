// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `/proc/<pid>/stat` and `/proc/<pid>/cmdline`.

use super::nul_separated;

/// Maps a PID to its parent PID and command name.
pub(super) fn process_lookup() -> impl Fn(u32) -> Option<(u32, String)> {
    parent_and_name
}

/// Parent PID and command name from `/proc/<pid>/stat`.
fn parent_and_name(pid: u32) -> Option<(u32, String)> {
    parse_proc_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// `proc_pid_stat(5)`: field 2 is "The filename of the executable, in
/// parentheses." and field 4 is "The PID of the parent of this process."
/// (<https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html>). The page
/// is silent on a name holding `)`, and the kernel copies the name verbatim,
/// so it ends at the line's last `)`.
fn parse_proc_stat(stat: &str) -> Option<(u32, String)> {
    let (head, tail) = stat.rsplit_once(')')?;
    let (_, name) = head.split_once('(')?;
    let mut fields = tail.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse().ok()?;
    Some((ppid, name.to_string()))
}

/// `proc_pid_cmdline(5)`: "The command-line arguments appear in this file as
/// a set of strings separated by null bytes".
/// (<https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html>)
pub(super) fn process_args(pid: u32) -> Option<Vec<String>> {
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    Some(nul_separated(&cmdline).collect())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test assertions")]
mod tests {
    use super::*;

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
}
