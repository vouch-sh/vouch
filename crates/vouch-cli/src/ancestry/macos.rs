// SPDX-License-Identifier: Apache-2.0 OR MIT
//! `proc_pidinfo(PROC_PIDTBSDINFO)` and `sysctl(KERN_PROCARGS2)`.

use super::nul_separated;

/// Maps a PID to its parent PID and command name.
pub(super) fn process_lookup() -> impl Fn(u32) -> Option<(u32, String)> {
    parent_and_name
}

/// Parent PID and command name from `proc_pidinfo(PROC_PIDTBSDINFO)`.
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
fn c_chars_to_string(chars: &[libc::c_char]) -> Option<String> {
    let bytes: Vec<u8> = chars
        .iter()
        .map(|c| c.to_ne_bytes()[0])
        .take_while(|b| *b != 0)
        .collect();
    String::from_utf8(bytes).ok()
}

/// The argument vector from `sysctl(KERN_PROCARGS2)`. The kernel appends the
/// process's environment to it, so the buffer is wiped on drop.
#[expect(
    unsafe_code,
    reason = "sysctl fills a caller-owned buffer; safety documented inline"
)]
pub(super) fn process_args(pid: u32) -> Option<Vec<String>> {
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
fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    let (argc, rest) = buf.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let path_end = rest.iter().position(|b| *b == 0)?;
    let padded = rest.get(path_end..)?;
    let args = padded.get(padded.iter().position(|b| *b != 0)?..)?;
    Some(nul_separated(args).take(argc).collect())
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test assertions")]
mod tests {
    use super::*;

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
}
