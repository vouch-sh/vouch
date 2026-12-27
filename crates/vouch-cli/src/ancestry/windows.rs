// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A ToolHelp process snapshot and
//! `NtQueryInformationProcess(ProcessCommandLineInformation)`.

use std::collections::HashMap;

use windows::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree, UNICODE_STRING};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows::Win32::UI::Shell::CommandLineToArgvW;
use windows::core::PCWSTR;

/// Maps a PID to its parent PID and command name.
pub(super) fn process_lookup() -> impl Fn(u32) -> Option<(u32, String)> {
    let table = process_table();
    move |pid| table.get(&pid).cloned()
}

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
fn process_table() -> HashMap<u32, (u32, String)> {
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
    let process =
        OwnedHandle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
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
