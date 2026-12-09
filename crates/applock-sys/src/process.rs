//! Process control and inspection wrappers (suspend, resume, terminate, memory, CPU).

use std::collections::{HashMap, HashSet, VecDeque};
use std::mem::{size_of, zeroed};
use std::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, FILETIME, HANDLE, HWND, INVALID_HANDLE_VALUE,
    LPARAM, NTSTATUS, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, CreateProcessW, GetCurrentProcess, GetProcessTimes, OpenProcess,
    OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    CREATE_NO_WINDOW, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, MessageBoxW, ShowWindowAsync,
    MB_ICONWARNING, MB_OK, MB_TOPMOST, SW_HIDE, SW_SHOW,
};

use crate::window::{close_app_window_hwnd, is_window_cloaked};
use crate::{to_wide_null, WinError};
use std::ffi::c_void;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process_handle: HANDLE) -> NTSTATUS;
    fn NtResumeProcess(process_handle: HANDLE) -> NTSTATUS;
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
}

/// RAII guard holding a named Windows mutex for single-instance processes.
pub struct SingletonGuard {
    handle: HANDLE,
}

impl Drop for SingletonGuard {
    fn drop(&mut self) {
        // SAFETY: `self.handle` is a valid mutex handle owned by this guard.
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

/// Attempts to acquire a named singleton mutex. Returns `None` if another instance holds it.
#[must_use]
pub fn try_acquire_singleton(name: &str) -> Option<SingletonGuard> {
    let wide = to_wide_null(name);
    // SAFETY: `wide` is null-terminated; `CreateMutexW` returns null on failure.
    unsafe {
        let handle = CreateMutexW(ptr::null(), 0, wide.as_ptr());
        if handle.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return None;
        }
        Some(SingletonGuard { handle })
    }
}

/// Suspends all threads of the target process (`NtSuspendProcess`).
///
/// # Errors
/// Returns `WinError` if opening the process or suspending it fails.
pub fn suspend_process(pid: u32) -> Result<(), WinError> {
    // SAFETY: `OpenProcess` returns either a valid handle or null; `NtSuspendProcess`
    // takes a valid `PROCESS_SUSPEND_RESUME` handle; `CloseHandle` closes it once.
    unsafe {
        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if handle.is_null() {
            return Err(WinError {
                code: GetLastError(),
                context: "OpenProcess(SUSPEND_RESUME)",
            });
        }
        let status = NtSuspendProcess(handle);
        CloseHandle(handle);
        if status < 0 {
            return Err(WinError {
                code: u32::from_ne_bytes(status.to_ne_bytes()),
                context: "NtSuspendProcess",
            });
        }
    }
    Ok(())
}

/// Resumes all threads of the target process (`NtResumeProcess`).
///
/// # Errors
/// Returns `WinError` if opening the process or resuming it fails.
pub fn resume_process(pid: u32) -> Result<(), WinError> {
    // SAFETY: `OpenProcess` returns either a valid handle or null; `NtResumeProcess`
    // takes a valid `PROCESS_SUSPEND_RESUME` handle; `CloseHandle` closes it once.
    unsafe {
        let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        if handle.is_null() {
            return Err(WinError {
                code: GetLastError(),
                context: "OpenProcess(SUSPEND_RESUME)",
            });
        }
        let status = NtResumeProcess(handle);
        CloseHandle(handle);
        if status < 0 {
            return Err(WinError {
                code: u32::from_ne_bytes(status.to_ne_bytes()),
                context: "NtResumeProcess",
            });
        }
    }
    Ok(())
}

/// Terminates the target process (`TerminateProcess`).
///
/// # Errors
/// Returns `WinError` if opening or terminating the process fails.
pub fn terminate_process(pid: u32) -> Result<(), WinError> {
    // SAFETY: `OpenProcess` returns a valid `PROCESS_TERMINATE` handle or null,
    // and `CloseHandle` releases it after `TerminateProcess`.
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return Err(WinError {
                code: GetLastError(),
                context: "OpenProcess(TERMINATE)",
            });
        }
        let ok = TerminateProcess(handle, 1);
        let err = GetLastError();
        CloseHandle(handle);
        if ok == 0 {
            return Err(WinError {
                code: err,
                context: "TerminateProcess",
            });
        }
    }
    Ok(())
}

/// Queries the full executable path for a running process ID.
///
/// # Errors
/// Returns `WinError` if the process cannot be opened or queried.
pub fn query_image_path(pid: u32) -> Result<String, WinError> {
    // SAFETY: `buf` is a stack-allocated UTF-16 buffer of `len` elements;
    // `QueryFullProcessImageNameW` writes at most `len` code units and updates `len`.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(WinError {
                code: GetLastError(),
                context: "OpenProcess(QUERY_LIMITED)",
            });
        }
        let mut buf = [0_u16; 1024];
        let mut len = u32::try_from(buf.len()).unwrap_or(1024);
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        let err = GetLastError();
        CloseHandle(handle);
        if ok == 0 {
            return Err(WinError {
                code: err,
                context: "QueryFullProcessImageNameW",
            });
        }
        Ok(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Returns current process private memory usage in bytes (`PrivateUsage`).
#[must_use]
pub fn current_private_memory_bytes() -> Option<u64> {
    // SAFETY: `PROCESS_MEMORY_COUNTERS_EX` is a C POD struct whose first fields match
    // `PROCESS_MEMORY_COUNTERS`; `cb` is set to `size_of::<PROCESS_MEMORY_COUNTERS_EX>()`.
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS_EX = zeroed();
        let cb = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).ok()?;
        pmc.cb = cb;
        let ptr = (&raw mut pmc).cast::<PROCESS_MEMORY_COUNTERS>();
        if GetProcessMemoryInfo(GetCurrentProcess(), ptr, cb) == 0 {
            return None;
        }
        Some(pmc.PrivateUsage as u64)
    }
}

/// Returns peak OS committed private memory (`PeakPagefileUsage`) in bytes.
#[must_use]
pub fn peak_commit_memory_bytes() -> Option<u64> {
    // SAFETY: `PROCESS_MEMORY_COUNTERS_EX` is a C POD struct whose first fields match
    // `PROCESS_MEMORY_COUNTERS`; `cb` is set to `size_of::<PROCESS_MEMORY_COUNTERS_EX>()`.
    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS_EX = zeroed();
        let cb = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).ok()?;
        pmc.cb = cb;
        let ptr = (&raw mut pmc).cast::<PROCESS_MEMORY_COUNTERS>();
        if GetProcessMemoryInfo(GetCurrentProcess(), ptr, cb) == 0 {
            return None;
        }
        Some(pmc.PeakPagefileUsage as u64)
    }
}

/// Returns cumulative kernel + user CPU time of the current process in 100-ns units.
#[must_use]
pub fn current_cpu_time_100ns() -> Option<u64> {
    fn ft_to_u64(ft: FILETIME) -> u64 {
        (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
    }
    // SAFETY: All four `FILETIME` pointers are valid stack locals.
    unsafe {
        let mut creation: FILETIME = zeroed();
        let mut exit: FILETIME = zeroed();
        let mut kernel: FILETIME = zeroed();
        let mut user: FILETIME = zeroed();
        if GetProcessTimes(
            GetCurrentProcess(),
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        ) == 0
        {
            return None;
        }
        Some(ft_to_u64(kernel).saturating_add(ft_to_u64(user)))
    }
}

/// Launches a hidden child process for headless CI latency benchmarks and returns `(pid, handle)`.
///
/// # Errors
/// Returns `WinError` if `CreateProcessW` fails.
pub fn launch_hidden_command(command_line: &str) -> Result<u32, WinError> {
    let mut cmd = to_wide_null(command_line);
    // SAFETY: `STARTUPINFOW` and `PROCESS_INFORMATION` are zero-initialized POD structs;
    // `cmd` is a mutable null-terminated UTF-16 buffer as required by `CreateProcessW`.
    unsafe {
        let mut si: STARTUPINFOW = zeroed();
        si.cb = u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0);
        let mut pi: PROCESS_INFORMATION = zeroed();
        let ok = CreateProcessW(
            ptr::null(),
            cmd.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_NO_WINDOW,
            ptr::null(),
            ptr::null(),
            &raw const si,
            &raw mut pi,
        );
        if ok == 0 {
            return Err(WinError {
                code: GetLastError(),
                context: "CreateProcessW",
            });
        }
        let pid = pi.dwProcessId;
        // Wait briefly? No, return immediately so ETW benchmark measures real launch.
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Ok(pid)
    }
}

/// Waits up to `timeout_ms` for a process to exit (used by tests/benchmarks).
pub fn wait_process_exit(pid: u32, timeout_ms: u32) {
    // SAFETY: Opens process with `SYNCHRONIZE` (0x0010_0000) and waits up to `timeout_ms`.
    unsafe {
        let handle = OpenProcess(0x0010_0000, 0, pid);
        if !handle.is_null() {
            WaitForSingleObject(handle, timeout_ms);
            CloseHandle(handle);
        }
    }
}

/// Returns `true` if process `pid` is still running (`WaitForSingleObject(0) == WAIT_TIMEOUT`).
#[must_use]
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: `OpenProcess(SYNCHRONIZE)` checks whether `pid` has not yet signaled exit.
    unsafe {
        let handle = OpenProcess(0x0010_0000, 0, pid);
        if handle.is_null() {
            return false;
        }
        let res = WaitForSingleObject(handle, 0);
        CloseHandle(handle);
        res == WAIT_TIMEOUT
    }
}

/// Returns the kernel creation timestamp of `pid` (100-ns units) to distinguish recycled PIDs.
#[must_use]
pub fn query_process_start_key(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    // SAFETY: `OpenProcess(QUERY_LIMITED_INFORMATION)` and `GetProcessTimes` use stack locals.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut creation: FILETIME = zeroed();
        let mut exit: FILETIME = zeroed();
        let mut kernel: FILETIME = zeroed();
        let mut user: FILETIME = zeroed();
        let ok = GetProcessTimes(
            handle,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        );
        CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
    }
}

/// Returns `Some(true)` if `pid` runs with an elevated (Administrator) token, `Some(false)` if
/// unelevated, or `None` if the process/token cannot be queried.
#[must_use]
pub fn is_process_elevated(pid: u32) -> Option<bool> {
    if pid == 0 {
        return None;
    }
    // SAFETY: Process and token handles are opened read-only and closed before returning.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut token: HANDLE = ptr::null_mut();
        let ok_tok = OpenProcessToken(handle, TOKEN_QUERY, &raw mut token);
        CloseHandle(handle);
        if ok_tok == 0 || token.is_null() {
            return None;
        }
        let mut elevation: TOKEN_ELEVATION = zeroed();
        let mut ret_len: u32 = 0;
        let size = u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(4);
        let ok_info = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size,
            &raw mut ret_len,
        );
        CloseHandle(token);
        if ok_info == 0 {
            None
        } else {
            Some(elevation.TokenIsElevated != 0)
        }
    }
}

fn snapshot_process_parents() -> Vec<(u32, u32)> {
    let mut pairs = Vec::new();
    // SAFETY: `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` returns a snapshot handle closed below.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return pairs;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0);
        if Process32FirstW(snap, &raw mut entry) != 0 {
            loop {
                pairs.push((entry.th32ProcessID, entry.th32ParentProcessID));
                if Process32NextW(snap, &raw mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    pairs
}

/// Returns the parent process ID of `pid` from a `ToolHelp` snapshot, if visible.
#[must_use]
pub fn query_parent_pid(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    snapshot_process_parents()
        .into_iter()
        .find(|&(p, _)| p == pid)
        .map(|(_, ppid)| ppid)
}

/// Collects `root_pid` and all currently alive descendant PIDs in BFS order.
#[must_use]
pub fn collect_process_tree(root_pid: u32) -> Vec<u32> {
    if root_pid == 0 {
        return Vec::new();
    }
    let pairs = snapshot_process_parents();
    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, ppid) in pairs {
        if pid != 0 && ppid != 0 && pid != ppid {
            children_by_parent.entry(ppid).or_default().push(pid);
        }
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut tree = Vec::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);
    while let Some(cur) = queue.pop_front() {
        tree.push(cur);
        if let Some(kids) = children_by_parent.get(&cur) {
            for &kid in kids {
                if visited.insert(kid) {
                    queue.push_back(kid);
                }
            }
        }
    }
    tree
}

/// Lists all currently running process IDs whose executable filename matches `exe_name`
/// case-insensitively.
#[must_use]
pub fn find_pids_by_exe_name(exe_name: &str) -> Vec<u32> {
    let mut matched = Vec::new();
    // SAFETY: `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` returns a snapshot handle closed below.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return matched;
        }
        let mut entry: PROCESSENTRY32W = zeroed();
        entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0);
        if Process32FirstW(snap, &raw mut entry) != 0 {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);
                if name.eq_ignore_ascii_case(exe_name) {
                    matched.push(entry.th32ProcessID);
                }
                if Process32NextW(snap, &raw mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    matched
}

/// Posts `WM_CLOSE` to `hwnds`, waits up to `wait_ms` for `pid` to exit gracefully,
/// and terminates `pid` only if it is still running afterwards.
pub fn graceful_close_then_terminate(pid: u32, hwnds: &[isize], wait_ms: u32) {
    for &h in hwnds {
        close_app_window_hwnd(h);
    }
    if pid == 0 {
        return;
    }
    if !hwnds.is_empty() && wait_ms > 0 {
        wait_process_exit(pid, wait_ms);
    }
    if is_process_alive(pid) {
        let _ = terminate_process(pid);
    }
}

/// Displays a non-blocking topmost warning dialog to the user on critical lock-UI failure.
pub fn show_user_notice(title: &str, message: &str) {
    let title_w = to_wide_null(title);
    let msg_w = to_wide_null(message);
    let _ = std::thread::Builder::new()
        .name("applock-notice".to_string())
        .spawn(move || {
            // SAFETY: Both buffers are null-terminated UTF-16 vectors owned by this thread.
            unsafe {
                let _ = MessageBoxW(
                    ptr::null_mut(),
                    msg_w.as_ptr(),
                    title_w.as_ptr(),
                    MB_OK | MB_ICONWARNING | MB_TOPMOST,
                );
            }
        });
}

struct HideSearch {
    target_pid: u32,
    hidden: Vec<isize>,
}

/// Asynchronously hides any visible top-level windows owned by `pid` and returns their handles.
#[must_use]
pub fn hide_process_windows(pid: u32) -> Vec<isize> {
    let mut search = HideSearch {
        target_pid: pid,
        hidden: Vec::new(),
    };
    // SAFETY: `search` lives on the stack for the synchronous `EnumWindows` call.
    unsafe {
        let _ = EnumWindows(Some(hide_enum_proc), (&raw mut search) as LPARAM);
    }
    search.hidden
}

/// Restores windows previously hidden by [`hide_process_windows`].
pub fn show_process_windows(hwnds: &[isize]) {
    // SAFETY: Each `isize` was captured from a valid `HWND` during `EnumWindows`.
    unsafe {
        for &raw in hwnds {
            let _ = ShowWindowAsync(raw as HWND, SW_SHOW);
        }
    }
}

unsafe extern "system" fn hide_enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let search = &mut *(lparam as *mut HideSearch);
    let mut win_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &raw mut win_pid);
    if win_pid == search.target_pid && IsWindowVisible(hwnd) != 0 {
        let _ = ShowWindowAsync(hwnd, SW_HIDE);
        search.hidden.push(hwnd as isize);
    }
    1
}

/// Returns `true` if `pid` currently owns at least one visible, non-cloaked top-level window.
#[must_use]
pub fn has_visible_process_window(pid: u32) -> bool {
    struct VisibleSearch {
        pid: u32,
        found: bool,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = &mut *(lparam as *mut VisibleSearch);
        let mut win_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &raw mut win_pid);
        if win_pid == state.pid && IsWindowVisible(hwnd) != 0 && !is_window_cloaked(hwnd as isize) {
            state.found = true;
            return 0;
        }
        1
    }

    if pid == 0 {
        return false;
    }
    let mut state = VisibleSearch { pid, found: false };
    // SAFETY: `state` is a valid stack struct live for the duration of `EnumWindows`.
    unsafe {
        let _ = EnumWindows(Some(enum_proc), (&raw mut state) as LPARAM);
    }
    state.found
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UnicodeStringNt {
    length: u16,
    maximum_length: u16,
    buffer: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemProcessInfoNt {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeStringNt,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemThreadInfoNt {
    kernel_time: i64,
    user_time: i64,
    create_time: i64,
    wait_time: u32,
    start_address: usize,
    unique_process: usize,
    unique_thread: usize,
    priority: i32,
    base_priority: i32,
    context_switches: u32,
    thread_state: u32,
    wait_reason: u32,
}

/// Checks via `NtQuerySystemInformation(SystemProcessInformation)` whether all live threads of
/// `pid` are in `Waiting` (`5`) with wait reason `Suspended` (`5`).
///
/// Returns `Some(true)` if `pid` exists with at least one thread and every thread is suspended,
/// `Some(false)` if any thread is not suspended, or `None` if `pid` was not found or query failed.
#[must_use]
pub fn is_process_suspended(pid: u32) -> Option<bool> {
    const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1_073_741_820; // 0xC0000004
    const KTHREAD_STATE_WAITING: u32 = 5;
    const KWAIT_REASON_SUSPENDED: u32 = 5;

    if pid == 0 {
        return None;
    }
    let mut cap: usize = 256 * 1024;
    let mut buf = Vec::<u8>::new();
    for _ in 0..5 {
        buf.resize(cap, 0);
        let len_u32 = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut needed: u32 = 0;
        // SAFETY: `buf` is a writable allocation of `len_u32` bytes for `NtQuerySystemInformation`.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                len_u32,
                &raw mut needed,
            )
        };
        if status >= 0 {
            let mut offset: usize = 0;
            let proc_sz = size_of::<SystemProcessInfoNt>();
            let thread_sz = size_of::<SystemThreadInfoNt>();
            while let Some(header_slice) = buf.get(offset..offset.saturating_add(proc_sz)) {
                // SAFETY: `header_slice` is at least `size_of::<SystemProcessInfoNt>()` bytes.
                let info = unsafe {
                    ptr::read_unaligned(header_slice.as_ptr().cast::<SystemProcessInfoNt>())
                };
                if info.unique_process_id == pid as usize {
                    let count = usize::try_from(info.number_of_threads).unwrap_or(0);
                    if count == 0 {
                        return Some(false);
                    }
                    let mut threads_offset = offset.saturating_add(proc_sz);
                    let mut saw_thread = false;
                    for _ in 0..count {
                        let ts =
                            buf.get(threads_offset..threads_offset.saturating_add(thread_sz))?;
                        // SAFETY: `ts` is `size_of::<SystemThreadInfoNt>()` bytes.
                        let th = unsafe {
                            ptr::read_unaligned(ts.as_ptr().cast::<SystemThreadInfoNt>())
                        };
                        saw_thread = true;
                        if th.thread_state != KTHREAD_STATE_WAITING
                            || th.wait_reason != KWAIT_REASON_SUSPENDED
                        {
                            return Some(false);
                        }
                        threads_offset = threads_offset.saturating_add(thread_sz);
                    }
                    return Some(saw_thread);
                }
                if info.next_entry_offset == 0 {
                    break;
                }
                let step = usize::try_from(info.next_entry_offset).unwrap_or(0);
                if step == 0 {
                    break;
                }
                offset = offset.saturating_add(step);
            }
            return None;
        }
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return None;
        }
        cap = usize::try_from(needed)
            .unwrap_or(cap)
            .saturating_add(64 * 1024)
            .min(32 * 1024 * 1024);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_and_cpu_queries_succeed() {
        let priv_bytes = current_private_memory_bytes().unwrap_or(0);
        assert!(priv_bytes > 0);
        assert!(peak_commit_memory_bytes().unwrap_or(0) >= priv_bytes);
        assert!(current_cpu_time_100ns().is_some());
        let pid = std::process::id();
        assert!(is_process_alive(pid));
        assert!(query_process_start_key(pid).is_some());
        assert!(query_parent_pid(pid).is_some());
        assert_eq!(collect_process_tree(pid).first().copied(), Some(pid));
        assert!(is_process_elevated(pid).is_some());
        assert_eq!(is_process_suspended(0), None);
        assert_eq!(is_process_suspended(pid), Some(false));
    }

    #[test]
    fn suspend_and_resume_update_nt_thread_suspend_state() {
        let Ok(pid) = launch_hidden_command("cmd /c ping -n 4 127.0.0.1 > nul") else {
            return;
        };
        std::thread::sleep(std::time::Duration::from_millis(80));
        if is_process_alive(pid) {
            assert!(suspend_process(pid).is_ok());
            assert_eq!(is_process_suspended(pid), Some(true));
            assert!(resume_process(pid).is_ok());
            assert_eq!(is_process_suspended(pid), Some(false));
        }
        let _ = terminate_process(pid);
    }
}
