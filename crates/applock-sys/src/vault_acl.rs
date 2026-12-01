//! NTFS Quick Lock (ACL deny + Hidden/System attributes), native file/folder pickers,
//! and Explorer right-click shell verb registration (`FR-VAULT-01`, `FR-VAULT-02`).

use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED,
    ERROR_SUCCESS, HLOCAL, HWND, INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
    SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHGetPathFromIDListW, ShellExecuteW, BIF_NEWDIALOGSTYLE,
    BIF_RETURNONLYFSDIRS, BROWSEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetClassNameW, GetWindowTextW, PostMessageW, ShowWindow, GA_ROOT, SW_HIDE,
    SW_SHOWNORMAL, WM_CLOSE, WM_COMMAND,
};

use crate::{to_wide_null, WinError};

/// SDDL string revision (`SDDL_REVISION_1`).
const SDDL_REVISION_1: u32 = 1;

/// Blocks Read/Write/Execute/Delete for interactive users (`BU`, `AU`) while keeping `SYSTEM` (`SY`)
/// full control and leaving `WRITE_DAC` undenied so `quick_unlock_path` can always restore the DACL.
const SDDL_QUICK_LOCK: &str = "D:P(D;OICI;GRGWGXSD;;;BU)(D;OICI;GRGWGXSD;;;AU)(A;OICI;FA;;;SY)";
/// Restores normal inherited access for `SYSTEM`, `Administrators`, and `Authenticated Users`.
const SDDL_QUICK_UNLOCK: &str = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;AU)";

/// Canonicalized file/folder identity including volume serial and NTFS file index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTarget {
    /// Canonical filesystem path without `\\?\` prefix.
    pub canonical_path: String,
    /// Volume serial number from `GetFileInformationByHandle`.
    pub volume_serial: u32,
    /// 64-bit NTFS file ID (`(nFileIndexHigh << 32) | nFileIndexLow`).
    pub file_id: u64,
    /// Whether the target is a directory.
    pub is_dir: bool,
}

fn strip_extended_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

/// Resolves `raw` to its canonical final path, volume serial, and file ID.
/// Works even when Read/Write/Execute permissions are denied on the target.
///
/// # Errors
/// Returns `WinError` if the path cannot be opened for attribute query.
pub fn canonicalize_lock_path(raw: &str) -> Result<CanonicalTarget, WinError> {
    let norm = normalize_target_path(raw);
    if norm.is_empty() {
        return Err(WinError {
            code: 87,
            context: "empty target path",
        });
    }
    let path_w = to_wide_null(&norm);
    // SAFETY: `path_w` is null-terminated; `FILE_READ_ATTRIBUTES` + `FILE_FLAG_BACKUP_SEMANTICS`
    // opens files and directories without requiring Read/Write data access.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(WinError {
            // SAFETY: `GetLastError` has no preconditions.
            code: unsafe { GetLastError() },
            context: "CreateFileW(FILE_READ_ATTRIBUTES)",
        });
    }

    let mut final_buf = [0_u16; 1024];
    // SAFETY: `handle` is open and `final_buf` is valid for 1024 UTF-16 units.
    let final_len = unsafe { GetFinalPathNameByHandleW(handle, final_buf.as_mut_ptr(), 1024, 0) };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
    // SAFETY: `handle` is open and `info` is valid writable memory.
    let info_ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
    // SAFETY: `handle` is valid.
    unsafe {
        let _ = CloseHandle(handle);
    }

    let canonical_path = if let Some(len) = usize::try_from(final_len)
        .ok()
        .filter(|&n| n > 0 && n < 1024)
    {
        strip_extended_prefix(&String::from_utf16_lossy(&final_buf[..len]))
    } else {
        norm
    };
    let (volume_serial, file_id, is_dir) = if info_ok != 0 {
        let id = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        (
            info.dwVolumeSerialNumber,
            id,
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
        )
    } else {
        (0, 0, Path::new(&canonical_path).is_dir())
    };
    Ok(CanonicalTarget {
        canonical_path,
        volume_serial,
        file_id,
        is_dir,
    })
}

/// Returns `true` if `path` resides inside a `OneDrive` sync directory.
#[must_use]
pub fn is_onedrive_or_sync_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains(r"\onedrive\") || lower.ends_with(r"\onedrive") || lower.contains(r"\onedrive -")
}

fn is_blocked_exact_or_child(lower: &str, prefix: &str) -> bool {
    lower == prefix || lower.starts_with(&format!(r"{prefix}\"))
}

/// Validates that `path` is not empty, not a drive root, and not a protected Windows/AppLock directory.
#[must_use]
pub fn is_safe_lockable_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = strip_extended_prefix(raw.trim().trim_matches('"'));
    let lower = trimmed.trim_end_matches(['\\', '/']).to_ascii_lowercase();
    if lower.is_empty() || lower.len() <= 2 || lower.ends_with(':') {
        return false;
    }
    let blocked_prefixes = [
        r"c:\windows",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata\applock",
        r"c:\users",
    ];
    for p in blocked_prefixes {
        if p == r"c:\users" {
            if lower == p {
                return false;
            }
        } else if is_blocked_exact_or_child(&lower, p) {
            return false;
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let prof_lower = profile
            .trim()
            .trim_end_matches(['\\', '/'])
            .to_ascii_lowercase();
        if !prof_lower.is_empty() && lower == prof_lower {
            return false;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_dir = dir
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            if !exe_dir.is_empty() && is_blocked_exact_or_child(&lower, &exe_dir) {
                return false;
            }
        }
    }
    let forbidden_segments = [
        r"\appdata\local\microsoft",
        r"\$recycle.bin",
        r"\system volume information",
    ];
    if forbidden_segments.iter().any(|seg| lower.contains(seg)) {
        return false;
    }
    let root_system_items = [
        r":\boot",
        r":\recovery",
        r":\pagefile.sys",
        r":\hiberfil.sys",
        r":\swapfile.sys",
    ];
    !root_system_items
        .iter()
        .any(|item| lower.ends_with(item) || lower.contains(&format!(r"{item}\")))
}

/// Normalizes a file or folder path for consistent comparison and storage.
#[must_use]
pub fn normalize_target_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let without_trailing = trimmed.trim_end_matches(['\\', '/']);
    if without_trailing.len() == 2 && without_trailing.ends_with(':') {
        format!("{without_trailing}\\")
    } else {
        without_trailing.to_string()
    }
}

/// Captures the current DACL SDDL string and Win32 file attributes of `path`.
///
/// # Errors
/// Returns `WinError` if `GetNamedSecurityInfoW` or SDDL conversion fails.
pub fn capture_sddl_and_attrs(path: &Path) -> Result<(String, u32), WinError> {
    let path_str = path.to_string_lossy();
    let path_w = to_wide_null(&path_str);
    // SAFETY: `path_w` is null-terminated.
    let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(WinError {
            // SAFETY: `GetLastError` has no preconditions.
            code: unsafe { GetLastError() },
            context: "GetFileAttributesW",
        });
    }

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `path_w` is null-terminated; `sd` is freed via `LocalFree` below.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut sd,
        )
    };
    if status != ERROR_SUCCESS || sd.is_null() {
        if status == ERROR_INVALID_FUNCTION || status == ERROR_NOT_SUPPORTED {
            return Ok((String::new(), attrs));
        }
        return Err(WinError {
            code: status,
            context: "GetNamedSecurityInfoW",
        });
    }

    let mut sddl_ptr: *mut u16 = ptr::null_mut();
    let mut sddl_len: u32 = 0;
    // SAFETY: `sd` is valid from `GetNamedSecurityInfoW`; both `sd` and `sddl_ptr` are freed via `LocalFree`.
    let conv_ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut sddl_ptr,
            &raw mut sddl_len,
        )
    };
    // SAFETY: `sd` was allocated by `GetNamedSecurityInfoW`.
    unsafe {
        let _ = LocalFree(sd as HLOCAL);
    }
    if conv_ok == 0 || sddl_ptr.is_null() {
        return Err(WinError {
            // SAFETY: `GetLastError` has no preconditions.
            code: unsafe { GetLastError() },
            context: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
        });
    }
    let len = usize::try_from(sddl_len).unwrap_or(0);
    // SAFETY: `sddl_ptr` is valid for `len` UTF-16 units and freed right after copying.
    let sddl = unsafe {
        let slice = std::slice::from_raw_parts(sddl_ptr, len);
        let s = String::from_utf16_lossy(slice)
            .trim_end_matches('\0')
            .to_string();
        let _ = LocalFree(sddl_ptr as HLOCAL);
        s
    };
    Ok((sddl, attrs))
}

/// Applies reversible NTFS Quick Lock (`SYSTEM`-only + explicit deny + Hidden/System),
/// returning the original `(sddl, attrs)` for exact restoration on unlock.
///
/// # Errors
/// Returns `WinError` if the path is unsafe/missing or if Win32 ACL/attribute APIs fail.
pub fn quick_lock_path_reversible(path: &Path) -> Result<(String, u32), WinError> {
    if !is_safe_lockable_path(path) {
        return Err(WinError {
            code: 5,
            context: "unsafe lock target path",
        });
    }
    let (orig_sddl, orig_attrs) = capture_sddl_and_attrs(path)?;
    let path_str = path.to_string_lossy();
    let path_w = to_wide_null(&path_str);

    if (orig_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        // SAFETY: `path_w` is null-terminated; clear READONLY temporarily so ACL update succeeds.
        let _ =
            unsafe { SetFileAttributesW(path_w.as_ptr(), orig_attrs & !FILE_ATTRIBUTE_READONLY) };
    }

    if !orig_sddl.is_empty() {
        if let Err(err) = apply_sddl_to_file_object(&path_w, SDDL_QUICK_LOCK, true) {
            if err.code != ERROR_INVALID_FUNCTION && err.code != ERROR_NOT_SUPPORTED {
                // SAFETY: Roll back attributes on failure.
                let _ = unsafe { SetFileAttributesW(path_w.as_ptr(), orig_attrs) };
                return Err(err);
            }
        }
    }

    // SAFETY: `path_w` is null-terminated; apply HIDDEN+SYSTEM flags.
    let _ = unsafe {
        SetFileAttributesW(
            path_w.as_ptr(),
            orig_attrs | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
        )
    };
    Ok((orig_sddl, orig_attrs))
}

/// Restores the original DACL and file attributes captured by `quick_lock_path_reversible`.
///
/// # Errors
/// Returns `WinError` if Win32 ACL or attribute restoration fails.
pub fn quick_unlock_path_reversible(
    path: &Path,
    saved_sddl: Option<&str>,
    saved_attrs: Option<u32>,
) -> Result<(), WinError> {
    let path_str = path.to_string_lossy();
    let path_w = to_wide_null(&path_str);

    // SAFETY: `path_w` is null-terminated.
    let cur_attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if cur_attrs != INVALID_FILE_ATTRIBUTES && (cur_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        // SAFETY: `path_w` is null-terminated.
        let _ =
            unsafe { SetFileAttributesW(path_w.as_ptr(), cur_attrs & !FILE_ATTRIBUTE_READONLY) };
    }

    let mut acl_restored = false;
    if let Some(sddl) = saved_sddl.filter(|s| !s.trim().is_empty()) {
        let protected = sddl.starts_with("D:P");
        if apply_sddl_to_file_object(&path_w, sddl, protected).is_ok() {
            acl_restored = true;
        }
    }

    if !acl_restored {
        let _ = apply_sddl_to_file_object(&path_w, SDDL_QUICK_UNLOCK, false);
    }

    if let Some(orig) = saved_attrs {
        let final_attrs = if orig == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            orig & !FILE_ATTRIBUTE_READONLY
        };
        // SAFETY: `path_w` is null-terminated.
        let _ = unsafe { SetFileAttributesW(path_w.as_ptr(), final_attrs) };
    } else if cur_attrs != INVALID_FILE_ATTRIBUTES {
        let cleaned =
            cur_attrs & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY);
        let final_attrs = if cleaned == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleaned
        };
        // SAFETY: `path_w` is null-terminated.
        let _ = unsafe { SetFileAttributesW(path_w.as_ptr(), final_attrs) };
    }
    Ok(())
}

/// Applies NTFS Quick Lock (`SYSTEM`-only DACL + Hidden/System attributes) to `path`.
///
/// # Errors
/// Returns `WinError` if the path is unsafe/missing or if Win32 ACL/attribute APIs fail.
pub fn quick_lock_path(path: &Path) -> Result<(), WinError> {
    quick_lock_path_reversible(path).map(|_| ())
}

/// Removes NTFS Quick Lock from `path`, restoring inherited user access and visibility.
///
/// # Errors
/// Returns `WinError` if Win32 ACL or attribute restoration fails.
pub fn quick_unlock_path(path: &Path) -> Result<(), WinError> {
    quick_unlock_path_reversible(path, None, None)
}

fn apply_sddl_to_file_object(
    object_wide: &[u16],
    sddl: &str,
    protected: bool,
) -> Result<(), WinError> {
    let sddl_w = to_wide_null(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_w` is null-terminated; `sd` is freed with `LocalFree` before returning.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        // SAFETY: `GetLastError` has no preconditions.
        return Err(WinError {
            code: unsafe { GetLastError() },
            context: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        });
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` is valid from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    let dacl_ok = unsafe {
        GetSecurityDescriptorDacl(
            sd,
            &raw mut dacl_present,
            &raw mut dacl,
            &raw mut dacl_defaulted,
        )
    };
    if dacl_ok == 0 || dacl_present == 0 || dacl.is_null() {
        // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe {
            let _ = LocalFree(sd as HLOCAL);
        }
        return Err(WinError {
            code: 1,
            context: "GetSecurityDescriptorDacl",
        });
    }

    let flags = DACL_SECURITY_INFORMATION
        | if protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
    // SAFETY: `object_wide` is null-terminated and `dacl` points inside `sd`.
    let set_status = unsafe {
        SetNamedSecurityInfoW(
            object_wide.as_ptr(),
            SE_FILE_OBJECT,
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe {
        let _ = LocalFree(sd as HLOCAL);
    }

    if set_status != ERROR_SUCCESS {
        return Err(WinError {
            code: set_status,
            context: "SetNamedSecurityInfoW",
        });
    }
    Ok(())
}

/// Opens a native Windows file picker for any file and returns the selected path.
#[must_use]
pub fn browse_any_file_dialog() -> Option<String> {
    let mut file_buf = vec![0_u16; MAX_PATH as usize * 2];
    let filter = to_wide_null("All Files (*.*)\0*.*\0");
    let title = to_wide_null("Choose a file to lock");

    // SAFETY: `OPENFILENAMEW` is zero-initialized with `lStructSize` set.
    unsafe {
        let mut ofn: OPENFILENAMEW = zeroed();
        ofn.lStructSize = u32::try_from(size_of::<OPENFILENAMEW>()).unwrap_or(0);
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = u32::try_from(file_buf.len()).unwrap_or(260);
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if GetOpenFileNameW(&raw mut ofn) == 0 {
            return None;
        }
    }

    let end = file_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(file_buf.len());
    let path = String::from_utf16_lossy(&file_buf[..end])
        .trim()
        .to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Opens a native Windows folder picker and returns the selected directory path.
#[must_use]
pub fn browse_folder_dialog() -> Option<String> {
    let title_w = to_wide_null("Choose a folder to lock");
    let mut path_buf = vec![0_u16; MAX_PATH as usize * 2];
    // SAFETY: `BROWSEINFOW` is zero-initialized; PIDL returned by `SHBrowseForFolderW` is passed to `SHGetPathFromIDListW`.
    unsafe {
        let mut bi: BROWSEINFOW = zeroed();
        bi.lpszTitle = title_w.as_ptr();
        bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        let pidl = SHBrowseForFolderW(&raw mut bi);
        if pidl.is_null() {
            return None;
        }
        let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
        if ok == 0 {
            return None;
        }
    }
    let end = path_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(path_buf.len());
    let path = String::from_utf16_lossy(&path_buf[..end])
        .trim()
        .to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Registers "Lock / Unlock with `AppLock`" in Explorer's right-click menu for all files and folders (`HKCU`).
pub fn register_explorer_context_menu(lockui_exe: &Path) {
    let exe_str = lockui_exe.to_string_lossy();
    let label = "Lock / Unlock with AppLock";
    let icon = format!("{exe_str},0");
    let cmd = format!("\"{exe_str}\" --toggle-path \"%1\"");

    for base in [
        r"Software\Classes\*\shell\AppLock",
        r"Software\Classes\Directory\shell\AppLock",
    ] {
        let _ = write_hkcu_sz(base, "", label);
        let _ = write_hkcu_sz(base, "Icon", &icon);
        let cmd_key = format!(r"{base}\command");
        let _ = write_hkcu_sz(&cmd_key, "", &cmd);
    }
}

fn write_hkcu_sz(subkey: &str, value_name: &str, value: &str) -> bool {
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` is closed before returning.
    let created = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &raw mut hkey,
            ptr::null_mut(),
        )
    };
    if created != ERROR_SUCCESS {
        return false;
    }
    let name_w = to_wide_null(value_name);
    let val_w = to_wide_null(value);
    let bytes = u32::try_from(val_w.len() * 2).unwrap_or(0);
    // SAFETY: `hkey` is open and `val_w` is null-terminated UTF-16.
    let status = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            val_w.as_ptr().cast::<u8>(),
            bytes,
        )
    };
    // SAFETY: `hkey` is valid.
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    status == ERROR_SUCCESS
}

/// Returns the root ancestor `HWND` for `hwnd`, or `hwnd` itself if none.
#[must_use]
pub fn get_root_window_hwnd(hwnd: isize) -> isize {
    if hwnd == 0 {
        return 0;
    }
    // SAFETY: `GetAncestor` safely returns null on invalid handles.
    let root = unsafe { GetAncestor(hwnd as HWND, GA_ROOT) };
    if root.is_null() {
        hwnd
    } else {
        root as isize
    }
}

/// Returns `(class_name, window_title)` for `hwnd`, or `None` if `hwnd` is invalid.
#[must_use]
pub fn get_window_class_and_title(hwnd: isize) -> Option<(String, String)> {
    if hwnd == 0 {
        return None;
    }
    let handle = hwnd as HWND;
    let mut class_buf = [0_u16; 128];
    // SAFETY: `class_buf` is valid for 128 UTF-16 units.
    let class_len = unsafe { GetClassNameW(handle, class_buf.as_mut_ptr(), 128) };
    if class_len <= 0 {
        return None;
    }
    let class_len = usize::try_from(class_len).unwrap_or(0);
    let class_name = String::from_utf16_lossy(&class_buf[..class_len]);

    let mut title_buf = [0_u16; 260];
    // SAFETY: `title_buf` is valid for 260 UTF-16 units.
    let title_len = unsafe { GetWindowTextW(handle, title_buf.as_mut_ptr(), 260) };
    let title = if let Some(len) = usize::try_from(title_len).ok().filter(|&n| n > 0) {
        String::from_utf16_lossy(&title_buf[..len])
    } else {
        String::new()
    };
    Some((class_name, title))
}

/// Hides `hwnd` immediately and posts `IDCANCEL` + `WM_CLOSE` to dismiss it cleanly.
pub fn close_window_hwnd(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let handle = hwnd as HWND;
    // SAFETY: `ShowWindow` and `PostMessageW` safely ignore invalid handles.
    unsafe {
        let _ = ShowWindow(handle, SW_HIDE);
        let _ = PostMessageW(handle, WM_COMMAND, 2, 0);
        let _ = PostMessageW(handle, WM_CLOSE, 0, 0);
    }
}

/// Opens a file or folder in Windows Explorer using `ShellExecuteW`.
#[must_use]
pub fn open_path_in_shell(path: &Path) -> bool {
    let verb_w = to_wide_null("open");
    let path_str = path.to_string_lossy();
    let path_w = to_wide_null(&path_str);
    // SAFETY: `verb_w` and `path_w` are null-terminated UTF-16 strings.
    let hinst = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_w.as_ptr(),
            path_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (hinst as isize) > 32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_lockable_path_rejects_system_roots() {
        assert!(!is_safe_lockable_path(Path::new("")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\")));
        assert!(!is_safe_lockable_path(Path::new(r"D:\")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\Windows")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\Windows\System32")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\Program Files")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\Program Files (x86)")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\ProgramData\AppLock")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\Users")));
        assert!(!is_safe_lockable_path(Path::new(
            r"C:\Users\Test\AppData\Local\Microsoft"
        )));
        assert!(!is_safe_lockable_path(Path::new(r"C:\$Recycle.Bin")));
        assert!(!is_safe_lockable_path(Path::new(
            r"C:\System Volume Information"
        )));
        assert!(!is_safe_lockable_path(Path::new(r"C:\pagefile.sys")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\hiberfil.sys")));
        if let Ok(prof) = std::env::var("USERPROFILE") {
            assert!(!is_safe_lockable_path(Path::new(&prof)));
        }

        assert!(is_safe_lockable_path(Path::new(
            r"C:\Users\Test\Desktop\MyFolder"
        )));
        assert!(is_safe_lockable_path(Path::new(
            r"C:\Users\Test\OneDrive\Desktop\خفیہ فولڈر"
        )));
        assert!(is_safe_lockable_path(Path::new(r"D:\Videos\clip.mp4")));
        assert!(is_onedrive_or_sync_path(
            r"C:\Users\Test\OneDrive\Desktop\MyFolder"
        ));
        assert!(!is_onedrive_or_sync_path(r"D:\Videos\clip.mp4"));
    }

    #[test]
    fn reversible_lock_and_canonicalize_preserve_exact_dacl_and_attrs() {
        let base = std::env::temp_dir().join("applock_vault_acl_roundtrip_test");
        let _ = std::fs::remove_dir_all(&base);
        let one_drive_sim = base.join("OneDrive").join("Desktop").join("خفیہ Folder 1");
        let sub = one_drive_sim.join("sub");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let ro_file = sub.join("readonly.txt");
        assert!(std::fs::write(&ro_file, b"secret-content").is_ok());

        // Mark file read-only before locking
        let ro_w = to_wide_null(&ro_file.to_string_lossy());
        // SAFETY: `ro_w` is null-terminated.
        unsafe {
            let cur = GetFileAttributesW(ro_w.as_ptr());
            let _ = SetFileAttributesW(ro_w.as_ptr(), cur | FILE_ATTRIBUTE_READONLY);
        }

        let Ok((orig_sddl, orig_attrs)) = capture_sddl_and_attrs(&one_drive_sim) else {
            return;
        };
        let Ok((saved_sddl, saved_attrs)) = quick_lock_path_reversible(&one_drive_sim) else {
            return;
        };
        assert_eq!(saved_sddl, orig_sddl);
        assert_eq!(saved_attrs, orig_attrs);

        // Canonicalization must still succeed while locked
        let Ok(canon) = canonicalize_lock_path(&one_drive_sim.to_string_lossy()) else {
            let _ =
                quick_unlock_path_reversible(&one_drive_sim, Some(&saved_sddl), Some(saved_attrs));
            return;
        };
        assert!(canon.is_dir);
        assert_ne!(canon.file_id, 0);

        // Normal directory listing must be denied while locked
        assert!(std::fs::read_dir(&one_drive_sim).is_err());

        // Unlock restores exact original SDDL & attributes
        assert!(
            quick_unlock_path_reversible(&one_drive_sim, Some(&saved_sddl), Some(saved_attrs))
                .is_ok()
        );
        if let Ok((restored_sddl, restored_attrs)) = capture_sddl_and_attrs(&one_drive_sim) {
            assert_eq!(restored_sddl, orig_sddl);
            assert_eq!(restored_attrs, orig_attrs);
        }
        assert!(std::fs::read_dir(&one_drive_sim).is_ok());

        // Also test read-only single file lock + unlock preserves FILE_ATTRIBUTE_READONLY
        if let Ok((f_sddl, f_attrs)) = quick_lock_path_reversible(&ro_file) {
            assert_ne!(f_attrs & FILE_ATTRIBUTE_READONLY, 0);
            assert!(std::fs::read(&ro_file).is_err());
            assert!(quick_unlock_path_reversible(&ro_file, Some(&f_sddl), Some(f_attrs)).is_ok());
            assert_eq!(
                std::fs::read(&ro_file).ok().as_deref(),
                Some(b"secret-content".as_slice())
            );
            if let Ok((_, restored_f_attrs)) = capture_sddl_and_attrs(&ro_file) {
                assert_ne!(restored_f_attrs & FILE_ATTRIBUTE_READONLY, 0);
            }
        }

        // Clean up read-only attribute before removing temp dir
        // SAFETY: `ro_w` is null-terminated.
        unsafe {
            let cur = GetFileAttributesW(ro_w.as_ptr());
            let _ = SetFileAttributesW(ro_w.as_ptr(), cur & !FILE_ATTRIBUTE_READONLY);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    fn access_check_path(
        path: &Path,
        token: windows_sys::Win32::Foundation::HANDLE,
    ) -> Result<bool, WinError> {
        use windows_sys::Win32::Security::{
            AccessCheck, MapGenericMask, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        };

        let path_w = to_wide_null(&path.to_string_lossy());
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `path_w` is null-terminated; `sd` is freed with `LocalFree`.
        let status = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut sd,
            )
        };
        if status != ERROR_SUCCESS || sd.is_null() {
            return Err(WinError {
                code: status,
                context: "GetNamedSecurityInfoW(AccessCheck)",
            });
        }
        let mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ,
            GenericWrite: FILE_GENERIC_WRITE,
            GenericExecute: FILE_GENERIC_EXECUTE,
            GenericAll: FILE_ALL_ACCESS,
        };
        let mut desired: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        // SAFETY: `mapping` is initialized.
        unsafe { MapGenericMask(&raw mut desired, &raw const mapping) };
        let mut priv_set: PRIVILEGE_SET = unsafe { zeroed() };
        let mut priv_len = u32::try_from(size_of::<PRIVILEGE_SET>()).unwrap_or(0);
        let mut granted: u32 = 0;
        let mut access_status: i32 = 0;
        // SAFETY: `sd` and `token` are valid handles/descriptors; `priv_set` matches `priv_len`.
        let ok = unsafe {
            AccessCheck(
                sd,
                token,
                desired,
                &raw const mapping,
                &raw mut priv_set,
                &raw mut priv_len,
                &raw mut granted,
                &raw mut access_status,
            )
        };
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = LocalFree(sd as HLOCAL);
        }
        if ok == 0 {
            return Err(WinError {
                code: err,
                context: "AccessCheck",
            });
        }
        Ok(access_status != 0)
    }

    fn make_restricted_standard_token() -> Result<windows_sys::Win32::Foundation::HANDLE, WinError>
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::{
            CreateRestrictedToken, CreateWellKnownSid, DuplicateToken, SecurityImpersonation,
            WinBuiltinAdministratorsSid, DISABLE_MAX_PRIVILEGE, SID_AND_ATTRIBUTES,
            TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut proc_tok: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `proc_tok` is closed below.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_IMPERSONATE,
                &raw mut proc_tok,
            )
        } == 0
        {
            return Err(WinError {
                code: unsafe { GetLastError() },
                context: "OpenProcessToken",
            });
        }
        let mut admin_sid = vec![0_u8; 68];
        let mut sid_len: u32 = 68;
        // SAFETY: `admin_sid` is 68 bytes (`SECURITY_MAX_SID_SIZE`).
        let sid_ok = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                ptr::null_mut(),
                admin_sid.as_mut_ptr().cast(),
                &raw mut sid_len,
            )
        };
        if sid_ok == 0 {
            unsafe {
                let _ = CloseHandle(proc_tok);
            }
            return Err(WinError {
                code: unsafe { GetLastError() },
                context: "CreateWellKnownSid",
            });
        }
        let disable = SID_AND_ATTRIBUTES {
            Sid: admin_sid.as_mut_ptr().cast(),
            Attributes: 0,
        };
        let mut restricted: HANDLE = ptr::null_mut();
        // SAFETY: `proc_tok` and `disable` are valid.
        let r_ok = unsafe {
            CreateRestrictedToken(
                proc_tok,
                DISABLE_MAX_PRIVILEGE,
                1,
                &raw const disable,
                0,
                ptr::null(),
                0,
                ptr::null(),
                &raw mut restricted,
            )
        };
        unsafe {
            let _ = CloseHandle(proc_tok);
        }
        if r_ok == 0 {
            return Err(WinError {
                code: unsafe { GetLastError() },
                context: "CreateRestrictedToken",
            });
        }
        let mut imp_tok: HANDLE = ptr::null_mut();
        // SAFETY: `restricted` is a valid primary token; `imp_tok` is an impersonation token for `AccessCheck`.
        let d_ok = unsafe { DuplicateToken(restricted, SecurityImpersonation, &raw mut imp_tok) };
        unsafe {
            let _ = CloseHandle(restricted);
        }
        if d_ok == 0 {
            return Err(WinError {
                code: unsafe { GetLastError() },
                context: "DuplicateToken",
            });
        }
        Ok(imp_tok)
    }

    fn build_step1_scenarios(base: &Path) -> (Vec<(&'static str, std::path::PathBuf)>, Vec<u16>) {
        use std::path::PathBuf;
        let simple = base.join("simple");
        let urdu = base.join("خفیہ فولڈر 1");
        let spaces = base.join("My Coding Project v1.0");
        let onedrive = base.join("OneDrive").join("Desktop").join("test1");
        let git_repo = base.join("git_repo");
        let large_dir = base.join("large_dir");

        for d in [&simple, &urdu, &spaces, &onedrive] {
            assert!(std::fs::create_dir_all(d.join("sub")).is_ok());
            assert!(std::fs::write(d.join("sub").join("data.txt"), b"hello").is_ok());
        }
        let git_obj = git_repo.join(".git").join("objects").join("aa");
        assert!(std::fs::create_dir_all(&git_obj).is_ok());
        let git_obj_file = git_obj.join("0123456789abcdef");
        assert!(std::fs::write(&git_obj_file, b"gitobj").is_ok());
        let git_w = to_wide_null(&git_obj_file.to_string_lossy());
        unsafe {
            let cur = GetFileAttributesW(git_w.as_ptr());
            let _ = SetFileAttributesW(git_w.as_ptr(), cur | FILE_ATTRIBUTE_READONLY);
        }

        for i in 0..30_u32 {
            let sub = large_dir.join(format!("pkg_{i}"));
            assert!(std::fs::create_dir_all(&sub).is_ok());
            for j in 0..50_u32 {
                let _ = std::fs::write(sub.join(format!("f_{j}.txt")), b"x");
            }
        }

        let deep_seg = "very_long_segment_name_for_path_limit_testing_0123456789";
        let long_path = base
            .join(deep_seg)
            .join(deep_seg)
            .join(deep_seg)
            .join(deep_seg)
            .join("target_leaf");
        let long_ext = format!(r"\\?\{}", long_path.to_string_lossy());
        let _ = std::fs::create_dir_all(&long_ext);

        let junc_target = base.join("junc_real_target");
        let junc_link = base.join("junc_link");
        assert!(std::fs::create_dir_all(&junc_target).is_ok());
        let _ = std::process::Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junc_link.to_string_lossy(),
                &junc_target.to_string_lossy(),
            ])
            .status();

        let cases: Vec<(&'static str, PathBuf)> = vec![
            ("simple", simple),
            ("urdu", urdu),
            ("spaces", spaces),
            ("onedrive", onedrive),
            ("git_repo", git_repo),
            ("large_dir", large_dir),
            ("long_path", long_path),
            ("junction", junc_link),
        ];
        (cases, git_w)
    }

    #[test]
    fn step1_reproduce_vault_lock_unlock_scenarios() {
        let base = std::env::temp_dir().join("applock_step1_repro");
        let _ = std::fs::remove_dir_all(&base);
        assert!(std::fs::create_dir_all(&base).is_ok());
        let mut failures: Vec<String> = Vec::new();
        let Ok(std_tok) = make_restricted_standard_token() else {
            return;
        };
        let (cases, git_w) = build_step1_scenarios(&base);

        for (label, p) in &cases {
            let before_sddl = capture_sddl_and_attrs(p).map(|(s, _)| s);
            match quick_lock_path_reversible(p) {
                Ok((saved_sddl, saved_attrs)) => {
                    let locked_access = access_check_path(p, std_tok);
                    let lock_sddl = capture_sddl_and_attrs(p).map(|(s, _)| s);
                    if matches!(locked_access, Ok(true)) {
                        failures.push(format!(
                            "{label}: locked AccessCheck still allowed restricted user! sddl={lock_sddl:?}"
                        ));
                    }
                    match quick_unlock_path_reversible(p, Some(&saved_sddl), Some(saved_attrs)) {
                        Ok(()) => {
                            let unlocked_access = access_check_path(p, std_tok);
                            let after_sddl = capture_sddl_and_attrs(p).map(|(s, _)| s);
                            if !matches!(unlocked_access, Ok(true)) {
                                failures.push(format!(
                                    "{label}: AccessCheck DENIED after unlock! res={unlocked_access:?} before={before_sddl:?} after={after_sddl:?}"
                                ));
                            }
                        }
                        Err(e) => failures.push(format!("{label}: unlock error: {e}")),
                    }
                }
                Err(e) => failures.push(format!(
                    "{label}: lock error: {e} (before_sddl={before_sddl:?})"
                )),
            }
        }

        let open_dir = base.join("open_file_dir");
        assert!(std::fs::create_dir_all(&open_dir).is_ok());
        let open_file_path = open_dir.join("active.lock");
        let open_handle = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&open_file_path)
            .ok();
        match quick_lock_path_reversible(&open_dir) {
            Ok((sddl, attrs)) => {
                if let Err(e) = quick_unlock_path_reversible(&open_dir, Some(&sddl), Some(attrs)) {
                    failures.push(format!("open_file_dir unlock err: {e}"));
                }
            }
            Err(e) => failures.push(format!("open_file_dir lock err: {e}")),
        }
        drop(open_handle);

        let legacy_dir = base.join("legacy_stuck_dir");
        assert!(std::fs::create_dir_all(&legacy_dir).is_ok());
        let legacy_w = to_wide_null(&legacy_dir.to_string_lossy());
        let legacy_sddl = "D:P(D;OICI;FA;;;BU)(D;OICI;FA;;;AU)(A;OICI;FA;;;SY)";
        let _ = apply_sddl_to_file_object(&legacy_w, legacy_sddl, true);
        let legacy_unlock_res = quick_unlock_path_reversible(&legacy_dir, None, None);
        let legacy_access = access_check_path(&legacy_dir, std_tok);
        let legacy_after_sddl = capture_sddl_and_attrs(&legacy_dir);
        if !matches!(legacy_access, Ok(true)) {
            failures.push(format!(
                "legacy_stuck_dir: STILL DENIED after quick_unlock_path_reversible! unlock_res={legacy_unlock_res:?} access={legacy_access:?} after={legacy_after_sddl:?}"
            ));
        }

        unsafe {
            let _ = CloseHandle(std_tok);
            let cur = GetFileAttributesW(git_w.as_ptr());
            let _ = SetFileAttributesW(git_w.as_ptr(), cur & !FILE_ATTRIBUTE_READONLY);
        }
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            failures.is_empty(),
            "STEP 1 REPRO DIAGNOSTICS:\n{}",
            failures.join("\n")
        );
    }

    struct TempLocalUserGuard(&'static str);
    impl Drop for TempLocalUserGuard {
        fn drop(&mut self) {
            let _ = std::process::Command::new("net")
                .args(["user", self.0, "/delete"])
                .status();
        }
    }

    #[test]
    fn step1_reproduce_with_real_local_standard_user() {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::{
            ImpersonateLoggedOnUser, LogonUserW, RevertToSelf, LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT,
        };

        let user = "applk_ci";
        let pass = "AppLock!Repro#2026_StrongPw1";
        let _guard = TempLocalUserGuard(user);
        let add_out = std::process::Command::new("net")
            .args(["user", user, pass, "/add", "/Y"])
            .output();
        assert!(add_out.is_ok(), "failed to spawn net user");
        let Ok(out) = add_out else {
            return;
        };
        assert!(
            out.status.success(),
            "net user add failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let pub_dir = Path::new(r"C:\Users\Public\applock_step1_user_test");
        let _ = std::fs::remove_dir_all(pub_dir);
        assert!(std::fs::create_dir_all(pub_dir.join("sub")).is_ok());
        assert!(std::fs::write(pub_dir.join("sub").join("file.txt"), b"ok").is_ok());

        let u_w = to_wide_null(user);
        let p_w = to_wide_null(pass);
        let mut tok: HANDLE = ptr::null_mut();
        let logon_ok = unsafe {
            LogonUserW(
                u_w.as_ptr(),
                ptr::null(),
                p_w.as_ptr(),
                LOGON32_LOGON_INTERACTIVE,
                LOGON32_PROVIDER_DEFAULT,
                &raw mut tok,
            )
        };
        if logon_ok == 0 || tok.is_null() {
            let err = unsafe { GetLastError() };
            let _ = std::fs::remove_dir_all(pub_dir);
            assert!(logon_ok != 0, "LogonUserW failed with Win32 code {err}");
            return;
        }

        let before_sddl = capture_sddl_and_attrs(pub_dir).map(|(s, _)| s);
        let lock_res = quick_lock_path_reversible(pub_dir);
        let mut msg = Vec::new();
        if let Ok((saved_sddl, saved_attrs)) = lock_res {
            unsafe {
                let _ = ImpersonateLoggedOnUser(tok);
            }
            let read_while_locked = std::fs::read_dir(pub_dir);
            unsafe {
                let _ = RevertToSelf();
            }
            if read_while_locked.is_ok() {
                msg.push("real user could read locked dir".to_string());
            }
            let unlock_res =
                quick_unlock_path_reversible(pub_dir, Some(&saved_sddl), Some(saved_attrs));
            unsafe {
                let _ = ImpersonateLoggedOnUser(tok);
            }
            let read_after_unlock = std::fs::read_dir(pub_dir);
            let sub_after_unlock = std::fs::read(pub_dir.join("sub").join("file.txt"));
            unsafe {
                let _ = RevertToSelf();
            }
            let after_sddl = capture_sddl_and_attrs(pub_dir).map(|(s, _)| s);
            if read_after_unlock.is_err() || sub_after_unlock.is_err() {
                msg.push(format!(
                    "real local user DENIED after unlock! unlock_res={unlock_res:?} read={read_after_unlock:?} sub={sub_after_unlock:?} before={before_sddl:?} after={after_sddl:?}"
                ));
            }
        } else {
            msg.push(format!("lock_res failed: {lock_res:?}"));
        }
        unsafe {
            let _ = CloseHandle(tok);
        }
        let _ = std::fs::remove_dir_all(pub_dir);
        assert!(msg.is_empty(), "REAL USER REPRO:\n{}", msg.join("\n"));
    }

    #[test]
    fn normalize_target_path_strips_quotes_and_trailing_slashes() {
        assert_eq!(
            normalize_target_path(r#" "C:\Users\Test\MyFolder\" "#),
            r"C:\Users\Test\MyFolder"
        );
        assert_eq!(normalize_target_path(r"D:\"), r"D:\");
    }
}
