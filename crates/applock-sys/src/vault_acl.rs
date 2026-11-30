//! NTFS Quick Lock (ACL deny + Hidden/System attributes), native file/folder pickers,
//! and Explorer right-click shell verb registration (`FR-VAULT-01`, `FR-VAULT-02`).

use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_SUCCESS, HLOCAL, HWND, MAX_PATH,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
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
    GetClassNameW, GetWindowTextW, PostMessageW, SW_SHOWNORMAL, WM_CLOSE,
};

use crate::{to_wide_null, WinError};

/// SDDL string revision (`SDDL_REVISION_1`).
const SDDL_REVISION_1: u32 = 1;

/// Blocks Read/Write/Execute/Delete for interactive users (`BU`, `AU`) while keeping `SYSTEM` (`SY`)
/// full control and leaving `WRITE_DAC` undenied so `quick_unlock_path` can always restore the DACL.
const SDDL_QUICK_LOCK: &str = "D:P(D;OICI;GRGWGXSD;;;BU)(D;OICI;GRGWGXSD;;;AU)(A;OICI;FA;;;SY)";
/// Restores normal inherited access for `SYSTEM`, `Administrators`, and `Authenticated Users`.
const SDDL_QUICK_UNLOCK: &str = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;AU)";

/// Validates that `path` is not empty, not a drive root, and not a protected Windows/AppLock directory.
#[must_use]
pub fn is_safe_lockable_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() <= 3 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(":\\") || lower.ends_with(":/") {
        return false;
    }
    let blocked_prefixes = [
        r"c:\windows",
        r"c:\program files\applock",
        r"c:\programdata\applock",
    ];
    !blocked_prefixes
        .iter()
        .any(|b| lower == *b || lower.starts_with(&format!(r"{b}\")))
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

/// Applies NTFS Quick Lock (`SYSTEM`-only DACL + Hidden/System attributes) to `path`.
///
/// # Errors
/// Returns `WinError` if the path is unsafe/missing or if Win32 ACL/attribute APIs fail.
pub fn quick_lock_path(path: &Path) -> Result<(), WinError> {
    if !is_safe_lockable_path(path) {
        return Err(WinError {
            code: 5,
            context: "unsafe lock target path",
        });
    }
    let path_str = path.to_string_lossy();
    let path_w = to_wide_null(&path_str);

    apply_sddl_to_file_object(&path_w, SDDL_QUICK_LOCK, true)?;

    // SAFETY: `path_w` is null-terminated.
    let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES {
        // SAFETY: `path_w` is null-terminated; `SetFileAttributesW` applies hidden+system flags.
        let _ = unsafe {
            SetFileAttributesW(
                path_w.as_ptr(),
                attrs | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
            )
        };
    }
    Ok(())
}

/// Removes NTFS Quick Lock from `path`, restoring inherited user access and visibility.
///
/// # Errors
/// Returns `WinError` if Win32 ACL or attribute restoration fails.
pub fn quick_unlock_path(path: &Path) -> Result<(), WinError> {
    let path_str = path.to_string_lossy();
    let path_w = to_wide_null(&path_str);

    apply_sddl_to_file_object(&path_w, SDDL_QUICK_UNLOCK, false)?;

    // SAFETY: `path_w` is null-terminated.
    let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES {
        let cleaned = attrs & !(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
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

/// Posts `WM_CLOSE` to `hwnd` to dismiss a window cleanly without blocking.
pub fn close_window_hwnd(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    // SAFETY: `PostMessageW` safely ignores invalid handles.
    unsafe {
        let _ = PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0);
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
        assert!(!is_safe_lockable_path(Path::new(r"C:\Windows")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\Windows\System32")));
        assert!(!is_safe_lockable_path(Path::new(r"C:\ProgramData\AppLock")));
        assert!(is_safe_lockable_path(Path::new(
            r"C:\Users\Test\Documents\Private"
        )));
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
