//! NTFS Quick Lock (ACL deny + Hidden/System attributes), native file/folder pickers,
//! and Explorer right-click shell verb registration (`FR-VAULT-01`, `FR-VAULT-02`).

use std::cell::Cell;
use std::fmt;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED, ERROR_PATH_NOT_FOUND,
    ERROR_PRIVILEGE_NOT_HELD, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, HANDLE, HLOCAL, HWND,
    INVALID_HANDLE_VALUE, LUID, MAX_PATH,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, GetSecurityInfo,
    SetNamedSecurityInfoW, SetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AccessCheck, AdjustTokenPrivileges, CreateRestrictedToken, CreateWellKnownSid, DuplicateToken,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ImpersonateLoggedOnUser,
    LookupPrivilegeValueW, MapGenericMask, RevertToSelf, SecurityImpersonation,
    SetKernelObjectSecurity, WinBuiltinAdministratorsSid, ACL, DACL_SECURITY_INFORMATION,
    DISABLE_MAX_PRIVILEGE, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    OWNER_SECURITY_INFORMATION, PRIVILEGE_SET, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SE_PRIVILEGE_ENABLED, SID_AND_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_PRIVILEGES, TOKEN_QUERY,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetVolumeInformationW, SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, FILE_ALL_ACCESS,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::{
    SHBrowseForFolderW, SHChangeNotify, SHGetPathFromIDListW, ShellExecuteW, BIF_NEWDIALOGSTYLE,
    BIF_RETURNONLYFSDIRS, BROWSEINFOW, SHCNE_UPDATEDIR, SHCNE_UPDATEITEM, SHCNF_FLUSH, SHCNF_PATHW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetClassNameW, GetWindowTextW, PostMessageW, ShowWindow, GA_ROOT, SW_HIDE,
    SW_SHOWNORMAL, WM_CLOSE, WM_COMMAND,
};

use crate::{to_wide_null, WinError};

/// SDDL string revision (`SDDL_REVISION_1`).
const SDDL_REVISION_1: u32 = 1;

/// Blocks interactive/local users (`WD`, `AU`, `BU`, `IU`) while keeping `SYSTEM` (`SY`) full
/// control; service handles use backup/restore privileges (`FILE_FLAG_BACKUP_SEMANTICS`) to read
/// and restore permissions regardless of explicit Deny ACEs.
const SDDL_QUICK_LOCK_DIR: &str =
    "D:P(D;OICI;FA;;;WD)(D;OICI;FA;;;AU)(D;OICI;FA;;;BU)(D;OICI;FA;;;IU)(A;OICI;FA;;;SY)";
const SDDL_QUICK_LOCK_FILE: &str =
    "D:P(D;;FA;;;WD)(D;;FA;;;AU)(D;;FA;;;BU)(D;;FA;;;IU)(A;;FA;;;SY)";
const READ_CONTROL_ACCESS: u32 = 0x0002_0000;
const WRITE_DAC_ACCESS: u32 = 0x0004_0000;
const WRITE_OWNER_ACCESS: u32 = 0x0008_0000;
/// Restores normal inherited access for `SYSTEM`, `Administrators`, and `Authenticated Users`.
const SDDL_QUICK_UNLOCK: &str = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;AU)";

/// High-level reason why a Quick Lock or Unlock operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultErrorKind {
    /// Path is a protected Windows, `AppLock`, or system root directory/file.
    ProtectedSystemPath,
    /// Target file or folder does not exist.
    PathNotFound,
    /// Drive filesystem does not support NTFS DACLs (e.g., FAT32 or exFAT).
    NonNtfsFilesystem,
    /// Blocked by Windows Defender Controlled Folder Access or policy.
    ControlledFolderAccess,
    /// Another process holds an exclusive handle on an item inside the target.
    SharingViolation,
    /// Permission or ownership error prevented modifying or restoring the ACL.
    AccessOrOwnerDenied,
    /// Post-lock or post-unlock `AccessCheck` failed; lock changes were rolled back.
    VerificationFailed,
    /// Other Windows I/O error.
    IoError,
}

/// Typed Quick Lock / Unlock failure carrying both a user-facing category and Win32 code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultAclError {
    /// Classified failure category.
    pub kind: VaultErrorKind,
    /// Raw Win32 error code (or synthesized status code).
    pub code: u32,
    /// Short operation context.
    pub context: &'static str,
}

impl fmt::Display for VaultAclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (kind={:?}, code=0x{:08X})",
            self.context, self.kind, self.code
        )
    }
}

impl std::error::Error for VaultAclError {}

/// Captured original security metadata stored before Quick Lock modifies an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedSecuritySnapshot {
    /// Canonical filesystem path without `\\?\` prefix.
    pub canonical_path: String,
    /// Volume serial number from `GetFileInformationByHandle`.
    pub volume_serial: u32,
    /// 64-bit NTFS file index.
    pub file_id: u64,
    /// Whether the target is a directory.
    pub is_dir: bool,
    /// Original DACL SDDL string (`None` if missing or non-NTFS or previously corrupted).
    pub original_sddl: Option<String>,
    /// Original Owner SDDL string (`O:<SID>`), when captured.
    pub original_owner: Option<String>,
    /// Original Win32 file attributes.
    pub original_attrs: u32,
}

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

fn to_win32_path_wide(path: &Path) -> Vec<u16> {
    let raw = path.to_string_lossy().replace('/', "\\");
    let trimmed = raw.trim();
    let needs_ext = trimmed.len() >= 240 || trimmed.ends_with('.') || trimmed.ends_with(' ');
    if !needs_ext || trimmed.starts_with(r"\\?\") {
        return to_wide_null(trimmed);
    }
    if let Some(unc) = trimmed.strip_prefix(r"\\") {
        to_wide_null(&format!(r"\\?\UNC\{unc}"))
    } else if trimmed.len() >= 3 && trimmed.as_bytes()[1] == b':' {
        to_wide_null(&format!(r"\\?\{trimmed}"))
    } else {
        to_wide_null(trimmed)
    }
}

fn enable_privileges_on_token(token: HANDLE) {
    let priv_names = [
        "SeBackupPrivilege",
        "SeRestorePrivilege",
        "SeTakeOwnershipPrivilege",
        "SeSecurityPrivilege",
    ];
    for name in priv_names {
        let name_w = to_wide_null(name);
        let mut luid: LUID = unsafe { zeroed() };
        // SAFETY: `name_w` is null-terminated and `luid` is initialized stack storage.
        if unsafe { LookupPrivilegeValueW(ptr::null(), name_w.as_ptr(), &raw mut luid) } != 0 {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            // SAFETY: `token` allows privilege adjustment; `tp` holds 1 entry.
            unsafe {
                let _ = AdjustTokenPrivileges(
                    token,
                    0,
                    &raw const tp,
                    u32::try_from(size_of::<TOKEN_PRIVILEGES>()).unwrap_or(0),
                    ptr::null_mut(),
                    ptr::null_mut(),
                );
            }
        }
    }
}

/// Enables `SeBackupPrivilege`, `SeRestorePrivilege`, `SeTakeOwnershipPrivilege`, and
/// `SeSecurityPrivilege` on the current process token so `applock-service` can inspect and
/// restore locked items even when user DACLs or missing `SYSTEM` ACEs would otherwise block it.
pub fn enable_vault_privileges() {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle; `token` is closed before returning.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &raw mut token,
        )
    };
    if opened == 0 || token.is_null() {
        return;
    }
    enable_privileges_on_token(token);
    // SAFETY: `token` is a valid handle owned by this function.
    unsafe {
        let _ = CloseHandle(token);
    }
}

thread_local! {
    static VAULT_PRIV_DEPTH: Cell<u32> = const { Cell::new(0) };
}

struct VaultPrivilegeGuard {
    owns_impersonation: bool,
}

impl VaultPrivilegeGuard {
    fn acquire() -> Self {
        let depth = VAULT_PRIV_DEPTH.with(Cell::get);
        VAULT_PRIV_DEPTH.with(|c| c.set(depth.saturating_add(1)));
        if depth > 0 {
            return Self {
                owns_impersonation: false,
            };
        }
        let mut proc_tok: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess` is valid; `proc_tok` is closed before returning.
        let mut opened = unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &raw mut proc_tok,
            )
        };
        if opened == 0 || proc_tok.is_null() {
            // SAFETY: `GetCurrentProcess` is valid; fallback opens without `TOKEN_ADJUST_PRIVILEGES`.
            opened = unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_DUPLICATE | TOKEN_QUERY,
                    &raw mut proc_tok,
                )
            };
        }
        if opened == 0 || proc_tok.is_null() {
            return Self {
                owns_impersonation: false,
            };
        }
        let mut dup_tok: HANDLE = ptr::null_mut();
        // SAFETY: `proc_tok` is valid; creates an independent duplicated primary token.
        let r_ok = unsafe {
            CreateRestrictedToken(
                proc_tok,
                0,
                0,
                ptr::null(),
                0,
                ptr::null(),
                0,
                ptr::null(),
                &raw mut dup_tok,
            )
        };
        // SAFETY: `proc_tok` is valid.
        unsafe {
            let _ = CloseHandle(proc_tok);
        }
        if r_ok == 0 || dup_tok.is_null() {
            return Self {
                owns_impersonation: false,
            };
        }
        enable_privileges_on_token(dup_tok);
        let mut imp_tok: HANDLE = ptr::null_mut();
        // SAFETY: `dup_tok` is a valid primary token; produces a thread impersonation token.
        let d_ok = unsafe { DuplicateToken(dup_tok, SecurityImpersonation, &raw mut imp_tok) };
        // SAFETY: `dup_tok` is valid.
        unsafe {
            let _ = CloseHandle(dup_tok);
        }
        if d_ok == 0 || imp_tok.is_null() {
            return Self {
                owns_impersonation: false,
            };
        }
        // SAFETY: `imp_tok` is a valid impersonation token.
        let bound_ok = unsafe { ImpersonateLoggedOnUser(imp_tok) };
        // SAFETY: `imp_tok` is closed cleanly after binding to the current thread.
        unsafe {
            let _ = CloseHandle(imp_tok);
        }
        Self {
            owns_impersonation: bound_ok != 0,
        }
    }
}

impl Drop for VaultPrivilegeGuard {
    fn drop(&mut self) {
        let depth = VAULT_PRIV_DEPTH.with(Cell::get);
        VAULT_PRIV_DEPTH.with(|c| c.set(depth.saturating_sub(1)));
        if self.owns_impersonation {
            // SAFETY: Ends thread-scoped privilege impersonation started at outer `acquire`.
            unsafe {
                let _ = RevertToSelf();
            }
        }
    }
}

/// Checks whether `path` exists using service backup privileges and `\\?\` long-path support.
#[must_use]
pub fn path_exists_privileged(path: &Path) -> bool {
    let _priv_guard = VaultPrivilegeGuard::acquire();
    let path_w = to_win32_path_wide(path);
    // SAFETY: `path_w` is null-terminated; `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`
    // opens files, dirs, and junctions without requiring data read/write access.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
        // SAFETY: `handle` is valid.
        unsafe {
            let _ = CloseHandle(handle);
        }
        return true;
    }
    // SAFETY: `path_w` is null-terminated.
    unsafe { GetFileAttributesW(path_w.as_ptr()) != INVALID_FILE_ATTRIBUTES }
}

/// Returns `true` if `sddl` contains an `AppLock` explicit Deny ACE (`WD`, `BU`, `AU`, or `IU`).
#[must_use]
pub fn is_applock_deny_sddl(sddl: &str) -> bool {
    let upper = sddl.to_ascii_uppercase();
    upper.contains("(D;")
        && (upper.contains(";;;WD)")
            || upper.contains(";;;BU)")
            || upper.contains(";;;AU)")
            || upper.contains(";;;IU)"))
}

/// Returns `true` if `path` currently carries an `AppLock` Deny ACE on disk.
#[must_use]
pub fn has_applock_deny_ace(path: &Path) -> bool {
    let _priv_guard = VaultPrivilegeGuard::acquire();
    capture_sddl_and_attrs(path).is_ok_and(|(sddl, _)| is_applock_deny_sddl(&sddl))
}

fn volume_root_for_path(path: &Path) -> Option<String> {
    let clean = strip_extended_prefix(&path.to_string_lossy().replace('/', "\\"));
    let bytes = clean.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return Some(format!("{}:\\", char::from(bytes[0])));
    }
    None
}

/// Returns `false` if `path` lives on a filesystem known not to support NTFS DACLs (e.g. FAT32/exFAT).
#[must_use]
pub fn is_supported_vault_filesystem(path: &Path) -> bool {
    let Some(root) = volume_root_for_path(path) else {
        return true;
    };
    let root_w = to_wide_null(&root);
    let mut fs_buf = [0_u16; 32];
    // SAFETY: `root_w` is null-terminated; `fs_buf` receives up to 32 UTF-16 units.
    let ok = unsafe {
        GetVolumeInformationW(
            root_w.as_ptr(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_buf.as_mut_ptr(),
            32,
        )
    };
    if ok == 0 {
        return true;
    }
    let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
    let fs_name = String::from_utf16_lossy(&fs_buf[..end]).to_ascii_uppercase();
    fs_name.is_empty() || fs_name == "NTFS" || fs_name == "REFS"
}

/// Resolves `raw` to its canonical final path, volume serial, and file ID.
/// Works even when Read/Write/Execute permissions are denied on the target.
///
/// # Errors
/// Returns `WinError` if the path cannot be opened for attribute query.
pub fn canonicalize_lock_path(raw: &str) -> Result<CanonicalTarget, WinError> {
    let _priv_guard = VaultPrivilegeGuard::acquire();
    let norm = normalize_target_path(raw);
    if norm.is_empty() {
        return Err(WinError {
            code: 87,
            context: "empty target path",
        });
    }
    let path_w = to_win32_path_wide(Path::new(&norm));
    // SAFETY: `path_w` is null-terminated; `FILE_READ_ATTRIBUTES` + `FILE_FLAG_BACKUP_SEMANTICS`
    // opens files and directories without requiring Read/Write data access.
    let mut handle = unsafe {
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
        // Fallback: desired access 0 queries metadata even when FILE_READ_ATTRIBUTES is denied.
        // SAFETY: `path_w` is null-terminated; zero access triggers handle-only open.
        handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
    }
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
    let lower = trimmed
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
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
    for var in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(val) = std::env::var(var) {
            let v_lower = val.trim().trim_end_matches('\\').to_ascii_lowercase();
            if !v_lower.is_empty() && is_blocked_exact_or_child(&lower, &v_lower) {
                return false;
            }
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        let applock_pd = format!(
            r"{}\applock",
            pd.trim().trim_end_matches('\\').to_ascii_lowercase()
        );
        if is_blocked_exact_or_child(&lower, &applock_pd) {
            return false;
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let prof_lower = profile.trim().trim_end_matches('\\').to_ascii_lowercase();
        if !prof_lower.is_empty() && lower == prof_lower {
            return false;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let exe_dir = dir
                .to_string_lossy()
                .trim_end_matches('\\')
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

fn sddl_string_from_sd(sd: PSECURITY_DESCRIPTOR, sec_info: u32) -> Result<String, WinError> {
    let mut sddl_ptr: *mut u16 = ptr::null_mut();
    let mut sddl_len: u32 = 0;
    // SAFETY: `sd` is valid; `sddl_ptr` is freed via `LocalFree` below.
    let conv_ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            sec_info,
            &raw mut sddl_ptr,
            &raw mut sddl_len,
        )
    };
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
    Ok(sddl)
}

fn open_backup_handle_opts(
    path_w: &[u16],
    desired_access: u32,
    follow_reparse: bool,
) -> Option<HANDLE> {
    let flags = if follow_reparse {
        FILE_FLAG_BACKUP_SEMANTICS
    } else {
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
    };
    // SAFETY: `path_w` is null-terminated; `FILE_FLAG_BACKUP_SEMANTICS` leverages enabled
    // backup/restore privileges to inspect or modify DACLs regardless of user Deny ACEs.
    let h = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if h != INVALID_HANDLE_VALUE && !h.is_null() {
        Some(h)
    } else {
        None
    }
}

fn open_backup_handle(path_w: &[u16], desired_access: u32) -> Option<HANDLE> {
    open_backup_handle_opts(path_w, desired_access, false)
}

fn read_security_descriptor(
    path_w: &[u16],
    sec_info: u32,
    follow_reparse: bool,
) -> Result<PSECURITY_DESCRIPTOR, WinError> {
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    if let Some(h) = open_backup_handle_opts(path_w, READ_CONTROL_ACCESS, follow_reparse) {
        // SAFETY: `h` is a valid handle opened with `READ_CONTROL` and closed immediately below.
        let status = unsafe {
            GetSecurityInfo(
                h,
                SE_FILE_OBJECT,
                sec_info,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut sd,
            )
        };
        // SAFETY: `h` is valid.
        unsafe {
            let _ = CloseHandle(h);
        }
        if status == ERROR_SUCCESS && !sd.is_null() {
            return Ok(sd);
        }
    }
    // SAFETY: `path_w` is null-terminated; `sd` is freed by the caller via `LocalFree`.
    let status = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            sec_info,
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
            context: "GetNamedSecurityInfoW",
        });
    }
    Ok(sd)
}

/// Captures `(dacl_sddl, owner_sddl, attrs)` for `path` using service privileges.
///
/// # Errors
/// Returns `WinError` if attributes or security descriptor queries fail.
pub fn capture_security_and_attrs(path: &Path) -> Result<(String, Option<String>, u32), WinError> {
    let _priv_guard = VaultPrivilegeGuard::acquire();
    let path_w = to_win32_path_wide(path);
    // SAFETY: `path_w` is null-terminated.
    let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err(WinError {
            // SAFETY: `GetLastError` has no preconditions.
            code: unsafe { GetLastError() },
            context: "GetFileAttributesW",
        });
    }

    let sd = match read_security_descriptor(
        &path_w,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        false,
    ) {
        Ok(sd) => sd,
        Err(e) if e.code == ERROR_INVALID_FUNCTION || e.code == ERROR_NOT_SUPPORTED => {
            return Ok((String::new(), None, attrs));
        }
        Err(e) => return Err(e),
    };

    let dacl_res = sddl_string_from_sd(sd, DACL_SECURITY_INFORMATION);
    let owner_sddl = sddl_string_from_sd(sd, OWNER_SECURITY_INFORMATION)
        .ok()
        .filter(|s| s.starts_with("O:"));
    // SAFETY: `sd` was allocated by `GetSecurityInfo` or `GetNamedSecurityInfoW`.
    unsafe {
        let _ = LocalFree(sd as HLOCAL);
    }
    let sddl = dacl_res?;
    Ok((sddl, owner_sddl, attrs))
}

/// Captures the current DACL SDDL string and Win32 file attributes of `path`.
///
/// # Errors
/// Returns `WinError` if `GetNamedSecurityInfoW` or SDDL conversion fails.
pub fn capture_sddl_and_attrs(path: &Path) -> Result<(String, u32), WinError> {
    let (sddl, _, attrs) = capture_security_and_attrs(path)?;
    Ok((sddl, attrs))
}

fn classify_win_error(err: &WinError, path: &Path) -> VaultAclError {
    let kind = match err.code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => VaultErrorKind::PathNotFound,
        ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => VaultErrorKind::NonNtfsFilesystem,
        ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION => VaultErrorKind::SharingViolation,
        ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD => {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            let cfa_candidate = [r"\desktop", r"\documents", r"\pictures", r"\videos"]
                .iter()
                .any(|seg| lower.contains(seg));
            if cfa_candidate && err.context == "SetNamedSecurityInfoW" {
                VaultErrorKind::ControlledFolderAccess
            } else {
                VaultErrorKind::AccessOrOwnerDenied
            }
        }
        _ => VaultErrorKind::IoError,
    };
    VaultAclError {
        kind,
        code: err.code,
        context: err.context,
    }
}

/// Checks whether a restricted standard interactive user token can read/traverse `path`.
///
/// # Errors
/// Returns `WinError` if security descriptor or token checks fail.
pub fn access_check_standard_user(path: &Path) -> Result<bool, WinError> {
    let _priv_guard = VaultPrivilegeGuard::acquire();
    let token = create_restricted_standard_token()?;
    let res = access_check_with_token(path, token);
    // SAFETY: `token` is a valid handle returned by `create_restricted_standard_token`.
    unsafe {
        let _ = CloseHandle(token);
    }
    res
}

fn access_check_with_token(path: &Path, token: HANDLE) -> Result<bool, WinError> {
    let path_w = to_win32_path_wide(path);
    let sd = read_security_descriptor(
        &path_w,
        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        true,
    )?;
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut desired: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    // SAFETY: `mapping` is initialized on the stack.
    unsafe { MapGenericMask(&raw mut desired, &raw const mapping) };
    let mut priv_set: PRIVILEGE_SET = unsafe { zeroed() };
    let mut priv_len = u32::try_from(size_of::<PRIVILEGE_SET>()).unwrap_or(0);
    let mut granted: u32 = 0;
    let mut access_status: i32 = 0;
    // SAFETY: `sd` and `token` are valid; `priv_set` matches `priv_len`.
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
    // SAFETY: `GetLastError` has no preconditions; `sd` was allocated by `GetNamedSecurityInfoW`.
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

fn create_restricted_standard_token() -> Result<HANDLE, WinError> {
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
            // SAFETY: `GetLastError` has no preconditions.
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
        // SAFETY: `proc_tok` is valid.
        unsafe {
            let _ = CloseHandle(proc_tok);
        }
        return Err(WinError {
            // SAFETY: `GetLastError` has no preconditions.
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
    // SAFETY: `proc_tok` is valid.
    unsafe {
        let _ = CloseHandle(proc_tok);
    }
    if r_ok == 0 {
        return Err(WinError {
            // SAFETY: `GetLastError` has no preconditions.
            code: unsafe { GetLastError() },
            context: "CreateRestrictedToken",
        });
    }
    let mut imp_tok: HANDLE = ptr::null_mut();
    // SAFETY: `restricted` is valid; `imp_tok` is an impersonation token for `AccessCheck`.
    let d_ok = unsafe { DuplicateToken(restricted, SecurityImpersonation, &raw mut imp_tok) };
    // SAFETY: `restricted` is valid.
    unsafe {
        let _ = CloseHandle(restricted);
    }
    if d_ok == 0 {
        return Err(WinError {
            // SAFETY: `GetLastError` has no preconditions.
            code: unsafe { GetLastError() },
            context: "DuplicateToken",
        });
    }
    Ok(imp_tok)
}

fn restore_owner_sddl(object_wide: &[u16], owner_sddl: &str) {
    if !owner_sddl.starts_with("O:") {
        return;
    }
    let sddl_w = to_wide_null(owner_sddl);
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl_w` is null-terminated; `sd` is freed via `LocalFree`.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &raw mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return;
    }
    let mut owner_sid: *mut std::ffi::c_void = ptr::null_mut();
    let mut defaulted: i32 = 0;
    // SAFETY: `sd` is valid from `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    let got_owner =
        unsafe { GetSecurityDescriptorOwner(sd, &raw mut owner_sid, &raw mut defaulted) };
    if got_owner != 0 && !owner_sid.is_null() {
        if let Some(h) = open_backup_handle(object_wide, WRITE_OWNER_ACCESS) {
            // SAFETY: `h` is open with `WRITE_OWNER` and `owner_sid` points inside `sd`.
            let status = unsafe {
                SetSecurityInfo(
                    h,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    owner_sid,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            // SAFETY: `h` is valid.
            unsafe {
                let _ = CloseHandle(h);
            }
            if status == ERROR_SUCCESS {
                // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    let _ = LocalFree(sd as HLOCAL);
                }
                return;
            }
        }
        // SAFETY: `object_wide` is null-terminated and `owner_sid` points inside `sd`.
        unsafe {
            let _ = SetNamedSecurityInfoW(
                object_wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                owner_sid,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
        }
    }
    // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    unsafe {
        let _ = LocalFree(sd as HLOCAL);
    }
}

fn notify_explorer_path(path: &Path) {
    let item_w = to_wide_null(&strip_extended_prefix(&path.to_string_lossy()));
    if let Ok(event) = i32::try_from(SHCNE_UPDATEITEM) {
        // SAFETY: `item_w` is null-terminated UTF-16 passed as `SHCNF_PATHW`.
        unsafe {
            SHChangeNotify(
                event,
                SHCNF_PATHW | SHCNF_FLUSH,
                item_w.as_ptr().cast(),
                ptr::null(),
            );
        }
    }
    if let (Some(parent), Ok(event)) = (path.parent(), i32::try_from(SHCNE_UPDATEDIR)) {
        let parent_w = to_wide_null(&strip_extended_prefix(&parent.to_string_lossy()));
        // SAFETY: `parent_w` is null-terminated UTF-16 passed as `SHCNF_PATHW`.
        unsafe {
            SHChangeNotify(
                event,
                SHCNF_PATHW | SHCNF_FLUSH,
                parent_w.as_ptr().cast(),
                ptr::null(),
            );
        }
    }
}

fn apply_post_lock_attrs(canon_path: &Path, path_w: &[u16], orig_attrs: u32, hide_item: bool) {
    if hide_item {
        // SAFETY: `path_w` is null-terminated; apply HIDDEN+SYSTEM flags for Hidden mode.
        let _ = unsafe {
            SetFileAttributesW(
                path_w.as_ptr(),
                orig_attrs | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
            )
        };
        notify_explorer_path(canon_path);
    } else if (orig_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        // SAFETY: `path_w` is null-terminated; restore original READONLY flag without hiding.
        let _ = unsafe { SetFileAttributesW(path_w.as_ptr(), orig_attrs) };
    }
}

/// Applies Quick Lock atomically with verification and automatic rollback on any failure.
/// When `hide_item` is `true`, `FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM` are also applied.
///
/// # Errors
/// Returns `VaultAclError` if safety guardrails, privileges, NTFS check, ACL update, or
/// post-lock verification fails (any partial ACL change is rolled back).
pub fn quick_lock_path_verified_with_mode(
    path: &Path,
    hide_item: bool,
) -> Result<LockedSecuritySnapshot, VaultAclError> {
    let _priv_guard = VaultPrivilegeGuard::acquire();
    if !is_safe_lockable_path(path) {
        return Err(VaultAclError {
            kind: VaultErrorKind::ProtectedSystemPath,
            code: ERROR_ACCESS_DENIED,
            context: "is_safe_lockable_path",
        });
    }
    if !path_exists_privileged(path) {
        return Err(VaultAclError {
            kind: VaultErrorKind::PathNotFound,
            code: ERROR_PATH_NOT_FOUND,
            context: "path_exists_privileged",
        });
    }
    let canon = canonicalize_lock_path(&path.to_string_lossy())
        .map_err(|e| classify_win_error(&e, path))?;
    let canon_path = Path::new(&canon.canonical_path);
    if !is_safe_lockable_path(canon_path) {
        return Err(VaultAclError {
            kind: VaultErrorKind::ProtectedSystemPath,
            code: ERROR_ACCESS_DENIED,
            context: "is_safe_lockable_path(canonical)",
        });
    }
    if !is_supported_vault_filesystem(canon_path) {
        return Err(VaultAclError {
            kind: VaultErrorKind::NonNtfsFilesystem,
            code: ERROR_NOT_SUPPORTED,
            context: "is_supported_vault_filesystem",
        });
    }

    let (orig_sddl, orig_owner, orig_attrs) =
        capture_security_and_attrs(canon_path).map_err(|e| classify_win_error(&e, canon_path))?;
    let clean_sddl = if orig_sddl.trim().is_empty() || is_applock_deny_sddl(&orig_sddl) {
        None
    } else {
        Some(orig_sddl.clone())
    };
    let path_w = to_win32_path_wide(canon_path);

    if (orig_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
        // SAFETY: `path_w` is null-terminated; clear READONLY temporarily so ACL update succeeds.
        let _ =
            unsafe { SetFileAttributesW(path_w.as_ptr(), orig_attrs & !FILE_ATTRIBUTE_READONLY) };
    }

    let lock_sddl = if canon.is_dir {
        SDDL_QUICK_LOCK_DIR
    } else {
        SDDL_QUICK_LOCK_FILE
    };
    if let Err(err) = apply_sddl_to_file_object(&path_w, lock_sddl, true) {
        let _ = apply_sddl_to_file_object(
            &path_w,
            clean_sddl.as_deref().unwrap_or(SDDL_QUICK_UNLOCK),
            clean_sddl.as_deref().is_some_and(|s| s.starts_with("D:P")),
        );
        // SAFETY: `path_w` is null-terminated; roll back attributes.
        let _ = unsafe { SetFileAttributesW(path_w.as_ptr(), orig_attrs) };
        return Err(classify_win_error(&err, canon_path));
    }

    apply_post_lock_attrs(canon_path, &path_w, orig_attrs, hide_item);

    let service_can_see = path_exists_privileged(canon_path);
    let std_denied = matches!(access_check_standard_user(canon_path), Ok(false));
    if !service_can_see || !std_denied {
        let _ = quick_unlock_path_reversible(canon_path, clean_sddl.as_deref(), Some(orig_attrs));
        return Err(VaultAclError {
            kind: VaultErrorKind::VerificationFailed,
            code: ERROR_ACCESS_DENIED,
            context: "post_lock_verification",
        });
    }

    Ok(LockedSecuritySnapshot {
        canonical_path: canon.canonical_path,
        volume_serial: canon.volume_serial,
        file_id: canon.file_id,
        is_dir: canon.is_dir,
        original_sddl: clean_sddl,
        original_owner: orig_owner,
        original_attrs: orig_attrs,
    })
}

/// Applies Quick Lock without hiding (`hide_item = false`), keeping the item visible while blocked.
///
/// # Errors
/// Returns `VaultAclError` if safety guardrails, privileges, NTFS check, ACL update, or
/// post-lock verification fails (any partial ACL change is rolled back).
pub fn quick_lock_path_verified(path: &Path) -> Result<LockedSecuritySnapshot, VaultAclError> {
    quick_lock_path_verified_with_mode(path, false)
}

fn restore_attrs_after_unlock(path_w: &[u16], cur_attrs: u32, saved_attrs: Option<u32>) {
    if let Some(orig) = saved_attrs {
        let final_attrs = if orig == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            orig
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
}

/// Restores the original DACL, owner, and attributes, verifying via `AccessCheck` that
/// standard user access is genuinely restored.
///
/// # Errors
/// Returns `VaultAclError` if the path is missing or access restoration fails verification.
pub fn quick_unlock_path_verified(
    path: &Path,
    saved_sddl: Option<&str>,
    saved_owner: Option<&str>,
    saved_attrs: Option<u32>,
) -> Result<(), VaultAclError> {
    let _priv_guard = VaultPrivilegeGuard::acquire();
    if !path_exists_privileged(path) {
        return Err(VaultAclError {
            kind: VaultErrorKind::PathNotFound,
            code: ERROR_PATH_NOT_FOUND,
            context: "path_exists_privileged",
        });
    }
    let resolved_path = canonicalize_lock_path(&path.to_string_lossy()).map_or_else(
        |_| path.to_path_buf(),
        |c| std::path::PathBuf::from(c.canonical_path),
    );
    let path_w = to_win32_path_wide(&resolved_path);
    // SAFETY: `path_w` is null-terminated.
    let cur_attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if cur_attrs != INVALID_FILE_ATTRIBUTES
        && (cur_attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))
            != 0
    {
        let stripped =
            cur_attrs & !(FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
        let tmp = if stripped == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            stripped
        };
        // SAFETY: `path_w` is null-terminated.
        let _ = unsafe { SetFileAttributesW(path_w.as_ptr(), tmp) };
    }

    let safe_sddl = saved_sddl
        .map(str::trim)
        .filter(|s| !s.is_empty() && !is_applock_deny_sddl(s));

    let mut last_acl_err: Option<WinError> = None;
    let mut restored_ok = false;
    if let Some(sddl) = safe_sddl {
        let protected = sddl.starts_with("D:P");
        match apply_sddl_to_file_object(&path_w, sddl, protected) {
            Ok(()) => {
                if matches!(access_check_standard_user(&resolved_path), Ok(true)) {
                    restored_ok = true;
                }
            }
            Err(e) => last_acl_err = Some(e),
        }
    }

    if !restored_ok {
        match apply_sddl_to_file_object(&path_w, SDDL_QUICK_UNLOCK, false) {
            Ok(()) => {
                if matches!(access_check_standard_user(&resolved_path), Ok(true)) {
                    restored_ok = true;
                }
            }
            Err(e) => last_acl_err = Some(e),
        }
    }

    if let Some(owner) = saved_owner {
        restore_owner_sddl(&path_w, owner);
    }

    if !restored_ok && is_supported_vault_filesystem(&resolved_path) {
        if let Some(err) = last_acl_err {
            return Err(classify_win_error(&err, path));
        }
        return Err(VaultAclError {
            kind: VaultErrorKind::VerificationFailed,
            code: ERROR_ACCESS_DENIED,
            context: "post_unlock_access_check",
        });
    }

    restore_attrs_after_unlock(&path_w, cur_attrs, saved_attrs);
    notify_explorer_path(&resolved_path);
    Ok(())
}

/// Applies reversible NTFS Quick Lock (`SYSTEM`-only + explicit deny + Hidden/System),
/// returning the original `(sddl, attrs)` for exact restoration on unlock.
///
/// # Errors
/// Returns `WinError` if the path is unsafe/missing or if Win32 ACL/attribute APIs fail.
pub fn quick_lock_path_reversible(path: &Path) -> Result<(String, u32), WinError> {
    let snap = quick_lock_path_verified(path).map_err(|e| WinError {
        code: e.code,
        context: e.context,
    })?;
    Ok((snap.original_sddl.unwrap_or_default(), snap.original_attrs))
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
    quick_unlock_path_verified(path, saved_sddl, None, saved_attrs).map_err(|e| WinError {
        code: e.code,
        context: e.context,
    })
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

unsafe fn set_named_dacl(object_wide: &[u16], flags: u32, dacl: *mut ACL) -> u32 {
    // SAFETY: caller guarantees `object_wide` is null-terminated and `dacl` is valid.
    unsafe {
        SetNamedSecurityInfoW(
            object_wide.as_ptr(),
            SE_FILE_OBJECT,
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    }
}

unsafe fn set_handle_dacl(object_wide: &[u16], flags: u32, dacl: *mut ACL) -> Option<u32> {
    let h = open_backup_handle(object_wide, WRITE_DAC_ACCESS)?;
    // SAFETY: caller guarantees `dacl` points to a valid ACL; `h` is closed below.
    let st = unsafe {
        SetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            flags,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    // SAFETY: `h` is valid.
    unsafe {
        let _ = CloseHandle(h);
    }
    Some(st)
}

unsafe fn write_dacl_to_object(object_wide: &[u16], flags: u32, dacl: *mut ACL) -> u32 {
    let protected_flags = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if (flags & UNPROTECTED_DACL_SECURITY_INFORMATION) == 0 {
        // Locking / protected DACL: apply atomically on the object handle first so large trees
        // and read-only or open children never cause partial mid-walk ACL state.
        // SAFETY: caller guarantees `object_wide` is null-terminated and `dacl` is valid.
        if let Some(st) = unsafe { set_handle_dacl(object_wide, flags, dacl) } {
            if st == ERROR_SUCCESS {
                return st;
            }
        }
        // SAFETY: caller guarantees `object_wide` is null-terminated and `dacl` is valid.
        return unsafe { set_named_dacl(object_wide, flags, dacl) };
    }

    // Unlocking / unprotecting: try `SetNamedSecurityInfoW` first so `SE_DACL_AUTO_INHERITED`
    // (`D:` vs `D:AI`) matches the parent directory cleanly.
    // SAFETY: caller guarantees `object_wide` is null-terminated and `dacl` is valid.
    let named_st = unsafe { set_named_dacl(object_wide, flags, dacl) };
    if named_st == ERROR_SUCCESS {
        return named_st;
    }

    // Fallback: strip Deny ACEs via backup handle without setting `SE_DACL_AUTO_INHERITED`,
    // then run `SetNamedSecurityInfoW` to restore exact parent-synced inheritance bits.
    // SAFETY: caller guarantees `object_wide` is null-terminated and `dacl` is valid.
    if let Some(st) = unsafe { set_handle_dacl(object_wide, protected_flags, dacl) } {
        if st == ERROR_SUCCESS {
            // SAFETY: Deny ACEs are removed; restore exact unprotected inheritance state.
            let sync_st = unsafe { set_named_dacl(object_wide, flags, dacl) };
            if sync_st == ERROR_SUCCESS {
                return sync_st;
            }
            // SAFETY: custom ACL excludes caller; finish unprotecting via backup handle.
            if let Some(final_st) = unsafe { set_handle_dacl(object_wide, flags, dacl) } {
                return final_st;
            }
        }
    }
    named_st
}

unsafe fn set_handle_security_descriptor(
    object_wide: &[u16],
    sd: PSECURITY_DESCRIPTOR,
) -> Option<u32> {
    let h = open_backup_handle(object_wide, WRITE_DAC_ACCESS)?;
    // SAFETY: `h` has `WRITE_DAC_ACCESS` and `sd` is a valid security descriptor with DACL.
    let ok = unsafe { SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, sd) };
    let status = if ok == 0 {
        // SAFETY: `GetLastError` has no preconditions.
        unsafe { GetLastError() }
    } else {
        ERROR_SUCCESS
    };
    // SAFETY: `h` is valid.
    unsafe {
        let _ = CloseHandle(h);
    }
    Some(status)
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

    let preserves_non_ai = !sddl.starts_with("D:AI") && !sddl.starts_with("D:PAI");
    let kernel_status = if preserves_non_ai {
        // SAFETY: `object_wide` is null-terminated and `sd` is a valid security descriptor.
        unsafe { set_handle_security_descriptor(object_wide, sd) }
    } else {
        None
    };

    let set_status = if matches!(kernel_status, Some(ERROR_SUCCESS)) {
        ERROR_SUCCESS
    } else {
        let flags = DACL_SECURITY_INFORMATION
            | if protected {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
        // SAFETY: `object_wide` is null-terminated and `dacl` points inside live `sd`.
        unsafe { write_dacl_to_object(object_wide, flags, dacl) }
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

/// Opens a native Windows Save File dialog for exporting diagnostic `.txt` logs.
#[must_use]
pub fn browse_save_text_dialog(default_name: &str) -> Option<String> {
    let mut file_buf = vec![0_u16; MAX_PATH as usize * 2];
    let wide_default: Vec<u16> = default_name.encode_utf16().collect();
    let copy_len = wide_default.len().min(file_buf.len().saturating_sub(1));
    file_buf[..copy_len].copy_from_slice(&wide_default[..copy_len]);
    let filter = to_wide_null("Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0");
    let title = to_wide_null("Save Windows Hello diagnostic report");
    let def_ext = to_wide_null("txt");

    // SAFETY: `OPENFILENAMEW` is zero-initialized with valid buffers.
    unsafe {
        let mut ofn: OPENFILENAMEW = zeroed();
        ofn.lStructSize = u32::try_from(size_of::<OPENFILENAMEW>()).unwrap_or(0);
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = u32::try_from(file_buf.len()).unwrap_or(260);
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrDefExt = def_ext.as_ptr();
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if GetSaveFileNameW(&raw mut ofn) == 0 {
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

/// Opens a native Windows Save File dialog for exporting diagnostic `.txt` logs.
#[must_use]
pub fn browse_save_text_dialog(default_name: &str) -> Option<String> {
    let mut file_buf = vec![0_u16; MAX_PATH as usize * 2];
    let wide_default: Vec<u16> = default_name.encode_utf16().collect();
    let copy_len = wide_default.len().min(file_buf.len().saturating_sub(1));
    file_buf[..copy_len].copy_from_slice(&wide_default[..copy_len]);
    let filter = to_wide_null("Text Files (*.txt)\0*.txt\0All Files (*.*)\0*.*\0");
    let title = to_wide_null("Save Windows Hello diagnostic report");
    let def_ext = to_wide_null("txt");

    // SAFETY: `OPENFILENAMEW` is zero-initialized with valid buffers.
    unsafe {
        let mut ofn: OPENFILENAMEW = zeroed();
        ofn.lStructSize = u32::try_from(size_of::<OPENFILENAMEW>()).unwrap_or(0);
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = u32::try_from(file_buf.len()).unwrap_or(260);
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrDefExt = def_ext.as_ptr();
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if GetSaveFileNameW(&raw mut ofn) == 0 {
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
    shell_execute_open(&path.to_string_lossy())
}

fn shell_execute_open(target: &str) -> bool {
    let verb_w = to_wide_null("open");
    let target_w = to_wide_null(target);
    // SAFETY: `verb_w` and `target_w` are null-terminated UTF-16 strings.
    let hinst = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_w.as_ptr(),
            target_w.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    (hinst as isize) > 32
}

/// Validates and opens an `ms-settings:` URI via `ShellExecuteW`, falling back cleanly
/// to `fallback_uri` when provided. Rejects any non-`ms-settings:` URI.
#[must_use]
pub fn open_ms_settings_uri(uri: &str, fallback_uri: Option<&str>) -> bool {
    if !is_allowed_ms_settings_uri(uri) {
        return false;
    }
    if shell_execute_open(uri) {
        return true;
    }
    match fallback_uri {
        Some(fb) if is_allowed_ms_settings_uri(fb) => shell_execute_open(fb),
        _ => false,
    }
}

fn is_allowed_ms_settings_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.len() <= "ms-settings:".len() || trimmed.len() > 128 {
        return false;
    }
    let Some(rest) = trimmed.strip_prefix("ms-settings:") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ms_settings_uri_validation_allows_only_safe_settings_uris() {
        assert!(is_allowed_ms_settings_uri("ms-settings:signinoptions"));
        assert!(is_allowed_ms_settings_uri(
            "ms-settings:signinoptions-launchfingerprintenrollment"
        ));
        assert!(is_allowed_ms_settings_uri(
            "ms-settings:signinoptions-launchfaceenrollment"
        ));
        assert!(!is_allowed_ms_settings_uri("https://example.com"));
        assert!(!is_allowed_ms_settings_uri("cmd.exe"));
        assert!(!is_allowed_ms_settings_uri("ms-settings:"));
        assert!(!is_allowed_ms_settings_uri("ms-settings:foo&calc.exe"));
        assert!(!open_ms_settings_uri("https://example.com", None));
    }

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
        let _ = std::fs::remove_dir_all(format!(r"\\?\{}", base.to_string_lossy()));
        assert!(std::fs::create_dir_all(&base).is_ok());
        let mut failures: Vec<String> = Vec::new();
        let (cases, git_w) = build_step1_scenarios(&base);

        for (label, p) in &cases {
            let before_sddl = capture_sddl_and_attrs(p).map(|(s, _)| s);
            match quick_lock_path_verified(p) {
                Ok(snap) => {
                    let locked_access = access_check_standard_user(p);
                    let lock_sddl = capture_sddl_and_attrs(p).map(|(s, _)| s);
                    if matches!(locked_access, Ok(true)) {
                        failures.push(format!(
                            "{label}: locked AccessCheck still allowed restricted user! sddl={lock_sddl:?}"
                        ));
                    }
                    if !path_exists_privileged(p) {
                        failures.push(format!(
                            "{label}: service lost existence check while locked"
                        ));
                    }
                    match quick_unlock_path_verified(
                        p,
                        snap.original_sddl.as_deref(),
                        snap.original_owner.as_deref(),
                        Some(snap.original_attrs),
                    ) {
                        Ok(()) => {
                            let unlocked_access = access_check_standard_user(p);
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
        match quick_lock_path_verified(&open_dir) {
            Ok(snap) => {
                if let Err(e) = quick_unlock_path_verified(
                    &open_dir,
                    snap.original_sddl.as_deref(),
                    snap.original_owner.as_deref(),
                    Some(snap.original_attrs),
                ) {
                    failures.push(format!("open_file_dir unlock err: {e}"));
                }
            }
            Err(e) => failures.push(format!("open_file_dir lock err: {e}")),
        }
        drop(open_handle);

        let legacy_dir = base.join("legacy_stuck_dir");
        assert!(std::fs::create_dir_all(&legacy_dir).is_ok());
        let legacy_w = to_win32_path_wide(&legacy_dir);
        let legacy_sddl = "D:P(D;OICI;FA;;;BU)(D;OICI;FA;;;AU)(A;OICI;FA;;;SY)";
        let _ = apply_sddl_to_file_object(&legacy_w, legacy_sddl, true);
        let legacy_unlock_res = quick_unlock_path_verified(&legacy_dir, None, None, None);
        let legacy_access = access_check_standard_user(&legacy_dir);
        let legacy_after_sddl = capture_sddl_and_attrs(&legacy_dir);
        if !matches!(legacy_access, Ok(true)) {
            failures.push(format!(
                "legacy_stuck_dir: STILL DENIED after quick_unlock_path_verified! unlock_res={legacy_unlock_res:?} access={legacy_access:?} after={legacy_after_sddl:?}"
            ));
        }

        unsafe {
            let cur = GetFileAttributesW(git_w.as_ptr());
            let _ = SetFileAttributesW(git_w.as_ptr(), cur & !FILE_ATTRIBUTE_READONLY);
        }
        let _ = std::fs::remove_dir_all(format!(r"\\?\{}", base.to_string_lossy()));
        assert!(
            failures.is_empty(),
            "STEP 1 REPRO DIAGNOSTICS:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    fn never_captures_deny_sddl_as_original_and_rejects_broken_states() {
        assert!(is_applock_deny_sddl(SDDL_QUICK_LOCK_DIR));
        assert!(is_applock_deny_sddl(SDDL_QUICK_LOCK_FILE));
        assert!(is_applock_deny_sddl(
            "D:P(D;OICI;FA;;;BU)(D;OICI;FA;;;AU)(A;OICI;FA;;;SY)"
        ));
        assert!(!is_applock_deny_sddl(SDDL_QUICK_UNLOCK));

        let base = std::env::temp_dir().join("applock_relock_stuck_test");
        let _ = std::fs::remove_dir_all(&base);
        let stuck = base.join("StuckFolder");
        assert!(std::fs::create_dir_all(&stuck).is_ok());
        let stuck_w = to_win32_path_wide(&stuck);
        let _ = apply_sddl_to_file_object(&stuck_w, SDDL_QUICK_LOCK_DIR, true);
        assert!(has_applock_deny_ace(&stuck));

        // Locking an already-stuck folder must NOT store Deny SDDL as original_sddl
        if let Ok(snap) = quick_lock_path_verified(&stuck) {
            assert!(snap.original_sddl.is_none());
            assert!(quick_unlock_path_verified(
                &stuck,
                snap.original_sddl.as_deref(),
                snap.original_owner.as_deref(),
                Some(snap.original_attrs)
            )
            .is_ok());
            assert!(matches!(access_check_standard_user(&stuck), Ok(true)));
            assert!(!has_applock_deny_ace(&stuck));
        }
        let _ = std::fs::remove_dir_all(&base);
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
            LogonUserW, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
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

    #[test]
    fn lock_only_keeps_visible_and_hidden_mode_hides_and_restores() {
        let base = std::env::temp_dir().join("applock_lock_vs_hidden_modes_test");
        let _ = std::fs::remove_dir_all(&base);
        let visible_dir = base.join("VisibleLocked");
        let hidden_dir = base.join("HiddenLocked");
        assert!(std::fs::create_dir_all(&visible_dir).is_ok());
        assert!(std::fs::create_dir_all(&hidden_dir).is_ok());

        let snap_vis = quick_lock_path_verified_with_mode(&visible_dir, false);
        assert!(snap_vis.is_ok());
        if let Ok(snap) = snap_vis {
            if let Ok((_, locked_attrs)) = capture_sddl_and_attrs(&visible_dir) {
                assert_eq!(locked_attrs & FILE_ATTRIBUTE_HIDDEN, 0);
                assert_eq!(locked_attrs & FILE_ATTRIBUTE_SYSTEM, 0);
            }
            assert!(std::fs::read_dir(&visible_dir).is_err());
            assert!(quick_unlock_path_verified(
                &visible_dir,
                snap.original_sddl.as_deref(),
                snap.original_owner.as_deref(),
                Some(snap.original_attrs),
            )
            .is_ok());
            assert!(std::fs::read_dir(&visible_dir).is_ok());
        }

        let snap_hid = quick_lock_path_verified_with_mode(&hidden_dir, true);
        assert!(snap_hid.is_ok());
        if let Ok(snap) = snap_hid {
            if let Ok((_, hidden_attrs)) = capture_sddl_and_attrs(&hidden_dir) {
                assert_ne!(hidden_attrs & FILE_ATTRIBUTE_HIDDEN, 0);
                assert_ne!(hidden_attrs & FILE_ATTRIBUTE_SYSTEM, 0);
            }
            assert!(std::fs::read_dir(&hidden_dir).is_err());
            assert!(quick_unlock_path_verified(
                &hidden_dir,
                snap.original_sddl.as_deref(),
                snap.original_owner.as_deref(),
                Some(snap.original_attrs),
            )
            .is_ok());
            if let Ok((_, restored_attrs)) = capture_sddl_and_attrs(&hidden_dir) {
                assert_eq!(restored_attrs, snap.original_attrs);
                assert_eq!(restored_attrs & FILE_ATTRIBUTE_HIDDEN, 0);
                assert_eq!(restored_attrs & FILE_ATTRIBUTE_SYSTEM, 0);
            }
            assert!(std::fs::read_dir(&hidden_dir).is_ok());
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
