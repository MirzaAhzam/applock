//! Per-app Windows toast notification privacy control (`ShowBanner` / `ShowInActionCenter`)
//! for unpackaged Win32 and UWP/Store applications.

use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};

use crate::to_wide_null;

const NOTIF_SETTINGS_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings";
const UWP_PACKAGES_KEY: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

/// Returns `true` if `aumid` (a Notification Settings subkey or UWP `PackageFamilyName!App`)
/// corresponds to `app_id` (an `.exe` name or UWP package family prefix).
#[must_use]
pub fn matches_aumid_for_app(aumid: &str, app_id: &str) -> bool {
    let a = aumid.trim().to_ascii_lowercase();
    let id = app_id.trim().to_ascii_lowercase();
    if a.is_empty() || id.is_empty() {
        return false;
    }
    let stem = id.strip_suffix(".exe").unwrap_or(&id);
    if stem.len() < 3 {
        return a == id || a == stem;
    }
    if a == id
        || a == stem
        || a.starts_with(&format!("{id}_"))
        || a.starts_with(&format!("{stem}_"))
    {
        return true;
    }
    // Match UWP/Squirrel/Electron AUMIDs such as:
    // - `5319275a.WhatsAppDesktop_cv1g1gvanyjgm!App` (app_id = `whatsapp.exe` or `5319275a.whatsappdesktop`)
    // - `com.squirrel.Discord.Discord` (app_id = `discord.exe`)
    // - `Telegram.TelegramDesktop` (app_id = `telegram.exe`)
    a.contains(stem)
}

/// Resolves all Windows Notification `AppUserModelID`s matching `app_id` for the current user.
#[must_use]
pub fn resolve_aumids_for_app(app_id: &str) -> Vec<String> {
    let mut found = HashSet::new();
    for key in enum_subkeys(HKEY_CURRENT_USER, NOTIF_SETTINGS_KEY) {
        if matches_aumid_for_app(&key, app_id) {
            found.insert(key);
        }
    }
    for pkg_full in enum_subkeys(HKEY_CURRENT_USER, UWP_PACKAGES_KEY) {
        let child = format!(r"{UWP_PACKAGES_KEY}\{pkg_full}");
        if let Some(pkg_id) = read_reg_string(HKEY_CURRENT_USER, &child, "PackageID") {
            // PackageID format: `<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>`
            let parts: Vec<&str> = pkg_id.split('_').collect();
            if let (Some(name), Some(pub_id)) = (parts.first(), parts.last()) {
                let family = format!("{name}_{pub_id}");
                if matches_aumid_for_app(&family, app_id) {
                    found.insert(format!("{family}!App"));
                }
            }
        }
    }
    let mut out: Vec<String> = found.into_iter().collect();
    out.sort();
    out
}

#[derive(Debug, Clone, Copy)]
struct SavedNotifState {
    banner: Option<u32>,
    action_center: Option<u32>,
}

/// Tracks and toggles per-app toast banner & Action Center visibility in `HKCU` while apps are locked,
/// restoring original settings when unlocked or on drop.
#[derive(Debug, Default)]
pub struct NotificationPrivacyGuard {
    saved: HashMap<String, SavedNotifState>,
}

impl NotificationPrivacyGuard {
    /// Suppresses toast banners and Action Center previews for `app_id`.
    pub fn mask_app(&mut self, app_id: &str) {
        for aumid in resolve_aumids_for_app(app_id) {
            let subkey = format!(r"{NOTIF_SETTINGS_KEY}\{aumid}");
            if !self.saved.contains_key(&aumid) {
                let prev = SavedNotifState {
                    banner: read_reg_dword(HKEY_CURRENT_USER, &subkey, "ShowBanner"),
                    action_center: read_reg_dword(HKEY_CURRENT_USER, &subkey, "ShowInActionCenter"),
                };
                self.saved.insert(aumid.clone(), prev);
            }
            let _ = write_reg_dword(HKEY_CURRENT_USER, &subkey, "ShowBanner", 0);
            let _ = write_reg_dword(HKEY_CURRENT_USER, &subkey, "ShowInActionCenter", 0);
        }
    }

    /// Restores toast banners and Action Center previews for `app_id`.
    pub fn unmask_app(&mut self, app_id: &str) {
        let keys: Vec<String> = self
            .saved
            .keys()
            .filter(|aumid| matches_aumid_for_app(aumid, app_id))
            .cloned()
            .collect();
        for aumid in keys {
            if let Some(prev) = self.saved.remove(&aumid) {
                restore_aumid_values(&aumid, prev.banner, prev.action_center);
            }
        }
    }

    /// Restores all notification settings modified by this guard.
    pub fn restore_all(&mut self) {
        let all: Vec<(String, SavedNotifState)> = self.saved.drain().collect();
        for (aumid, prev) in all {
            restore_aumid_values(&aumid, prev.banner, prev.action_center);
        }
    }
}

impl Drop for NotificationPrivacyGuard {
    fn drop(&mut self) {
        self.restore_all();
    }
}

fn restore_aumid_values(aumid: &str, prev_banner: Option<u32>, prev_center: Option<u32>) {
    let subkey = format!(r"{NOTIF_SETTINGS_KEY}\{aumid}");
    match prev_banner {
        Some(v) => {
            let _ = write_reg_dword(HKEY_CURRENT_USER, &subkey, "ShowBanner", v);
        }
        None => delete_reg_value(HKEY_CURRENT_USER, &subkey, "ShowBanner"),
    }
    match prev_center {
        Some(v) => {
            let _ = write_reg_dword(HKEY_CURRENT_USER, &subkey, "ShowInActionCenter", v);
        }
        None => delete_reg_value(HKEY_CURRENT_USER, &subkey, "ShowInActionCenter"),
    }
}

fn enum_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` is closed before returning.
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey) }
        != ERROR_SUCCESS
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut idx: u32 = 0;
    loop {
        let mut name_buf = [0_u16; 256];
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(256);
        // SAFETY: `hkey` is open; `name_buf` is valid stack storage.
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &raw mut name_len,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if status == ERROR_NO_MORE_ITEMS || status != ERROR_SUCCESS {
            break;
        }
        idx = idx.saturating_add(1);
        out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
    }
    // SAFETY: `hkey` is valid.
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    out
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` is closed before returning.
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let val_w = to_wide_null(value_name);
    let mut reg_type: u32 = 0;
    let mut buf = [0_u16; 512];
    let mut bytes = u32::try_from(buf.len() * 2).unwrap_or(1024);
    // SAFETY: `hkey` is open; `buf` is valid stack storage.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            ptr::null_mut(),
            &raw mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &raw mut bytes,
        )
    };
    // SAFETY: `hkey` is valid.
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if status != ERROR_SUCCESS || reg_type != REG_SZ {
        return None;
    }
    let words = (bytes as usize) / 2;
    let slice = &buf[..words.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let s = String::from_utf16_lossy(&slice[..end]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` is closed before returning.
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &raw mut hkey) }
        != ERROR_SUCCESS
    {
        return None;
    }
    let val_w = to_wide_null(value_name);
    let mut reg_type: u32 = 0;
    let mut val: u32 = 0;
    let mut size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: `hkey` is open; `val` and `size` are valid stack pointers.
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            ptr::null_mut(),
            &raw mut reg_type,
            (&raw mut val).cast::<u8>(),
            &raw mut size,
        )
    };
    // SAFETY: `hkey` is valid.
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if status == ERROR_SUCCESS && reg_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn write_reg_dword(root: HKEY, subkey: &str, value_name: &str, value: u32) -> bool {
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` is closed before returning.
    let created = unsafe {
        RegCreateKeyExW(
            root,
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
    let val_w = to_wide_null(value_name);
    let size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: `hkey` is open and `value` is a valid stack `u32` of `size` bytes.
    let status = unsafe {
        RegSetValueExW(
            hkey,
            val_w.as_ptr(),
            0,
            REG_DWORD,
            (&raw const value).cast::<u8>(),
            size,
        )
    };
    // SAFETY: `hkey` is valid.
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    status == ERROR_SUCCESS
}

fn delete_reg_value(root: HKEY, subkey: &str, value_name: &str) {
    let subkey_w = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `subkey_w` is null-terminated; `hkey` is closed before returning.
    if unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_WRITE, &raw mut hkey) }
        == ERROR_SUCCESS
    {
        let val_w = to_wide_null(value_name);
        // SAFETY: `hkey` is open and `val_w` is null-terminated.
        unsafe {
            let _ = RegDeleteValueW(hkey, val_w.as_ptr());
            let _ = RegCloseKey(hkey);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_aumid_works_for_uwp_and_win32_apps() {
        assert!(matches_aumid_for_app(
            "5319275a.WhatsAppDesktop_cv1g1gvanyjgm!App",
            "whatsapp.exe"
        ));
        assert!(matches_aumid_for_app(
            "5319275a.WhatsAppDesktop_cv1g1gvanyjgm!App",
            "5319275a.whatsappdesktop"
        ));
        assert!(matches_aumid_for_app(
            "Telegram.TelegramDesktop",
            "telegram.exe"
        ));
        assert!(matches_aumid_for_app(
            "com.squirrel.Discord.Discord",
            "discord.exe"
        ));
        assert!(!matches_aumid_for_app(
            "5319275a.WhatsAppDesktop_cv1g1gvanyjgm!App",
            "notepad.exe"
        ));
    }

    #[test]
    fn resolve_aumids_runs_safely() {
        let _ = resolve_aumids_for_app("whatsapp.exe");
    }
}
