//! Per-app locking rules and grace-period evaluation (`FR-APP-05`).

use std::collections::HashMap;

/// Locking behavior for a protected app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    /// Prompt on every launch or foreground switch.
    Always,
    /// Allow re-use for `seconds` after a successful unlock.
    Grace {
        /// Grace window duration in seconds.
        seconds: u64,
    },
}

/// Configured protected app entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedApp {
    /// Normalized executable name/path or UWP Package Family Name (lowercase).
    pub app_id: String,
    /// Locking mode for this app.
    pub mode: LockMode,
    /// When `true`, Windows Hello is skipped and master PIN/password is required (`v9+`).
    pub require_password_only: bool,
    /// When `true`, lock enforcement is active; `false` keeps the entry in the protected list (`v10+`).
    pub enabled: bool,
}

/// In-memory rules evaluator used on the hot decision path (zero disk/network I/O).
#[derive(Debug, Default)]
pub struct RuleEngine {
    rules: HashMap<String, LockMode>,
    last_unlocked: HashMap<String, u64>,
}

impl RuleEngine {
    /// Builds a `RuleEngine` from configured locked apps (skipping paused entries with `enabled == false`).
    #[must_use]
    pub fn from_apps(apps: &[LockedApp]) -> Self {
        let mut rules = HashMap::with_capacity(apps.len());
        for app in apps {
            if app.enabled {
                rules.insert(app.app_id.to_ascii_lowercase(), app.mode);
            }
        }
        Self {
            rules,
            last_unlocked: HashMap::new(),
        }
    }

    /// Returns `true` if `app_id` must be locked at `now_unix_secs`.
    #[must_use]
    pub fn should_lock(&self, app_id: &str, now_unix_secs: u64) -> bool {
        let key = app_id.to_ascii_lowercase();
        let Some(&mode) = self.rules.get(&key) else {
            return false;
        };
        match mode {
            LockMode::Always => true,
            LockMode::Grace { seconds } => match self.last_unlocked.get(&key) {
                Some(&ts) => now_unix_secs.saturating_sub(ts) >= seconds,
                None => true,
            },
        }
    }

    /// Records a successful unlock timestamp for `app_id`.
    pub fn record_unlock(&mut self, app_id: &str, now_unix_secs: u64) {
        self.last_unlocked
            .insert(app_id.to_ascii_lowercase(), now_unix_secs);
    }

    /// Clears all active grace periods (e.g., on Windows lock, sleep, or pause end).
    pub fn invalidate_all(&mut self) {
        self.last_unlocked.clear();
    }
}

/// Locking strategy category determined for an application.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppCategory {
    /// Standard desktop executable where process freeze before first window is safe.
    ClassicSingleProcess,
    /// Multi-process / Electron / Chromium / `WebView2` app where child IPC breaks if frozen alone.
    MultiProcess,
    /// Packaged UWP/Store app (`WindowsApps` / `SystemApps`) gated via window visibility & overlay.
    UwpStore,
    /// Windows File Explorer folder windows (`CabinetWClass` / `ExploreWClass`), never process-killed.
    Explorer,
    /// Critical Windows shell/system/self process that must never be locked or suspended.
    CriticalSystem,
}

impl AppCategory {
    /// Stable diagnostic strategy name logged for lock decisions.
    #[must_use]
    pub const fn strategy_name(self) -> &'static str {
        match self {
            Self::ClassicSingleProcess => "classic_suspend",
            Self::MultiProcess => "multi_window_gate",
            Self::UwpStore => "uwp_window_gate",
            Self::Explorer => "explorer_window",
            Self::CriticalSystem => "critical_refused",
        }
    }
}

const CRITICAL_SYSTEM_EXES: &[&str] = &[
    "svchost.exe",
    "runtimebroker.exe",
    "applicationframehost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "searchapp.exe",
    "sihost.exe",
    "dwm.exe",
    "csrss.exe",
    "wininit.exe",
    "lsass.exe",
    "services.exe",
    "fontdrvhost.exe",
    "textinputhost.exe",
    "smss.exe",
    "winlogon.exe",
    "conhost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "dllhost.exe",
    "consent.exe",
    "smartscreen.exe",
    "securityhealthsystray.exe",
];

const MULTI_PROCESS_EXES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "msedgewebview2.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "discord.exe",
    "teams.exe",
    "ms-teams.exe",
    "slack.exe",
    "code.exe",
    "cursor.exe",
    "antigravity.exe",
    "windsurf.exe",
    "zed.exe",
    "electron.exe",
    "spotify.exe",
    "telegram.exe",
    "whatsapp.exe",
    "whatsapp.root.exe",
    "notion.exe",
    "obsidian.exe",
    "figma.exe",
    "postman.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "onenote.exe",
    "outlook.exe",
    "acrobat.exe",
    "acrord32.exe",
    "vlc.exe",
    "blender.exe",
    "obs64.exe",
    "zoom.exe",
    "webex.exe",
    "update.exe",
];

/// Sibling filenames indicating a Chromium, Electron, or `WebView2` runtime directory.
pub const MULTIPROCESS_RUNTIME_MARKERS: &[&str] = &[
    "chrome_elf.dll",
    "msedge_elf.dll",
    "icudtl.dat",
    "resources.pak",
    "webview2loader.dll",
    "libcef.dll",
    "electron.exe",
];

/// Returns `true` if `app_id` is a critical Windows system/host/self executable
/// that is unsafe to lock or suspend.
#[must_use]
pub fn is_critical_system_app(app_id: &str) -> bool {
    let norm = app_id.trim().to_ascii_lowercase();
    let file = norm.rsplit(['\\', '/']).next().unwrap_or(&norm);
    file.starts_with("applock-")
        || CRITICAL_SYSTEM_EXES.contains(&file)
        || file == "microsoft.windows.shellexperiencehost"
        || file == "microsoft.windows.startmenuexperiencehost"
        || file == "microsoft.windows.search"
        || file == "microsoftwindows.client.cbs"
}

/// Classifies an application by `app_id` and optional full `image_path` into its locking strategy.
#[must_use]
pub fn classify_app(app_id: &str, image_path: Option<&str>) -> AppCategory {
    let norm = app_id.trim().to_ascii_lowercase();
    let file = norm.rsplit(['\\', '/']).next().unwrap_or(&norm);
    if is_critical_system_app(file) {
        return AppCategory::CriticalSystem;
    }
    if file == "explorer.exe" {
        return AppCategory::Explorer;
    }
    if image_path.is_some_and(|p| uwp_package_prefix_from_path(p).is_some()) {
        return AppCategory::UwpStore;
    }
    if MULTI_PROCESS_EXES.contains(&file) {
        return AppCategory::MultiProcess;
    }
    AppCategory::ClassicSingleProcess
}

/// Extracts a lowercase UWP/Store package name prefix from a `WindowsApps` or `SystemApps`
/// executable path (for example `5319275a.whatsappdesktop` from
/// `C:\Program Files\WindowsApps\5319275a.WhatsAppDesktop_2.2448.2.0_x64__cv1g1gvanyjgm\WhatsApp.exe`).
#[must_use]
pub fn uwp_package_prefix_from_path(image_path: &str) -> Option<String> {
    let lower = image_path.to_ascii_lowercase();
    for marker in [r"\windowsapps\", r"\systemapps\"] {
        if let Some(idx) = lower.find(marker) {
            let after = &lower[idx + marker.len()..];
            let folder = after.split(['\\', '/']).next()?;
            let prefix = folder.split('_').next().unwrap_or(folder).trim();
            if !prefix.is_empty() {
                return Some(prefix.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn always_and_grace_modes_work_with_injected_clock() {
        let apps = vec![
            LockedApp {
                app_id: "notepad.exe".to_string(),
                mode: LockMode::Always,
                require_password_only: false,
                enabled: true,
            },
            LockedApp {
                app_id: "msedge.exe".to_string(),
                mode: LockMode::Grace { seconds: 300 },
                require_password_only: true,
                enabled: true,
            },
            LockedApp {
                app_id: "paused.exe".to_string(),
                mode: LockMode::Always,
                require_password_only: false,
                enabled: false,
            },
        ];
        let mut engine = RuleEngine::from_apps(&apps);

        assert!(!engine.should_lock("calc.exe", 1000));
        assert!(!engine.should_lock("paused.exe", 1000));
        assert!(engine.should_lock("Notepad.exe", 1000));
        assert!(engine.should_lock("msedge.exe", 1000));

        engine.record_unlock("notepad.exe", 1000);
        engine.record_unlock("msedge.exe", 1000);

        // Always mode never skips lock.
        assert!(engine.should_lock("notepad.exe", 1001));
        // Grace mode skips lock within 300s, re-locks at >= 300s.
        assert!(!engine.should_lock("msedge.exe", 1299));
        assert!(engine.should_lock("msedge.exe", 1300));

        engine.record_unlock("msedge.exe", 1300);
        assert!(!engine.should_lock("msedge.exe", 1350));
        engine.invalidate_all();
        assert!(engine.should_lock("msedge.exe", 1350));
    }

    #[test]
    fn uwp_package_prefix_extracts_windowsapps_and_systemapps() {
        assert_eq!(
            uwp_package_prefix_from_path(
                r"C:\Program Files\WindowsApps\5319275a.WhatsAppDesktop_2.2448.2.0_x64__cv1g1gvanyjgm\WhatsApp.exe"
            )
            .as_deref(),
            Some("5319275a.whatsappdesktop")
        );
        assert_eq!(
            uwp_package_prefix_from_path(
                r"\Device\HarddiskVolume3\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe"
            )
            .as_deref(),
            Some("microsoft.windows.search")
        );
        assert_eq!(
            uwp_package_prefix_from_path(r"C:\Windows\System32\notepad.exe"),
            None
        );
    }

    #[test]
    fn classify_app_separates_critical_explorer_uwp_multiprocess_and_classic() {
        assert_eq!(
            classify_app("svchost.exe", None),
            AppCategory::CriticalSystem
        );
        assert_eq!(
            classify_app("RuntimeBroker.exe", None),
            AppCategory::CriticalSystem
        );
        assert_eq!(
            classify_app("TextInputHost.exe", None),
            AppCategory::CriticalSystem
        );
        assert_eq!(
            classify_app("applock-manager.exe", None),
            AppCategory::CriticalSystem
        );
        assert_eq!(classify_app("explorer.exe", None), AppCategory::Explorer);
        assert_eq!(classify_app("msedge.exe", None), AppCategory::MultiProcess);
        assert_eq!(classify_app("cursor.exe", None), AppCategory::MultiProcess);
        assert_eq!(classify_app("winword.exe", None), AppCategory::MultiProcess);
        assert_eq!(classify_app("acrobat.exe", None), AppCategory::MultiProcess);
        assert_eq!(
            classify_app(
                "Notepad.exe",
                Some(
                    r"C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe"
                )
            ),
            AppCategory::UwpStore
        );
        assert_eq!(
            classify_app("notepad.exe", Some(r"C:\Windows\System32\notepad.exe")),
            AppCategory::ClassicSingleProcess
        );
    }
}
