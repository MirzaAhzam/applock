//! Localization loader and RTL helpers for `AppLock` (`locales/en.toml`, `locales/ur.toml`).

use std::collections::HashMap;

const EN_TOML: &str = include_str!("../../../locales/en.toml");
const UR_TOML: &str = include_str!("../../../locales/ur.toml");

/// Supported UI languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// English (LTR).
    En,
    /// Urdu (RTL).
    Ur,
}

impl Language {
    /// Returns `true` for right-to-left languages (Urdu).
    #[must_use]
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Ur)
    }
}

/// Externalized UI strings for the lock screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockStrings {
    /// Window title.
    pub lock_title: String,
    /// Brand prefix ("App").
    pub lock_title_prefix: String,
    /// Brand suffix ("Lock").
    pub lock_title_suffix: String,
    /// Instruction line shown above the input field.
    pub prompt_instruction: String,
    /// Subtitle prefix before the target app name.
    pub unlock_subtitle_prefix: String,
    /// Placeholder for the PIN/password field.
    pub pin_placeholder: String,
    /// Primary unlock button label.
    pub unlock_button: String,
    /// Cancel and terminate button label.
    pub cancel_button: String,
    /// Accessible label for showing the secret.
    pub show_password_label: String,
    /// Accessible label for hiding the secret.
    pub hide_password_label: String,
    /// Status shown if verification takes longer than 300 ms.
    pub checking_status: String,
    /// Error shown on wrong credential.
    pub wrong_credential: String,
    /// Message shown when 1 attempt remains before lockout.
    pub attempts_left_singular: String,
    /// Suffix shown after the remaining attempts count (>1).
    pub attempts_left_plural_suffix: String,
    /// Prefix for escalating lockout countdown.
    pub lockout_prefix: String,
    /// Seconds suffix for lockout countdown.
    pub seconds_suffix: String,
    /// Error shown when the service pipe is unavailable.
    pub service_offline: String,
    /// Error shown when credential verified but filesystem unlock failed.
    pub unlock_io_failed: String,
    /// Secondary button label to trigger Windows Hello unlock.
    pub hello_button: String,
    /// Secondary button label while a Windows Hello prompt is active.
    pub hello_checking: String,
    /// Guidance text when Windows Hello is ready.
    pub hello_status_available: String,
    /// Guidance text while Windows Hello prompt is open.
    pub hello_status_prompting: String,
    /// Guidance text after user cancels the Windows Hello prompt.
    pub hello_status_cancelled: String,
    /// Guidance text when biometric hardware is absent.
    pub hello_status_device_not_present: String,
    /// Guidance text when Windows Hello is not configured in Windows Settings.
    pub hello_status_not_configured: String,
    /// Guidance text when Windows Hello is disabled by policy.
    pub hello_status_disabled_by_policy: String,
    /// Guidance text when the biometric sensor is busy.
    pub hello_status_device_busy: String,
    /// Guidance text when biometric retry attempts are exhausted.
    pub hello_status_retries_exhausted: String,
    /// Guidance text when the enrolled key is invalid or requires re-setup.
    pub hello_status_key_invalid: String,
    /// Guidance text when service verification times out or fails.
    pub hello_status_service_timeout: String,
}

impl LockStrings {
    /// Loads all lock screen strings for `lang` from embedded locale TOML files.
    #[must_use]
    pub fn load(lang: Language) -> Self {
        let raw = match lang {
            Language::En => EN_TOML,
            Language::Ur => UR_TOML,
        };
        let map = parse_simple_toml(raw);
        let get =
            |k: &str, fallback: &str| map.get(k).cloned().unwrap_or_else(|| fallback.to_string());
        Self {
            lock_title: get("lock_title", "AppLock"),
            lock_title_prefix: get("lock_title_prefix", "App"),
            lock_title_suffix: get("lock_title_suffix", "Lock"),
            prompt_instruction: get("prompt_instruction", "Enter your PIN or password to open"),
            unlock_subtitle_prefix: get("unlock_subtitle_prefix", "Enter your password to unlock"),
            pin_placeholder: get("pin_placeholder", "PIN or password"),
            unlock_button: get("unlock_button", "Unlock"),
            cancel_button: get("cancel_button", "Cancel and close app"),
            show_password_label: get("show_password_label", "Show password"),
            hide_password_label: get("hide_password_label", "Hide password"),
            checking_status: get("checking_status", "Checking..."),
            wrong_credential: get("wrong_credential", "The PIN or password is wrong."),
            attempts_left_singular: get(
                "attempts_left_singular",
                "1 attempt left before a 30-second wait",
            ),
            attempts_left_plural_suffix: get(
                "attempts_left_plural_suffix",
                "attempts left before a 30-second wait",
            ),
            lockout_prefix: get("lockout_prefix", "Too many attempts. Try again in"),
            seconds_suffix: get("seconds_suffix", "s."),
            service_offline: get("service_offline", "AppLock service is not running."),
            unlock_io_failed: get(
                "unlock_io_failed",
                "Credential verified, but the item could not be unlocked. Open AppLock Manager and use Repair locked folders.",
            ),
            hello_button: get("hello_button", "Use Windows Hello"),
            hello_checking: get("hello_checking", "Waiting for Hello..."),
            hello_status_available: get(
                "hello_status_available",
                "Use your face, fingerprint, or PIN to unlock.",
            ),
            hello_status_prompting: get(
                "hello_status_prompting",
                "Look at the camera or touch the fingerprint sensor. You can also type your password.",
            ),
            hello_status_cancelled: get(
                "hello_status_cancelled",
                "Windows Hello was cancelled. Enter your password or click Use Windows Hello.",
            ),
            hello_status_device_not_present: get(
                "hello_status_device_not_present",
                "No Windows Hello camera or fingerprint reader was found. Enter your password instead.",
            ),
            hello_status_not_configured: get(
                "hello_status_not_configured",
                "Windows Hello is not set up in Windows Settings. Enter your password instead.",
            ),
            hello_status_disabled_by_policy: get(
                "hello_status_disabled_by_policy",
                "Windows Hello is turned off by system policy. Enter your password instead.",
            ),
            hello_status_device_busy: get(
                "hello_status_device_busy",
                "Windows Hello is busy. Wait a moment or enter your password.",
            ),
            hello_status_retries_exhausted: get(
                "hello_status_retries_exhausted",
                "Too many failed scans on Windows Hello. Enter your AppLock password instead.",
            ),
            hello_status_key_invalid: get(
                "hello_status_key_invalid",
                "Windows Hello needs to be set up again in AppLock Manager. Enter your password to unlock.",
            ),
            hello_status_service_timeout: get(
                "hello_status_service_timeout",
                "Verification timed out or failed. Try Windows Hello again or enter your password.",
            ),
        }
    }
}

/// Externalized UI strings for the Manager window.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManagerStrings {
    /// Window title.
    pub title: String,
    /// Unlock gate prompt.
    pub unlock_prompt: String,
    /// Apps navigation tab.
    pub tab_apps: String,
    /// Security navigation tab.
    pub tab_security: String,
    /// Activity log navigation tab.
    pub tab_activity: String,
    /// Honest limits navigation tab.
    pub tab_limits: String,
    /// Clear activity log button label.
    pub clear_log: String,
    /// Empty activity log message.
    pub empty_log: String,
    /// First-run setup title.
    pub setup_title: String,
    /// First-run setup prompt.
    pub setup_prompt: String,
    /// First-run setup save button label.
    pub setup_save: String,
    /// Search input placeholder.
    pub search_placeholder: String,
    /// Filter toggle label for showing only locked apps.
    pub filter_locked: String,
    /// Add executable input placeholder.
    pub add_placeholder: String,
    /// Add/lock app button label.
    pub add_button: String,
    /// Secondary Browse `.exe` button label.
    pub browse_button: String,
    /// Status text while scanning installed apps.
    pub loading_apps: String,
    /// Empty state message when no apps match.
    pub empty_apps: String,
    /// Locked badge text.
    pub locked_label: String,
    /// Unlocked badge text.
    pub unlocked_label: String,
    /// Action label to unlock/remove an app.
    pub remove_label: String,
    /// Current PIN field label.
    pub current_pin: String,
    /// New PIN field label.
    pub new_pin: String,
    /// Confirm PIN field label.
    pub confirm_pin: String,
    /// Save PIN button label.
    pub save_pin: String,
    /// Error when new PINs do not match.
    pub pin_mismatch: String,
    /// Error when new PIN is too short.
    pub pin_too_short: String,
    /// Confirmation when PIN is saved.
    pub pin_saved: String,
    /// Language toggle label.
    pub lang_label: String,
    /// Dark theme toggle label.
    pub theme_label: String,
    /// Honest limits intro sentence.
    pub limits_intro: String,
    /// Honest limit: admin account.
    pub limits_admin: String,
    /// Honest limit: safe mode.
    pub limits_safemode: String,
    /// Honest limit: disk without `BitLocker`.
    pub limits_disk: String,
    /// Honest limit: Microsoft Store / UWP window-hide limits.
    pub limits_store: String,
    /// Folders navigation tab.
    pub tab_folders: String,
    /// Honest Quick Lock description (visible lock-only mode).
    pub folders_note: String,
    /// Add folder button label.
    pub add_folder: String,
    /// Add file button label.
    pub add_file: String,
    /// Empty folder list state.
    pub empty_folders: String,
    /// Hidden navigation tab.
    pub tab_hidden: String,
    /// Honest Hidden mode description.
    pub hidden_note: String,
    /// Hide folder button label.
    pub hide_folder: String,
    /// Hide file button label.
    pub hide_file: String,
    /// Empty hidden list state.
    pub empty_hidden: String,
    /// Hide item action label.
    pub hide_action: String,
    /// Unhide item action label.
    pub unhide_action: String,
    /// Unhide all hidden items button label.
    pub unhide_all: String,
    /// Repair hidden items button label.
    pub repair_hidden: String,
    /// PIN prompt placeholder for hidden item actions.
    pub hidden_pin_prompt: String,
    /// Folder type badge.
    pub folder_badge: String,
    /// File type badge.
    pub file_badge: String,
    /// Lock item action label.
    pub lock_action: String,
    /// Remove item action label.
    pub remove_action: String,
    /// PIN prompt placeholder for folder unlock/remove.
    pub folder_pin_prompt: String,
    /// Emergency unlock-all button label.
    pub unlock_all_folders: String,
    /// Repair locked folders button label.
    pub repair_folders: String,
    /// Confirmation shown after repairing folder ACLs.
    pub repair_ok: String,
    /// Error shown for protected system paths.
    pub err_protected_system: String,
    /// Error shown when a path cannot be found.
    pub err_not_found: String,
    /// Error shown for non-NTFS volumes.
    pub err_non_ntfs: String,
    /// Error shown when Controlled Folder Access blocks modification.
    pub err_controlled_folder: String,
    /// Error shown when open files block locking.
    pub err_sharing_violation: String,
    /// Error shown when DACL/ownership denies access.
    pub err_access_denied: String,
    /// Error shown when post-change verification fails.
    pub err_verify_failed: String,
    /// Generic vault I/O error message.
    pub err_io: String,
    /// Error shown when the service pipe is unavailable.
    pub err_service_offline: String,
    /// Warning shown for OneDrive-synced items.
    pub onedrive_warning: String,
    /// Badge shown for critical system processes that must not be locked.
    pub unsafe_app_label: String,
    /// Accessible label prefix for the per-item auto-relock dropdown.
    pub relock_label: String,
    /// Auto-relock option: when last Explorer window closes (folders only).
    pub relock_win_close: String,
    /// Auto-relock option: 1 minute.
    pub relock_1m: String,
    /// Auto-relock option: 5 minutes (default).
    pub relock_5m: String,
    /// Auto-relock option: 15 minutes.
    pub relock_15m: String,
    /// Auto-relock option: 30 minutes.
    pub relock_30m: String,
    /// Auto-relock option: 60 minutes.
    pub relock_60m: String,
    /// Auto-relock option: never (manual).
    pub relock_never: String,
    /// Windows Hello section heading in Security.
    pub hello_title: String,
    /// Status text while checking Windows Hello capability.
    pub hello_status_checking: String,
    /// Hardware status when Windows Hello is ready.
    pub hello_hw_available: String,
    /// Hardware status when no biometric reader or IR camera exists.
    pub hello_hw_not_present: String,
    /// Hardware status when Windows Hello is not configured in Windows Settings.
    pub hello_hw_not_configured: String,
    /// Hardware status when Windows Hello is disabled by system policy.
    pub hello_hw_disabled_policy: String,
    /// Hardware status when biometric sensor is busy.
    pub hello_hw_busy: String,
    /// `AppLock` registration status when active.
    pub hello_reg_active: String,
    /// `AppLock` registration status when off.
    pub hello_reg_none: String,
    /// `AppLock` registration status when previously revoked.
    pub hello_reg_revoked: String,
    /// `AppLock` registration status when registered in config but missing/invalid on PC.
    pub hello_reg_reset_needed: String,
    /// Label prefix for real WBF enrolled fingerprint count.
    pub hello_finger_count_prefix: String,
    /// Helper note reminding user to enter password above before modifying Hello.
    pub hello_pin_required_note: String,
    /// Error when clicking Enable/Disable/Auto-prompt without entering PIN/password.
    pub hello_need_password_first: String,
    /// Error when trying to enable Hello before setting a password/PIN.
    pub hello_no_credential_set: String,
    /// Button label to enable and register Windows Hello.
    pub hello_enable_btn: String,
    /// Button label to disable and revoke Windows Hello.
    pub hello_disable_btn: String,
    /// Button label to re-register Windows Hello key.
    pub hello_reregister_btn: String,
    /// Toggle label for auto-starting Hello when lock popup opens.
    pub hello_auto_prompt_label: String,
    /// Status text after registering Hello.
    pub hello_enabled_ok: String,
    /// Status text after revoking Hello.
    pub hello_disabled_ok: String,
    /// Status text after saving auto-prompt toggle.
    pub hello_auto_prompt_saved: String,
    /// Error when Windows rejects `KeyCredentialManager` for missing package identity.
    pub hello_err_package_id: String,
    /// Generic registration error message.
    pub hello_err_register: String,
    /// Verified MS Learn Windows Settings capabilities/limits note.
    pub hello_settings_intro: String,
    /// Button opening `ms-settings:signinoptions`.
    pub hello_open_signin: String,
    /// Button opening fingerprint enrollment in Settings.
    pub hello_open_finger: String,
    /// Button opening face enrollment in Settings.
    pub hello_open_face: String,
    /// Guidance line for Sign-in options.
    pub hello_hint_signin: String,
    /// Guidance line for adding another fingerprint.
    pub hello_hint_finger: String,
    /// Guidance line for improving facial recognition.
    pub hello_hint_face: String,
    /// Honest PIN fallback & security-vs-convenience note in Security UI.
    pub hello_honest_note: String,
    /// Short checkbox label on Apps and Folders rows for password-only enforcement.
    pub hello_require_password_item: String,
    /// Button saving non-secret Windows Hello diagnostic report to a text file.
    pub hello_diag_btn: String,
    /// Confirmation message shown after saving the Hello diagnostic report.
    pub hello_diag_saved: String,
    /// Error message shown when writing the Hello diagnostic report fails.
    pub hello_diag_failed: String,
    /// Honest limits tab bullet covering Windows Hello PIN fallback.
    pub limits_hello: String,
    /// Toolbar button label to lock every app in the protected list.
    pub lock_all_apps: String,
    /// Toolbar button label to unlock every app in the protected list.
    pub unlock_all_apps: String,
    /// Confirmation banner prefix when unlocking all protected apps.
    pub bulk_confirm_prefix: String,
    /// Confirmation submit button label for bulk unlock.
    pub bulk_confirm_btn: String,
    /// Confirmation cancel button label for bulk unlock.
    pub bulk_cancel_btn: String,
    /// Windows Hello unlock option inside bulk unlock confirmation.
    pub bulk_hello_btn: String,
    /// Status banner prefix after locking protected apps.
    pub bulk_locked_ok: String,
    /// Status banner prefix after unlocking protected apps.
    pub bulk_unlocked_ok: String,
    /// Error prefix when some protected apps failed to update.
    pub bulk_partial_fail: String,
    /// Hint when protected list is empty.
    pub bulk_empty_hint: String,
    /// App Icon navigation tab.
    pub tab_icon: String,
    /// App Icon page heading.
    pub icon_title: String,
    /// App Icon page subtitle.
    pub icon_subtitle: String,
    /// Honest note explaining that Explorer `.exe` icons stay fixed.
    pub icon_note: String,
    /// Badge shown on the default icon tile.
    pub icon_default_badge: String,
    /// Status prefix shown after selecting an icon.
    pub icon_applied: String,
    /// Status suffix showing how many `.lnk` shortcuts updated.
    pub icon_shortcuts_updated: String,
    /// Note shown if system shortcuts could not be modified without elevation.
    pub icon_shortcuts_admin_note: String,
}

impl ManagerStrings {
    /// Loads all Manager strings for `lang` from embedded locale TOML files.
    #[must_use]
    pub fn load(lang: Language) -> Self {
        let raw = match lang {
            Language::En => EN_TOML,
            Language::Ur => UR_TOML,
        };
        let map = parse_simple_toml(raw);
        let get =
            |k: &str, fallback: &str| map.get(k).cloned().unwrap_or_else(|| fallback.to_string());
        let mut s = Self {
            title: get("mgr_title", "AppLock Manager"),
            unlock_prompt: get(
                "mgr_unlock_prompt",
                "Enter your PIN or password to open AppLock Manager.",
            ),
            tab_apps: get("mgr_tab_apps", "Apps"),
            tab_security: get("mgr_tab_security", "Security"),
            tab_activity: get("mgr_tab_activity", "Activity"),
            tab_limits: get("mgr_tab_limits", "Honest limits"),
            clear_log: get("mgr_clear_log", "Clear log"),
            empty_log: get("mgr_empty_log", "No activity recorded yet."),
            setup_title: get("mgr_setup_title", "Create your PIN or password"),
            setup_prompt: get(
                "mgr_setup_prompt",
                "Set a PIN or password (at least 4 characters) before locking apps.",
            ),
            setup_save: get("mgr_setup_save", "Save and continue"),
            search_placeholder: get("mgr_search_placeholder", "Search apps"),
            filter_locked: get("mgr_filter_locked", "Locked only"),
            add_placeholder: get(
                "mgr_add_placeholder",
                "Add executable (for example: whatsapp.exe)",
            ),
            add_button: get("mgr_add_button", "Lock app"),
            browse_button: get("mgr_browse_button", "Browse .exe"),
            loading_apps: get("mgr_loading_apps", "Scanning installed apps..."),
            empty_apps: get("mgr_empty_apps", "No matching apps found."),
            locked_label: get("mgr_locked_label", "Locked"),
            unlocked_label: get("mgr_unlocked_label", "Unlocked"),
            remove_label: get("mgr_remove_label", "Unlock"),
            current_pin: get("mgr_current_pin", "Current PIN or password"),
            new_pin: get("mgr_new_pin", "New PIN or password (at least 4 characters)"),
            confirm_pin: get("mgr_confirm_pin", "Confirm new PIN or password"),
            save_pin: get("mgr_save_pin", "Save new PIN"),
            pin_mismatch: get("mgr_pin_mismatch", "The new PIN entries do not match."),
            pin_too_short: get("mgr_pin_too_short", "The new PIN must be at least 4 characters."),
            pin_saved: get("mgr_pin_saved", "The new PIN is saved."),
            lang_label: get("mgr_lang_label", "Language"),
            theme_label: get("mgr_theme_label", "Dark theme"),
            limits_intro: get(
                "mgr_limits_intro",
                "AppLock blocks normal app launches in your Windows account. It cannot protect against:",
            ),
            limits_admin: get(
                "mgr_limits_admin",
                "Anyone with a Windows Administrator account on this PC.",
            ),
            limits_safemode: get(
                "mgr_limits_safemode",
                "Booting Windows into Safe Mode or another operating system.",
            ),
            limits_disk: get(
                "mgr_limits_disk",
                "Reading files directly from the drive if BitLocker is turned off.",
            ),
            limits_store: get(
                "mgr_limits_store",
                "Store apps (WindowsApps/SystemApps) hide their window without freezing the process: taskbar preview and Alt+Tab may flash briefly, notifications are masked best-effort by AUMID, while audio, background data, and network keep running.",
            ),
            unsafe_app_label: get("mgr_unsafe_app_label", "Not safe to lock"),
            ..Self::default()
        };
        s.load_folder_strings(&map);
        s.load_hidden_strings(&map);
        s.load_hello_strings(&map);
        s.load_bulk_strings(&map);
        s.load_icon_strings(&map);
        s
    }

    fn load_hello_strings(&mut self, map: &HashMap<String, String>) {
        let get =
            |k: &str, fallback: &str| map.get(k).cloned().unwrap_or_else(|| fallback.to_string());
        self.hello_title = get("mgr_hello_title", "Windows Hello");
        self.hello_status_checking = get("mgr_hello_status_checking", "Checking Windows Hello...");
        self.hello_hw_available = get("mgr_hello_hw_available", "Available on this PC");
        self.hello_hw_not_present = get(
            "mgr_hello_hw_not_present",
            "No Windows Hello hardware on this PC",
        );
        self.hello_hw_not_configured = get(
            "mgr_hello_hw_not_configured",
            "Not set up for this Windows account",
        );
        self.hello_hw_disabled_policy =
            get("mgr_hello_hw_disabled_policy", "Disabled by Windows policy");
        self.hello_hw_busy = get("mgr_hello_hw_busy", "Windows Hello device is busy");
        self.hello_reg_active = get(
            "mgr_hello_reg_active",
            "Registered for this Windows account",
        );
        self.hello_reg_none = get("mgr_hello_reg_none", "Off (not registered)");
        self.hello_reg_revoked = get("mgr_hello_reg_revoked", "Off (disabled)");
        self.hello_reg_reset_needed = get(
            "mgr_hello_reg_reset_needed",
            "Re-setup required (Windows Hello key changed or removed)",
        );
        self.hello_finger_count_prefix = get(
            "mgr_hello_finger_count_prefix",
            "Windows fingerprints registered:",
        );
        self.hello_pin_required_note = get(
            "mgr_hello_pin_required_note",
            "Enter your AppLock PIN or password above to enable, disable, or change Hello.",
        );
        self.hello_need_password_first = get(
            "mgr_hello_need_password_first",
            "Enter your current PIN or password in the field above first.",
        );
        self.hello_no_credential_set = get(
            "mgr_hello_no_credential_set",
            "Set a PIN or password before enabling Windows Hello.",
        );
        self.hello_enable_btn = get("mgr_hello_enable_btn", "Enable Windows Hello");
        self.hello_disable_btn = get("mgr_hello_disable_btn", "Disable Windows Hello");
        self.hello_reregister_btn = get("mgr_hello_reregister_btn", "Re-register");
        self.hello_auto_prompt_label = get(
            "mgr_hello_auto_prompt_label",
            "Auto-start Windows Hello when lock popup opens",
        );
        self.hello_enabled_ok = get(
            "mgr_hello_enabled_ok",
            "Windows Hello enabled for this Windows account.",
        );
        self.hello_disabled_ok = get("mgr_hello_disabled_ok", "Windows Hello disabled.");
        self.hello_auto_prompt_saved = get(
            "mgr_hello_auto_prompt_saved",
            "Windows Hello startup preference saved.",
        );
        self.hello_err_package_id = get(
            "mgr_hello_err_package_id",
            "Windows rejected Hello key creation without package identity on this system.",
        );
        self.hello_err_register = get(
            "mgr_hello_err_register",
            "Could not register Windows Hello.",
        );
        self.hello_settings_intro = get(
            "mgr_hello_settings_intro",
            "Windows manages biometrics in Settings (up to 10 fingerprints per device across Windows 10 and 11). AppLock cannot add or cap them.",
        );
        self.hello_open_signin = get("mgr_hello_open_signin", "Sign-in options");
        self.hello_open_finger = get("mgr_hello_open_finger", "Fingerprint setup");
        self.hello_open_face = get("mgr_hello_open_face", "Face setup");
        self.hello_hint_signin = get(
            "mgr_hello_hint_signin",
            "Opens Windows Settings > Accounts > Sign-in options.",
        );
        self.hello_hint_finger = get(
            "mgr_hello_hint_finger",
            "Expand Fingerprint recognition and click Add a finger to add another finger.",
        );
        self.hello_hint_face = get(
            "mgr_hello_hint_face",
            "Expand Facial recognition and click Improve recognition to add another look.",
        );
        self.hello_honest_note = get(
            "mgr_hello_honest_note",
            "Windows Hello prompts may also accept your Windows PIN, and AppLock cannot restrict them to biometrics only. Your AppLock password or PIN stays the root of trust, between convenience and security.",
        );
        self.hello_require_password_item = get("mgr_hello_require_password_item", "Password only");
        self.hello_diag_btn = get("mgr_hello_diag_btn", "Save Hello diagnostic");
        self.hello_diag_saved = get("mgr_hello_diag_saved", "Hello diagnostic saved.");
        self.hello_diag_failed = get("mgr_hello_diag_failed", "Could not save Hello diagnostic.");
        self.limits_hello = get(
            "mgr_limits_hello",
            "Windows Hello prompts are convenience between usability and security: Windows may accept your Windows PIN inside the prompt, and AppLock cannot restrict it to biometrics only. Use Password only on sensitive apps or folders.",
        );
    }

    fn load_bulk_strings(&mut self, map: &HashMap<String, String>) {
        let get =
            |k: &str, fallback: &str| map.get(k).cloned().unwrap_or_else(|| fallback.to_string());
        self.lock_all_apps = get("mgr_lock_all_apps", "Lock all");
        self.unlock_all_apps = get("mgr_unlock_all_apps", "Unlock all");
        self.bulk_confirm_prefix = get("mgr_bulk_confirm_prefix", "Unlock all protected apps:");
        self.bulk_confirm_btn = get("mgr_bulk_confirm_btn", "Confirm unlock all");
        self.bulk_cancel_btn = get("mgr_bulk_cancel_btn", "Cancel");
        self.bulk_hello_btn = get("mgr_bulk_hello_btn", "Use Windows Hello");
        self.bulk_locked_ok = get("mgr_bulk_locked_ok", "Protected apps locked:");
        self.bulk_unlocked_ok = get("mgr_bulk_unlocked_ok", "Protected apps unlocked:");
        self.bulk_partial_fail = get("mgr_bulk_partial_fail", "Some apps could not be updated:");
        self.bulk_empty_hint = get("mgr_bulk_empty_hint", "No apps in your protected list yet.");
    }

    fn load_icon_strings(&mut self, map: &HashMap<String, String>) {
        let get =
            |k: &str, fallback: &str| map.get(k).cloned().unwrap_or_else(|| fallback.to_string());
        self.tab_icon = get("mgr_tab_icon", "App Icon");
        self.icon_title = get("mgr_icon_title", "App Icon");
        self.icon_subtitle = get(
            "mgr_icon_subtitle",
            "Choose the icon shown for AppLock windows, taskbar, and shortcuts.",
        );
        self.icon_note = get(
            "mgr_icon_note",
            "Window, taskbar, Start Menu, and Desktop shortcut icons update when selected. File Explorer icons embedded inside the .exe files stay fixed to the default icon.",
        );
        self.icon_default_badge = get("mgr_icon_default_badge", "Default");
        self.icon_applied = get("mgr_icon_applied", "Icon applied:");
        self.icon_shortcuts_updated = get("mgr_icon_shortcuts_updated", "Shortcuts updated:");
        self.icon_shortcuts_admin_note = get(
            "mgr_icon_shortcuts_admin_note",
            "Run Manager as Administrator if a system Start Menu or Public Desktop shortcut did not update.",
        );
    }

    fn load_hidden_strings(&mut self, map: &HashMap<String, String>) {
        let get =
            |k: &str, fallback: &str| map.get(k).cloned().unwrap_or_else(|| fallback.to_string());
        self.tab_hidden = get("mgr_tab_hidden", "Hidden");
        self.hidden_note = get(
            "mgr_hidden_note",
            "Hides items from their PC location and blocks access until unhidden here. It does not encrypt them, and a Windows Administrator can bypass it.",
        );
        self.hide_folder = get("mgr_hide_folder", "Hide folder");
        self.hide_file = get("mgr_hide_file", "Hide file");
        self.empty_hidden = get("mgr_empty_hidden", "No hidden folders or files yet.");
        self.hide_action = get("mgr_hide_action", "Hide");
        self.unhide_action = get("mgr_unhide_action", "Unhide");
        self.unhide_all = get("mgr_unhide_all", "Unhide all");
        self.repair_hidden = get("mgr_repair_hidden", "Repair hidden items");
        self.hidden_pin_prompt = get(
            "mgr_hidden_pin_prompt",
            "Enter PIN or password to unhide or remove",
        );
    }

    fn load_folder_strings(&mut self, map: &HashMap<String, String>) {
        let get =
            |k: &str, fallback: &str| map.get(k).cloned().unwrap_or_else(|| fallback.to_string());
        self.tab_folders = get("mgr_tab_folders", "Folders");
        self.folders_note = get(
            "mgr_folders_note",
            "Quick Lock blocks normal access while keeping items visible in place. Already-open files keep working until closed because Windows checks permissions on open, and editors that save by replacing files may fail after auto-relock. Does not encrypt, and a Windows Administrator can bypass it.",
        );
        self.relock_label = get("mgr_relock_label", "Auto-relock");
        self.relock_win_close = get("mgr_relock_win_close", "When window closes");
        self.relock_1m = get("mgr_relock_1m", "1 minute");
        self.relock_5m = get("mgr_relock_5m", "5 minutes");
        self.relock_15m = get("mgr_relock_15m", "15 minutes");
        self.relock_30m = get("mgr_relock_30m", "30 minutes");
        self.relock_60m = get("mgr_relock_60m", "60 minutes");
        self.relock_never = get("mgr_relock_never", "Never (manual)");
        self.add_folder = get("mgr_add_folder", "Add folder");
        self.add_file = get("mgr_add_file", "Add file");
        self.empty_folders = get("mgr_empty_folders", "No folders or files locked yet.");
        self.folder_badge = get("mgr_folder_badge", "Folder");
        self.file_badge = get("mgr_file_badge", "File");
        self.lock_action = get("mgr_lock_action", "Lock");
        self.remove_action = get("mgr_remove_action", "Remove");
        self.folder_pin_prompt = get(
            "mgr_folder_pin_prompt",
            "Enter PIN or password to unlock or remove",
        );
        self.unlock_all_folders = get("mgr_unlock_all_folders", "Unlock all");
        self.repair_folders = get("mgr_repair_folders", "Repair locked folders");
        self.repair_ok = get("mgr_repair_ok", "Folder permissions checked and repaired.");
        self.err_protected_system = get(
            "mgr_err_protected_system",
            "Cannot lock a Windows or AppLock system folder.",
        );
        self.err_not_found = get(
            "mgr_err_not_found",
            "The folder or file path could not be found.",
        );
        self.err_non_ntfs = get("mgr_err_non_ntfs", "Folder locking requires an NTFS drive.");
        self.err_controlled_folder = get(
            "mgr_err_controlled_folder",
            "Blocked by Windows Controlled Folder Access. Allow AppLockService in Windows Security.",
        );
        self.err_sharing_violation = get(
            "mgr_err_sharing_violation",
            "Close open files inside this folder and try again.",
        );
        self.err_access_denied = get(
            "mgr_err_access_denied",
            "Access denied while changing folder permissions. Check ownership or run Repair.",
        );
        self.err_verify_failed = get(
            "mgr_err_verify_failed",
            "Permission change could not be verified. Run Repair locked folders.",
        );
        self.err_io = get("mgr_err_io", "Could not change folder permissions.");
        self.err_service_offline = get(
            "mgr_err_service_offline",
            "AppLock service is not running. Start AppLockService as Administrator and retry.",
        );
        self.onedrive_warning = get(
            "mgr_onedrive_warning",
            "OneDrive sync may report an error while a synced item is locked.",
        );
    }

    /// Returns the localized display label for a vault relock policy code.
    #[must_use]
    pub fn relock_label_for_code(&self, code: u16) -> &str {
        match code {
            0 => &self.relock_win_close,
            1 => &self.relock_1m,
            15 => &self.relock_15m,
            30 => &self.relock_30m,
            60 => &self.relock_60m,
            u16::MAX => &self.relock_never,
            _ => &self.relock_5m,
        }
    }
}

fn parse_simple_toml(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').to_string();
            map.insert(key, val);
        }
    }
    map
}

/// Resolves an arbitrary locale key (`key`) for `lang`, falling back to `fallback_en`/`fallback_ur`.
#[must_use]
pub fn resolve_locale_string(
    lang: Language,
    key: &str,
    fallback_en: &str,
    fallback_ur: &str,
) -> String {
    let raw = match lang {
        Language::En => EN_TOML,
        Language::Ur => UR_TOML,
    };
    let map = parse_simple_toml(raw);
    if !key.trim().is_empty() {
        if let Some(found) = map.get(key.trim()) {
            return found.clone();
        }
    }
    match lang {
        Language::En => fallback_en.to_string(),
        Language::Ur => fallback_ur.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_and_urdu_have_matching_keys() {
        let en = parse_simple_toml(EN_TOML);
        let ur = parse_simple_toml(UR_TOML);
        assert_eq!(en.len(), ur.len());
        for key in en.keys() {
            assert!(ur.contains_key(key), "missing key in ur.toml: {key}");
        }
        assert!(!Language::En.is_rtl());
        assert!(Language::Ur.is_rtl());
        assert!(!ManagerStrings::load(Language::En).limits_store.is_empty());
        assert!(!ManagerStrings::load(Language::Ur).limits_store.is_empty());
        for lang in [Language::En, Language::Ur] {
            let mgr = ManagerStrings::load(lang);
            for field in [
                &mgr.hello_title,
                &mgr.hello_hw_available,
                &mgr.hello_hw_not_present,
                &mgr.hello_hw_not_configured,
                &mgr.hello_hw_disabled_policy,
                &mgr.hello_reg_active,
                &mgr.hello_reg_none,
                &mgr.hello_reg_reset_needed,
                &mgr.hello_enable_btn,
                &mgr.hello_disable_btn,
                &mgr.hello_reregister_btn,
                &mgr.hello_auto_prompt_label,
                &mgr.hello_open_signin,
                &mgr.hello_open_finger,
                &mgr.hello_open_face,
                &mgr.hello_honest_note,
                &mgr.hello_require_password_item,
                &mgr.hello_diag_btn,
                &mgr.hello_diag_saved,
                &mgr.hello_diag_failed,
                &mgr.limits_hello,
                &mgr.lock_all_apps,
                &mgr.unlock_all_apps,
                &mgr.bulk_confirm_prefix,
                &mgr.bulk_confirm_btn,
                &mgr.bulk_cancel_btn,
                &mgr.bulk_hello_btn,
                &mgr.bulk_locked_ok,
                &mgr.bulk_unlocked_ok,
                &mgr.bulk_partial_fail,
                &mgr.bulk_empty_hint,
            ] {
                assert!(!field.is_empty());
            }
        }
        for lang in [Language::En, Language::Ur] {
            let lock = LockStrings::load(lang);
            for field in [
                &lock.hello_button,
                &lock.hello_checking,
                &lock.hello_status_available,
                &lock.hello_status_prompting,
                &lock.hello_status_cancelled,
                &lock.hello_status_device_not_present,
                &lock.hello_status_not_configured,
                &lock.hello_status_disabled_by_policy,
                &lock.hello_status_device_busy,
                &lock.hello_status_retries_exhausted,
                &lock.hello_status_key_invalid,
                &lock.hello_status_service_timeout,
            ] {
                assert!(!field.is_empty());
            }
        }
    }
}
