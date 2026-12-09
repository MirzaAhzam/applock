//! Software-rendered Slint Manager UI for `AppLock`.

#![deny(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread;

mod hello;
mod icon_catalog {
    include!(concat!(env!("OUT_DIR"), "/icon_catalog.rs"));
}

const DEFAULT_APP_ICON_ID: &str = "hooded";

use applock_core::rules::is_critical_system_app;
use applock_i18n::{resolve_locale_string, Language, LockStrings, ManagerStrings};
use applock_ipc::{Request, Response, HELLO_OUTCOME_CANCELLED_OR_ERROR, HELLO_OUTCOME_SIGNED};
use applock_sys::apps::{
    browse_exe_dialog, enumerate_installed_apps, extract_icon_rgba, DiscoveredApp,
};
use applock_sys::crypto::fill_random;
use applock_sys::hello::{sign_hello_challenge_for_hwnd, HelloSignOutcome};
use applock_sys::pipe::{PipeClient, PIPE_NAME};
use applock_sys::vault_acl::{
    browse_any_file_dialog, browse_folder_dialog, browse_save_text_dialog,
    is_onedrive_or_sync_path, open_ms_settings_uri, register_explorer_context_menu,
};
use applock_sys::window::{
    apply_window_icon_from_exe, apply_window_icon_from_ico_path, blit_rgba_opaque_gdi,
    clear_gdi_paint_pending, extract_ico_preview_rgba, find_own_window_hwnd, force_window_repaint,
    install_opaque_window_guard_with_mode, prepare_hwnd_for_hello_prompt, read_saved_app_icon_id,
    read_saved_theme_override, read_windows_apps_use_dark_theme, resolve_app_icon_id,
    resolve_effective_dark_theme, save_app_icon_id, save_theme_override,
    set_opaque_window_theme_dark, update_applock_shortcut_icons, RenderMode,
};
use applock_sys::winevent::OwnFocusRepaintHook;
use slint::{ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, VecModel};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Default)]
struct AppLockCache {
    modes: HashMap<String, u64>,
    pw_only: HashSet<String>,
    protected_apps: HashMap<String, bool>,
}

fn protected_app_counts(cache: &AppLockCache) -> (i32, i32) {
    let mut total = 0_i32;
    let mut locked = 0_i32;
    for (id, &enabled) in &cache.protected_apps {
        if is_critical_system_app(id) {
            continue;
        }
        total = total.saturating_add(1);
        if enabled {
            locked = locked.saturating_add(1);
        }
    }
    if total == 0 && !cache.modes.is_empty() {
        for id in cache.modes.keys() {
            if !is_critical_system_app(id) {
                total = total.saturating_add(1);
                locked = locked.saturating_add(1);
            }
        }
    }
    (total, locked)
}

fn is_bulk_hello_eligible(hello_registered: bool, cache: &AppLockCache) -> bool {
    if !hello_registered {
        return false;
    }
    !cache
        .protected_apps
        .iter()
        .any(|(id, &enabled)| enabled && cache.pw_only.contains(id))
}

#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    missing_docs
)]
mod slint_generated {
    slint::include_modules!();
}

use slint_generated::{ActivityRow, AppEntry, FolderEntry, ManagerWindow, Tokens};

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    lang: Language,
    dark: Option<bool>,
    render_mode: RenderMode,
}

fn parse_render_mode_value(val: &str) -> RenderMode {
    if val.eq_ignore_ascii_case("opaque") {
        RenderMode::Opaque
    } else if val.eq_ignore_ascii_case("gdi-fallback") || val.eq_ignore_ascii_case("gdi") {
        RenderMode::GdiFallback
    } else {
        RenderMode::Default
    }
}

fn parse_args<I>(iter: I) -> CliArgs
where
    I: IntoIterator<Item = String>,
{
    let mut lang = Language::En;
    let mut dark = None;
    let mut render_mode = RenderMode::Default;
    let mut it = iter.into_iter();
    while let Some(flag) = it.next() {
        if let Some(val) = flag.strip_prefix("--render-mode=") {
            render_mode = parse_render_mode_value(val);
            continue;
        }
        match flag.as_str() {
            "--lang" => {
                if let Some(val) = it.next() {
                    if val.eq_ignore_ascii_case("ur") {
                        lang = Language::Ur;
                    } else {
                        lang = Language::En;
                    }
                }
            }
            "--dark" => dark = Some(true),
            "--light" => dark = Some(false),
            "--render-mode" => {
                if let Some(val) = it.next() {
                    render_mode = parse_render_mode_value(val.as_str());
                }
            }
            _ => {}
        }
    }
    CliArgs {
        lang,
        dark,
        render_mode,
    }
}

fn send_ipc(req: &Request) -> Option<Response> {
    let bytes = req.encode().ok()?;
    let client = PipeClient::connect(PIPE_NAME, 1000).ok()?;
    client.write_frame(&bytes).ok()?;
    let resp_bytes = client.read_frame().ok()?;
    Response::decode(&resp_bytes).ok()
}

#[derive(Clone)]
struct AppRowState {
    id: String,
    name: String,
    path: String,
    search_key: String,
    icon: Option<Image>,
}

impl AppRowState {
    fn new(id: String, name: String, path: String, icon: Option<Image>) -> Self {
        let search_key = format!(
            "{}\0{}\0{}",
            name.to_ascii_lowercase(),
            id.to_ascii_lowercase(),
            path.to_ascii_lowercase()
        );
        Self {
            id,
            name,
            path,
            search_key,
            icon,
        }
    }
}

thread_local! {
    static DISCOVERED_APPS: RefCell<Vec<AppRowState>> = const { RefCell::new(Vec::new()) };
    static SEARCH_DEBOUNCE_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
    static GDI_BLIT_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
    static ACTIVE_RENDER_MODE: Cell<RenderMode> = const { Cell::new(RenderMode::Default) };
}

fn rgba_to_slint_image(rgba: Option<(u32, u32, Vec<u8>)>) -> Option<Image> {
    let (w, h, pixels) = rgba?;
    let expected = usize::try_from(w.saturating_mul(h).saturating_mul(4)).ok()?;
    if pixels.len() != expected || w == 0 || h == 0 {
        return None;
    }
    let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&pixels, w, h);
    Some(Image::from_rgba8(buf))
}

fn format_mode_label(grace_seconds: u64) -> &'static str {
    match grace_seconds {
        0 => "Ask",
        60 => "1m",
        300 => "5m",
        900 => "15m",
        1800 => "30m",
        _ => "Grace",
    }
}

fn next_grace_seconds(current: i32) -> u64 {
    match current {
        0 => 60,
        60 => 300,
        300 => 900,
        900 => 1800,
        _ => 0,
    }
}

fn build_app_entries(
    discovered: &[AppRowState],
    cache: &AppLockCache,
    query: &str,
    locked_only: bool,
) -> Vec<AppEntry> {
    let q = query.trim().to_ascii_lowercase();
    let mut seen = HashSet::with_capacity(discovered.len());
    let mut entries = Vec::with_capacity(discovered.len() + cache.modes.len());

    for row in discovered {
        seen.insert(row.id.clone());
        let unsafe_to_lock = is_critical_system_app(&row.id);
        let grace = if unsafe_to_lock {
            None
        } else {
            cache.modes.get(&row.id).copied()
        };
        if locked_only && grace.is_none() {
            continue;
        }
        let matches = q.is_empty() || row.search_key.contains(&q);
        if matches {
            let secs = grace.unwrap_or(0);
            let locked = grace.is_some();
            let require_password_only =
                locked && !unsafe_to_lock && cache.pw_only.contains(&row.id);
            entries.push(AppEntry {
                id: row.id.as_str().into(),
                name: row.name.as_str().into(),
                path: row.path.as_str().into(),
                icon: row.icon.clone().unwrap_or_default(),
                has_icon: row.icon.is_some(),
                locked,
                unsafe_to_lock,
                grace_seconds: i32::try_from(secs).unwrap_or(0),
                mode_label: format_mode_label(secs).into(),
                require_password_only,
            });
        }
    }

    let mut custom_entries: Vec<(String, bool, u64)> = if cache.protected_apps.is_empty() {
        cache
            .modes
            .iter()
            .filter(|(id, _)| !seen.contains(*id))
            .map(|(id, &secs)| (id.clone(), true, secs))
            .collect()
    } else {
        cache
            .protected_apps
            .iter()
            .filter(|(id, _)| !seen.contains(*id))
            .map(|(id, &enabled)| {
                (
                    id.clone(),
                    enabled,
                    cache.modes.get(id).copied().unwrap_or(0),
                )
            })
            .collect()
    };
    custom_entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (id, enabled, secs) in custom_entries {
        let unsafe_to_lock = is_critical_system_app(&id);
        let locked = !unsafe_to_lock && enabled;
        if locked_only && !locked {
            continue;
        }
        if q.is_empty() || id.to_ascii_lowercase().contains(&q) {
            entries.push(AppEntry {
                id: id.as_str().into(),
                name: id.as_str().into(),
                path: id.as_str().into(),
                icon: Image::default(),
                has_icon: false,
                locked,
                unsafe_to_lock,
                grace_seconds: i32::try_from(secs).unwrap_or(0),
                mode_label: format_mode_label(secs).into(),
                require_password_only: locked && cache.pw_only.contains(&id),
            });
        }
    }

    entries
}

fn selected_catalog_icon(saved: Option<&str>) -> Option<&'static icon_catalog::CatalogIconDef> {
    let valid_ids: Vec<&'static str> = icon_catalog::ICON_CATALOG.iter().map(|e| e.id).collect();
    let default_id = icon_catalog::ICON_CATALOG
        .first()
        .map_or(DEFAULT_APP_ICON_ID, |e| e.id);
    let chosen_id = resolve_app_icon_id(saved, &valid_ids, default_id);
    icon_catalog::ICON_CATALOG
        .iter()
        .find(|e| e.id == chosen_id)
        .or_else(|| icon_catalog::ICON_CATALOG.first())
}

fn ensure_runtime_icon_path(entry: &icon_catalog::CatalogIconDef) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join("icons").join(entry.ico_file);
            if bundled.is_file() {
                return Some(bundled);
            }
            let dev_rel = dir.join("../../assets/icon").join(entry.ico_file);
            if dev_rel.is_file() {
                return Some(dev_rel);
            }
        }
    }
    let cwd_rel = PathBuf::from("assets/icon").join(entry.ico_file);
    if cwd_rel.is_file() {
        return Some(cwd_rel);
    }
    let local_app_data = std::env::var_os("LOCALAPPDATA")?;
    let target_dir = PathBuf::from(local_app_data).join("AppLock").join("icons");
    let _ = std::fs::create_dir_all(&target_dir);
    let target_path = target_dir.join(entry.ico_file);
    let needs_write = std::fs::metadata(&target_path)
        .map(|m| m.len() != u64::try_from(entry.ico_bytes.len()).unwrap_or(0))
        .unwrap_or(true);
    if needs_write && std::fs::write(&target_path, entry.ico_bytes).is_err() {
        return None;
    }
    Some(target_path)
}

fn apply_selected_icon_to_hwnd(hwnd: isize, entry: &icon_catalog::CatalogIconDef) {
    if let Some(path) = ensure_runtime_icon_path(entry) {
        if apply_window_icon_from_ico_path(hwnd, &path) {
            return;
        }
    }
    apply_window_icon_from_exe(hwnd);
}

fn localized_icon_label(entry: &icon_catalog::CatalogIconDef, lang: Language) -> String {
    resolve_locale_string(lang, entry.label_key, entry.label_en, entry.label_ur)
}

fn populate_icon_options(window: &ManagerWindow, lang: Language) {
    let saved = read_saved_app_icon_id();
    let current_id = selected_catalog_icon(saved.as_deref())
        .map_or(DEFAULT_APP_ICON_ID, |e| e.id);
    window.set_selected_app_icon(current_id.into());

    let items: Vec<AppIconOption> = icon_catalog::ICON_CATALOG
        .iter()
        .map(|entry| {
            let label = localized_icon_label(entry, lang);
            let preview_img = ensure_runtime_icon_path(entry)
                .and_then(|p| rgba_to_slint_image(extract_ico_preview_rgba(&p, 96)));
            AppIconOption {
                id: entry.id.into(),
                label: label.into(),
                has_preview: preview_img.is_some(),
                preview: preview_img.unwrap_or_default(),
                is_default: entry.id == DEFAULT_APP_ICON_ID,
            }
        })
        .collect();
    window.set_app_icons(ModelRc::new(VecModel::from(items)));
}

fn apply_icon_strings(window: &ManagerWindow, mgr_s: &ManagerStrings, lang: Language) {
    window.set_tab_icon_label(mgr_s.tab_icon.clone().into());
    window.set_icon_title(mgr_s.icon_title.clone().into());
    window.set_icon_subtitle(mgr_s.icon_subtitle.clone().into());
    window.set_icon_note(mgr_s.icon_note.clone().into());
    window.set_icon_default_badge(mgr_s.icon_default_badge.clone().into());
    populate_icon_options(window, lang);
}

fn wire_icon_callbacks(window: &ManagerWindow, current_lang: &Rc<Cell<Language>>) {
    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_app_icon_selected(move |icon_id| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let Some(entry) = selected_catalog_icon(Some(icon_id.as_str())) else {
            return;
        };
        let _ = save_app_icon_id(entry.id);
        w.set_selected_app_icon(entry.id.into());

        if let Some(hwnd) = find_own_window_hwnd() {
            apply_selected_icon_to_hwnd(hwnd, entry);
        }

        let mgr_s = ManagerStrings::load(lang_cell.get());
        let label = localized_icon_label(entry, lang_cell.get());
        let status = if let Some(ico_path) = ensure_runtime_icon_path(entry) {
            let report = update_applock_shortcut_icons(&ico_path);
            let mut msg = format!(
                "{} {label}  |  {} {}",
                mgr_s.icon_applied, mgr_s.icon_shortcuts_updated, report.updated
            );
            if report.permission_denied > 0 {
                msg.push_str("  -  ");
                msg.push_str(&mgr_s.icon_shortcuts_admin_note);
            }
            msg
        } else {
            format!("{} {label}", mgr_s.icon_applied)
        };
        w.set_icon_status(status.into());
    });
}

fn apply_strings(window: &ManagerWindow, lang: Language) {
    let lock_s = LockStrings::load(lang);
    let mgr_s = ManagerStrings::load(lang);
    window.global::<Tokens>().set_rtl(lang.is_rtl());
    apply_hello_strings(window, &mgr_s);
    apply_icon_strings(window, &mgr_s, lang);
    window.set_window_title(mgr_s.title.into());
    window.set_setup_title(mgr_s.setup_title.into());
    window.set_setup_prompt(mgr_s.setup_prompt.into());
    window.set_setup_save_label(mgr_s.setup_save.into());
    window.set_checking_label(lock_s.checking_status.into());
    window.set_gate_prompt(mgr_s.unlock_prompt.into());
    window.set_pin_placeholder(lock_s.pin_placeholder.into());
    window.set_unlock_label(lock_s.unlock_button.into());
    window.set_tab_apps_label(mgr_s.tab_apps.into());
    window.set_tab_security_label(mgr_s.tab_security.into());
    window.set_tab_activity_label(mgr_s.tab_activity.into());
    window.set_tab_limits_label(mgr_s.tab_limits.into());
    window.set_clear_log_label(mgr_s.clear_log.into());
    window.set_empty_log_label(mgr_s.empty_log.into());
    window.set_search_placeholder(mgr_s.search_placeholder.into());
    window.set_filter_locked_label(mgr_s.filter_locked.into());
    window.set_add_placeholder(mgr_s.add_placeholder.into());
    window.set_add_button_label(mgr_s.add_button.into());
    window.set_browse_button_label(mgr_s.browse_button.into());
    window.set_loading_apps_label(mgr_s.loading_apps.into());
    window.set_empty_apps_label(mgr_s.empty_apps.into());
    window.set_locked_label(mgr_s.locked_label.into());
    window.set_unlocked_label(mgr_s.unlocked_label.into());
    window.set_unsafe_app_label(mgr_s.unsafe_app_label.into());
    window.set_current_pin_label(mgr_s.current_pin.into());
    window.set_new_pin_label(mgr_s.new_pin.into());
    window.set_confirm_pin_label(mgr_s.confirm_pin.into());
    window.set_save_pin_label(mgr_s.save_pin.into());
    window.set_lang_label(mgr_s.lang_label.into());
    window.set_theme_label(mgr_s.theme_label.into());
    window.set_limits_intro(mgr_s.limits_intro.into());
    window.set_limits_admin(mgr_s.limits_admin.into());
    window.set_limits_safemode(mgr_s.limits_safemode.into());
    window.set_limits_disk(mgr_s.limits_disk.into());
    window.set_limits_store(mgr_s.limits_store.into());
    window.set_tab_folders_label(mgr_s.tab_folders.into());
    window.set_folders_note(mgr_s.folders_note.into());
    window.set_add_folder_label(mgr_s.add_folder.into());
    window.set_add_file_label(mgr_s.add_file.into());
    window.set_empty_folders_label(mgr_s.empty_folders.into());
    window.set_folder_badge_label(mgr_s.folder_badge.into());
    window.set_file_badge_label(mgr_s.file_badge.into());
    window.set_lock_action_label(mgr_s.lock_action.into());
    window.set_remove_action_label(mgr_s.remove_action.into());
    window.set_unlock_all_folders_label(mgr_s.unlock_all_folders.into());
    window.set_repair_folders_label(mgr_s.repair_folders.into());
    window.set_folder_pin_prompt(mgr_s.folder_pin_prompt.into());
    window.set_tab_hidden_label(mgr_s.tab_hidden.into());
    window.set_hidden_note(mgr_s.hidden_note.into());
    window.set_hide_folder_label(mgr_s.hide_folder.into());
    window.set_hide_file_label(mgr_s.hide_file.into());
    window.set_empty_hidden_label(mgr_s.empty_hidden.into());
    window.set_hide_action_label(mgr_s.hide_action.into());
    window.set_unhide_action_label(mgr_s.unhide_action.into());
    window.set_unhide_all_label(mgr_s.unhide_all.into());
    window.set_repair_hidden_label(mgr_s.repair_hidden.into());
    window.set_hidden_pin_prompt(mgr_s.hidden_pin_prompt.into());
    window.set_relock_caption(mgr_s.relock_label.into());
    window.set_relock_win_close_label(mgr_s.relock_win_close.into());
    window.set_relock_1m_label(mgr_s.relock_1m.into());
    window.set_relock_5m_label(mgr_s.relock_5m.into());
    window.set_relock_15m_label(mgr_s.relock_15m.into());
    window.set_relock_30m_label(mgr_s.relock_30m.into());
    window.set_relock_60m_label(mgr_s.relock_60m.into());
    window.set_relock_never_label(mgr_s.relock_never.into());
    window.set_password_only_label(mgr_s.hello_require_password_item.clone().into());
    window.set_limits_hello(mgr_s.limits_hello.clone().into());
    window.set_lock_all_label(mgr_s.lock_all_apps.clone().into());
    window.set_unlock_all_label(mgr_s.unlock_all_apps.clone().into());
    window.set_bulk_confirm_btn_label(mgr_s.bulk_confirm_btn.clone().into());
    window.set_bulk_cancel_btn_label(mgr_s.bulk_cancel_btn.clone().into());
    window.set_bulk_hello_btn_label(mgr_s.bulk_hello_btn.clone().into());
}

fn apply_hello_strings(window: &ManagerWindow, mgr_s: &ManagerStrings) {
    window.set_hello_title(mgr_s.hello_title.clone().into());
    if window.get_hello_hw_status().is_empty() {
        window.set_hello_hw_status(mgr_s.hello_status_checking.clone().into());
    }
    window.set_hello_pin_required_note(mgr_s.hello_pin_required_note.clone().into());
    window.set_hello_enable_label(mgr_s.hello_enable_btn.clone().into());
    window.set_hello_disable_label(mgr_s.hello_disable_btn.clone().into());
    window.set_hello_reregister_label(mgr_s.hello_reregister_btn.clone().into());
    window.set_hello_auto_prompt_label(mgr_s.hello_auto_prompt_label.clone().into());
    window.set_hello_settings_intro(mgr_s.hello_settings_intro.clone().into());
    window.set_hello_open_signin_label(mgr_s.hello_open_signin.clone().into());
    window.set_hello_open_finger_label(mgr_s.hello_open_finger.clone().into());
    window.set_hello_open_face_label(mgr_s.hello_open_face.clone().into());
    window.set_hello_hint_signin(mgr_s.hello_hint_signin.clone().into());
    window.set_hello_hint_finger(mgr_s.hello_hint_finger.clone().into());
    window.set_hello_hint_face(mgr_s.hello_hint_face.clone().into());
    window.set_hello_honest_note(mgr_s.hello_honest_note.clone().into());
    window.set_hello_diag_btn_label(mgr_s.hello_diag_btn.clone().into());
}

fn fetch_locked_apps() -> AppLockCache {
    let mut modes = HashMap::new();
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_ok() {
        if let Some(Response::AppModes {
            nonce: r_nonce,
            apps,
        }) = send_ipc(&Request::ListAppModes { nonce })
        {
            if r_nonce == nonce {
                modes = apps
                    .into_iter()
                    .map(|(id, secs)| (id.to_ascii_lowercase(), secs))
                    .collect();
            }
        }
    }

    let mut pw_only = HashSet::new();
    let mut pw_nonce = [0_u8; 16];
    if fill_random(&mut pw_nonce).is_ok() {
        if let Some(Response::LockedApps {
            nonce: r_nonce,
            apps,
        }) = send_ipc(&Request::ListAppPasswordPolicies { nonce: pw_nonce })
        {
            if r_nonce == pw_nonce {
                pw_only = apps.into_iter().map(|id| id.to_ascii_lowercase()).collect();
            }
        }
    }

    let mut protected_apps = HashMap::new();
    let mut prot_nonce = [0_u8; 16];
    if fill_random(&mut prot_nonce).is_ok() {
        if let Some(Response::ProtectedAppsStatus {
            nonce: r_nonce,
            apps,
        }) = send_ipc(&Request::ListProtectedAppsStatus { nonce: prot_nonce })
        {
            if r_nonce == prot_nonce {
                protected_apps = apps
                    .into_iter()
                    .map(|(id, enabled)| (id.to_ascii_lowercase(), enabled))
                    .collect();
            }
        }
    }

    AppLockCache {
        modes,
        pw_only,
        protected_apps,
    }
}

fn trigger_full_repaint(w: &ManagerWindow) {
    w.set_repaint_flip(!w.get_repaint_flip());
    w.window().request_redraw();
    if let Some(hwnd) = find_own_window_hwnd() {
        force_window_repaint(hwnd);
    }
    clear_gdi_paint_pending();
    if matches!(ACTIVE_RENDER_MODE.with(Cell::get), RenderMode::GdiFallback) {
        schedule_gdi_snapshot_blit(w);
    }
}

fn schedule_gdi_snapshot_blit(w: &ManagerWindow) {
    let weak = w.as_weak();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::SingleShot,
        std::time::Duration::from_millis(18),
        move || {
            let Some(win) = weak.upgrade() else {
                return;
            };
            let Some(hwnd) = find_own_window_hwnd() else {
                return;
            };
            if let Ok(buf) = win.window().take_snapshot() {
                let _ = blit_rgba_opaque_gdi(hwnd, buf.width(), buf.height(), buf.as_bytes());
            }
        },
    );
    GDI_BLIT_TIMER.with(|cell| {
        *cell.borrow_mut() = Some(timer);
    });
}

fn apply_runtime_system_theme_if_following(
    w: &ManagerWindow,
    dark_mode: &AtomicBool,
    follow_system_theme: &AtomicBool,
) {
    if !follow_system_theme.load(Ordering::Acquire) || read_saved_theme_override().is_some() {
        return;
    }
    let sys_dark = read_windows_apps_use_dark_theme();
    if sys_dark != dark_mode.load(Ordering::Acquire) {
        dark_mode.store(sys_dark, Ordering::Release);
        set_opaque_window_theme_dark(sys_dark);
        w.global::<Tokens>().set_dark_mode(sys_dark);
    }
}

fn schedule_async_full_repaint(
    weak: &slint::Weak<ManagerWindow>,
    dark_mode: &Arc<AtomicBool>,
    follow_system_theme: &Arc<AtomicBool>,
) {
    let weak_cb = weak.clone();
    let dark_cb = Arc::clone(dark_mode);
    let follow_cb = Arc::clone(follow_system_theme);
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(w) = weak_cb.upgrade() {
            apply_runtime_system_theme_if_following(&w, &dark_cb, &follow_cb);
            trigger_full_repaint(&w);
        }
    });
}

fn apply_fetched_locked_apps(
    window: &ManagerWindow,
    locked_cache: &Arc<Mutex<AppLockCache>>,
    locked: &AppLockCache,
    query: &str,
) {
    if let Ok(mut guard) = locked_cache.lock() {
        (*guard).clone_from(locked);
    }
    let (total, locked_count) = protected_app_counts(locked);
    window.set_protected_total_count(total);
    window.set_protected_locked_count(locked_count);
    window.set_bulk_hello_available(is_bulk_hello_eligible(
        window.get_hello_registered(),
        locked,
    ));
    let locked_only = window.get_filter_locked_only();
    let entries =
        DISCOVERED_APPS.with(|cell| build_app_entries(&cell.borrow(), locked, query, locked_only));
    window.set_apps(ModelRc::new(VecModel::from(entries)));
    trigger_full_repaint(window);
}

fn refresh_app_model(window: &ManagerWindow, locked_cache: &Arc<Mutex<AppLockCache>>, query: &str) {
    let locked = fetch_locked_apps();
    apply_fetched_locked_apps(window, locked_cache, &locked, query);
}

fn start_async_discovery(window: &ManagerWindow, locked_cache: &Arc<Mutex<AppLockCache>>) {
    window.set_loading_apps(true);
    let weak_bg = window.as_weak();
    let lock_bg = Arc::clone(locked_cache);

    thread::spawn(move || {
        let raw_apps: Vec<DiscoveredApp> = enumerate_installed_apps();
        let locked = fetch_locked_apps();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                let rows: Vec<AppRowState> = raw_apps
                    .into_iter()
                    .map(|a| {
                        AppRowState::new(
                            a.app_id,
                            a.display_name,
                            a.exe_path,
                            rgba_to_slint_image(a.icon_rgba),
                        )
                    })
                    .collect();
                DISCOVERED_APPS.with(|cell| {
                    *cell.borrow_mut() = rows;
                });
                w.set_loading_apps(false);
                apply_fetched_locked_apps(&w, &lock_bg, &locked, w.get_search_query().as_str());
            }
        });
    });
}

fn wire_gate_callbacks(
    window: &ManagerWindow,
    current_lang: &Rc<Cell<Language>>,
    locked_cache: &Arc<Mutex<AppLockCache>>,
) {
    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    let lock_ref = Arc::clone(locked_cache);
    window.on_gate_submitted(move |secret| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        if w.get_gate_busy() {
            return;
        }
        let lang = lang_cell.get();
        let lock_s = LockStrings::load(lang);
        if secret.is_empty() {
            w.set_gate_error(lock_s.wrong_credential.into());
            return;
        }
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            w.set_gate_error(lock_s.service_offline.into());
            return;
        }
        w.set_gate_busy(true);
        w.set_gate_error("".into());
        let req = Request::VerifyCredential {
            nonce,
            target_pid: 0,
            secret: secret.as_bytes().to_vec(),
        };
        w.set_gate_pin("".into());

        let weak_bg = weak.clone();
        let lock_ref_bg = Arc::clone(&lock_ref);
        thread::spawn(move || {
            let resp = send_ipc(&req);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(w) = weak_bg.upgrade() else {
                    return;
                };
                w.set_gate_busy(false);
                match resp {
                    Some(Response::CredentialResult {
                        nonce: r_nonce,
                        allowed: true,
                        ..
                    }) if r_nonce == nonce => {
                        w.set_gate_error("".into());
                        w.set_unlocked(true);
                        refresh_app_model(&w, &lock_ref_bg, w.get_search_query().as_str());
                        start_async_discovery(&w, &lock_ref_bg);
                        refresh_hello_ui_async(&weak_bg, lang);
                    }
                    Some(Response::CredentialResult {
                        nonce: r_nonce,
                        allowed: false,
                        lockout_remaining_secs,
                    }) if r_nonce == nonce => {
                        if lockout_remaining_secs > 0 {
                            let msg = format!(
                                "{} {}{}",
                                lock_s.lockout_prefix,
                                lockout_remaining_secs,
                                lock_s.seconds_suffix
                            );
                            w.set_gate_error(msg.into());
                        } else {
                            w.set_gate_error(lock_s.wrong_credential.into());
                        }
                    }
                    _ => w.set_gate_error(lock_s.service_offline.into()),
                }
            });
        });
    });

    wire_setup_callback(window, current_lang, locked_cache);
}

fn wire_setup_callback(
    window: &ManagerWindow,
    current_lang: &Rc<Cell<Language>>,
    locked_cache: &Arc<Mutex<AppLockCache>>,
) {
    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    let lock_ref = Arc::clone(locked_cache);
    window.on_setup_submitted(move |pin, confirm| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let lang = lang_cell.get();
        let lock_s = LockStrings::load(lang);
        let mgr_s = ManagerStrings::load(lang);
        if pin.len() < 4 {
            w.set_gate_error(mgr_s.pin_too_short.into());
            return;
        }
        if pin != confirm {
            w.set_gate_error(mgr_s.pin_mismatch.into());
            return;
        }
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            w.set_gate_error(lock_s.service_offline.into());
            return;
        }
        let req = Request::SetupInitialCredential {
            nonce,
            secret: pin.as_bytes().to_vec(),
        };
        w.set_setup_pin_input("".into());
        w.set_setup_confirm_input("".into());
        match send_ipc(&req) {
            Some(Response::Ack {
                nonce: r_nonce,
                ok: true,
            }) if r_nonce == nonce => {
                w.set_gate_error("".into());
                w.set_needs_setup(false);
                w.set_unlocked(true);
                refresh_app_model(&w, &lock_ref, w.get_search_query().as_str());
                start_async_discovery(&w, &lock_ref);
                refresh_hello_ui_async(&weak, lang);
            }
            Some(Response::Ack { .. }) => {
                w.set_needs_setup(false);
                w.set_gate_error(lock_s.wrong_credential.into());
            }
            _ => w.set_gate_error(lock_s.service_offline.into()),
        }
    });
}

fn apply_app_filter(
    w: &ManagerWindow,
    locked_cache: &Arc<Mutex<AppLockCache>>,
    query: &str,
    locked_only: bool,
) {
    let entries = locked_cache.lock().map_or_else(
        |_| Vec::new(),
        |guard| {
            DISCOVERED_APPS
                .with(|cell| build_app_entries(&cell.borrow(), &guard, query, locked_only))
        },
    );
    w.set_apps(ModelRc::new(VecModel::from(entries)));
    trigger_full_repaint(w);
}

fn spawn_app_state_update<F>(
    weak: &slint::Weak<ManagerWindow>,
    locked_cache: &Arc<Mutex<AppLockCache>>,
    update_fn: F,
) where
    F: FnOnce() -> bool + Send + 'static,
{
    let weak_bg = weak.clone();
    let lock_bg = Arc::clone(locked_cache);
    thread::spawn(move || {
        if update_fn() {
            let latest = fetch_locked_apps();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak_bg.upgrade() {
                    apply_fetched_locked_apps(&w, &lock_bg, &latest, w.get_search_query().as_str());
                }
            });
        }
    });
}

fn format_bulk_apps_status(
    mgr_s: &ManagerStrings,
    lock_s: &LockStrings,
    locked: bool,
    resp: Option<Response>,
    expected_nonce: [u8; 16],
) -> (bool, bool, String) {
    match resp {
        Some(Response::BulkAppsResult {
            nonce: r_nonce,
            ok: true,
            changed_count,
            failed_apps,
            ..
        }) if r_nonce == expected_nonce => {
            if failed_apps.is_empty() {
                let prefix = if locked {
                    &mgr_s.bulk_locked_ok
                } else {
                    &mgr_s.bulk_unlocked_ok
                };
                (true, false, format!("{prefix} {changed_count}"))
            } else {
                (
                    true,
                    true,
                    format!("{} {}", mgr_s.bulk_partial_fail, failed_apps.join(", ")),
                )
            }
        }
        Some(Response::BulkAppsResult {
            nonce: r_nonce,
            ok: false,
            lockout_remaining_secs,
            failed_apps,
            ..
        }) if r_nonce == expected_nonce => {
            if !failed_apps.is_empty() && lockout_remaining_secs == 0 {
                (
                    false,
                    true,
                    format!("{} {}", mgr_s.bulk_partial_fail, failed_apps.join(", ")),
                )
            } else {
                (
                    false,
                    true,
                    format_credential_fail(lock_s, lockout_remaining_secs),
                )
            }
        }
        Some(Response::Error {
            nonce: r_nonce,
            code: 403,
        }) if r_nonce == expected_nonce => (false, true, lock_s.wrong_credential.clone()),
        _ => (false, true, mgr_s.err_service_offline.clone()),
    }
}

fn run_bulk_apps_set_async(
    weak: &slint::Weak<ManagerWindow>,
    locked_cache: &Arc<Mutex<AppLockCache>>,
    lang: Language,
    locked: bool,
    secret: Vec<u8>,
) {
    let Some(w) = weak.upgrade() else {
        return;
    };
    if w.get_bulk_busy() {
        return;
    }
    w.set_bulk_busy(true);
    w.set_bulk_status("".into());
    w.set_bulk_is_error(false);
    let weak_bg = weak.clone();
    let lock_bg = Arc::clone(locked_cache);
    thread::spawn(move || {
        let mgr_s = ManagerStrings::load(lang);
        let lock_s = LockStrings::load(lang);
        let mut nonce = [0_u8; 16];
        let (ok, is_err, msg) = if fill_random(&mut nonce).is_ok() {
            let resp = send_ipc(&Request::BulkSetProtectedApps {
                nonce,
                locked,
                secret,
            });
            format_bulk_apps_status(&mgr_s, &lock_s, locked, resp, nonce)
        } else {
            (false, true, mgr_s.err_io)
        };
        let latest = fetch_locked_apps();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                w.set_bulk_busy(false);
                if ok {
                    w.set_bulk_confirm_open(false);
                }
                w.set_bulk_pin_input("".into());
                w.set_bulk_is_error(is_err);
                w.set_bulk_status(msg.into());
                apply_fetched_locked_apps(&w, &lock_bg, &latest, w.get_search_query().as_str());
            }
        });
    });
}

fn cancel_hello_challenge(challenge: [u8; 32], algorithm: u8) {
    let mut done_nonce = [0_u8; 16];
    let _ = fill_random(&mut done_nonce);
    let _ = send_ipc(&Request::HelloBulkUnlockApps {
        nonce: done_nonce,
        challenge,
        algorithm,
        outcome_tag: HELLO_OUTCOME_CANCELLED_OR_ERROR,
        signature: Vec::new(),
    });
}

fn execute_hello_bulk_unlock_ipc(
    hwnd: isize,
    mgr_s: &ManagerStrings,
    lock_s: &LockStrings,
) -> (bool, bool, String) {
    let mut nonce = [0_u8; 16];
    match (
        fill_random(&mut nonce).ok(),
        send_ipc(&Request::HelloBegin {
            nonce,
            target_pid: 0,
        }),
    ) {
        (
            Some(()),
            Some(Response::HelloChallenge {
                nonce: r_nonce,
                challenge,
                algorithm,
                ..
            }),
        ) if r_nonce == nonce => match sign_hello_challenge_for_hwnd(hwnd, &challenge) {
            HelloSignOutcome::Signed {
                signature,
                detected_algorithm,
            } => {
                let mut done_nonce = [0_u8; 16];
                let _ = fill_random(&mut done_nonce);
                let resp = send_ipc(&Request::HelloBulkUnlockApps {
                    nonce: done_nonce,
                    challenge,
                    algorithm: detected_algorithm.unwrap_or(algorithm),
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature,
                });
                format_bulk_apps_status(mgr_s, lock_s, false, resp, done_nonce)
            }
            HelloSignOutcome::Cancelled { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_cancelled.clone())
            }
            HelloSignOutcome::DeviceNotPresent { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_device_not_present.clone())
            }
            HelloSignOutcome::NotConfiguredForUser { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_not_configured.clone())
            }
            HelloSignOutcome::DisabledByPolicy { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_disabled_by_policy.clone())
            }
            HelloSignOutcome::DeviceBusy { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_device_busy.clone())
            }
            HelloSignOutcome::RetriesExhausted { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_retries_exhausted.clone())
            }
            HelloSignOutcome::KeyNotFoundOrInvalid { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_key_invalid.clone())
            }
            HelloSignOutcome::Failed { .. } => {
                cancel_hello_challenge(challenge, algorithm);
                (false, true, lock_s.hello_status_service_timeout.clone())
            }
        },
        (
            _,
            Some(Response::CredentialResult {
                lockout_remaining_secs,
                ..
            }),
        ) => (
            false,
            true,
            format_credential_fail(lock_s, lockout_remaining_secs),
        ),
        (
            _,
            Some(Response::Error {
                code: 403 | 404, ..
            }),
        ) => (false, true, lock_s.hello_status_key_invalid.clone()),
        _ => (false, true, mgr_s.err_service_offline.clone()),
    }
}

fn run_bulk_unlock_hello_async(
    weak: &slint::Weak<ManagerWindow>,
    locked_cache: &Arc<Mutex<AppLockCache>>,
    lang: Language,
) {
    let Some(w) = weak.upgrade() else {
        return;
    };
    if w.get_bulk_busy() {
        return;
    }
    let hwnd = find_own_window_hwnd().unwrap_or(0);
    if hwnd != 0 {
        prepare_hwnd_for_hello_prompt(hwnd);
    }
    w.set_bulk_busy(true);
    w.set_bulk_status("".into());
    w.set_bulk_is_error(false);
    let weak_bg = weak.clone();
    let lock_bg = Arc::clone(locked_cache);
    thread::spawn(move || {
        let mgr_s = ManagerStrings::load(lang);
        let lock_s = LockStrings::load(lang);
        let (ok, is_err, msg) = execute_hello_bulk_unlock_ipc(hwnd, &mgr_s, &lock_s);
        let latest = fetch_locked_apps();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                w.set_bulk_busy(false);
                if ok {
                    w.set_bulk_confirm_open(false);
                    w.set_bulk_pin_input("".into());
                }
                w.set_bulk_is_error(is_err);
                w.set_bulk_status(msg.into());
                apply_fetched_locked_apps(&w, &lock_bg, &latest, w.get_search_query().as_str());
            }
        });
    });
}

fn wire_apps_callbacks(
    window: &ManagerWindow,
    current_lang: &Rc<Cell<Language>>,
    locked_cache: &Arc<Mutex<AppLockCache>>,
) {
    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    window.on_search_changed(move |query| {
        let query_owned = query.to_string();
        let weak_timer = weak.clone();
        let lock_timer = Arc::clone(&lock_ref);
        let timer = slint::Timer::default();
        timer.start(
            slint::TimerMode::SingleShot,
            std::time::Duration::from_millis(60),
            move || {
                if let Some(w) = weak_timer.upgrade() {
                    apply_app_filter(&w, &lock_timer, &query_owned, w.get_filter_locked_only());
                }
            },
        );
        SEARCH_DEBOUNCE_TIMER.with(|cell| {
            *cell.borrow_mut() = Some(timer);
        });
    });

    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    window.on_filter_locked_toggled(move |locked_only| {
        if let Some(w) = weak.upgrade() {
            apply_app_filter(&w, &lock_ref, w.get_search_query().as_str(), locked_only);
        }
    });

    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    window.on_browse_exe_clicked(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let Some(exe_path) = browse_exe_dialog() else {
            trigger_full_repaint(&w);
            return;
        };
        let Some(app_id) = Path::new(&exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
        else {
            trigger_full_repaint(&w);
            return;
        };
        if is_critical_system_app(&app_id) {
            trigger_full_repaint(&w);
            return;
        }
        if send_set_app_locked(&app_id, true) {
            DISCOVERED_APPS.with(|cell| {
                let mut rows = cell.borrow_mut();
                if !rows.iter().any(|r| r.id == app_id) {
                    let name = app_id.strip_suffix(".exe").unwrap_or(&app_id).to_string();
                    let icon = rgba_to_slint_image(extract_icon_rgba(&exe_path));
                    rows.push(AppRowState::new(app_id, name, exe_path, icon));
                }
            });
            refresh_app_model(&w, &lock_ref, w.get_search_query().as_str());
        } else {
            trigger_full_repaint(&w);
        }
    });

    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    window.on_toggle_app(move |app_id, locked| {
        let normalized = app_id.to_ascii_lowercase();
        if locked && is_critical_system_app(&normalized) {
            return;
        }
        spawn_app_state_update(&weak, &lock_ref, move || {
            send_set_app_locked(&normalized, locked)
        });
    });

    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    window.on_cycle_app_mode(move |app_id, current_secs| {
        let normalized = app_id.to_ascii_lowercase();
        let next_secs = next_grace_seconds(current_secs);
        spawn_app_state_update(&weak, &lock_ref, move || {
            send_set_app_mode(&normalized, next_secs)
        });
    });

    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    window.on_toggle_app_password_only(move |app_id, require_pw| {
        let normalized = app_id.to_ascii_lowercase();
        spawn_app_state_update(&weak, &lock_ref, move || {
            send_set_app_password_only(&normalized, require_pw)
        });
    });
    wire_bulk_apps_callbacks(window, current_lang, locked_cache);
}

fn wire_bulk_apps_callbacks(
    window: &ManagerWindow,
    current_lang: &Rc<Cell<Language>>,
    locked_cache: &Arc<Mutex<AppLockCache>>,
) {
    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    let lang_cell = Rc::clone(current_lang);
    window.on_bulk_toggle_apps_clicked(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        if w.get_bulk_busy() {
            return;
        }
        let lang = lang_cell.get();
        let mgr_s = ManagerStrings::load(lang);
        let (total, locked_count) = lock_ref
            .lock()
            .map_or((0, 0), |guard| protected_app_counts(&guard));
        if total == 0 {
            w.set_bulk_confirm_open(false);
            w.set_bulk_is_error(false);
            w.set_bulk_status(mgr_s.bulk_empty_hint.into());
            trigger_full_repaint(&w);
            return;
        }
        if locked_count < total {
            w.set_bulk_confirm_open(false);
            w.set_bulk_pin_input("".into());
            run_bulk_apps_set_async(&weak, &lock_ref, lang, true, Vec::new());
        } else {
            w.set_bulk_confirm_prompt(format!("{} {total}", mgr_s.bulk_confirm_prefix).into());
            w.set_bulk_pin_input("".into());
            w.set_bulk_status("".into());
            w.set_bulk_is_error(false);
            if let Ok(guard) = lock_ref.lock() {
                w.set_bulk_hello_available(is_bulk_hello_eligible(
                    w.get_hello_registered(),
                    &guard,
                ));
            }
            w.set_bulk_confirm_open(true);
            trigger_full_repaint(&w);
        }
    });

    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    let lang_cell = Rc::clone(current_lang);
    window.on_bulk_unlock_confirm_submitted(move |secret| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let lang = lang_cell.get();
        let lock_s = LockStrings::load(lang);
        if secret.is_empty() {
            w.set_bulk_is_error(true);
            w.set_bulk_status(lock_s.wrong_credential.into());
            trigger_full_repaint(&w);
            return;
        }
        run_bulk_apps_set_async(&weak, &lock_ref, lang, false, secret.as_bytes().to_vec());
    });

    let weak = window.as_weak();
    let lock_ref = Arc::clone(locked_cache);
    let lang_cell = Rc::clone(current_lang);
    window.on_bulk_unlock_hello_clicked(move || {
        run_bulk_unlock_hello_async(&weak, &lock_ref, lang_cell.get());
    });

    let weak = window.as_weak();
    window.on_bulk_unlock_cancelled(move || {
        if let Some(w) = weak.upgrade() {
            w.set_bulk_confirm_open(false);
            w.set_bulk_pin_input("".into());
            w.set_bulk_status("".into());
            w.set_bulk_is_error(false);
            trigger_full_repaint(&w);
        }
    });
}

fn send_set_app_password_only(app_id: &str, require_password_only: bool) -> bool {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return false;
    }
    let req = Request::SetAppRequirePassword {
        nonce,
        app_id: app_id.to_string(),
        require_password_only,
    };
    matches!(
        send_ipc(&req),
        Some(Response::Ack {
            nonce: r_nonce,
            ok: true
        }) if r_nonce == nonce
    )
}

fn send_set_app_mode(app_id: &str, grace_seconds: u64) -> bool {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return false;
    }
    let req = Request::SetAppMode {
        nonce,
        app_id: app_id.to_string(),
        grace_seconds,
    };
    matches!(
        send_ipc(&req),
        Some(Response::Ack {
            nonce: r_nonce,
            ok: true
        }) if r_nonce == nonce
    )
}

fn send_set_app_locked(app_id: &str, locked: bool) -> bool {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return false;
    }
    let req = Request::SetAppLocked {
        nonce,
        app_id: app_id.to_string(),
        locked,
    };
    matches!(
        send_ipc(&req),
        Some(Response::Ack {
            nonce: r_nonce,
            ok: true
        }) if r_nonce == nonce
    )
}

#[derive(Clone, Copy)]
enum HelloActionKind {
    EnableOrReregister,
    Disable,
    ToggleAutoPrompt(bool),
}

fn apply_hello_ui_model(window: &ManagerWindow, model: &hello::ManagerHelloUiModel) {
    window.set_hello_hw_status(model.hw_status.clone().into());
    window.set_hello_hw_level(model.hw_level);
    window.set_hello_reg_status(model.reg_status.clone().into());
    window.set_hello_reg_level(model.reg_level);
    window.set_hello_finger_count(model.finger_count_text.clone().into());
    window.set_hello_registered(model.reg_state != hello::HelloRegistrationUi::Off);
    window.set_hello_reset_needed(model.reg_state == hello::HelloRegistrationUi::ResetNeeded);
    window.set_hello_can_enable(model.can_enable);
    window.set_hello_auto_prompt(model.auto_prompt);
}

fn refresh_hello_ui_async(weak: &slint::Weak<ManagerWindow>, lang: Language) {
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let snap = hello::fetch_manager_hello_snapshot(&hello::RealManagerHelloBackend);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                let mgr_s = ManagerStrings::load(lang);
                let lock_s = LockStrings::load(lang);
                let model = hello::compute_hello_ui_model(&snap, &mgr_s, &lock_s);
                apply_hello_ui_model(&w, &model);
                trigger_full_repaint(&w);
            }
        });
    });
}

fn run_hello_action_async(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    secret: String,
    kind: HelloActionKind,
) {
    let Some(w) = weak.upgrade() else {
        return;
    };
    if w.get_hello_busy() {
        return;
    }
    let hwnd = find_own_window_hwnd().unwrap_or(0);
    if matches!(kind, HelloActionKind::EnableOrReregister) && hwnd != 0 {
        prepare_hwnd_for_hello_prompt(hwnd);
    }
    w.set_hello_busy(true);
    w.set_hello_action_status("".into());
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let mgr_s = ManagerStrings::load(lang);
        let lock_s = LockStrings::load(lang);
        let backend = hello::RealManagerHelloBackend;
        let outcome = match kind {
            HelloActionKind::EnableOrReregister => {
                hello::execute_enable_or_reregister(&backend, hwnd, &secret, &mgr_s, &lock_s)
            }
            HelloActionKind::Disable => {
                hello::execute_disable_hello(&backend, &secret, &mgr_s, &lock_s)
            }
            HelloActionKind::ToggleAutoPrompt(enabled) => {
                hello::execute_toggle_auto_prompt(&backend, &secret, enabled, &mgr_s, &lock_s)
            }
        };
        let snap = hello::fetch_manager_hello_snapshot(&backend);
        let model = hello::compute_hello_ui_model(&snap, &mgr_s, &lock_s);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                w.set_hello_busy(false);
                if outcome.clear_secret {
                    w.set_hello_pin_input("".into());
                }
                w.set_hello_action_is_error(!outcome.ok);
                w.set_hello_action_status(outcome.message.into());
                apply_hello_ui_model(&w, &model);
                trigger_full_repaint(&w);
            }
        });
    });
}

fn wire_hello_callbacks(window: &ManagerWindow, current_lang: &Rc<Cell<Language>>) {
    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_enable_hello_clicked(move |secret| {
        run_hello_action_async(
            &weak,
            lang_cell.get(),
            secret.to_string(),
            HelloActionKind::EnableOrReregister,
        );
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_reregister_hello_clicked(move |secret| {
        run_hello_action_async(
            &weak,
            lang_cell.get(),
            secret.to_string(),
            HelloActionKind::EnableOrReregister,
        );
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_disable_hello_clicked(move |secret| {
        run_hello_action_async(
            &weak,
            lang_cell.get(),
            secret.to_string(),
            HelloActionKind::Disable,
        );
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_toggle_hello_auto_prompt(move |enabled, secret| {
        run_hello_action_async(
            &weak,
            lang_cell.get(),
            secret.to_string(),
            HelloActionKind::ToggleAutoPrompt(enabled),
        );
    });

    window.on_open_hello_settings(move |kind| {
        let _ = match kind {
            1 => open_ms_settings_uri(
                hello::URI_FINGERPRINT_SETUP,
                Some(hello::URI_SIGNIN_OPTIONS),
            ),
            2 => open_ms_settings_uri(hello::URI_FACE_SETUP, Some(hello::URI_SIGNIN_OPTIONS)),
            _ => open_ms_settings_uri(hello::URI_SIGNIN_OPTIONS, None),
        };
    });

    let weak_diag = window.as_weak();
    let lang_diag = Rc::clone(current_lang);
    window.on_save_hello_diag_clicked(move || {
        let Some(path) = browse_save_text_dialog("applock-hello-diagnostic.txt") else {
            return;
        };
        let Some(w) = weak_diag.upgrade() else {
            return;
        };
        w.set_hello_busy(true);
        let weak_bg = weak_diag.clone();
        let lang = lang_diag.get();
        thread::spawn(move || {
            let report = hello::build_hello_diagnostic_report(&hello::RealManagerHelloBackend);
            let ok = std::fs::write(&path, report).is_ok();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak_bg.upgrade() {
                    let mgr_s = ManagerStrings::load(lang);
                    w.set_hello_busy(false);
                    w.set_hello_action_is_error(!ok);
                    w.set_hello_action_status(
                        if ok {
                            mgr_s.hello_diag_saved
                        } else {
                            mgr_s.hello_diag_failed
                        }
                        .into(),
                    );
                    trigger_full_repaint(&w);
                }
            });
        });
    });
}

fn wire_security_callbacks(
    window: &ManagerWindow,
    current_lang: &Rc<Cell<Language>>,
    dark_mode: &Arc<AtomicBool>,
    follow_system_theme: &Arc<AtomicBool>,
) {
    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_change_pin_submitted(move |curr, new_p, conf| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let lang = lang_cell.get();
        let lock_s = LockStrings::load(lang);
        let mgr_s = ManagerStrings::load(lang);
        if new_p.len() < 4 {
            w.set_security_is_error(true);
            w.set_security_status(mgr_s.pin_too_short.into());
            return;
        }
        if new_p != conf {
            w.set_security_is_error(true);
            w.set_security_status(mgr_s.pin_mismatch.into());
            return;
        }
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            w.set_security_is_error(true);
            w.set_security_status(lock_s.service_offline.into());
            return;
        }
        let req = Request::ChangePin {
            nonce,
            current_secret: curr.as_bytes().to_vec(),
            new_secret: new_p.as_bytes().to_vec(),
        };
        w.set_current_pin_input("".into());
        w.set_new_pin_input("".into());
        w.set_confirm_pin_input("".into());
        match send_ipc(&req) {
            Some(Response::CredentialResult {
                nonce: r_nonce,
                allowed: true,
                ..
            }) if r_nonce == nonce => {
                w.set_security_is_error(false);
                w.set_security_status(mgr_s.pin_saved.into());
                refresh_hello_ui_async(&weak, lang);
            }
            Some(Response::CredentialResult {
                nonce: r_nonce,
                allowed: false,
                ..
            }) if r_nonce == nonce => {
                w.set_security_is_error(true);
                w.set_security_status(lock_s.wrong_credential.into());
            }
            _ => {
                w.set_security_is_error(true);
                w.set_security_status(lock_s.service_offline.into());
            }
        }
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_toggle_language(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let next = match lang_cell.get() {
            Language::En => Language::Ur,
            Language::Ur => Language::En,
        };
        lang_cell.set(next);
        apply_strings(&w, next);
        refresh_folders_async(&weak, next);
        refresh_hello_ui_async(&weak, next);
    });

    let weak = window.as_weak();
    let theme_flag = Arc::clone(dark_mode);
    let follow_flag = Arc::clone(follow_system_theme);
    window.on_toggle_theme(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let next = !theme_flag.load(Ordering::Acquire);
        theme_flag.store(next, Ordering::Release);
        follow_flag.store(false, Ordering::Release);
        let _ = save_theme_override(next);
        set_opaque_window_theme_dark(next);
        w.global::<Tokens>().set_dark_mode(next);
        trigger_full_repaint(&w);
    });

    wire_hello_callbacks(window, current_lang);
}

fn wire_activity_callbacks(window: &ManagerWindow) {
    let weak = window.as_weak();
    window.on_refresh_activity(move || {
        let weak_bg = weak.clone();
        thread::spawn(move || {
            let mut nonce = [0_u8; 16];
            if fill_random(&mut nonce).is_err() {
                return;
            }
            let rows: Vec<ActivityRow> =
                match send_ipc(&Request::ListActivityLog { nonce, limit: 100 }) {
                    Some(Response::ActivityLogEntries {
                        nonce: r_nonce,
                        entries,
                    }) if r_nonce == nonce => entries
                        .into_iter()
                        .map(|(ts, kind, target, result)| ActivityRow {
                            time: ts.to_string().into(),
                            kind: kind.into(),
                            target: target.into(),
                            result: result.into(),
                        })
                        .collect(),
                    _ => Vec::new(),
                };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak_bg.upgrade() {
                    w.set_activity_rows(ModelRc::new(VecModel::from(rows)));
                }
            });
        });
    });

    let weak = window.as_weak();
    window.on_clear_activity(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            return;
        }
        if matches!(
            send_ipc(&Request::ClearActivityLog { nonce }),
            Some(Response::Ack {
                nonce: r_nonce,
                ok: true
            }) if r_nonce == nonce
        ) {
            w.set_activity_rows(ModelRc::new(VecModel::from(Vec::<ActivityRow>::new())));
        }
    });
}

fn to_folder_entry(
    path: String,
    is_dir: bool,
    locked: bool,
    relock_code: u16,
    relock_error: &str,
    require_password_only: bool,
    mgr_s: &ManagerStrings,
) -> FolderEntry {
    let name = Path::new(&path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&path)
        .to_string();
    let error_text = if relock_error.is_empty() {
        String::new()
    } else {
        format_vault_error(mgr_s, relock_error, 0)
    };
    FolderEntry {
        path: path.into(),
        name: name.into(),
        is_dir,
        locked,
        relock_code: i32::from(relock_code),
        relock_label: mgr_s.relock_label_for_code(relock_code).into(),
        error_text: error_text.into(),
        require_password_only,
    }
}

fn fetch_vault_entries(lang: Language) -> (Vec<FolderEntry>, Vec<FolderEntry>) {
    let mgr_s = ManagerStrings::load(lang);
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return (Vec::new(), Vec::new());
    }
    match send_ipc(&Request::ListVaultPaths { nonce }) {
        Some(Response::VaultPaths {
            nonce: r_nonce,
            entries,
        }) if r_nonce == nonce => {
            let mut folders = Vec::new();
            let mut hidden = Vec::new();
            for item in entries {
                let row = to_folder_entry(
                    item.path,
                    item.is_dir,
                    item.locked,
                    item.relock_code,
                    &item.relock_error,
                    item.unlock_policy.is_password_only(),
                    &mgr_s,
                );
                if item.hidden_mode {
                    hidden.push(row);
                } else {
                    folders.push(row);
                }
            }
            (folders, hidden)
        }
        _ => (Vec::new(), Vec::new()),
    }
}

fn apply_vault_rows(w: &ManagerWindow, folders: Vec<FolderEntry>, hidden: Vec<FolderEntry>) {
    w.set_folder_rows(ModelRc::new(VecModel::from(folders)));
    w.set_hidden_rows(ModelRc::new(VecModel::from(hidden)));
}

fn set_vault_feedback(
    w: &ManagerWindow,
    hidden_mode: bool,
    is_error: bool,
    status: String,
    clear_pin: bool,
) {
    if hidden_mode {
        if clear_pin {
            w.set_hidden_pin_input(String::new().into());
        }
        w.set_hidden_is_error(is_error);
        w.set_hidden_status(status.into());
    } else {
        if clear_pin {
            w.set_folder_pin_input(String::new().into());
        }
        w.set_folder_is_error(is_error);
        w.set_folder_status(status.into());
    }
}

fn refresh_folders_async(weak: &slint::Weak<ManagerWindow>, lang: Language) {
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                trigger_full_repaint(&w);
            }
        });
    });
}

fn format_vault_error(mgr_s: &ManagerStrings, reason_tag: &str, win32_code: u32) -> String {
    let base = match reason_tag {
        "protected_system" => &mgr_s.err_protected_system,
        "not_found" => &mgr_s.err_not_found,
        "non_ntfs" => &mgr_s.err_non_ntfs,
        "controlled_folder_access" => &mgr_s.err_controlled_folder,
        "sharing_violation" => &mgr_s.err_sharing_violation,
        "access_denied" => &mgr_s.err_access_denied,
        "verify_failed" => &mgr_s.err_verify_failed,
        _ => &mgr_s.err_io,
    };
    if win32_code == 0 {
        base.clone()
    } else {
        format!("{base} (0x{win32_code:08X})")
    }
}

fn format_credential_fail(lock_s: &LockStrings, lockout_remaining_secs: u64) -> String {
    if lockout_remaining_secs > 0 {
        let mins = lockout_remaining_secs / 60;
        let secs = lockout_remaining_secs % 60;
        format!("{} {mins}:{secs:02}.", lock_s.lockout_prefix)
    } else {
        lock_s.wrong_credential.clone()
    }
}

fn lock_picked_path(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    path: String,
    hidden_mode: bool,
) {
    let weak_bg = weak.clone();
    let onedrive = is_onedrive_or_sync_path(&path);
    thread::spawn(move || {
        let mgr_s = ManagerStrings::load(lang);
        let mut nonce = [0_u8; 16];
        let (ok, status) = if fill_random(&mut nonce).is_ok() {
            match send_ipc(&Request::LockPathWithMode {
                nonce,
                path,
                hidden_mode,
            }) {
                Some(Response::VaultStatus {
                    nonce: r_nonce,
                    ok: true,
                    ..
                }) if r_nonce == nonce => (
                    true,
                    if onedrive {
                        mgr_s.onedrive_warning
                    } else {
                        String::new()
                    },
                ),
                Some(Response::VaultStatus {
                    nonce: r_nonce,
                    ok: false,
                    win32_code,
                    reason_tag,
                    ..
                }) if r_nonce == nonce => {
                    (false, format_vault_error(&mgr_s, &reason_tag, win32_code))
                }
                _ => (false, mgr_s.err_service_offline),
            }
        } else {
            (false, mgr_s.err_io)
        };
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                set_vault_feedback(&w, hidden_mode, !ok, status, false);
                trigger_full_repaint(&w);
            }
        });
    });
}

fn set_vault_password_only_action(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    path: String,
    require_password_only: bool,
    hidden_mode: bool,
) {
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let mgr_s = ManagerStrings::load(lang);
        let mut nonce = [0_u8; 16];
        let status = if fill_random(&mut nonce).is_ok() {
            match send_ipc(&Request::SetPathRequirePassword {
                nonce,
                path,
                require_password_only,
            }) {
                Some(Response::Ack {
                    nonce: r_nonce,
                    ok: true,
                }) if r_nonce == nonce => None,
                Some(Response::Ack {
                    nonce: r_nonce,
                    ok: false,
                }) if r_nonce == nonce => Some(mgr_s.err_io),
                _ => Some(mgr_s.err_service_offline),
            }
        } else {
            Some(mgr_s.err_io)
        };
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                if let Some(err) = status {
                    set_vault_feedback(&w, hidden_mode, true, err, false);
                }
                trigger_full_repaint(&w);
            }
        });
    });
}

fn set_vault_relock_policy_action(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    path: String,
    code: i32,
    hidden_mode: bool,
) {
    let Ok(relock_code) = u16::try_from(code) else {
        return;
    };
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let mgr_s = ManagerStrings::load(lang);
        let mut nonce = [0_u8; 16];
        let status = if fill_random(&mut nonce).is_ok() {
            match send_ipc(&Request::SetPathRelockPolicy {
                nonce,
                path,
                relock_code,
            }) {
                Some(Response::Ack {
                    nonce: r_nonce,
                    ok: true,
                }) if r_nonce == nonce => None,
                Some(Response::Ack {
                    nonce: r_nonce,
                    ok: false,
                }) if r_nonce == nonce => Some(mgr_s.err_io),
                _ => Some(mgr_s.err_service_offline),
            }
        } else {
            Some(mgr_s.err_io)
        };
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                if let Some(err) = status {
                    set_vault_feedback(&w, hidden_mode, true, err, false);
                }
                trigger_full_repaint(&w);
            }
        });
    });
}

fn resolve_lockui_exe() -> std::path::PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("applock-lockui.exe");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    std::path::PathBuf::from("applock-lockui.exe")
}

fn prompt_folder_pin_via_lockui(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    path: String,
    remove: bool,
    hidden_mode: bool,
) {
    let weak_bg = weak.clone();
    let lang_arg = match lang {
        Language::Ur => "ur",
        Language::En => "en",
    };
    let flag = if remove {
        "--remove-path"
    } else {
        "--toggle-path"
    };
    thread::spawn(move || {
        let ok = std::process::Command::new(resolve_lockui_exe())
            .args([flag, &path, "--lang", lang_arg])
            .status()
            .is_ok_and(|s| s.success());
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                if ok {
                    set_vault_feedback(&w, hidden_mode, false, String::new(), false);
                }
                trigger_full_repaint(&w);
            }
        });
    });
}

fn submit_folder_pin_action(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    path: &str,
    pin: &str,
    remove: bool,
    hidden_mode: bool,
) {
    let Some(w) = weak.upgrade() else {
        return;
    };
    if pin.is_empty() {
        set_vault_feedback(&w, hidden_mode, false, String::new(), false);
        prompt_folder_pin_via_lockui(weak, lang, path.to_string(), remove, hidden_mode);
        return;
    }
    let lock_s = LockStrings::load(lang);
    set_vault_feedback(&w, hidden_mode, false, String::new(), true);
    let path_owned = path.to_string();
    let secret = pin.as_bytes().to_vec();
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let mut nonce = [0_u8; 16];
        let (allowed, status_msg) = if fill_random(&mut nonce).is_ok() {
            let req = if remove {
                Request::RemoveLockedPath {
                    nonce,
                    path: path_owned,
                    secret,
                }
            } else {
                Request::UnlockPath {
                    nonce,
                    path: path_owned,
                    secret,
                }
            };
            match send_ipc(&req) {
                Some(Response::CredentialResult {
                    nonce: r_nonce,
                    allowed: true,
                    ..
                }) if r_nonce == nonce => (true, String::new()),
                Some(Response::Error { nonce: r_nonce, .. }) if r_nonce == nonce => {
                    (false, lock_s.unlock_io_failed)
                }
                Some(Response::CredentialResult {
                    nonce: r_nonce,
                    allowed: false,
                    lockout_remaining_secs,
                }) if r_nonce == nonce => (
                    false,
                    format_credential_fail(&lock_s, lockout_remaining_secs),
                ),
                _ => (false, lock_s.service_offline),
            }
        } else {
            (false, lock_s.wrong_credential)
        };
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                set_vault_feedback(&w, hidden_mode, !allowed, status_msg, false);
                trigger_full_repaint(&w);
            }
        });
    });
}

fn unlock_all_folders_action(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    pin: &str,
    hidden_mode: bool,
) {
    let Some(w) = weak.upgrade() else {
        return;
    };
    if pin.is_empty() {
        let weak_bg = weak.clone();
        let lang_arg = match lang {
            Language::Ur => "ur",
            Language::En => "en",
        };
        let mode_flag = if hidden_mode {
            "--unlock-all-hidden"
        } else {
            "--unlock-all-folders"
        };
        thread::spawn(move || {
            let ok = std::process::Command::new(resolve_lockui_exe())
                .args([mode_flag, "--lang", lang_arg])
                .status()
                .is_ok_and(|s| s.success());
            let (folders, hidden) = fetch_vault_entries(lang);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak_bg.upgrade() {
                    apply_vault_rows(&w, folders, hidden);
                    if ok {
                        set_vault_feedback(&w, hidden_mode, false, String::new(), false);
                    }
                    trigger_full_repaint(&w);
                }
            });
        });
        return;
    }
    let lock_s = LockStrings::load(lang);
    set_vault_feedback(&w, hidden_mode, false, String::new(), true);
    let secret = pin.as_bytes().to_vec();
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let mut nonce = [0_u8; 16];
        let (allowed, status_msg) = if fill_random(&mut nonce).is_ok() {
            match send_ipc(&Request::UnlockAllVaultMode {
                nonce,
                hidden_mode,
                secret,
            }) {
                Some(Response::CredentialResult {
                    nonce: r_nonce,
                    allowed: true,
                    ..
                }) if r_nonce == nonce => (true, String::new()),
                Some(Response::Error { nonce: r_nonce, .. }) if r_nonce == nonce => {
                    (false, lock_s.unlock_io_failed)
                }
                Some(Response::CredentialResult {
                    nonce: r_nonce,
                    allowed: false,
                    lockout_remaining_secs,
                }) if r_nonce == nonce => (
                    false,
                    format_credential_fail(&lock_s, lockout_remaining_secs),
                ),
                _ => (false, lock_s.service_offline),
            }
        } else {
            (false, lock_s.wrong_credential)
        };
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                set_vault_feedback(&w, hidden_mode, !allowed, status_msg, false);
                trigger_full_repaint(&w);
            }
        });
    });
}

fn wire_folders_callbacks(window: &ManagerWindow, current_lang: &Rc<Cell<Language>>) {
    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_refresh_folders(move || refresh_folders_async(&weak, lang_cell.get()));

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_add_folder_clicked(move || {
        if let Some(path) = browse_folder_dialog() {
            lock_picked_path(&weak, lang_cell.get(), path, false);
        } else if let Some(w) = weak.upgrade() {
            trigger_full_repaint(&w);
        }
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_add_file_clicked(move || {
        if let Some(path) = browse_any_file_dialog() {
            lock_picked_path(&weak, lang_cell.get(), path, false);
        } else if let Some(w) = weak.upgrade() {
            trigger_full_repaint(&w);
        }
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_toggle_folder_lock(move |path, currently_locked, pin| {
        if currently_locked {
            submit_folder_pin_action(&weak, lang_cell.get(), &path, &pin, false, false);
        } else {
            lock_picked_path(&weak, lang_cell.get(), path.to_string(), false);
        }
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_remove_folder_clicked(move |path, pin| {
        submit_folder_pin_action(&weak, lang_cell.get(), &path, &pin, true, false);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_set_folder_relock_policy(move |path, code| {
        set_vault_relock_policy_action(&weak, lang_cell.get(), path.to_string(), code, false);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_toggle_folder_password_only(move |path, require_pw| {
        set_vault_password_only_action(&weak, lang_cell.get(), path.to_string(), require_pw, false);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_unlock_all_folders_clicked(move |pin| {
        unlock_all_folders_action(&weak, lang_cell.get(), &pin, false);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_repair_folders_clicked(move |pin| {
        repair_folders_action(&weak, lang_cell.get(), &pin, false);
    });

    wire_hidden_callbacks(window, current_lang);
}

fn wire_hidden_callbacks(window: &ManagerWindow, current_lang: &Rc<Cell<Language>>) {
    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_hide_folder_clicked(move || {
        if let Some(path) = browse_folder_dialog() {
            lock_picked_path(&weak, lang_cell.get(), path, true);
        } else if let Some(w) = weak.upgrade() {
            trigger_full_repaint(&w);
        }
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_hide_file_clicked(move || {
        if let Some(path) = browse_any_file_dialog() {
            lock_picked_path(&weak, lang_cell.get(), path, true);
        } else if let Some(w) = weak.upgrade() {
            trigger_full_repaint(&w);
        }
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_toggle_hidden_item(move |path, currently_hidden, pin| {
        if currently_hidden {
            submit_folder_pin_action(&weak, lang_cell.get(), &path, &pin, false, true);
        } else {
            lock_picked_path(&weak, lang_cell.get(), path.to_string(), true);
        }
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_remove_hidden_clicked(move |path, pin| {
        submit_folder_pin_action(&weak, lang_cell.get(), &path, &pin, true, true);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_set_hidden_relock_policy(move |path, code| {
        set_vault_relock_policy_action(&weak, lang_cell.get(), path.to_string(), code, true);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_toggle_hidden_password_only(move |path, require_pw| {
        set_vault_password_only_action(&weak, lang_cell.get(), path.to_string(), require_pw, true);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_unhide_all_clicked(move |pin| {
        unlock_all_folders_action(&weak, lang_cell.get(), &pin, true);
    });

    let weak = window.as_weak();
    let lang_cell = Rc::clone(current_lang);
    window.on_repair_hidden_clicked(move |pin| {
        repair_folders_action(&weak, lang_cell.get(), &pin, true);
    });
}

fn repair_folders_action(
    weak: &slint::Weak<ManagerWindow>,
    lang: Language,
    pin: &str,
    hidden_mode: bool,
) {
    let Some(w) = weak.upgrade() else {
        return;
    };
    let lock_s = LockStrings::load(lang);
    let mgr_s = ManagerStrings::load(lang);
    if pin.trim().is_empty() {
        let prompt = if hidden_mode {
            mgr_s.hidden_pin_prompt
        } else {
            mgr_s.folder_pin_prompt
        };
        set_vault_feedback(&w, hidden_mode, true, prompt, false);
        return;
    }
    set_vault_feedback(&w, hidden_mode, false, String::new(), true);
    let secret = pin.as_bytes().to_vec();
    let weak_bg = weak.clone();
    thread::spawn(move || {
        let mut nonce = [0_u8; 16];
        let (ok, status_msg) = if fill_random(&mut nonce).is_ok() {
            match send_ipc(&Request::RepairVaultMode {
                nonce,
                hidden_mode,
                secret,
            }) {
                Some(Response::VaultStatus {
                    nonce: r_nonce,
                    ok: true,
                    repaired_count,
                    ..
                }) if r_nonce == nonce => (
                    true,
                    if repaired_count > 0 {
                        format!("{} ({repaired_count})", mgr_s.repair_ok)
                    } else {
                        mgr_s.repair_ok
                    },
                ),
                Some(Response::VaultStatus {
                    nonce: r_nonce,
                    ok: false,
                    win32_code,
                    reason_tag,
                    ..
                }) if r_nonce == nonce => {
                    (false, format_vault_error(&mgr_s, &reason_tag, win32_code))
                }
                Some(Response::CredentialResult {
                    nonce: r_nonce,
                    allowed: false,
                    lockout_remaining_secs,
                }) if r_nonce == nonce => (
                    false,
                    format_credential_fail(&lock_s, lockout_remaining_secs),
                ),
                _ => (false, mgr_s.err_service_offline),
            }
        } else {
            (false, mgr_s.err_io)
        };
        let (folders, hidden) = fetch_vault_entries(lang);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak_bg.upgrade() {
                apply_vault_rows(&w, folders, hidden);
                set_vault_feedback(&w, hidden_mode, !ok, status_msg, false);
                trigger_full_repaint(&w);
            }
        });
    });
}

fn ensure_agent_running() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let agent = dir.join("applock-agent.exe");
            if agent.exists() {
                let _ = std::process::Command::new(agent).spawn();
            }
            let lockui = dir.join("applock-lockui.exe");
            if lockui.exists() {
                register_explorer_context_menu(&lockui);
            }
        }
    }
}

fn run_hello_diag_cli(out_path: Option<&str>) -> ExitCode {
    let report = hello::build_hello_diagnostic_report(&hello::RealManagerHelloBackend);
    if let Some(path) = out_path {
        match std::fs::write(path, &report) {
            Ok(()) => {
                println!("Hello diagnostic saved: {path}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Failed to save Hello diagnostic: {e}");
                ExitCode::FAILURE
            }
        }
    } else {
        println!("{report}");
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if let Some(pos) = raw_args.iter().position(|a| a == "--hello-diag") {
        let out_path = raw_args.get(pos + 1).filter(|s| !s.starts_with('-'));
        return run_hello_diag_cli(out_path.map(String::as_str));
    }
    ensure_agent_running();
    let args = parse_args(raw_args);
    ACTIVE_RENDER_MODE.with(|cell| cell.set(args.render_mode));
    let initial_dark = resolve_effective_dark_theme(args.dark);
    set_opaque_window_theme_dark(initial_dark);
    let Ok(window) = ManagerWindow::new() else {
        return ExitCode::FAILURE;
    };

    let current_lang = Rc::new(Cell::new(args.lang));
    let dark_mode = Arc::new(AtomicBool::new(initial_dark));
    let follow_system_theme = Arc::new(AtomicBool::new(
        args.dark.is_none() && read_saved_theme_override().is_none(),
    ));
    let locked_cache = Arc::new(Mutex::new(AppLockCache::default()));

    window.global::<Tokens>().set_dark_mode(initial_dark);
    apply_strings(&window, args.lang);

    let mut init_nonce = [0_u8; 16];
    if fill_random(&mut init_nonce).is_ok() {
        if let Some(Response::CredentialStatus {
            nonce: r_nonce,
            configured: false,
        }) = send_ipc(&Request::HasCredential { nonce: init_nonce })
        {
            if r_nonce == init_nonce {
                window.set_needs_setup(true);
            }
        }
    }

    wire_gate_callbacks(&window, &current_lang, &locked_cache);
    wire_apps_callbacks(&window, &current_lang, &locked_cache);
    wire_folders_callbacks(&window, &current_lang);
    wire_security_callbacks(&window, &current_lang, &dark_mode, &follow_system_theme);
    wire_activity_callbacks(&window);
    wire_icon_callbacks(&window, &current_lang);

    let weak_tab = window.as_weak();
    let lang_tab = Rc::clone(&current_lang);
    window.on_tab_changed(move || {
        if let Some(w) = weak_tab.upgrade() {
            if w.get_active_tab() == 1 {
                refresh_hello_ui_async(&weak_tab, lang_tab.get());
            }
            trigger_full_repaint(&w);
        }
    });

    let _ = window.show();
    let render_mode = args.render_mode;
    let weak_guard = window.as_weak();
    let dark_guard = Arc::clone(&dark_mode);
    let follow_guard = Arc::clone(&follow_system_theme);
    if let Some(hwnd) = find_own_window_hwnd() {
        let saved_icon = read_saved_app_icon_id();
        if let Some(entry) = selected_catalog_icon(saved_icon.as_deref()) {
            apply_selected_icon_to_hwnd(hwnd, entry);
        } else {
            apply_window_icon_from_exe(hwnd);
        }
        let _ = install_opaque_window_guard_with_mode(hwnd, render_mode, move || {
            schedule_async_full_repaint(&weak_guard, &dark_guard, &follow_guard);
        });
    }
    if matches!(render_mode, RenderMode::GdiFallback) {
        trigger_full_repaint(&window);
    }

    let weak_focus = window.as_weak();
    let dark_focus = Arc::clone(&dark_mode);
    let follow_focus = Arc::clone(&follow_system_theme);
    let _focus_repaint_hook = OwnFocusRepaintHook::install(move |hwnd| {
        let saved_icon = read_saved_app_icon_id();
        if let Some(entry) = selected_catalog_icon(saved_icon.as_deref()) {
            apply_selected_icon_to_hwnd(hwnd, entry);
        } else {
            apply_window_icon_from_exe(hwnd);
        }
        let weak_cb = weak_focus.clone();
        let dark_cb = Arc::clone(&dark_focus);
        let follow_cb = Arc::clone(&follow_focus);
        let _ = slint::invoke_from_event_loop(move || {
            let w_repaint = weak_cb.clone();
            let d_repaint = Arc::clone(&dark_cb);
            let f_repaint = Arc::clone(&follow_cb);
            let _ = install_opaque_window_guard_with_mode(hwnd, render_mode, move || {
                schedule_async_full_repaint(&w_repaint, &d_repaint, &f_repaint);
            });
            if let Some(w) = weak_cb.upgrade() {
                trigger_full_repaint(&w);
            }
        });
    });

    if window.run().is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_apps_matches_case_insensitive_substring() {
        let list = vec![
            AppRowState::new(
                "notepad.exe".to_string(),
                "Notepad".to_string(),
                r"C:\Windows\System32\notepad.exe".to_string(),
                None,
            ),
            AppRowState::new(
                "whatsapp.exe".to_string(),
                "WhatsApp".to_string(),
                r"C:\Users\Test\AppData\Local\WhatsApp\WhatsApp.exe".to_string(),
                None,
            ),
        ];
        let cache = AppLockCache {
            modes: HashMap::from([("whatsapp.exe".to_string(), 300)]),
            pw_only: HashSet::from(["whatsapp.exe".to_string(), "notepad.exe".to_string()]),
            protected_apps: HashMap::from([("whatsapp.exe".to_string(), true)]),
        };
        let all = build_app_entries(&list, &cache, "", false);
        assert_eq!(all.len(), 2);
        assert!(!all[0].unsafe_to_lock);
        assert!(!all[0].require_password_only);
        assert!(!all[1].unsafe_to_lock);
        assert!(all[1].require_password_only);
        let locked_only = build_app_entries(&list, &cache, "", true);
        assert_eq!(locked_only.len(), 1);
        assert_eq!(locked_only[0].name.as_str(), "WhatsApp");
        assert!(locked_only[0].require_password_only);
        let filtered = build_app_entries(&list, &cache, "whats", false);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name.as_str(), "WhatsApp");
        assert!(filtered[0].locked);
        assert!(filtered[0].require_password_only);
        assert_eq!(filtered[0].grace_seconds, 300);
        assert_eq!(filtered[0].mode_label.as_str(), "5m");
    }

    #[test]
    fn critical_system_apps_are_marked_unsafe_and_cannot_appear_locked() {
        let list = vec![
            AppRowState::new(
                "svchost.exe".to_string(),
                "Host Process".to_string(),
                r"C:\Windows\System32\svchost.exe".to_string(),
                None,
            ),
            AppRowState::new(
                "runtimebroker.exe".to_string(),
                "Runtime Broker".to_string(),
                r"C:\Windows\System32\RuntimeBroker.exe".to_string(),
                None,
            ),
        ];
        let cache = AppLockCache {
            modes: HashMap::from([("svchost.exe".to_string(), 0)]),
            pw_only: HashSet::from(["svchost.exe".to_string()]),
            protected_apps: HashMap::from([("svchost.exe".to_string(), true)]),
        };
        let entries = build_app_entries(&list, &cache, "", false);
        assert_eq!(entries.len(), 2);
        assert!(entries
            .iter()
            .all(|e| e.unsafe_to_lock && !e.locked && !e.require_password_only));
    }

    #[test]
    fn protected_counts_and_hello_eligibility_reflect_bulk_toggle_state() {
        let empty = AppLockCache::default();
        assert_eq!(protected_app_counts(&empty), (0, 0));

        let partial = AppLockCache {
            modes: HashMap::from([("notepad.exe".to_string(), 0)]),
            pw_only: HashSet::new(),
            protected_apps: HashMap::from([
                ("notepad.exe".to_string(), true),
                ("calc.exe".to_string(), false),
                ("svchost.exe".to_string(), true),
            ]),
        };
        assert_eq!(protected_app_counts(&partial), (2, 1));
        assert!(is_bulk_hello_eligible(true, &partial));
        assert!(!is_bulk_hello_eligible(false, &partial));

        let with_pw_only = AppLockCache {
            modes: HashMap::from([("notepad.exe".to_string(), 0)]),
            pw_only: HashSet::from(["notepad.exe".to_string()]),
            protected_apps: HashMap::from([("notepad.exe".to_string(), true)]),
        };
        assert_eq!(protected_app_counts(&with_pw_only), (1, 1));
        assert!(!is_bulk_hello_eligible(true, &with_pw_only));
    }

    #[test]
    fn parse_args_handles_lang_and_dark() {
        let default_args = parse_args(Vec::<String>::new());
        assert_eq!(default_args.lang, Language::En);
        assert_eq!(default_args.dark, None);

        let parsed = parse_args(["--lang".to_string(), "ur".to_string(), "--dark".to_string()]);
        assert_eq!(parsed.lang, Language::Ur);
        assert_eq!(parsed.dark, Some(true));
        assert_eq!(parsed.render_mode, RenderMode::Default);

        let light = parse_args(["--light".to_string()]);
        assert_eq!(light.dark, Some(false));
    }

    #[test]
    fn parse_args_handles_render_modes() {
        let eq_opaque = parse_args(["--render-mode=opaque".to_string()]);
        assert_eq!(eq_opaque.render_mode, RenderMode::Opaque);

        let eq_gdi = parse_args(["--render-mode=gdi-fallback".to_string()]);
        assert_eq!(eq_gdi.render_mode, RenderMode::GdiFallback);

        let spaced = parse_args(["--render-mode".to_string(), "gdi-fallback".to_string()]);
        assert_eq!(spaced.render_mode, RenderMode::GdiFallback);

        let invalid = parse_args(["--render-mode=unknown".to_string()]);
        assert_eq!(invalid.render_mode, RenderMode::Default);
    }

    #[test]
    fn format_vault_error_maps_all_reasons_in_en_and_ur() {
        for lang in [Language::En, Language::Ur] {
            let mgr_s = ManagerStrings::load(lang);
            for tag in [
                "protected_system",
                "not_found",
                "non_ntfs",
                "controlled_folder_access",
                "sharing_violation",
                "access_denied",
                "verify_failed",
                "io_error",
            ] {
                let no_code = format_vault_error(&mgr_s, tag, 0);
                assert!(!no_code.is_empty());
                let with_code = format_vault_error(&mgr_s, tag, 5);
                assert!(with_code.contains("0x00000005"));
            }
        }
    }

    #[test]
    fn to_folder_entry_formats_relock_labels_in_en_and_ur() {
        for (lang, expect_default) in [(Language::En, "5 minutes"), (Language::Ur, "5 منٹ")] {
            let mgr_s = ManagerStrings::load(lang);
            let row = to_folder_entry(
                r"D:\Vault\Notes".to_string(),
                true,
                true,
                5,
                "",
                true,
                &mgr_s,
            );
            assert_eq!(row.relock_code, 5);
            assert_eq!(row.relock_label.as_str(), expect_default);
            assert!(row.error_text.is_empty());
            assert!(row.require_password_only);
            let wc = to_folder_entry(
                r"D:\Vault\Notes".to_string(),
                true,
                false,
                0,
                "not_found",
                false,
                &mgr_s,
            );
            assert_eq!(wc.relock_code, 0);
            assert_eq!(wc.relock_label.as_str(), mgr_s.relock_win_close);
            assert!(!wc.error_text.is_empty());
            assert!(!wc.require_password_only);
            let never = to_folder_entry(
                r"D:\Vault\clip.mp4".to_string(),
                false,
                true,
                u16::MAX,
                "",
                false,
                &mgr_s,
            );
            assert_eq!(never.relock_code, i32::from(u16::MAX));
            assert_eq!(never.relock_label.as_str(), mgr_s.relock_never);
        }
    }

    #[test]
    fn icon_catalog_exposes_five_entries_and_falls_back_to_hooded() {
        let ids: Vec<&str> = icon_catalog::ICON_CATALOG.iter().map(|e| e.id).collect();
        assert_eq!(
            ids,
            vec![
                "hooded",
                "shield_lock",
                "round_lock",
                "folder_lock",
                "fingerprint_lock"
            ]
        );
        assert_eq!(
            selected_catalog_icon(None).map(|e| e.id),
            Some("hooded")
        );
        assert_eq!(
            selected_catalog_icon(Some("does_not_exist")).map(|e| e.id),
            Some("hooded")
        );
        assert_eq!(
            selected_catalog_icon(Some("SHIELD_LOCK")).map(|e| e.id),
            Some("shield_lock")
        );
    }
}
