//! Software-rendered Slint lock screen UI for `AppLock`.

// Slint's generated `ItemTreeVTable_static!` macro emits `#[allow(unsafe_code)]`,
// which triggers E0453 under `#![forbid(unsafe_code)]`. All hand-written code
// in this crate contains zero `unsafe`.
#![deny(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use applock_i18n::{Language, LockStrings};
use applock_ipc::{OverlayUpdate, Request, Response, WindowVisibility};
use applock_sys::crypto::fill_random;
use applock_sys::pipe::{PipeClient, PipeServer, PIPE_NAME};
use applock_sys::vault_acl::{normalize_target_path, open_path_in_shell};
use applock_sys::window::{
    activate_centered_dialog, configure_lock_overlay_hwnd, find_own_window_hwnd, WindowBounds,
};

const LOCK_DIALOG_WIDTH: i32 = 420;
const LOCK_DIALOG_HEIGHT: i32 = 360;
const MAX_ATTEMPTS_BEFORE_CLOSE: u8 = 3;

fn format_subtitle(prefix: &str, app_name: &str) -> String {
    format!("{prefix} {app_name}")
}

fn format_attempts_left(remaining: u8, strings: &LockStrings) -> String {
    if remaining <= 1 {
        strings.attempts_left_singular.clone()
    } else {
        format!("{remaining} {}", strings.attempts_left_plural_suffix)
    }
}

fn remaining_lockout_secs<F>(deadline: Instant, now_fn: F) -> u64
where
    F: Fn() -> Instant,
{
    deadline.saturating_duration_since(now_fn()).as_secs()
}

fn format_lockout_countdown(remaining_secs: u64, strings: &LockStrings) -> String {
    let mins = remaining_secs / 60;
    let secs = remaining_secs % 60;
    format!("{} {mins}:{secs:02}.", strings.lockout_prefix)
}

fn target_center_point(bounds: Option<WindowBounds>) -> Option<(i32, i32)> {
    bounds.map(|b| {
        (
            b.left.saturating_add(b.width / 2),
            b.top.saturating_add(b.height / 2),
        )
    })
}

fn dpi_from_scale_factor(scale: f32) -> u32 {
    if !scale.is_finite() || scale <= 0.0 {
        return 96;
    }
    let rounded = (scale * 96.0).round();
    if rounded <= 96.0 {
        96
    } else if rounded >= 480.0 {
        480
    } else {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            rounded as u32
        }
    }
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

use slint::ComponentHandle;
use slint_generated::{LockWindow, Tokens};

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliArgs {
    app_name: String,
    pid: u32,
    lang: Language,
    dark: bool,
    bounds: Option<WindowBounds>,
    overlay_pipe: Option<String>,
    toggle_path: Option<String>,
    remove_path: Option<String>,
    unlock_all_paths: bool,
    unlock_all_mode: Option<bool>,
    open_after_unlock: bool,
}

impl Default for CliArgs {
    fn default() -> Self {
        Self {
            app_name: "App".to_string(),
            pid: 0,
            lang: Language::En,
            dark: true,
            bounds: None,
            overlay_pipe: None,
            toggle_path: None,
            remove_path: None,
            unlock_all_paths: false,
            unlock_all_mode: None,
            open_after_unlock: false,
        }
    }
}

fn parse_args<I>(iter: I) -> CliArgs
where
    I: IntoIterator<Item = String>,
{
    let mut args = CliArgs::default();
    let mut x: Option<i32> = None;
    let mut y: Option<i32> = None;
    let mut width: Option<i32> = None;
    let mut height: Option<i32> = None;
    let mut it = iter.into_iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--app" => {
                if let Some(val) = it.next() {
                    if !val.trim().is_empty() {
                        args.app_name = val;
                    }
                }
            }
            "--pid" => {
                if let Some(val) = it.next() {
                    if let Ok(parsed) = val.parse::<u32>() {
                        args.pid = parsed;
                    }
                }
            }
            "--lang" => {
                if let Some(val) = it.next() {
                    if val.eq_ignore_ascii_case("ur") {
                        args.lang = Language::Ur;
                    } else {
                        args.lang = Language::En;
                    }
                }
            }
            "--dark" => {
                args.dark = true;
            }
            "--light" => {
                args.dark = false;
            }
            "--x" => {
                if let Some(val) = it.next() {
                    x = val.parse::<i32>().ok();
                }
            }
            "--y" => {
                if let Some(val) = it.next() {
                    y = val.parse::<i32>().ok();
                }
            }
            "--width" => {
                if let Some(val) = it.next() {
                    width = val.parse::<i32>().ok();
                }
            }
            "--height" => {
                if let Some(val) = it.next() {
                    height = val.parse::<i32>().ok();
                }
            }
            "--overlay-pipe" => {
                if let Some(val) = it.next() {
                    if !val.trim().is_empty() {
                        args.overlay_pipe = Some(val);
                    }
                }
            }
            "--toggle-path" => {
                if let Some(val) = it.next() {
                    if !val.trim().is_empty() {
                        args.toggle_path = Some(val);
                    }
                }
            }
            "--remove-path" => {
                if let Some(val) = it.next() {
                    if !val.trim().is_empty() {
                        args.remove_path = Some(val);
                    }
                }
            }
            "--open-after-unlock" => {
                args.open_after_unlock = true;
            }
            "--unlock-all-paths" => {
                args.unlock_all_paths = true;
                args.unlock_all_mode = None;
            }
            "--unlock-all-folders" => {
                args.unlock_all_paths = true;
                args.unlock_all_mode = Some(false);
            }
            "--unlock-all-hidden" => {
                args.unlock_all_paths = true;
                args.unlock_all_mode = Some(true);
            }
            _ => {}
        }
    }
    if let (Some(left), Some(top), Some(w), Some(h)) = (x, y, width, height) {
        if w > 0 && h > 0 {
            args.bounds = Some(WindowBounds {
                left,
                top,
                width: w,
                height: h,
            });
        }
    }
    args
}

#[derive(Clone, Copy)]
enum VerifyOutcome {
    Allowed,
    Denied { lockout_remaining_secs: u64 },
    UnlockIoFailed,
    ServiceUnavailable,
}

fn send_ipc_request(req: &Request) -> Option<Response> {
    let bytes = req.encode().ok()?;
    let client = PipeClient::connect(PIPE_NAME, 1000).ok()?;
    client.write_frame(&bytes).ok()?;
    let resp_bytes = client.read_frame().ok()?;
    Response::decode(&resp_bytes).ok()
}

fn verify_credential_outcome(req: &Request, expected_nonce: [u8; 16]) -> VerifyOutcome {
    match send_ipc_request(req) {
        Some(Response::CredentialResult {
            nonce: resp_nonce,
            allowed,
            lockout_remaining_secs,
        }) if resp_nonce == expected_nonce => {
            if allowed {
                VerifyOutcome::Allowed
            } else {
                VerifyOutcome::Denied {
                    lockout_remaining_secs,
                }
            }
        }
        Some(Response::Error {
            nonce: resp_nonce, ..
        }) if resp_nonce == expected_nonce => VerifyOutcome::UnlockIoFailed,
        _ => VerifyOutcome::ServiceUnavailable,
    }
}

fn verify_with_service(target_pid: u32, secret: &str) -> VerifyOutcome {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return VerifyOutcome::ServiceUnavailable;
    }
    let req = Request::VerifyCredential {
        nonce,
        target_pid,
        secret: secret.as_bytes().to_vec(),
    };
    verify_credential_outcome(&req, nonce)
}

fn unlock_path_with_service(path: &str, secret: &str) -> VerifyOutcome {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return VerifyOutcome::ServiceUnavailable;
    }
    let req = Request::UnlockPath {
        nonce,
        path: path.to_string(),
        secret: secret.as_bytes().to_vec(),
    };
    verify_credential_outcome(&req, nonce)
}

fn query_path_locked(path: &str) -> Option<bool> {
    let mut nonce = [0_u8; 16];
    fill_random(&mut nonce).ok()?;
    match send_ipc_request(&Request::ListLockedPaths { nonce }) {
        Some(Response::LockedPaths {
            nonce: resp_nonce,
            paths,
        }) if resp_nonce == nonce => {
            let norm_target = normalize_target_path(path);
            let target_name = std::path::Path::new(&norm_target)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&norm_target);
            Some(paths.iter().any(|(p, _, locked)| {
                if !*locked {
                    return false;
                }
                if p.eq_ignore_ascii_case(&norm_target) {
                    return true;
                }
                let p_name = std::path::Path::new(p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(p);
                p_name.eq_ignore_ascii_case(target_name)
            }))
        }
        _ => None,
    }
}

fn lock_path_with_service(path: &str) -> bool {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return false;
    }
    matches!(
        send_ipc_request(&Request::LockPath {
            nonce,
            path: path.to_string(),
        }),
        Some(Response::Ack {
            nonce: resp_nonce,
            ok: true,
        }) if resp_nonce == nonce
    )
}

fn path_display_name(normalized: &str) -> String {
    std::path::Path::new(normalized)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(normalized)
        .to_string()
}

fn remove_path_with_service(path: &str, secret: &str) -> VerifyOutcome {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return VerifyOutcome::ServiceUnavailable;
    }
    let req = Request::RemoveLockedPath {
        nonce,
        path: path.to_string(),
        secret: secret.as_bytes().to_vec(),
    };
    verify_credential_outcome(&req, nonce)
}

fn run_toggle_path(args: &CliArgs, raw_path: &str) -> ExitCode {
    let path = normalize_target_path(raw_path);
    if path.is_empty() {
        return ExitCode::FAILURE;
    }
    match query_path_locked(&path) {
        Some(false) => {
            if lock_path_with_service(&path) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Some(true) => {
            let mut prompt_args = args.clone();
            prompt_args.app_name = path_display_name(&path);
            let path_for_open = path.clone();
            let code = run_lockui_with_verifier(&prompt_args, move |secret| {
                unlock_path_with_service(&path, secret)
            });
            if code == ExitCode::SUCCESS && args.open_after_unlock {
                let _ = open_path_in_shell(std::path::Path::new(&path_for_open));
            }
            code
        }
        None => ExitCode::FAILURE,
    }
}

fn run_remove_path(args: &CliArgs, raw_path: &str) -> ExitCode {
    let path = normalize_target_path(raw_path);
    if path.is_empty() {
        return ExitCode::FAILURE;
    }
    let mut prompt_args = args.clone();
    prompt_args.app_name = path_display_name(&path);
    run_lockui_with_verifier(&prompt_args, move |secret| {
        remove_path_with_service(&path, secret)
    })
}

fn unlock_all_paths_with_service(secret: &str, mode_filter: Option<bool>) -> VerifyOutcome {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return VerifyOutcome::ServiceUnavailable;
    }
    let bytes = secret.as_bytes().to_vec();
    let req = match mode_filter {
        Some(hidden_mode) => Request::UnlockAllVaultMode {
            nonce,
            hidden_mode,
            secret: bytes,
        },
        None => Request::UnlockAllPaths {
            nonce,
            secret: bytes,
        },
    };
    verify_credential_outcome(&req, nonce)
}

fn run_unlock_all_paths(args: &CliArgs) -> ExitCode {
    let mut prompt_args = args.clone();
    let mode_filter = args.unlock_all_mode;
    prompt_args.app_name = if mode_filter == Some(true) {
        "All hidden items".to_string()
    } else {
        "All locked items".to_string()
    };
    run_lockui_with_verifier(&prompt_args, move |secret| {
        unlock_all_paths_with_service(secret, mode_filter)
    })
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let args = parse_args(raw_args);
    if args.unlock_all_paths {
        return run_unlock_all_paths(&args);
    }
    if let Some(raw_path) = args.remove_path.as_deref() {
        return run_remove_path(&args, raw_path);
    }
    if let Some(raw_path) = args.toggle_path.as_deref() {
        return run_toggle_path(&args, raw_path);
    }
    run_lockui(&args)
}

fn configure_initial_window(window: &LockWindow, args: &CliArgs, strings: &LockStrings) {
    let tokens = window.global::<Tokens>();
    tokens.set_dark_mode(args.dark);
    tokens.set_rtl(args.lang.is_rtl());

    let target_pt = target_center_point(args.bounds);
    let weak = window.as_weak();
    slint::Timer::single_shot(Duration::from_millis(15), move || {
        let dpi = weak
            .upgrade()
            .map_or(96, |w| dpi_from_scale_factor(w.window().scale_factor()));
        if let Some(hwnd) = find_own_window_hwnd() {
            activate_centered_dialog(hwnd, target_pt, LOCK_DIALOG_WIDTH, LOCK_DIALOG_HEIGHT, dpi);
        }
    });

    window.set_app_name(args.app_name.clone().into());
    window.set_title_prefix(strings.lock_title_prefix.clone().into());
    window.set_title_suffix(strings.lock_title_suffix.clone().into());
    window
        .set_subtitle_text(format_subtitle(&strings.unlock_subtitle_prefix, &args.app_name).into());
    window.set_pin_placeholder(strings.pin_placeholder.clone().into());
    window.set_unlock_label(strings.unlock_button.clone().into());
    window.set_checking_label(strings.checking_status.clone().into());
    window.set_cancel_label(strings.cancel_button.clone().into());
    window.set_show_password_label(strings.show_password_label.clone().into());
    window.set_hide_password_label(strings.hide_password_label.clone().into());
}

thread_local! {
    static LOCKOUT_TIMER: RefCell<Option<slint::Timer>> = const { RefCell::new(None) };
}

fn start_lockout_countdown(
    w: &LockWindow,
    weak_ui: slint::Weak<LockWindow>,
    lockout_remaining_secs: u64,
    strings: &LockStrings,
) {
    let deadline = Instant::now() + Duration::from_secs(lockout_remaining_secs);
    w.set_is_locked_out(true);
    w.set_shake_toggle(!w.get_shake_toggle());
    w.set_error_text(format_lockout_countdown(lockout_remaining_secs, strings).into());

    let strings_timer = strings.clone();
    let timer = slint::Timer::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_secs(1),
        move || {
            let Some(wt) = weak_ui.upgrade() else {
                return;
            };
            let rem = remaining_lockout_secs(deadline, Instant::now);
            if rem == 0 {
                wt.set_is_locked_out(false);
                wt.set_error_text(String::new().into());
            } else {
                wt.set_error_text(format_lockout_countdown(rem, &strings_timer).into());
            }
        },
    );
    LOCKOUT_TIMER.with(|cell| {
        *cell.borrow_mut() = Some(timer);
    });
}

fn handle_verify_outcome(
    weak_ui: &slint::Weak<LockWindow>,
    outcome: VerifyOutcome,
    unlocked_bg: &AtomicBool,
    cancelled_bg: &AtomicBool,
    attempts_bg: &AtomicU8,
    strings_bg: &LockStrings,
) {
    let Some(w) = weak_ui.upgrade() else {
        return;
    };
    w.set_busy(false);
    match outcome {
        VerifyOutcome::Allowed => {
            unlocked_bg.store(true, Ordering::Release);
            w.set_unlocking_fade(true);
            slint::Timer::single_shot(Duration::from_millis(100), || {
                let _ = slint::quit_event_loop();
            });
        }
        VerifyOutcome::Denied {
            lockout_remaining_secs,
        } => {
            if lockout_remaining_secs > 0 {
                start_lockout_countdown(&w, weak_ui.clone(), lockout_remaining_secs, strings_bg);
                return;
            }
            let attempts = attempts_bg.fetch_add(1, Ordering::AcqRel).saturating_add(1);
            if attempts >= MAX_ATTEMPTS_BEFORE_CLOSE {
                cancelled_bg.store(true, Ordering::Release);
                let _ = slint::quit_event_loop();
                return;
            }
            let remaining = MAX_ATTEMPTS_BEFORE_CLOSE.saturating_sub(attempts);
            w.set_is_locked_out(false);
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(format_attempts_left(remaining, strings_bg).into());
        }
        VerifyOutcome::UnlockIoFailed => {
            w.set_is_locked_out(false);
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(strings_bg.unlock_io_failed.clone().into());
        }
        VerifyOutcome::ServiceUnavailable => {
            w.set_is_locked_out(false);
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(strings_bg.service_offline.clone().into());
        }
    }
}

fn run_lockui(args: &CliArgs) -> ExitCode {
    let target_pid = args.pid;
    run_lockui_with_verifier(args, move |secret| verify_with_service(target_pid, secret))
}

fn run_lockui_with_verifier<F>(args: &CliArgs, verifier: F) -> ExitCode
where
    F: Fn(&str) -> VerifyOutcome + Send + Sync + 'static,
{
    let strings = LockStrings::load(args.lang);

    let Ok(window) = LockWindow::new() else {
        return ExitCode::FAILURE;
    };

    configure_initial_window(&window, args, &strings);

    let current_bounds = Arc::new(Mutex::new(args.bounds.unwrap_or(WindowBounds {
        left: 100,
        top: 100,
        width: 420,
        height: 290,
    })));

    if let Some(pipe_name) = args.overlay_pipe.clone() {
        spawn_overlay_listener(&window, pipe_name, Arc::clone(&current_bounds));
    }

    let unlocked = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(AtomicBool::new(false));
    let failed_attempts = Arc::new(AtomicU8::new(0));
    let verifier = Arc::new(verifier);
    let weak = window.as_weak();
    let unlocked_cb = Arc::clone(&unlocked);
    let cancelled_unlock = Arc::clone(&cancelled);
    let cancelled_cb = Arc::clone(&cancelled);
    let failed_attempts_cb = Arc::clone(&failed_attempts);
    let strings_cb = strings;

    window.on_unlock_submitted(move |secret| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        if secret.is_empty() {
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(strings_cb.wrong_credential.clone().into());
            return;
        }

        w.set_busy(true);
        w.set_error_text(String::new().into());
        let secret_owned = secret.to_string();
        w.set_secret_input(String::new().into());

        let weak_ui = weak.clone();
        let unlocked_bg = Arc::clone(&unlocked_cb);
        let cancelled_bg = Arc::clone(&cancelled_unlock);
        let attempts_bg = Arc::clone(&failed_attempts_cb);
        let strings_bg = strings_cb.clone();
        let verifier_bg = Arc::clone(&verifier);

        thread::spawn(move || {
            let outcome = verifier_bg(&secret_owned);
            let _ = slint::invoke_from_event_loop(move || {
                handle_verify_outcome(
                    &weak_ui,
                    outcome,
                    &unlocked_bg,
                    &cancelled_bg,
                    &attempts_bg,
                    &strings_bg,
                );
            });
        });
    });

    window.on_cancelled(move || {
        cancelled_cb.store(true, Ordering::Release);
        let _ = slint::quit_event_loop();
    });

    if window.run().is_err() {
        return ExitCode::FAILURE;
    }

    if unlocked.load(Ordering::Acquire) {
        ExitCode::SUCCESS
    } else if cancelled.load(Ordering::Acquire) {
        ExitCode::from(2)
    } else {
        ExitCode::FAILURE
    }
}

fn spawn_overlay_listener(
    window: &LockWindow,
    pipe_name: String,
    bounds_state: Arc<Mutex<WindowBounds>>,
) {
    let weak_win = window.as_weak();
    thread::spawn(move || {
        let Ok(server) = PipeServer::create(&pipe_name) else {
            return;
        };
        loop {
            if server.accept().is_err() {
                continue;
            }
            if let Ok(frame) = server.read_frame() {
                if let Ok(update) = OverlayUpdate::decode(&frame) {
                    apply_overlay_update(&weak_win, &bounds_state, update);
                }
            }
            server.disconnect();
        }
    });
}

fn apply_overlay_update(
    weak_win: &slint::Weak<LockWindow>,
    bounds_state: &Arc<Mutex<WindowBounds>>,
    update: OverlayUpdate,
) {
    let visible = update.visibility == WindowVisibility::Visible;
    let _ = bounds_state;
    let target_pt = if update.rect.width > 0 && update.rect.height > 0 {
        Some((
            update.rect.x.saturating_add(update.rect.width / 2),
            update.rect.y.saturating_add(update.rect.height / 2),
        ))
    } else {
        None
    };
    let weak_ui = weak_win.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(w) = weak_ui.upgrade() {
            let dpi = dpi_from_scale_factor(w.window().scale_factor());
            if let Some(hwnd) = find_own_window_hwnd() {
                if visible {
                    activate_centered_dialog(
                        hwnd,
                        target_pt,
                        LOCK_DIALOG_WIDTH,
                        LOCK_DIALOG_HEIGHT,
                        dpi,
                    );
                } else {
                    configure_lock_overlay_hwnd(
                        hwnd,
                        WindowBounds {
                            left: 0,
                            top: 0,
                            width: LOCK_DIALOG_WIDTH,
                            height: LOCK_DIALOG_HEIGHT,
                        },
                        false,
                    );
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_args_defaults_and_overrides() {
        let parsed = parse_args([
            "--app".to_string(),
            "WhatsApp".to_string(),
            "--pid".to_string(),
            "4242".to_string(),
            "--lang".to_string(),
            "ur".to_string(),
            "--dark".to_string(),
            "--x".to_string(),
            "120".to_string(),
            "--y".to_string(),
            "80".to_string(),
            "--width".to_string(),
            "900".to_string(),
            "--height".to_string(),
            "600".to_string(),
            "--overlay-pipe".to_string(),
            r"\\.\pipe\AppLockOverlay_1".to_string(),
        ]);
        assert_eq!(parsed.app_name, "WhatsApp");
        assert_eq!(parsed.pid, 4242);
        assert_eq!(parsed.lang, Language::Ur);
        assert!(parsed.dark);
        assert_eq!(
            parsed.bounds,
            Some(WindowBounds {
                left: 120,
                top: 80,
                width: 900,
                height: 600,
            })
        );
        assert_eq!(
            parsed.overlay_pipe.as_deref(),
            Some(r"\\.\pipe\AppLockOverlay_1")
        );
    }

    #[test]
    fn parse_cli_args_ignores_invalid_values() {
        let parsed = parse_args([
            "--app".to_string(),
            "   ".to_string(),
            "--pid".to_string(),
            "not-a-number".to_string(),
            "--light".to_string(),
            "--width".to_string(),
            "-10".to_string(),
        ]);
        assert_eq!(parsed.app_name, "App");
        assert_eq!(parsed.pid, 0);
        assert_eq!(parsed.lang, Language::En);
        assert!(!parsed.dark);
        assert!(parsed.bounds.is_none());
    }

    #[test]
    fn long_app_name_and_dpi_scale_keep_fixed_logical_dimensions() {
        let long_name = "VeryLongApplicationName".repeat(6);
        let parsed = parse_args(["--app".to_string(), long_name.clone()]);
        assert_eq!(parsed.app_name, long_name);
        assert_eq!((LOCK_DIALOG_WIDTH, LOCK_DIALOG_HEIGHT), (420, 360));
        assert_eq!(dpi_from_scale_factor(1.0), 96);
        assert_eq!(dpi_from_scale_factor(1.5), 144);
        assert_eq!(dpi_from_scale_factor(2.0), 192);
        assert_eq!(dpi_from_scale_factor(3.0), 288);
    }

    #[test]
    fn empty_app_name_and_target_center_point_behave_safely() {
        let parsed = parse_args(["--app".to_string(), String::new()]);
        assert_eq!(parsed.app_name, "App");
        let center = target_center_point(Some(WindowBounds {
            left: -1920,
            top: 100,
            width: 800,
            height: 600,
        }));
        assert_eq!(center, Some((-1520, 400)));
        assert_eq!(target_center_point(None), None);
    }

    #[test]
    fn attempts_left_and_lockout_countdown_use_injected_clock() {
        let en = LockStrings::load(Language::En);
        assert_eq!(
            format_attempts_left(2, &en),
            "2 attempts left before a 30-second wait"
        );
        assert_eq!(
            format_attempts_left(1, &en),
            "1 attempt left before a 30-second wait"
        );
        assert_eq!(
            format_subtitle(&en.unlock_subtitle_prefix, "OneNote"),
            "Enter your password to unlock OneNote"
        );

        let base = Instant::now();
        let deadline = base + Duration::from_secs(30);
        let elapsed_3s = base + Duration::from_secs(3);
        let rem = remaining_lockout_secs(deadline, || elapsed_3s);
        assert_eq!(rem, 27);
        assert_eq!(
            format_lockout_countdown(rem, &en),
            "Too many attempts. Try again in 0:27."
        );
        assert_eq!(
            remaining_lockout_secs(deadline, || deadline + Duration::from_secs(5)),
            0
        );
    }

    #[test]
    fn all_lock_strings_exist_in_en_and_ur() {
        for lang in [Language::En, Language::Ur] {
            let s = LockStrings::load(lang);
            assert!(!s.lock_title_prefix.is_empty());
            assert!(!s.lock_title_suffix.is_empty());
            assert!(!s.unlock_subtitle_prefix.is_empty());
            assert!(!s.pin_placeholder.is_empty());
            assert!(!s.unlock_button.is_empty());
            assert!(!s.cancel_button.is_empty());
            assert!(!s.show_password_label.is_empty());
            assert!(!s.hide_password_label.is_empty());
            assert!(!s.attempts_left_singular.is_empty());
            assert!(!s.attempts_left_plural_suffix.is_empty());
            assert!(!s.lockout_prefix.is_empty());
            assert!(!s.service_offline.is_empty());
        }
    }

    #[test]
    fn toggle_path_arg_and_display_name_work() {
        let parsed = parse_args([
            "--toggle-path".to_string(),
            r"C:\Users\alice\Documents\SecretFolder".to_string(),
            "--open-after-unlock".to_string(),
        ]);
        assert_eq!(
            parsed.toggle_path.as_deref(),
            Some(r"C:\Users\alice\Documents\SecretFolder")
        );
        assert!(parsed.open_after_unlock);
        let removed = parse_args([
            "--remove-path".to_string(),
            r"C:\Users\alice\Documents\SecretFolder".to_string(),
        ]);
        assert_eq!(
            removed.remove_path.as_deref(),
            Some(r"C:\Users\alice\Documents\SecretFolder")
        );
        assert_eq!(
            path_display_name(r"c:\users\alice\documents\secretfolder"),
            "secretfolder"
        );
        let empty = parse_args(["--toggle-path".to_string(), "   ".to_string()]);
        assert_eq!(empty.toggle_path, None);
        let hidden_flag = parse_args(["--unlock-all-hidden".to_string()]);
        assert!(hidden_flag.unlock_all_paths);
        assert_eq!(hidden_flag.unlock_all_mode, Some(true));
        let folder_flag = parse_args(["--unlock-all-folders".to_string()]);
        assert!(folder_flag.unlock_all_paths);
        assert_eq!(folder_flag.unlock_all_mode, Some(false));
    }
}
