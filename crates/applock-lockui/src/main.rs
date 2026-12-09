//! Software-rendered Slint lock screen UI for `AppLock`.

// Slint's generated `ItemTreeVTable_static!` macro emits `#[allow(unsafe_code)]`,
// which triggers E0453 under `#![forbid(unsafe_code)]`. All hand-written code
// in this crate contains zero `unsafe`.
#![deny(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod hello;

use std::cell::RefCell;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use applock_i18n::{Language, LockStrings};
use applock_ipc::{OverlayUpdate, Request, Response, WindowVisibility};
use applock_sys::crypto::fill_random;
use applock_sys::pipe::{PipeClient, PipeServer, PIPE_NAME};
use applock_sys::process::try_acquire_singleton;
use applock_sys::vault_acl::{normalize_target_path, open_path_in_shell};
use applock_sys::window::{
    activate_centered_dialog, apply_window_icon_from_exe, apply_window_icon_from_ico_path,
    configure_lock_overlay_hwnd, find_own_window_hwnd, hide_hwnd_for_hello_prompt,
    prepare_hwnd_for_hello_prompt, read_saved_app_icon_id, resolve_app_icon_id,
    resolve_effective_dark_theme, WindowBounds,
};

mod icon_catalog {
    include!(concat!(env!("OUT_DIR"), "/icon_catalog.rs"));
}
use hello::{
    evaluate_initial_hello_state, message_for_hello_state,
    perform_hello_unlock_roundtrip_cancellable, HelloAuthenticator, HelloPromptGate,
    HelloRoundtripResult, HelloUiState, InitialHelloPlan, ServiceHelloAuthenticator,
};

const LOCK_DIALOG_WIDTH: i32 = 420;
const LOCK_DIALOG_HEIGHT: i32 = 372;
const MAX_ATTEMPTS_BEFORE_CLOSE: u8 = 3;
const DUPLICATE_SESSION_EXIT_CODE: u8 = 3;

fn fnv1a_64_lower(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.bytes() {
        let lower = b.to_ascii_lowercase();
        hash ^= u64::from(lower);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn session_mutex_name_for_args(args: &CliArgs) -> Option<String> {
    if args.pid != 0 {
        return Some(format!("Local\\AppLockLockUiPid_{}", args.pid));
    }
    if let Some(path) = args.toggle_path.as_deref().or(args.remove_path.as_deref()) {
        let norm = normalize_target_path(path);
        if !norm.is_empty() {
            return Some(format!(
                "Local\\AppLockLockUiPath_{:016x}",
                fnv1a_64_lower(&norm)
            ));
        }
    }
    None
}

fn notify_result_pipe_unlocked(pipe_name: Option<&str>) {
    let Some(name) = pipe_name.filter(|s| !s.trim().is_empty()) else {
        return;
    };
    let mut nonce = [0_u8; 16];
    let _ = fill_random(&mut nonce);
    let Ok(frame) = (Response::Ack { nonce, ok: true }).encode() else {
        return;
    };
    if let Ok(client) = PipeClient::connect(name, 250) {
        let _ = client.write_frame(&frame);
    }
}

const fn should_apply_overlay_update(hello_active: bool, session_ending: bool) -> bool {
    !(hello_active || session_ending)
}

struct SessionFlags {
    unlocked: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    hello_cancel: Arc<AtomicBool>,
    result_pipe: Option<String>,
}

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
    dark: Option<bool>,
    bounds: Option<WindowBounds>,
    overlay_pipe: Option<String>,
    result_pipe: Option<String>,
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
            dark: None,
            bounds: None,
            overlay_pipe: None,
            result_pipe: None,
            toggle_path: None,
            remove_path: None,
            unlock_all_paths: false,
            unlock_all_mode: None,
            open_after_unlock: false,
        }
    }
}

fn assign_non_empty(slot: &mut Option<String>, val: Option<String>) {
    if let Some(v) = val.filter(|s| !s.trim().is_empty()) {
        *slot = Some(v);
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
                if let Some(val) = it.next().filter(|s| !s.trim().is_empty()) {
                    args.app_name = val;
                }
            }
            "--pid" => {
                if let Some(p) = it.next().and_then(|v| v.parse().ok()) {
                    args.pid = p;
                }
            }
            "--lang" => {
                if let Some(val) = it.next() {
                    args.lang = if val.eq_ignore_ascii_case("ur") {
                        Language::Ur
                    } else {
                        Language::En
                    };
                }
            }
            "--dark" => args.dark = Some(true),
            "--light" => args.dark = Some(false),
            "--x" => x = it.next().and_then(|v| v.parse::<i32>().ok()),
            "--y" => y = it.next().and_then(|v| v.parse::<i32>().ok()),
            "--width" => width = it.next().and_then(|v| v.parse::<i32>().ok()),
            "--height" => height = it.next().and_then(|v| v.parse::<i32>().ok()),
            "--overlay-pipe" => assign_non_empty(&mut args.overlay_pipe, it.next()),
            "--result-pipe" => assign_non_empty(&mut args.result_pipe, it.next()),
            "--toggle-path" => assign_non_empty(&mut args.toggle_path, it.next()),
            "--remove-path" => assign_non_empty(&mut args.remove_path, it.next()),
            "--open-after-unlock" => args.open_after_unlock = true,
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
            let code = run_lockui_with_verifier(
                &prompt_args,
                Some(HelloTarget::Path(path.clone())),
                move |secret| unlock_path_with_service(&path, secret),
            );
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
    run_lockui_with_verifier(&prompt_args, None, move |secret| {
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
    run_lockui_with_verifier(&prompt_args, None, move |secret| {
        unlock_all_paths_with_service(secret, mode_filter)
    })
}

fn run_bench_m0_worker(with_hello: bool) -> ExitCode {
    let t0 = Instant::now();
    let Ok(window) = LockWindow::new() else {
        return ExitCode::FAILURE;
    };
    let args = CliArgs::default();
    let strings = LockStrings::load(args.lang);
    configure_initial_window(&window, &args, &strings, None, None);
    if with_hello {
        let _bg = thread::spawn(|| {
            let _ = ServiceHelloAuthenticator::for_app(0).query_capability();
        });
    }
    slint::Timer::single_shot(Duration::ZERO, || {
        let _ = slint::quit_event_loop();
    });
    if window.run().is_err() {
        return ExitCode::FAILURE;
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{elapsed_ms:.2}");
    ExitCode::SUCCESS
}

fn run_bench_m0() -> ExitCode {
    let Ok(exe) = std::env::current_exe() else {
        return ExitCode::FAILURE;
    };
    let run_sample = |mode: &str| -> Option<f64> {
        let out = std::process::Command::new(&exe)
            .args(["--bench-m0-worker", mode])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .lines()
            .last()?
            .trim()
            .parse::<f64>()
            .ok()
    };
    let median3 = |mode: &str| -> Option<f64> {
        let mut vals = [run_sample(mode)?, run_sample(mode)?, run_sample(mode)?];
        vals.sort_by(f64::total_cmp);
        vals.get(1).copied()
    };
    let Some(first_cold_ms) = run_sample("baseline") else {
        eprintln!("lockui --bench-m0 failed (warmup worker)");
        return ExitCode::FAILURE;
    };
    let (Some(base_ms), Some(hello_ms)) = (median3("baseline"), median3("hello")) else {
        eprintln!("lockui --bench-m0 failed (median worker)");
        return ExitCode::FAILURE;
    };
    println!(
        "lockui M0 cold_start_before_ms={base_ms:.2} cold_start_after_hello_ms={hello_ms:.2} first_disk_cold_ms={first_cold_ms:.2} budget_ms=150"
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if let Some(pos) = raw_args.iter().position(|a| a == "--bench-m0-worker") {
        let with_hello = raw_args.get(pos + 1).is_some_and(|m| m == "hello");
        return run_bench_m0_worker(with_hello);
    }
    if raw_args.iter().any(|a| a == "--bench-m0") {
        return run_bench_m0();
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

fn resolve_lockui_icon_entry(saved: Option<&str>) -> Option<&'static icon_catalog::CatalogIconDef> {
    let valid_ids: Vec<&'static str> = icon_catalog::ICON_CATALOG.iter().map(|e| e.id).collect();
    let default_id = icon_catalog::ICON_CATALOG
        .first()
        .map_or("hooded", |e| e.id);
    let chosen = resolve_app_icon_id(saved, &valid_ids, default_id);
    icon_catalog::ICON_CATALOG
        .iter()
        .find(|e| e.id == chosen)
        .or_else(|| icon_catalog::ICON_CATALOG.first())
}

fn find_lockui_runtime_icon_path(ico_file: &str) -> Option<std::path::PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join("icons").join(ico_file);
            if bundled.is_file() {
                return Some(bundled);
            }
            let dev_rel = dir.join("../../assets/icon").join(ico_file);
            if dev_rel.is_file() {
                return Some(dev_rel);
            }
        }
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let local_path = std::path::PathBuf::from(local_app_data)
            .join("AppLock")
            .join("icons")
            .join(ico_file);
        if local_path.is_file() {
            return Some(local_path);
        }
    }
    let cwd_rel = std::path::PathBuf::from("assets/icon").join(ico_file);
    cwd_rel.is_file().then_some(cwd_rel)
}

fn apply_saved_lockui_icon_lazy(hwnd: isize) {
    let saved = read_saved_app_icon_id();
    if let Some(entry) = resolve_lockui_icon_entry(saved.as_deref()) {
        if entry.id != "hooded" {
            if let Some(path) = find_lockui_runtime_icon_path(entry.ico_file) {
                if apply_window_icon_from_ico_path(hwnd, &path) {
                    return;
                }
            }
        }
    }
    apply_window_icon_from_exe(hwnd);
}

fn configure_initial_window(
    window: &LockWindow,
    args: &CliArgs,
    strings: &LockStrings,
    startup_hello: Option<StartupHelloDecision>,
    hello_shared: Option<Arc<HelloUiShared>>,
) {
    let tokens = window.global::<Tokens>();
    tokens.set_dark_mode(resolve_effective_dark_theme(args.dark));
    tokens.set_rtl(args.lang.is_rtl());

    if let Some(decision) = startup_hello {
        window.set_hello_visible(decision.plan.button_visible);
        match decision.roundtrip {
            Some(result) => {
                if let Some(ref shared) = hello_shared {
                    let weak_init = window.as_weak();
                    apply_hello_roundtrip_result(&weak_init, shared, window, result);
                }
            }
            None => {
                if decision.plan.ui_state != HelloUiState::Hidden
                    && !window.get_busy()
                    && !window.get_is_locked_out()
                    && window.get_error_text().is_empty()
                {
                    window.set_status_is_error(decision.plan.ui_state != HelloUiState::Available);
                    window.set_error_text(
                        message_for_hello_state(decision.plan.ui_state, strings).into(),
                    );
                }
            }
        }
    }

    let target_pt = target_center_point(args.bounds);
    let weak = window.as_weak();
    slint::Timer::single_shot(Duration::from_millis(15), move || {
        if let Some(shared) = hello_shared.as_ref() {
            if shared.is_terminal() || shared.gate.is_in_flight() {
                return;
            }
        }
        let dpi = weak
            .upgrade()
            .map_or(96, |w| dpi_from_scale_factor(w.window().scale_factor()));
        if let Some(hwnd) = find_own_window_hwnd() {
            if let Some(shared) = hello_shared.as_ref() {
                shared.cached_hwnd.store(hwnd, Ordering::Release);
            }
            activate_centered_dialog(hwnd, target_pt, LOCK_DIALOG_WIDTH, LOCK_DIALOG_HEIGHT, dpi);
            apply_saved_lockui_icon_lazy(hwnd);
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
    window.set_hello_label(strings.hello_button.clone().into());
    window.set_hello_checking_label(strings.hello_checking.clone().into());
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
    w.set_status_is_error(true);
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
            let _ = slint::quit_event_loop();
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
            w.set_status_is_error(true);
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(format_attempts_left(remaining, strings_bg).into());
        }
        VerifyOutcome::UnlockIoFailed => {
            w.set_is_locked_out(false);
            w.set_status_is_error(true);
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(strings_bg.unlock_io_failed.clone().into());
        }
        VerifyOutcome::ServiceUnavailable => {
            w.set_is_locked_out(false);
            w.set_status_is_error(true);
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(strings_bg.service_offline.clone().into());
        }
    }
}

struct HelloUiShared {
    unlocked: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    hello_cancel: Arc<AtomicBool>,
    gate: Arc<HelloPromptGate>,
    auth: Arc<dyn HelloAuthenticator>,
    strings: LockStrings,
    target_pid: u32,
    result_pipe: Option<String>,
    current_bounds: Arc<Mutex<Option<WindowBounds>>>,
    cached_hwnd: AtomicIsize,
}

impl HelloUiShared {
    fn is_terminal(&self) -> bool {
        self.unlocked.load(Ordering::Acquire) || self.cancelled.load(Ordering::Acquire)
    }

    fn target_center(&self) -> Option<(i32, i32)> {
        let bounds = self.current_bounds.lock().ok().and_then(|g| *g);
        target_center_point(bounds)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StartupHelloDecision {
    plan: InitialHelloPlan,
    roundtrip: Option<HelloRoundtripResult>,
}

fn run_startup_hello_sequence(
    auth: &dyn HelloAuthenticator,
    gate: &HelloPromptGate,
    cancel: &Arc<AtomicBool>,
    target_pid: u32,
    prepare_foreground: fn(),
) -> StartupHelloDecision {
    let snap = auth.query_capability();
    let plan = evaluate_initial_hello_state(snap);
    auth.log_hello_event(
        "lockui_hello_startup",
        target_pid,
        if plan.button_visible {
            "available"
        } else {
            "hidden_or_unavailable"
        },
        snap.diag_code,
    );
    if plan.button_visible && plan.auto_prompt && gate.claim_auto_prompt(true) {
        prepare_foreground();
        let outcome = perform_hello_unlock_roundtrip_cancellable(auth, 0, target_pid, cancel);
        gate.finish_prompt();
        StartupHelloDecision {
            plan,
            roundtrip: Some(outcome),
        }
    } else {
        StartupHelloDecision {
            plan,
            roundtrip: None,
        }
    }
}

fn launch_hello_prompt(
    weak_ui: slint::Weak<LockWindow>,
    shared: Arc<HelloUiShared>,
    w: &LockWindow,
) {
    w.set_hello_busy(true);
    w.set_status_is_error(false);
    w.set_error_text(message_for_hello_state(HelloUiState::Prompting, &shared.strings).into());
    let hwnd = find_own_window_hwnd().unwrap_or_else(|| shared.cached_hwnd.load(Ordering::Acquire));
    if hwnd != 0 {
        shared.cached_hwnd.store(hwnd, Ordering::Release);
    }
    hide_hwnd_for_hello_prompt(hwnd);
    shared.hello_cancel.store(false, Ordering::Release);

    thread::spawn(move || {
        let result = perform_hello_unlock_roundtrip_cancellable(
            shared.auth.as_ref(),
            0,
            shared.target_pid,
            &shared.hello_cancel,
        );
        if matches!(result, HelloRoundtripResult::Unlocked) {
            shared.unlocked.store(true, Ordering::Release);
            notify_result_pipe_unlocked(shared.result_pipe.as_deref());
        }
        let _ = slint::invoke_from_event_loop(move || {
            shared.gate.finish_prompt();
            if matches!(result, HelloRoundtripResult::Unlocked) {
                if let Some(w) = weak_ui.upgrade() {
                    w.set_hello_busy(false);
                }
                let _ = slint::quit_event_loop();
                return;
            }
            let Some(w) = weak_ui.upgrade() else {
                return;
            };
            w.set_hello_busy(false);
            if shared.is_terminal() {
                return;
            }
            let restore_hwnd = if hwnd != 0 {
                hwnd
            } else {
                shared.cached_hwnd.load(Ordering::Acquire)
            };
            let dpi = dpi_from_scale_factor(w.window().scale_factor());
            activate_centered_dialog(
                restore_hwnd,
                shared.target_center(),
                LOCK_DIALOG_WIDTH,
                LOCK_DIALOG_HEIGHT,
                dpi,
            );
            w.invoke_focus_pin_field();
            apply_hello_roundtrip_result(&weak_ui, &shared, &w, result);
        });
    });
}

fn apply_hello_roundtrip_result(
    weak_ui: &slint::Weak<LockWindow>,
    shared: &Arc<HelloUiShared>,
    w: &LockWindow,
    result: HelloRoundtripResult,
) {
    match result {
        HelloRoundtripResult::Unlocked => {
            shared.unlocked.store(true, Ordering::Release);
            w.set_error_text(String::new().into());
            w.set_unlocking_fade(true);
            let _ = slint::quit_event_loop();
        }
        HelloRoundtripResult::LockedOut { remaining_secs } => {
            start_lockout_countdown(w, weak_ui.clone(), remaining_secs, &shared.strings);
        }
        HelloRoundtripResult::State {
            ui_state,
            hide_button,
        } => {
            if hide_button {
                w.set_hello_visible(false);
            }
            if !w.get_is_locked_out() && !w.get_busy() {
                w.set_status_is_error(!matches!(
                    ui_state,
                    HelloUiState::Available | HelloUiState::Cancelled | HelloUiState::Prompting
                ));
                w.set_error_text(message_for_hello_state(ui_state, &shared.strings).into());
            }
        }
    }
}

fn exit_code_for_flags(unlocked: bool, cancelled: bool) -> ExitCode {
    if unlocked {
        ExitCode::SUCCESS
    } else if cancelled {
        ExitCode::from(2)
    } else {
        ExitCode::FAILURE
    }
}

#[derive(Clone)]
enum HelloTarget {
    App,
    Path(String),
}

fn run_lockui(args: &CliArgs) -> ExitCode {
    let target_pid = args.pid;
    run_lockui_with_verifier(args, Some(HelloTarget::App), move |secret| {
        verify_with_service(target_pid, secret)
    })
}

fn wire_unlock_callbacks<F>(
    window: &LockWindow,
    strings: LockStrings,
    flags: &SessionFlags,
    hello_shared: Option<Arc<HelloUiShared>>,
    verifier: F,
) where
    F: Fn(&str) -> VerifyOutcome + Send + Sync + 'static,
{
    let verifier = Arc::new(verifier);
    let weak = window.as_weak();
    let unlocked_cb = Arc::clone(&flags.unlocked);
    let cancelled_unlock = Arc::clone(&flags.cancelled);
    let hello_cancel_unlock = Arc::clone(&flags.hello_cancel);
    let result_pipe = flags.result_pipe.clone();
    let failed_attempts = Arc::new(AtomicU8::new(0));

    window.on_unlock_submitted(move |secret| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        if secret.is_empty() {
            w.set_status_is_error(true);
            w.set_shake_toggle(!w.get_shake_toggle());
            w.set_error_text(strings.wrong_credential.clone().into());
            return;
        }

        w.set_busy(true);
        w.set_status_is_error(true);
        w.set_error_text(String::new().into());
        let secret_owned = secret.to_string();
        w.set_secret_input(String::new().into());

        let weak_ui = weak.clone();
        let unlocked_bg = Arc::clone(&unlocked_cb);
        let cancelled_bg = Arc::clone(&cancelled_unlock);
        let hello_cancel_bg = Arc::clone(&hello_cancel_unlock);
        let result_pipe_bg = result_pipe.clone();
        let attempts_bg = Arc::clone(&failed_attempts);
        let strings_bg = strings.clone();
        let verifier_bg = Arc::clone(&verifier);

        thread::spawn(move || {
            let outcome = verifier_bg(&secret_owned);
            if matches!(outcome, VerifyOutcome::Allowed) {
                hello_cancel_bg.store(true, Ordering::Release);
                unlocked_bg.store(true, Ordering::Release);
                notify_result_pipe_unlocked(result_pipe_bg.as_deref());
            }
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

    if let Some(shared_manual) = hello_shared {
        let weak_manual = window.as_weak();
        window.on_hello_requested(move || {
            let Some(w) = weak_manual.upgrade() else {
                return;
            };
            if w.get_busy() || w.get_is_locked_out() || !shared_manual.gate.try_enter_prompt() {
                return;
            }
            launch_hello_prompt(weak_manual.clone(), Arc::clone(&shared_manual), &w);
        });
    }
}

fn build_hello_shared(
    hello_target: Option<HelloTarget>,
    args: &CliArgs,
    strings: &LockStrings,
    flags: &SessionFlags,
    current_bounds: &Arc<Mutex<Option<WindowBounds>>>,
    hello_gate: &Arc<HelloPromptGate>,
) -> Option<Arc<HelloUiShared>> {
    hello_target.map(|target| {
        let auth: Arc<dyn HelloAuthenticator> = match target {
            HelloTarget::App => Arc::new(ServiceHelloAuthenticator::for_app(args.pid)),
            HelloTarget::Path(path) => Arc::new(ServiceHelloAuthenticator::for_path(path)),
        };
        Arc::new(HelloUiShared {
            unlocked: Arc::clone(&flags.unlocked),
            cancelled: Arc::clone(&flags.cancelled),
            hello_cancel: Arc::clone(&flags.hello_cancel),
            gate: Arc::clone(hello_gate),
            auth,
            strings: strings.clone(),
            target_pid: args.pid,
            result_pipe: flags.result_pipe.clone(),
            current_bounds: Arc::clone(current_bounds),
            cached_hwnd: AtomicIsize::new(0),
        })
    })
}

fn run_lockui_with_verifier<F>(
    args: &CliArgs,
    hello_target: Option<HelloTarget>,
    verifier: F,
) -> ExitCode
where
    F: Fn(&str) -> VerifyOutcome + Send + Sync + 'static,
{
    let _session_guard = if let Some(mutex_name) = session_mutex_name_for_args(args) {
        match try_acquire_singleton(&mutex_name) {
            Some(guard) => Some(guard),
            None => return ExitCode::from(DUPLICATE_SESSION_EXIT_CODE),
        }
    } else {
        None
    };

    let strings = LockStrings::load(args.lang);
    let current_bounds = Arc::new(Mutex::new(args.bounds));
    let flags = SessionFlags {
        unlocked: Arc::new(AtomicBool::new(false)),
        cancelled: Arc::new(AtomicBool::new(false)),
        hello_cancel: Arc::new(AtomicBool::new(false)),
        result_pipe: args.result_pipe.clone(),
    };
    let hello_gate = Arc::new(HelloPromptGate::new());
    let hello_shared = build_hello_shared(
        hello_target,
        args,
        &strings,
        &flags,
        &current_bounds,
        &hello_gate,
    );

    let startup_decision = if let Some(ref shared) = hello_shared {
        let decision = run_startup_hello_sequence(
            shared.auth.as_ref(),
            &shared.gate,
            &shared.hello_cancel,
            shared.target_pid,
            || prepare_hwnd_for_hello_prompt(0),
        );
        if matches!(decision.roundtrip, Some(HelloRoundtripResult::Unlocked)) {
            flags.unlocked.store(true, Ordering::Release);
            notify_result_pipe_unlocked(args.result_pipe.as_deref());
            return ExitCode::SUCCESS;
        }
        Some(decision)
    } else {
        None
    };

    let Ok(window) = LockWindow::new() else {
        return ExitCode::FAILURE;
    };

    if let Some(pipe_name) = args.overlay_pipe.clone() {
        spawn_overlay_listener(
            &window,
            pipe_name,
            Arc::clone(&current_bounds),
            Arc::clone(&hello_gate),
            Arc::clone(&flags.unlocked),
            Arc::clone(&flags.cancelled),
        );
    }

    configure_initial_window(
        &window,
        args,
        &strings,
        startup_decision,
        hello_shared.clone(),
    );
    wire_unlock_callbacks(&window, strings, &flags, hello_shared, verifier);

    let cancelled_close = Arc::clone(&flags.cancelled);
    let hello_cancel_close = Arc::clone(&flags.hello_cancel);
    window.window().on_close_requested(move || {
        cancelled_close.store(true, Ordering::Release);
        hello_cancel_close.store(true, Ordering::Release);
        let _ = slint::quit_event_loop();
        slint::CloseRequestResponse::HideWindow
    });

    let cancelled_cb = Arc::clone(&flags.cancelled);
    let hello_cancel_cb = Arc::clone(&flags.hello_cancel);
    window.on_cancelled(move || {
        cancelled_cb.store(true, Ordering::Release);
        hello_cancel_cb.store(true, Ordering::Release);
        let _ = slint::quit_event_loop();
    });

    if window.run().is_err() {
        return ExitCode::FAILURE;
    }

    exit_code_for_flags(
        flags.unlocked.load(Ordering::Acquire),
        flags.cancelled.load(Ordering::Acquire),
    )
}

fn spawn_overlay_listener(
    window: &LockWindow,
    pipe_name: String,
    bounds_state: Arc<Mutex<Option<WindowBounds>>>,
    hello_gate: Arc<HelloPromptGate>,
    unlocked: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
) {
    let weak_win = window.as_weak();
    let was_visible = Arc::new(AtomicBool::new(true));
    thread::spawn(move || {
        let Ok(server) = PipeServer::create(&pipe_name) else {
            return;
        };
        loop {
            if unlocked.load(Ordering::Acquire) || cancelled.load(Ordering::Acquire) {
                break;
            }
            if server.accept().is_err() {
                continue;
            }
            if let Ok(frame) = server.read_frame() {
                if let Ok(update) = OverlayUpdate::decode(&frame) {
                    apply_overlay_update(
                        &weak_win,
                        &bounds_state,
                        &hello_gate,
                        &unlocked,
                        &cancelled,
                        &was_visible,
                        update,
                    );
                }
            }
            server.disconnect();
        }
    });
}

fn apply_overlay_update(
    weak_win: &slint::Weak<LockWindow>,
    bounds_state: &Arc<Mutex<Option<WindowBounds>>>,
    hello_gate: &Arc<HelloPromptGate>,
    unlocked: &Arc<AtomicBool>,
    cancelled: &Arc<AtomicBool>,
    was_visible: &Arc<AtomicBool>,
    update: OverlayUpdate,
) {
    let visible = update.visibility == WindowVisibility::Visible;
    let target_pt = if update.rect.width > 0 && update.rect.height > 0 {
        let next_bounds = WindowBounds {
            left: update.rect.x,
            top: update.rect.y,
            width: update.rect.width,
            height: update.rect.height,
        };
        if let Ok(mut guard) = bounds_state.lock() {
            *guard = Some(next_bounds);
        }
        target_center_point(Some(next_bounds))
    } else {
        None
    };
    let weak_ui = weak_win.clone();
    let gate_ui = Arc::clone(hello_gate);
    let unlocked_ui = Arc::clone(unlocked);
    let cancelled_ui = Arc::clone(cancelled);
    let was_visible_ui = Arc::clone(was_visible);
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(w) = weak_ui.upgrade() {
            let hello_active = gate_ui.is_in_flight() || w.get_hello_busy();
            let session_ending = unlocked_ui.load(Ordering::Acquire)
                || cancelled_ui.load(Ordering::Acquire)
                || w.get_unlocking_fade();
            if !should_apply_overlay_update(hello_active, session_ending) {
                return;
            }
            let dpi = dpi_from_scale_factor(w.window().scale_factor());
            if let Some(hwnd) = find_own_window_hwnd() {
                if visible {
                    if !was_visible_ui.swap(true, Ordering::AcqRel) {
                        activate_centered_dialog(
                            hwnd,
                            target_pt,
                            LOCK_DIALOG_WIDTH,
                            LOCK_DIALOG_HEIGHT,
                            dpi,
                        );
                    }
                } else {
                    was_visible_ui.store(false, Ordering::Release);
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
        assert_eq!(parsed.dark, Some(true));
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
        assert_eq!(parsed.dark, Some(false));
        assert!(parsed.bounds.is_none());
        let default_args = CliArgs::default();
        assert_eq!(default_args.dark, None);
    }

    #[test]
    fn long_app_name_and_dpi_scale_keep_fixed_logical_dimensions() {
        let long_name = "VeryLongApplicationName".repeat(6);
        let parsed = parse_args(["--app".to_string(), long_name.clone()]);
        assert_eq!(parsed.app_name, long_name);
        assert_eq!((LOCK_DIALOG_WIDTH, LOCK_DIALOG_HEIGHT), (420, 372));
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
            assert!(!s.hello_button.is_empty());
            assert!(!s.hello_checking.is_empty());
            assert!(!s.hello_status_available.is_empty());
            assert!(!s.hello_status_prompting.is_empty());
            assert!(!s.hello_status_cancelled.is_empty());
            assert!(!s.hello_status_device_not_present.is_empty());
            assert!(!s.hello_status_not_configured.is_empty());
            assert!(!s.hello_status_disabled_by_policy.is_empty());
            assert!(!s.hello_status_device_busy.is_empty());
            assert!(!s.hello_status_retries_exhausted.is_empty());
            assert!(!s.hello_status_key_invalid.is_empty());
            assert!(!s.hello_status_service_timeout.is_empty());
        }
    }

    #[test]
    fn esc_cancel_and_password_unlock_exit_codes_remain_distinct() {
        assert_eq!(exit_code_for_flags(true, false), ExitCode::SUCCESS);
        assert_eq!(exit_code_for_flags(true, true), ExitCode::SUCCESS);
        assert_eq!(exit_code_for_flags(false, true), ExitCode::from(2));
        assert_eq!(exit_code_for_flags(false, false), ExitCode::FAILURE);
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

    #[test]
    fn sequential_startup_hello_runs_before_window_and_falls_back_on_cancel() {
        use hello::HelloCapabilitySnapshot;
        use std::sync::atomic::AtomicUsize;

        struct MockHelloAuth {
            snap: HelloCapabilitySnapshot,
            outcome: applock_sys::hello::HelloSignOutcome,
        }

        impl HelloAuthenticator for MockHelloAuth {
            fn query_capability(&self) -> HelloCapabilitySnapshot {
                self.snap
            }
            fn begin_challenge(&self, _target_pid: u32) -> hello::HelloBeginResult {
                hello::HelloBeginResult::Challenge {
                    challenge: [7_u8; 32],
                    algorithm: 1,
                }
            }
            fn sign_challenge(
                &self,
                hwnd: isize,
                _challenge: &[u8],
            ) -> applock_sys::hello::HelloSignOutcome {
                assert_eq!(hwnd, 0);
                self.outcome.clone()
            }
            fn complete_challenge(
                &self,
                _target_pid: u32,
                _challenge: [u8; 32],
                _algorithm: u8,
                outcome_tag: u8,
                _signature: &[u8],
            ) -> hello::HelloCompleteResult {
                if outcome_tag == applock_ipc::HELLO_OUTCOME_SIGNED {
                    hello::HelloCompleteResult::Allowed
                } else {
                    hello::HelloCompleteResult::Rejected { code: 400 }
                }
            }
            fn log_hello_event(&self, _step: &str, _target_pid: u32, _result: &str, _code: i32) {}
        }

        static FG_COUNT: AtomicUsize = AtomicUsize::new(0);
        fn count_fg() {
            FG_COUNT.fetch_add(1, Ordering::Relaxed);
        }

        let active_snap = HelloCapabilitySnapshot {
            service_status: hello::HelloServiceStatus::Active {
                auto_prompt: true,
                algorithm: 1,
            },
            key_credential_supported: Some(true),
            consent_availability: Some(0),
            diag_code: 0,
        };

        // 1. Hello auto-prompt succeeds -> returns Unlocked so LockWindow never opens.
        let gate_ok = HelloPromptGate::new();
        let cancel_ok = Arc::new(AtomicBool::new(false));
        let auth_ok = MockHelloAuth {
            snap: active_snap,
            outcome: applock_sys::hello::HelloSignOutcome::Signed {
                signature: vec![1, 2, 3],
                detected_algorithm: Some(1),
            },
        };
        let dec_ok = run_startup_hello_sequence(&auth_ok, &gate_ok, &cancel_ok, 42, count_fg);
        assert_eq!(dec_ok.roundtrip, Some(HelloRoundtripResult::Unlocked));
        assert!(!gate_ok.is_in_flight());
        assert!(FG_COUNT.load(Ordering::Relaxed) >= 1);

        // 2. Hello cancelled -> returns Cancelled state so LockWindow opens with retry button.
        let gate_cancel = HelloPromptGate::new();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let auth_cancel = MockHelloAuth {
            snap: active_snap,
            outcome: applock_sys::hello::HelloSignOutcome::Cancelled { hresult: -2 },
        };
        let dec_cancel =
            run_startup_hello_sequence(&auth_cancel, &gate_cancel, &cancel_flag, 42, count_fg);
        assert!(dec_cancel.plan.button_visible);
        assert_eq!(
            dec_cancel.roundtrip,
            Some(HelloRoundtripResult::State {
                ui_state: HelloUiState::Cancelled,
                hide_button: false,
            })
        );
        assert!(!gate_cancel.is_in_flight());

        // 3. Hello disabled/not registered -> skips Hello prompt cleanly so LockWindow opens directly.
        let gate_off = HelloPromptGate::new();
        let cancel_off = Arc::new(AtomicBool::new(false));
        let auth_off = MockHelloAuth {
            snap: HelloCapabilitySnapshot {
                service_status: hello::HelloServiceStatus::NotRegistered,
                key_credential_supported: None,
                consent_availability: None,
                diag_code: 0,
            },
            outcome: applock_sys::hello::HelloSignOutcome::Cancelled { hresult: 0 },
        };
        let dec_off = run_startup_hello_sequence(&auth_off, &gate_off, &cancel_off, 42, count_fg);
        assert!(!dec_off.plan.button_visible);
        assert_eq!(dec_off.roundtrip, None);
    }

    #[test]
    fn single_session_guard_and_overlay_suppression_prevent_duplicate_popups() {
        let parsed = parse_args([
            "--pid".to_string(),
            "7777".to_string(),
            "--result-pipe".to_string(),
            r"\\.\pipe\AppLockResult_7777".to_string(),
        ]);
        assert_eq!(
            parsed.result_pipe.as_deref(),
            Some(r"\\.\pipe\AppLockResult_7777")
        );
        let m1_opt = session_mutex_name_for_args(&parsed);
        assert!(m1_opt.is_some());
        let Some(m1) = m1_opt else {
            return;
        };
        let guard_opt = try_acquire_singleton(&m1);
        assert!(guard_opt.is_some());
        let Some(_guard) = guard_opt else {
            return;
        };
        assert!(
            try_acquire_singleton(&m1).is_none(),
            "second LockUI for same PID session must be rejected"
        );

        let path_args = parse_args(["--toggle-path".to_string(), r"C:\Vault\Docs".to_string()]);
        let m2_opt = session_mutex_name_for_args(&path_args);
        assert!(m2_opt.is_some());
        let Some(m2) = m2_opt else {
            return;
        };
        assert_ne!(m1, m2);

        // Overlay updates must never reactivate a LockWindow during Hello or terminal states.
        assert!(!should_apply_overlay_update(true, false));
        assert!(!should_apply_overlay_update(false, true));
        assert!(!should_apply_overlay_update(true, true));
        assert!(should_apply_overlay_update(false, false));
    }

    #[test]
    fn lockui_icon_choice_falls_back_to_default_on_invalid_or_missing() {
        assert_eq!(
            resolve_lockui_icon_entry(None).map(|e| e.id),
            Some("hooded")
        );
        assert_eq!(
            resolve_lockui_icon_entry(Some("nonexistent_icon")).map(|e| e.id),
            Some("hooded")
        );
        assert_eq!(
            resolve_lockui_icon_entry(Some("folder_lock")).map(|e| e.ico_file),
            Some("folder-lock.ico")
        );
    }
}
