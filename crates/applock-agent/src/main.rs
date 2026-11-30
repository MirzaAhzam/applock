//! `AppLock` user-session agent: `SetWinEventHook` window watcher and window-scoped lock UI launcher.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use applock_core::rules::uwp_package_prefix_from_path;
use applock_ipc::{OverlayUpdate, Request, Response, WindowRect, WindowVisibility};
use applock_sys::crypto::fill_random;
use applock_sys::notifications::NotificationPrivacyGuard;
use applock_sys::pipe::{PipeClient, EVENT_PIPE_NAME, PIPE_NAME};
use applock_sys::process::{
    current_cpu_time_100ns, current_private_memory_bytes, query_image_path, resume_process,
    terminate_process, try_acquire_singleton,
};
use applock_sys::vault_acl::{
    close_window_hwnd, get_root_window_hwnd, get_window_class_and_title,
    register_explorer_context_menu,
};
use applock_sys::window::{get_window_bounds, hide_window, show_and_focus_window, WindowBounds};
use applock_sys::winevent::{run_window_watcher, WindowEventKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockDecision {
    Allowed,
    Locked,
}

#[derive(Debug, Clone)]
struct WindowOwnerRecord {
    pid: u32,
    exe_name: String,
    image_path: String,
}

type WindowOwnerMap = Arc<Mutex<HashMap<isize, WindowOwnerRecord>>>;

#[derive(Debug, Clone)]
struct ActiveOverlay {
    pid: u32,
    pipe_name: String,
    last_rect: WindowRect,
}

fn should_skip_exe(exe_name: &str) -> bool {
    exe_name.eq_ignore_ascii_case("applock-lockui.exe")
        || exe_name.eq_ignore_ascii_case("applock-agent.exe")
        || exe_name.eq_ignore_ascii_case("explorer.exe")
        || exe_name.eq_ignore_ascii_case("shellexperiencehost.exe")
        || exe_name.eq_ignore_ascii_case("startmenuexperiencehost.exe")
        || exe_name.eq_ignore_ascii_case("searchhost.exe")
        || exe_name.eq_ignore_ascii_case("lockapp.exe")
        || exe_name.eq_ignore_ascii_case("dwm.exe")
        || exe_name.eq_ignore_ascii_case("csrss.exe")
}

fn resolve_lockui_path() -> PathBuf {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("applock-lockui.exe");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    PathBuf::from("applock-lockui.exe")
}

fn to_window_rect(b: WindowBounds) -> WindowRect {
    WindowRect {
        x: b.left,
        y: b.top,
        width: b.width,
        height: b.height,
    }
}

fn match_locked_dir_by_title<'a>(
    entries: &'a [(String, bool, bool)],
    title: &str,
) -> Option<&'a str> {
    let trimmed = title.trim();
    if trimmed.is_empty() {
        return None;
    }
    entries.iter().find_map(|(path, is_dir, locked)| {
        if !(*is_dir && *locked) {
            return None;
        }
        let name = Path::new(path).file_name().and_then(|n| n.to_str())?;
        if name.eq_ignore_ascii_case(trimmed) {
            Some(path.as_str())
        } else {
            None
        }
    })
}

fn query_locked_paths() -> Vec<(String, bool, bool)> {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return Vec::new();
    }
    let Ok(bytes) = (Request::ListLockedPaths { nonce }).encode() else {
        return Vec::new();
    };
    let Ok(client) = PipeClient::connect(PIPE_NAME, 300) else {
        return Vec::new();
    };
    if client.write_frame(&bytes).is_err() {
        return Vec::new();
    }
    let Ok(resp_bytes) = client.read_frame() else {
        return Vec::new();
    };
    match Response::decode(&resp_bytes) {
        Ok(Response::LockedPaths {
            nonce: r_nonce,
            paths,
        }) if r_nonce == nonce => paths,
        _ => Vec::new(),
    }
}

fn maybe_intercept_locked_folder_dialog(hwnd: isize) {
    static COOLDOWN: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let root_hwnd = get_root_window_hwnd(hwnd);
    let Some((class_name, title)) = get_window_class_and_title(root_hwnd) else {
        return;
    };
    if class_name != "#32770" || title.trim().is_empty() {
        return;
    }
    let paths = query_locked_paths();
    let Some(matched_path) = match_locked_dir_by_title(&paths, &title).map(str::to_string) else {
        return;
    };
    close_window_hwnd(root_hwnd);

    let key = matched_path.to_ascii_lowercase();
    let map = COOLDOWN.get_or_init(|| Mutex::new(HashMap::new()));
    let should_spawn = map.lock().is_ok_and(|mut g| {
        let now = Instant::now();
        if let Some(&prev) = g.get(&key) {
            if now.duration_since(prev) < Duration::from_secs(2) {
                return false;
            }
        }
        g.insert(key, now);
        true
    });
    if !should_spawn {
        return;
    }

    let lockui = resolve_lockui_path();
    let _ = thread::Builder::new()
        .name("applock-folder-unlock".to_string())
        .spawn(move || {
            let _ = Command::new(lockui)
                .args(["--toggle-path", &matched_path, "--open-after-unlock"])
                .status();
        });
}

fn make_overlay_pipe_name(pid: u32) -> String {
    let mut rnd = [0_u8; 4];
    let _ = fill_random(&mut rnd);
    let token = u32::from_le_bytes(rnd);
    format!(r"\\.\pipe\AppLockOverlay_{pid}_{token:08x}")
}

fn send_overlay_update(pipe_name: &str, rect: WindowRect, visibility: WindowVisibility) {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return;
    }
    let Ok(frame) = (OverlayUpdate {
        nonce,
        rect,
        visibility,
    })
    .encode() else {
        return;
    };
    if let Ok(client) = PipeClient::connect(pipe_name, 100) {
        let _ = client.write_frame(&frame);
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--bench-m0") {
        return run_bench_m0();
    }
    let Some(_singleton) = try_acquire_singleton("Local\\AppLockAgentSingleton") else {
        return ExitCode::SUCCESS;
    };
    register_explorer_context_menu(&resolve_lockui_path());

    let active_overlays: Arc<Mutex<HashMap<isize, ActiveOverlay>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_lockuis: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let unlocked_pids: Arc<Mutex<HashSet<u32>>> = Arc::new(Mutex::new(HashSet::new()));
    let hwnd_to_pid: WindowOwnerMap = Arc::new(Mutex::new(HashMap::new()));
    let notif_guard: Arc<Mutex<NotificationPrivacyGuard>> =
        Arc::new(Mutex::new(NotificationPrivacyGuard::default()));
    let self_pid = std::process::id();

    mask_initial_locked_apps(&notif_guard);
    spawn_service_event_listener(
        &active_overlays,
        &active_lockuis,
        &unlocked_pids,
        &notif_guard,
    );

    let notif_watcher = Arc::clone(&notif_guard);
    if let Err(e) = run_window_watcher(move |ev| {
        handle_window_event(
            &active_overlays,
            &active_lockuis,
            &unlocked_pids,
            &hwnd_to_pid,
            &notif_watcher,
            self_pid,
            &ev,
        );
    }) {
        if let Ok(mut g) = notif_guard.lock() {
            g.restore_all();
        }
        eprintln!("SetWinEventHook failed: {e}");
        return ExitCode::FAILURE;
    }

    if let Ok(mut g) = notif_guard.lock() {
        g.restore_all();
    }
    ExitCode::SUCCESS
}

fn mask_initial_locked_apps(notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>) {
    let guard = Arc::clone(notif_guard);
    let _ = thread::Builder::new()
        .name("applock-notif-init".to_string())
        .spawn(move || {
            let mut nonce = [0_u8; 16];
            if fill_random(&mut nonce).is_err() {
                return;
            }
            let Ok(frame) = (Request::ListLockedApps { nonce }).encode() else {
                return;
            };
            let Ok(client) = PipeClient::connect(PIPE_NAME, 1000) else {
                return;
            };
            if client.write_frame(&frame).is_err() {
                return;
            }
            let Ok(resp_bytes) = client.read_frame() else {
                return;
            };
            if let Ok(Response::LockedApps {
                nonce: resp_nonce,
                apps,
            }) = Response::decode(&resp_bytes)
            {
                if resp_nonce == nonce {
                    if let Ok(mut g) = guard.lock() {
                        for app_id in apps {
                            g.mask_app(&app_id);
                        }
                    }
                }
            }
        });
}

fn spawn_service_event_listener(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_pids: &Arc<Mutex<HashSet<u32>>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let overlays = Arc::clone(active_overlays);
    let lockuis = Arc::clone(active_lockuis);
    let unlocked = Arc::clone(unlocked_pids);
    let notifs = Arc::clone(notif_guard);
    let _ = thread::Builder::new()
        .name("applock-service-events".to_string())
        .spawn(move || loop {
            let Ok(client) = PipeClient::connect(EVENT_PIPE_NAME, 2000) else {
                thread::sleep(Duration::from_millis(500));
                continue;
            };
            while let Ok(frame) = client.read_frame() {
                if let Ok(Response::LockEvent { pid, app_id, .. }) = Response::decode(&frame) {
                    if let Ok(mut g) = notifs.lock() {
                        g.mask_app(&app_id);
                    }
                    launch_prewindow_lock_prompt(
                        &overlays, &lockuis, &unlocked, &notifs, pid, &app_id,
                    );
                }
            }
            thread::sleep(Duration::from_millis(250));
        });
}

fn launch_prewindow_lock_prompt(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_pids: &Arc<Mutex<HashSet<u32>>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    pid: u32,
    exe_name: &str,
) {
    if unlocked_pids.lock().is_ok_and(|s| s.contains(&pid)) {
        let _ = resume_process(pid);
        return;
    }

    let key = -isize::try_from(pid).unwrap_or(1);
    let pipe_name = make_overlay_pipe_name(pid);
    {
        let Ok(mut guard) = active_overlays.lock() else {
            let _ = terminate_process(pid);
            return;
        };
        if guard.values().any(|o| o.pid == pid) {
            return;
        }
        guard.insert(
            key,
            ActiveOverlay {
                pid,
                pipe_name: pipe_name.clone(),
                last_rect: WindowRect {
                    x: 0,
                    y: 0,
                    width: 420,
                    height: 300,
                },
            },
        );
    }

    let overlays_clone = Arc::clone(active_overlays);
    let lockuis_clone = Arc::clone(active_lockuis);
    let unlocked_clone = Arc::clone(unlocked_pids);
    let notifs_clone = Arc::clone(notif_guard);
    let app_key = exe_name.to_string();
    let display_name = exe_name
        .strip_suffix(".exe")
        .unwrap_or(exe_name)
        .to_string();

    if thread::Builder::new()
        .name("applock-etw-prompt".to_string())
        .spawn(move || {
            handle_locked_process(
                pid,
                &display_name,
                &[app_key],
                None,
                &pipe_name,
                &lockuis_clone,
                &unlocked_clone,
                &notifs_clone,
            );
            if let Ok(mut guard) = overlays_clone.lock() {
                guard.remove(&key);
            }
        })
        .is_err()
    {
        let _ = terminate_process(pid);
        if let Ok(mut guard) = active_overlays.lock() {
            guard.remove(&key);
        }
    }
}

fn handle_emergency_exit(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
) {
    let target_pids: Vec<u32> = active_overlays
        .lock()
        .map(|mut map| map.drain().map(|(_, o)| o.pid).collect())
        .unwrap_or_default();
    for pid in target_pids {
        let _ = terminate_process(pid);
    }

    let lockui_pids: Vec<u32> = active_lockuis
        .lock()
        .map(|mut list| std::mem::take(&mut *list))
        .unwrap_or_default();
    for lockui_pid in lockui_pids {
        let _ = terminate_process(lockui_pid);
    }
}

fn relock_on_window_hide(unlocked_pids: &Mutex<HashSet<u32>>, pid: u32) -> bool {
    unlocked_pids.lock().is_ok_and(|mut set| set.remove(&pid))
}

fn handle_window_event(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_pids: &Arc<Mutex<HashSet<u32>>>,
    hwnd_to_pid: &WindowOwnerMap,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    self_pid: u32,
    ev: &applock_sys::winevent::WindowEvent,
) {
    if ev.kind == WindowEventKind::EmergencyExit {
        if let Ok(mut g) = notif_guard.lock() {
            g.restore_all();
        }
        handle_emergency_exit(active_overlays, active_lockuis);
        return;
    }
    if ev.pid == 0 || ev.pid == self_pid {
        return;
    }
    let exe_name = Path::new(&ev.image_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("<unknown>");

    match ev.kind {
        WindowEventKind::LocationChanged => {
            let maybe_update = active_overlays.lock().ok().and_then(|mut map| {
                let entry = map.get_mut(&ev.hwnd)?;
                let bounds = ev.bounds.or_else(|| get_window_bounds(ev.hwnd))?;
                let rect = to_window_rect(bounds);
                entry.last_rect = rect;
                Some((entry.pipe_name.clone(), rect))
            });
            if let Some((pipe_name, rect)) = maybe_update {
                send_overlay_update(&pipe_name, rect, WindowVisibility::Visible);
            }
        }
        WindowEventKind::Minimized | WindowEventKind::Hidden => {
            let vis = if ev.kind == WindowEventKind::Minimized {
                WindowVisibility::Minimized
            } else {
                WindowVisibility::Hidden
            };
            let maybe_pipe = active_overlays.lock().ok().and_then(|map| {
                map.get(&ev.hwnd)
                    .map(|e| (e.pipe_name.clone(), e.last_rect))
            });
            if let Some((pipe_name, rect)) = maybe_pipe {
                send_overlay_update(&pipe_name, rect, vis);
            }
            let mut relocked = relock_on_window_hide(unlocked_pids, ev.pid);
            let mut mask_exe = exe_name.to_string();
            let mut mask_path = ev.image_path.clone();
            if let Ok(mut map) = hwnd_to_pid.lock() {
                if let Some(orig) = map.remove(&ev.hwnd) {
                    if orig.pid != ev.pid && relock_on_window_hide(unlocked_pids, orig.pid) {
                        relocked = true;
                        mask_exe = orig.exe_name;
                        mask_path = orig.image_path;
                    }
                }
            }
            if relocked {
                if let Ok(mut g) = notif_guard.lock() {
                    g.mask_app(&mask_exe);
                    if let Some(pkg) = uwp_package_prefix_from_path(&mask_path) {
                        g.mask_app(&pkg);
                    }
                }
            }
        }
        WindowEventKind::Foreground | WindowEventKind::Shown => {
            if !should_skip_exe(exe_name) {
                if let Ok(mut map) = hwnd_to_pid.lock() {
                    map.insert(
                        ev.hwnd,
                        WindowOwnerRecord {
                            pid: ev.pid,
                            exe_name: exe_name.to_string(),
                            image_path: ev.image_path.clone(),
                        },
                    );
                }
            }
            handle_foreground_event(
                active_overlays,
                active_lockuis,
                unlocked_pids,
                notif_guard,
                ev,
                exe_name,
            );
        }
        WindowEventKind::EmergencyExit => {}
    }
}

fn notify_unfocused_overlays(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    focused_hwnd: isize,
) {
    let unfocused: Vec<(String, WindowRect)> = active_overlays
        .lock()
        .map(|map| {
            map.iter()
                .filter(|(&h, _)| h != focused_hwnd)
                .map(|(_, e)| (e.pipe_name.clone(), e.last_rect))
                .collect()
        })
        .unwrap_or_default();
    for (pipe_name, rect) in unfocused {
        send_overlay_update(&pipe_name, rect, WindowVisibility::Unfocused);
    }
}

fn handle_foreground_event(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_pids: &Arc<Mutex<HashSet<u32>>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    ev: &applock_sys::winevent::WindowEvent,
    exe_name: &str,
) {
    if !exe_name.eq_ignore_ascii_case("applock-lockui.exe") {
        notify_unfocused_overlays(active_overlays, ev.hwnd);
    }
    if exe_name.eq_ignore_ascii_case("explorer.exe") {
        maybe_intercept_locked_folder_dialog(ev.hwnd);
    }

    let existing = active_overlays.lock().ok().and_then(|mut map| {
        let entry = map.get_mut(&ev.hwnd)?;
        if let Some(bounds) = ev.bounds.or_else(|| get_window_bounds(ev.hwnd)) {
            entry.last_rect = to_window_rect(bounds);
        }
        Some((entry.pipe_name.clone(), entry.last_rect))
    });
    if let Some((pipe_name, rect)) = existing {
        send_overlay_update(&pipe_name, rect, WindowVisibility::Visible);
        return;
    }

    let uwp_pkg = uwp_package_prefix_from_path(&ev.image_path);
    let is_locked = query_service_locked(exe_name) == LockDecision::Locked
        || uwp_pkg
            .as_deref()
            .is_some_and(|pkg| query_service_locked(pkg) == LockDecision::Locked);
    if !is_locked {
        // Clear any stale unlocked state when the user unlocked the app in Manager
        // so re-locking it in Manager takes effect immediately on next focus.
        let _ = relock_on_window_hide(unlocked_pids, ev.pid);
        return;
    }
    if should_skip_exe(exe_name) || unlocked_pids.lock().is_ok_and(|s| s.contains(&ev.pid)) {
        return;
    }

    let bounds = ev
        .bounds
        .or_else(|| get_window_bounds(ev.hwnd))
        .unwrap_or(WindowBounds {
            left: 100,
            top: 100,
            width: 480,
            height: 360,
        });
    let rect = to_window_rect(bounds);
    let pipe_name = make_overlay_pipe_name(ev.pid);

    {
        let Ok(mut guard) = active_overlays.lock() else {
            return;
        };
        if guard.values().any(|o| o.pid == ev.pid) {
            return;
        }
        guard.insert(
            ev.hwnd,
            ActiveOverlay {
                pid: ev.pid,
                pipe_name: pipe_name.clone(),
                last_rect: rect,
            },
        );
    }

    // Hide the target window without suspending or killing the background process
    // so tray sync and incoming notifications continue working normally.
    hide_window(ev.hwnd);

    let mut matched_keys = vec![exe_name.to_string()];
    if let Some(pkg) = uwp_pkg {
        matched_keys.push(pkg);
    }
    if let Ok(mut g) = notif_guard.lock() {
        for key in &matched_keys {
            g.mask_app(key);
        }
    }

    let overlays_clone = Arc::clone(active_overlays);
    let lockuis_clone = Arc::clone(active_lockuis);
    let unlocked_clone = Arc::clone(unlocked_pids);
    let notifs_clone = Arc::clone(notif_guard);
    let display_name = exe_name
        .strip_suffix(".exe")
        .unwrap_or(exe_name)
        .to_string();
    let hwnd = ev.hwnd;
    let pid = ev.pid;

    let spawned = thread::Builder::new()
        .name("applock-prompt".to_string())
        .spawn(move || {
            handle_background_window_lock(
                pid,
                hwnd,
                &display_name,
                &matched_keys,
                &pipe_name,
                &lockuis_clone,
                &unlocked_clone,
                &notifs_clone,
            );
            if let Ok(mut guard) = overlays_clone.lock() {
                guard.remove(&hwnd);
            }
        });

    if spawned.is_err() {
        hide_window(hwnd);
        if let Ok(mut guard) = active_overlays.lock() {
            guard.remove(&hwnd);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockUiOutcome {
    Unlocked,
    Cancelled,
    UnexpectedExit,
}

const fn classify_lockui_exit(code: Option<i32>) -> LockUiOutcome {
    match code {
        Some(0) => LockUiOutcome::Unlocked,
        Some(2) => LockUiOutcome::Cancelled,
        _ => LockUiOutcome::UnexpectedExit,
    }
}

fn spawn_lockui_and_wait(
    pid: u32,
    display_name: &str,
    rect: Option<WindowRect>,
    pipe_name: &str,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
) -> Option<LockUiOutcome> {
    let lockui = resolve_lockui_path();
    let mut cmd = Command::new(lockui);
    cmd.args([
        "--app",
        display_name,
        "--pid",
        &pid.to_string(),
        "--overlay-pipe",
        pipe_name,
    ]);
    if let Some(r) = rect {
        cmd.args([
            "--x",
            &r.x.to_string(),
            "--y",
            &r.y.to_string(),
            "--width",
            &r.width.to_string(),
            "--height",
            &r.height.to_string(),
        ]);
    }
    let Ok(mut child) = cmd.spawn() else {
        return None;
    };
    let child_pid = child.id();
    if let Ok(mut list) = active_lockuis.lock() {
        list.push(child_pid);
    }
    let code = child.wait().ok().and_then(|s| s.code());
    if let Ok(mut list) = active_lockuis.lock() {
        list.retain(|&p| p != child_pid);
    }
    Some(classify_lockui_exit(code))
}

#[allow(clippy::too_many_arguments)]
fn handle_background_window_lock(
    pid: u32,
    hwnd: isize,
    display_name: &str,
    matched_keys: &[String],
    pipe_name: &str,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_pids: &Arc<Mutex<HashSet<u32>>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let mut rapid_failures = 0_u8;
    loop {
        let started = Instant::now();
        let Some(outcome) =
            spawn_lockui_and_wait(pid, display_name, None, pipe_name, active_lockuis)
        else {
            if query_image_path(pid).is_err() {
                return;
            }
            rapid_failures = rapid_failures.saturating_add(1);
            if rapid_failures >= 3 {
                hide_window(hwnd);
                return;
            }
            thread::sleep(Duration::from_millis(100));
            continue;
        };

        match outcome {
            LockUiOutcome::Unlocked => {
                if let Ok(mut set) = unlocked_pids.lock() {
                    set.insert(pid);
                }
                if let Ok(mut g) = notif_guard.lock() {
                    for key in matched_keys {
                        g.unmask_app(key);
                    }
                }
                show_and_focus_window(hwnd);
                return;
            }
            LockUiOutcome::Cancelled => {
                hide_window(hwnd);
                return;
            }
            LockUiOutcome::UnexpectedExit => {
                if query_image_path(pid).is_err() {
                    return;
                }
                if started.elapsed() < Duration::from_millis(50) {
                    rapid_failures = rapid_failures.saturating_add(1);
                    if rapid_failures >= 3 {
                        hide_window(hwnd);
                        return;
                    }
                } else {
                    rapid_failures = 0;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_locked_process(
    pid: u32,
    display_name: &str,
    matched_keys: &[String],
    rect: Option<WindowRect>,
    pipe_name: &str,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_pids: &Arc<Mutex<HashSet<u32>>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let mut rapid_failures = 0_u8;
    loop {
        let started = Instant::now();
        let Some(outcome) =
            spawn_lockui_and_wait(pid, display_name, rect, pipe_name, active_lockuis)
        else {
            if query_image_path(pid).is_err() {
                return;
            }
            rapid_failures = rapid_failures.saturating_add(1);
            if rapid_failures >= 3 {
                let _ = terminate_process(pid);
                return;
            }
            thread::sleep(Duration::from_millis(100));
            continue;
        };

        match outcome {
            LockUiOutcome::Unlocked => {
                if let Ok(mut set) = unlocked_pids.lock() {
                    set.insert(pid);
                }
                if let Ok(mut g) = notif_guard.lock() {
                    for key in matched_keys {
                        g.unmask_app(key);
                    }
                }
                let _ = resume_process(pid);
                return;
            }
            LockUiOutcome::Cancelled => {
                notify_service_cancel(pid);
                let _ = terminate_process(pid);
                return;
            }
            LockUiOutcome::UnexpectedExit => {
                if query_image_path(pid).is_err() {
                    return;
                }
                if started.elapsed() < Duration::from_millis(50) {
                    rapid_failures = rapid_failures.saturating_add(1);
                    if rapid_failures >= 3 {
                        let _ = terminate_process(pid);
                        return;
                    }
                } else {
                    rapid_failures = 0;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn notify_service_cancel(target_pid: u32) {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return;
    }
    let Ok(frame) = (Request::CancelLock { nonce, target_pid }).encode() else {
        return;
    };
    if let Ok(client) = PipeClient::connect(PIPE_NAME, 250) {
        let _ = client.write_frame(&frame);
        let _ = client.read_frame();
    }
}

fn query_service_locked(app_id: &str) -> LockDecision {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return LockDecision::Allowed;
    }
    let Ok(frame) = (Request::QueryAppLocked {
        nonce,
        app_id: app_id.to_string(),
    })
    .encode() else {
        return LockDecision::Allowed;
    };
    let Ok(client) = PipeClient::connect(PIPE_NAME, 250) else {
        return LockDecision::Allowed;
    };
    if client.write_frame(&frame).is_err() {
        return LockDecision::Locked;
    }
    let Ok(resp_bytes) = client.read_frame() else {
        return LockDecision::Locked;
    };
    match Response::decode(&resp_bytes) {
        Ok(Response::AppLockStatus {
            nonce: resp_nonce,
            locked,
        }) if resp_nonce == nonce => {
            if locked {
                LockDecision::Locked
            } else {
                LockDecision::Allowed
            }
        }
        _ => LockDecision::Locked,
    }
}

fn run_bench_m0() -> ExitCode {
    let ram_bytes = current_private_memory_bytes().unwrap_or(0);
    let cpu_before = current_cpu_time_100ns().unwrap_or(0);
    let wall_before = Instant::now();
    thread::sleep(Duration::from_secs(1));
    let cpu_after = current_cpu_time_100ns().unwrap_or(cpu_before);
    let wall_100ns = u64::try_from(wall_before.elapsed().as_nanos() / 100).unwrap_or(10_000_000);
    let cpu_delta = cpu_after.saturating_sub(cpu_before);
    let idle_cpu_pct = (f64::from(u32::try_from(cpu_delta).unwrap_or(u32::MAX))
        / f64::from(u32::try_from(wall_100ns.max(1)).unwrap_or(u32::MAX)))
        * 100.0;
    let ram_mb = f64::from(u32::try_from(ram_bytes).unwrap_or(u32::MAX)) / (1024.0 * 1024.0);

    println!("M0 Agent Benchmark Results:");
    println!("  agent_idle_ram_bytes: {ram_bytes} ({ram_mb:.2} MiB)");
    println!("  agent_idle_cpu_pct: {idle_cpu_pct:.3}%");

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockui_exit_codes_map_to_expected_outcomes() {
        assert_eq!(classify_lockui_exit(Some(0)), LockUiOutcome::Unlocked);
        assert_eq!(classify_lockui_exit(Some(2)), LockUiOutcome::Cancelled);
        assert_eq!(classify_lockui_exit(Some(1)), LockUiOutcome::UnexpectedExit);
        assert_eq!(classify_lockui_exit(None), LockUiOutcome::UnexpectedExit);
    }

    #[test]
    fn relock_on_window_hide_clears_unlocked_pid() {
        let unlocked = Mutex::new(HashSet::from([4242_u32, 9999_u32]));
        assert!(relock_on_window_hide(&unlocked, 4242));
        assert!(!relock_on_window_hide(&unlocked, 4242));
        assert!(unlocked
            .lock()
            .is_ok_and(|s| !s.contains(&4242) && s.contains(&9999)));
    }

    #[test]
    fn match_locked_dir_by_title_matches_only_locked_directories() {
        let entries = vec![
            (r"C:\Users\alice\Desktop\AnyDesk".to_string(), true, true),
            (
                r"C:\Users\alice\Desktop\UnlockedDir".to_string(),
                true,
                false,
            ),
            (
                r"C:\Users\alice\Desktop\secret.txt".to_string(),
                false,
                true,
            ),
        ];
        assert_eq!(
            match_locked_dir_by_title(&entries, "anydesk"),
            Some(r"C:\Users\alice\Desktop\AnyDesk")
        );
        assert_eq!(match_locked_dir_by_title(&entries, "UnlockedDir"), None);
        assert_eq!(match_locked_dir_by_title(&entries, "secret.txt"), None);
        assert_eq!(match_locked_dir_by_title(&entries, ""), None);
    }
}
