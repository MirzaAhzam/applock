//! `AppLock` user-session agent: `SetWinEventHook` window watcher and window-scoped lock UI launcher.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use applock_core::diagnostics::{now_unix_ms, DiagnosticLog, DiagnosticRecord};
use applock_core::rules::{
    classify_app, is_critical_system_app, uwp_package_prefix_from_path, AppCategory,
};
use applock_ipc::{OverlayUpdate, Request, Response, VaultPathInfo, WindowRect, WindowVisibility};
use applock_sys::crypto::fill_random;
use applock_sys::notifications::NotificationPrivacyGuard;
use applock_sys::pipe::{PipeClient, PipeServer, EVENT_PIPE_NAME, PIPE_NAME};
use applock_sys::process::{
    current_cpu_time_100ns, current_private_memory_bytes, graceful_close_then_terminate,
    has_visible_process_window, hide_process_windows, is_process_alive, query_image_path,
    query_parent_pid, query_process_start_key, resume_process, show_process_windows,
    show_user_notice, terminate_process, try_acquire_singleton,
};
use applock_sys::timer::{wait_event_or_timer, SyncEvent, WaitOutcome, WaitableTimer};
use applock_sys::vault_acl::{
    close_window_hwnd, get_root_window_hwnd, get_window_class_and_title,
    register_explorer_context_menu,
};
use applock_sys::window::{
    close_app_window_hwnd, enumerate_explorer_windows, get_window_bounds, hide_window,
    is_file_explorer_window, is_window_alive_and_visible, show_and_focus_window,
    ExplorerWindowSnapshot, WindowBounds,
};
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

const UNLOCK_SETTLE_DURATION: Duration = Duration::from_millis(1200);
const POST_UNLOCK_UNTRACKED_COOLDOWN: Duration = Duration::from_millis(3000);

#[derive(Debug, Clone)]
struct UnlockedApp {
    start_key: u64,
    hwnds: HashSet<isize>,
    keys: Vec<String>,
    unlocked_at: Instant,
}

#[derive(Debug, Default)]
struct UnlockedTracker {
    pids: HashMap<u32, UnlockedApp>,
    explorer_hwnds: HashSet<isize>,
}

impl UnlockedTracker {
    #[cfg(test)]
    fn mark_unlocked(&mut self, pid: u32, is_explorer: bool, hwnds: &[isize], keys: Vec<String>) {
        self.mark_unlocked_with_key_at(
            pid,
            0,
            is_explorer,
            hwnds,
            keys,
            Instant::now()
                .checked_sub(UNLOCK_SETTLE_DURATION + Duration::from_millis(50))
                .unwrap_or_else(Instant::now),
        );
    }

    fn mark_unlocked_with_key(
        &mut self,
        pid: u32,
        start_key: u64,
        is_explorer: bool,
        hwnds: &[isize],
        keys: Vec<String>,
    ) {
        self.mark_unlocked_with_key_at(pid, start_key, is_explorer, hwnds, keys, Instant::now());
    }

    fn mark_unlocked_with_key_at(
        &mut self,
        pid: u32,
        start_key: u64,
        is_explorer: bool,
        hwnds: &[isize],
        keys: Vec<String>,
        now: Instant,
    ) {
        if is_explorer {
            for &h in hwnds {
                if h != 0 {
                    self.explorer_hwnds.insert(h);
                }
            }
            return;
        }
        let reset_reused = self
            .pids
            .get(&pid)
            .is_some_and(|e| e.start_key != 0 && start_key != 0 && e.start_key != start_key);
        if reset_reused {
            self.pids.remove(&pid);
        }
        let entry = self.pids.entry(pid).or_insert_with(|| UnlockedApp {
            start_key,
            hwnds: HashSet::new(),
            keys: Vec::new(),
            unlocked_at: now,
        });
        entry.unlocked_at = now;
        if entry.start_key == 0 && start_key != 0 {
            entry.start_key = start_key;
        }
        for &h in hwnds {
            if h != 0 {
                entry.hwnds.insert(h);
            }
        }
        for key in keys {
            if !entry.keys.iter().any(|k| k.eq_ignore_ascii_case(&key)) {
                entry.keys.push(key);
            }
        }
    }

    #[cfg(test)]
    fn is_unlocked(&mut self, pid: u32, hwnd: isize, is_explorer: bool) -> bool {
        self.is_unlocked_with_key(pid, 0, hwnd, is_explorer)
    }

    #[cfg(test)]
    fn is_unlocked_with_key(
        &mut self,
        pid: u32,
        start_key: u64,
        hwnd: isize,
        is_explorer: bool,
    ) -> bool {
        self.is_unlocked_or_parent_with_key(pid, 0, start_key, hwnd, is_explorer)
    }

    fn is_unlocked_or_parent_with_key(
        &mut self,
        pid: u32,
        parent_pid: u32,
        start_key: u64,
        hwnd: isize,
        is_explorer: bool,
    ) -> bool {
        if is_explorer {
            return self.explorer_hwnds.contains(&hwnd);
        }
        if let Some(entry) = self.pids.get_mut(&pid) {
            if entry.start_key != 0 && start_key != 0 && entry.start_key != start_key {
                self.pids.remove(&pid);
                return false;
            }
            if hwnd > 0 {
                entry.hwnds.insert(hwnd);
            }
            return true;
        }
        if parent_pid != 0 {
            if let Some(parent_entry) = self.pids.get(&parent_pid).cloned() {
                let hwnds = if hwnd > 0 { vec![hwnd] } else { Vec::new() };
                self.mark_unlocked_with_key_at(
                    pid,
                    start_key,
                    false,
                    &hwnds,
                    parent_entry.keys,
                    parent_entry.unlocked_at,
                );
                return true;
            }
        }
        false
    }

    fn relock_pid(&mut self, pid: u32) -> Option<Vec<String>> {
        self.pids.remove(&pid).map(|a| a.keys)
    }

    fn relock_explorer_hwnd(&mut self, hwnd: isize) -> bool {
        self.explorer_hwnds.remove(&hwnd)
    }

    fn handle_window_hide<V>(
        &mut self,
        hwnd: isize,
        fallback_pid: u32,
        now: Instant,
        mut pid_has_visible_window: V,
    ) -> Option<Vec<String>>
    where
        V: FnMut(u32) -> bool,
    {
        if self.explorer_hwnds.remove(&hwnd) {
            return Some(vec!["explorer.exe".to_string()]);
        }
        let matched_pid = self
            .pids
            .iter()
            .find_map(|(&pid, app)| app.hwnds.contains(&hwnd).then_some(pid))
            .or_else(|| {
                (fallback_pid != 0 && self.pids.contains_key(&fallback_pid)).then_some(fallback_pid)
            })?;
        let (should_remove, past_settle) = {
            let app = self.pids.get_mut(&matched_pid)?;
            let was_tracked = app.hwnds.remove(&hwnd);
            let elapsed = now.duration_since(app.unlocked_at);
            let past_settle = elapsed >= UNLOCK_SETTLE_DURATION;
            if was_tracked {
                (app.hwnds.is_empty(), past_settle)
            } else {
                // Closing an untracked splash/menu/tooltip must never relock a live visible app
                // or trigger re-locking during the post-unlock cooldown window.
                let past_cooldown = elapsed >= POST_UNLOCK_UNTRACKED_COOLDOWN;
                let empty_and_hidden = past_cooldown && !pid_has_visible_window(matched_pid);
                (empty_and_hidden, past_cooldown)
            }
        };
        if !should_remove {
            return None;
        }
        if !past_settle || pid_has_visible_window(matched_pid) {
            // App still has a live visible window (e.g. splash -> main HWND transition).
            return None;
        }
        self.pids.remove(&matched_pid).map(|a| a.keys)
    }

    fn invalidate_all(&mut self) -> Vec<Vec<String>> {
        self.explorer_hwnds.clear();
        self.pids.drain().map(|(_, app)| app.keys).collect()
    }

    #[cfg(test)]
    fn prune_invisible<F, P>(&mut self, is_visible: F, is_alive_pid: P) -> Vec<(u32, Vec<String>)>
    where
        F: FnMut(isize) -> bool,
        P: FnMut(u32) -> bool,
    {
        self.prune_invisible_at(Instant::now(), is_visible, is_alive_pid, |_| false)
    }

    fn prune_invisible_at<F, P, V>(
        &mut self,
        now: Instant,
        mut is_visible: F,
        mut is_alive_pid: P,
        mut pid_has_visible_window: V,
    ) -> Vec<(u32, Vec<String>)>
    where
        F: FnMut(isize) -> bool,
        P: FnMut(u32) -> bool,
        V: FnMut(u32) -> bool,
    {
        self.explorer_hwnds.retain(|&h| is_visible(h));
        let mut expired = Vec::new();
        let mut to_remove = Vec::new();
        for (&pid, app) in &mut self.pids {
            if !is_alive_pid(pid) {
                to_remove.push(pid);
                continue;
            }
            if now.duration_since(app.unlocked_at) < UNLOCK_SETTLE_DURATION {
                continue;
            }
            if app.hwnds.is_empty() {
                continue;
            }
            app.hwnds.retain(|&h| is_visible(h));
            if app.hwnds.is_empty() && !pid_has_visible_window(pid) {
                to_remove.push(pid);
            }
        }
        for pid in to_remove {
            if let Some(app) = self.pids.remove(&pid) {
                expired.push((pid, app.keys));
            }
        }
        expired
    }
}

enum AgentBgTask {
    DiagLine(String),
    InvalidateLocks,
    RelockInstance { app_id: String, pid: u32 },
}

static AGENT_BG: OnceLock<SyncSender<AgentBgTask>> = OnceLock::new();

fn default_agent_diag_path() -> PathBuf {
    let base = env::var_os("LOCALAPPDATA").map_or_else(env::temp_dir, PathBuf::from);
    base.join("AppLock").join("logs").join("agent-diag.jsonl")
}

fn init_agent_background_worker() {
    let (tx, rx) = mpsc::sync_channel::<AgentBgTask>(256);
    if AGENT_BG.set(tx).is_err() {
        return;
    }
    let diag_log = DiagnosticLog::new(default_agent_diag_path());
    let _ = thread::Builder::new()
        .name("applock-agent-bg".to_string())
        .spawn(move || {
            for task in rx {
                match task {
                    AgentBgTask::DiagLine(line) => {
                        diag_log.append_raw_line(&line);
                        send_service_diag_line(&line);
                    }
                    AgentBgTask::InvalidateLocks => {
                        send_service_invalidate_locks();
                    }
                    AgentBgTask::RelockInstance { app_id, pid } => {
                        send_service_relock_instance(&app_id, pid);
                    }
                }
            }
        });
}

fn strategy_name(exe_name: &str) -> &'static str {
    match classify_app(exe_name, None) {
        AppCategory::CriticalSystem => "critical_refused",
        AppCategory::Explorer => "explorer_window_gate",
        AppCategory::UwpStore => "uwp_window_gate",
        AppCategory::MultiProcess => "tree_window_gate",
        AppCategory::ClassicSingleProcess => "classic_suspend",
    }
}

fn emit_agent_diag(
    event: &str,
    pid: u32,
    exe: &str,
    pkg: Option<&str>,
    strategy: &str,
    result: &str,
    win32_error: u32,
) {
    let Some(tx) = AGENT_BG.get() else {
        return;
    };
    let line = DiagnosticRecord {
        time_ms: now_unix_ms(),
        source: "agent".to_string(),
        event: event.to_string(),
        pid,
        exe: exe.to_string(),
        package_family: pkg.map(str::to_string),
        strategy: strategy.to_string(),
        suspend_count: None,
        result: result.to_string(),
        win32_error,
    }
    .to_json_line();
    let _ = tx.try_send(AgentBgTask::DiagLine(line));
}

fn queue_service_invalidate_locks() {
    if let Some(tx) = AGENT_BG.get() {
        let _ = tx.try_send(AgentBgTask::InvalidateLocks);
    }
}

fn queue_service_relock(pid: u32, keys: &[String]) {
    let Some(tx) = AGENT_BG.get() else {
        return;
    };
    for key in keys {
        let _ = tx.try_send(AgentBgTask::RelockInstance {
            app_id: key.clone(),
            pid,
        });
    }
}

fn send_service_diag_line(line: &str) {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return;
    }
    let Ok(frame) = (Request::LogDiagnostic {
        nonce,
        entry_json: line.to_string(),
    })
    .encode() else {
        return;
    };
    if let Ok(client) = PipeClient::connect(PIPE_NAME, 150) {
        let _ = client.write_frame(&frame);
        let _ = client.read_frame();
    }
}

fn send_service_invalidate_locks() {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return;
    }
    let Ok(frame) = (Request::InvalidateLocks { nonce }).encode() else {
        return;
    };
    if let Ok(client) = PipeClient::connect(PIPE_NAME, 250) {
        let _ = client.write_frame(&frame);
        let _ = client.read_frame();
    }
}

fn send_service_relock_instance(app_id: &str, pid: u32) {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return;
    }
    let Ok(frame) = (Request::RelockInstance {
        nonce,
        app_id: app_id.to_string(),
        pid,
    })
    .encode() else {
        return;
    };
    if let Ok(client) = PipeClient::connect(PIPE_NAME, 200) {
        let _ = client.write_frame(&frame);
        let _ = client.read_frame();
    }
}

fn query_service_pid_alive(pid: u32) -> bool {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return false;
    }
    let Ok(frame) = (Request::QueryPidAlive { nonce, pid }).encode() else {
        return false;
    };
    let Ok(client) = PipeClient::connect(PIPE_NAME, 200) else {
        return false;
    };
    if client.write_frame(&frame).is_err() {
        return false;
    }
    let Ok(resp) = client.read_frame() else {
        return false;
    };
    matches!(Response::decode(&resp), Ok(Response::Ack { nonce: r, ok }) if r == nonce && ok)
}

fn is_pid_alive_any(pid: u32) -> bool {
    is_process_alive(pid) || query_service_pid_alive(pid)
}

#[derive(Debug, Clone)]
struct ActiveOverlay {
    pid: u32,
    app_id: String,
    is_explorer: bool,
    pipe_name: String,
    last_rect: WindowRect,
    hidden_hwnds: Vec<isize>,
    extra_pids: Vec<u32>,
}

fn should_skip_exe(exe_name: &str) -> bool {
    exe_name.to_ascii_lowercase().starts_with("applock-") || is_critical_system_app(exe_name)
}

fn should_skip_event(exe_name: &str, hwnd: isize) -> bool {
    if should_skip_exe(exe_name) {
        return true;
    }
    if exe_name.eq_ignore_ascii_case("explorer.exe") {
        return !is_file_explorer_window(hwnd);
    }
    false
}

fn is_protected_shell_pid(pid: u32) -> bool {
    let Ok(path) = query_image_path(pid) else {
        return false;
    };
    let exe = Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    exe.eq_ignore_ascii_case("explorer.exe")
        || is_critical_system_app(exe)
        || exe.to_ascii_lowercase().starts_with("applock-")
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

const EXPLORER_WINDOW_CLOSE_DELAY: Duration = Duration::from_secs(3);

fn query_vault_paths() -> Vec<VaultPathInfo> {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return Vec::new();
    }
    let Ok(bytes) = (Request::ListVaultPaths { nonce }).encode() else {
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
        Ok(Response::VaultPaths {
            nonce: r_nonce,
            entries,
        }) if r_nonce == nonce => entries,
        _ => Vec::new(),
    }
}

fn send_service_relock_path(path: &str) -> bool {
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return false;
    }
    let Ok(frame) = (Request::RelockPathNow {
        nonce,
        path: path.to_string(),
    })
    .encode() else {
        return false;
    };
    let Ok(client) = PipeClient::connect(PIPE_NAME, 500) else {
        return false;
    };
    if client.write_frame(&frame).is_err() {
        return false;
    }
    let Ok(resp_bytes) = client.read_frame() else {
        return false;
    };
    matches!(
        Response::decode(&resp_bytes),
        Ok(Response::Ack {
            nonce: r_nonce,
            ok: true,
        }) if r_nonce == nonce
    )
}

fn normalize_cmp_path(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let low = trimmed.to_ascii_lowercase();
    if low.len() == 3 && low.as_bytes().get(1) == Some(&b':') && low.ends_with('\\') {
        return low;
    }
    low.trim_end_matches('\\').to_string()
}

fn path_is_same_or_subpath(candidate: &str, vault_dir: &str) -> bool {
    let cand = normalize_cmp_path(candidate);
    let dir = normalize_cmp_path(vault_dir);
    if cand.is_empty() || dir.is_empty() {
        return false;
    }
    if cand == dir {
        return true;
    }
    if dir.ends_with('\\') {
        return cand.starts_with(&dir);
    }
    cand.starts_with(&format!("{dir}\\"))
}

fn strip_explorer_title_suffix(title: &str) -> &str {
    let trimmed = title.trim();
    for suffix in [" - File Explorer", " - Windows Explorer"] {
        if trimmed.len() > suffix.len() {
            let split_at = trimmed.len().saturating_sub(suffix.len());
            if trimmed
                .get(split_at..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
            {
                if let Some(head) = trimmed.get(..split_at) {
                    return head.trim();
                }
            }
        }
    }
    trimmed
}

fn explorer_snapshot_matches_dir(snap: &ExplorerWindowSnapshot, vault_dir: &str) -> bool {
    if !snap.address_paths.is_empty() {
        return snap
            .address_paths
            .iter()
            .any(|p| path_is_same_or_subpath(p, vault_dir));
    }
    let clean_title = strip_explorer_title_suffix(&snap.title);
    if clean_title.is_empty() {
        return false;
    }
    if path_is_same_or_subpath(clean_title, vault_dir) {
        return true;
    }
    Path::new(vault_dir)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case(clean_title))
}

#[derive(Default)]
struct ExplorerFolderTracker {
    seen_open_folders: HashMap<String, String>,
    pending_relocks: HashMap<String, (String, Instant)>,
}

impl ExplorerFolderTracker {
    fn reconcile(
        &mut self,
        open_windows: &[ExplorerWindowSnapshot],
        vault_paths: &[VaultPathInfo],
        now: Instant,
    ) -> Option<Duration> {
        let mut watchable: HashMap<String, String> = HashMap::new();
        for item in vault_paths {
            if item.is_dir && !item.locked && item.relock_code == 0 {
                watchable.insert(normalize_cmp_path(&item.path), item.path.clone());
            }
        }
        self.seen_open_folders
            .retain(|k, _| watchable.contains_key(k));
        self.pending_relocks
            .retain(|k, _| watchable.contains_key(k));

        let mut currently_open: HashSet<String> = HashSet::new();
        for (key, canonical) in &watchable {
            if open_windows
                .iter()
                .any(|snap| explorer_snapshot_matches_dir(snap, canonical))
            {
                currently_open.insert(key.clone());
                self.seen_open_folders
                    .insert(key.clone(), canonical.clone());
                self.pending_relocks.remove(key);
            }
        }

        for (key, canonical) in &self.seen_open_folders {
            if !currently_open.contains(key) && !self.pending_relocks.contains_key(key) {
                self.pending_relocks.insert(
                    key.clone(),
                    (canonical.clone(), now + EXPLORER_WINDOW_CLOSE_DELAY),
                );
            }
        }

        self.next_delay(now)
    }

    fn pop_due(&mut self, now: Instant) -> (Vec<String>, Option<Duration>) {
        let mut due = Vec::new();
        let mut due_keys = Vec::new();
        for (k, (path, deadline)) in &self.pending_relocks {
            if *deadline <= now {
                due.push(path.clone());
                due_keys.push(k.clone());
            }
        }
        for k in due_keys {
            self.pending_relocks.remove(&k);
            self.seen_open_folders.remove(&k);
        }
        (due, self.next_delay(now))
    }

    fn next_delay(&self, now: Instant) -> Option<Duration> {
        self.pending_relocks
            .values()
            .map(|(_, d)| d.saturating_duration_since(now))
            .min()
    }
}

struct ExplorerRelockHub {
    wake: SyncEvent,
    refresh_requested: AtomicBool,
}

static EXPLORER_RELOCK_HUB: OnceLock<ExplorerRelockHub> = OnceLock::new();

fn trigger_explorer_reconcile() {
    if let Some(hub) = EXPLORER_RELOCK_HUB.get() {
        hub.refresh_requested.store(true, Ordering::Release);
        hub.wake.signal();
    }
}

fn spawn_explorer_relock_worker() {
    let Ok(wake) = SyncEvent::new() else {
        return;
    };
    if EXPLORER_RELOCK_HUB
        .set(ExplorerRelockHub {
            wake,
            refresh_requested: AtomicBool::new(false),
        })
        .is_err()
    {
        return;
    }
    let _ = thread::Builder::new()
        .name("applock-explorer-relock".to_string())
        .spawn(move || {
            let Some(hub) = EXPLORER_RELOCK_HUB.get() else {
                return;
            };
            let Ok(timer) = WaitableTimer::new() else {
                return;
            };
            let mut tracker = ExplorerFolderTracker::default();
            loop {
                if hub.refresh_requested.swap(false, Ordering::AcqRel) {
                    let windows = enumerate_explorer_windows();
                    let vault = query_vault_paths();
                    let _ = tracker.reconcile(&windows, &vault, Instant::now());
                }
                let (due_paths, next_delay) = tracker.pop_due(Instant::now());
                if !due_paths.is_empty() {
                    let live_windows = enumerate_explorer_windows();
                    for path in due_paths {
                        let still_open = live_windows
                            .iter()
                            .any(|snap| explorer_snapshot_matches_dir(snap, &path));
                        if !still_open {
                            let ok = send_service_relock_path(&path);
                            emit_agent_diag(
                                "explorer_window_close_relock",
                                0,
                                "explorer.exe",
                                None,
                                "vault_window_close",
                                if ok { "relocked" } else { "skipped_or_failed" },
                                0,
                            );
                        }
                    }
                    let vault = query_vault_paths();
                    let _ = tracker.reconcile(&live_windows, &vault, Instant::now());
                }
                let final_delay = next_delay.or_else(|| tracker.next_delay(Instant::now()));
                if let Some(delay) = final_delay {
                    let _ = timer.set_once(delay.max(Duration::from_millis(1)));
                    if let WaitOutcome::Failed(_) = wait_event_or_timer(&hub.wake, &timer) {
                        break;
                    }
                } else {
                    timer.cancel();
                    if !hub.wake.wait_forever() {
                        break;
                    }
                }
            }
        });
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

fn make_result_pipe_name(pid: u32) -> String {
    let mut rnd = [0_u8; 4];
    let _ = fill_random(&mut rnd);
    let token = u32::from_le_bytes(rnd);
    format!(r"\\.\pipe\AppLockResult_{pid}_{token:08x}")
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
    init_agent_background_worker();
    spawn_explorer_relock_worker();
    register_explorer_context_menu(&resolve_lockui_path());

    let active_overlays: Arc<Mutex<HashMap<isize, ActiveOverlay>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let active_lockuis: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let unlocked_tracker: Arc<Mutex<UnlockedTracker>> =
        Arc::new(Mutex::new(UnlockedTracker::default()));
    let hwnd_to_pid: WindowOwnerMap = Arc::new(Mutex::new(HashMap::new()));
    let notif_guard: Arc<Mutex<NotificationPrivacyGuard>> =
        Arc::new(Mutex::new(NotificationPrivacyGuard::default()));
    let self_pid = std::process::id();

    mask_initial_locked_apps(&notif_guard);
    spawn_service_event_listener(
        &active_overlays,
        &active_lockuis,
        &unlocked_tracker,
        &notif_guard,
    );

    let notif_watcher = Arc::clone(&notif_guard);
    if let Err(e) = run_window_watcher(move |ev| {
        handle_window_event(
            &active_overlays,
            &active_lockuis,
            &unlocked_tracker,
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
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let overlays = Arc::clone(active_overlays);
    let lockuis = Arc::clone(active_lockuis);
    let unlocked = Arc::clone(unlocked_tracker);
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

fn try_attach_to_active_overlay(
    overlays: &mut HashMap<isize, ActiveOverlay>,
    pid: u32,
    hwnd: isize,
    normalized_app_id: &str,
    is_explorer: bool,
) -> bool {
    if is_explorer {
        return overlays.contains_key(&hwnd);
    }
    let Some(existing) = overlays.values_mut().find(|o| {
        !o.is_explorer
            && (o.pid == pid
                || o.extra_pids.contains(&pid)
                || (!normalized_app_id.is_empty() && o.app_id == normalized_app_id))
    }) else {
        return false;
    };
    if existing.pid != pid && !existing.extra_pids.contains(&pid) {
        existing.extra_pids.push(pid);
    }
    if hwnd != 0 && !existing.hidden_hwnds.contains(&hwnd) {
        existing.hidden_hwnds.push(hwnd);
    }
    true
}

fn register_prewindow_overlay(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    pid: u32,
    key: isize,
    exe_name: &str,
    pipe_name: &str,
) -> bool {
    let hidden_hwnds = hide_process_windows(pid);
    let normalized_app_id = exe_name.to_ascii_lowercase();
    let Ok(mut guard) = active_overlays.lock() else {
        if !is_protected_shell_pid(pid) {
            let _ = terminate_process(pid);
        }
        return false;
    };
    if try_attach_to_active_overlay(&mut guard, pid, 0, &normalized_app_id, false) {
        if let Some(existing) = guard.values_mut().find(|o| {
            !o.is_explorer
                && (o.pid == pid
                    || o.extra_pids.contains(&pid)
                    || (!normalized_app_id.is_empty() && o.app_id == normalized_app_id))
        }) {
            for h in hidden_hwnds {
                if !existing.hidden_hwnds.contains(&h) {
                    existing.hidden_hwnds.push(h);
                }
            }
        }
        return false;
    }
    guard.insert(
        key,
        ActiveOverlay {
            pid,
            app_id: normalized_app_id,
            is_explorer: false,
            pipe_name: pipe_name.to_string(),
            last_rect: WindowRect {
                x: 0,
                y: 0,
                width: 420,
                height: 300,
            },
            hidden_hwnds,
            extra_pids: Vec::new(),
        },
    );
    true
}

fn launch_prewindow_lock_prompt(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    pid: u32,
    exe_name: &str,
) {
    if exe_name.eq_ignore_ascii_case("explorer.exe")
        || is_critical_system_app(exe_name)
        || exe_name.to_ascii_lowercase().starts_with("applock-")
    {
        return;
    }
    let start_key = query_process_start_key(pid).unwrap_or(0);
    let parent_pid = query_parent_pid(pid).unwrap_or(0);
    if unlocked_tracker
        .lock()
        .is_ok_and(|mut u| u.is_unlocked_or_parent_with_key(pid, parent_pid, start_key, 0, false))
    {
        let _ = resume_process(pid);
        emit_agent_diag(
            "etw_lock_event",
            pid,
            exe_name,
            None,
            strategy_name(exe_name),
            "already_unlocked_resumed",
            0,
        );
        return;
    }

    emit_agent_diag(
        "etw_lock_event",
        pid,
        exe_name,
        None,
        strategy_name(exe_name),
        "spawning_lockui",
        0,
    );

    let key = -isize::try_from(pid).unwrap_or(1);
    let pipe_name = make_overlay_pipe_name(pid);
    if !register_prewindow_overlay(active_overlays, pid, key, exe_name, &pipe_name) {
        return;
    }

    let overlays_clone = Arc::clone(active_overlays);
    let lockuis_clone = Arc::clone(active_lockuis);
    let unlocked_clone = Arc::clone(unlocked_tracker);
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
                key,
                &display_name,
                &[app_key],
                None,
                &pipe_name,
                &overlays_clone,
                &lockuis_clone,
                &unlocked_clone,
                &notifs_clone,
            );
        })
        .is_err()
    {
        emit_agent_diag(
            "etw_prompt_thread",
            pid,
            exe_name,
            None,
            strategy_name(exe_name),
            "thread_spawn_failed_kept_blocked",
            0,
        );
        if let Ok(mut guard) = active_overlays.lock() {
            guard.remove(&key);
        }
        show_user_notice(
            "AppLock",
            "Could not start the lock prompt. The locked app stays blocked.",
        );
    }
}

fn handle_emergency_exit(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
) {
    let overlays: Vec<ActiveOverlay> = active_overlays
        .lock()
        .map(|mut map| map.drain().map(|(_, o)| o).collect())
        .unwrap_or_default();
    for o in overlays {
        if o.is_explorer {
            show_process_windows(&o.hidden_hwnds);
            continue;
        }
        if !is_protected_shell_pid(o.pid) {
            let _ = terminate_process(o.pid);
        }
        for ep in o.extra_pids {
            if !is_protected_shell_pid(ep) {
                let _ = terminate_process(ep);
            }
        }
    }

    let lockui_pids: Vec<u32> = active_lockuis
        .lock()
        .map(|mut list| std::mem::take(&mut *list))
        .unwrap_or_default();
    for lockui_pid in lockui_pids {
        let _ = terminate_process(lockui_pid);
    }
}

fn reconcile_hidden_unlocked_apps(
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let expired = unlocked_tracker
        .lock()
        .map(|mut t| {
            t.prune_invisible_at(
                Instant::now(),
                is_window_alive_and_visible,
                is_pid_alive_any,
                has_visible_process_window,
            )
        })
        .unwrap_or_default();
    if expired.is_empty() {
        return;
    }
    for (pid, keys) in expired {
        queue_service_relock(pid, &keys);
        if let Some(first) = keys.first() {
            emit_agent_diag(
                "reconcile_prune",
                pid,
                first,
                None,
                strategy_name(first),
                "relocked",
                0,
            );
        }
        if let Ok(mut g) = notif_guard.lock() {
            for key in &keys {
                g.mask_app(key);
            }
        }
    }
}

fn relock_on_hide_event(
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    hwnd_to_pid: &WindowOwnerMap,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    ev: &applock_sys::winevent::WindowEvent,
    exe_name: &str,
) {
    let orig = hwnd_to_pid
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&ev.hwnd));
    let mut is_explorer_relock = exe_name.eq_ignore_ascii_case("explorer.exe")
        || orig
            .as_ref()
            .is_some_and(|o| o.exe_name.eq_ignore_ascii_case("explorer.exe"));
    let fallback_pid = orig.as_ref().map_or(ev.pid, |o| o.pid);
    let now = Instant::now();

    let mut keys_to_mask: Vec<String> = unlocked_tracker
        .lock()
        .ok()
        .and_then(|mut tracker| {
            tracker.handle_window_hide(ev.hwnd, fallback_pid, now, has_visible_process_window)
        })
        .unwrap_or_default();

    if keys_to_mask.is_empty() {
        return;
    }
    if keys_to_mask
        .iter()
        .any(|k| k.eq_ignore_ascii_case("explorer.exe"))
    {
        is_explorer_relock = true;
    }
    if let Some(orig) = orig {
        if !is_explorer_relock {
            keys_to_mask.push(orig.exe_name);
            if let Some(pkg) = uwp_package_prefix_from_path(&orig.image_path) {
                keys_to_mask.push(pkg);
            }
        }
    }
    if !is_explorer_relock {
        queue_service_relock(fallback_pid, &keys_to_mask);
        emit_agent_diag(
            "hide_event",
            fallback_pid,
            exe_name,
            uwp_package_prefix_from_path(&ev.image_path).as_deref(),
            strategy_name(exe_name),
            "relocked",
            0,
        );
    }
    if let Ok(mut g) = notif_guard.lock() {
        for key in &keys_to_mask {
            g.mask_app(key);
        }
        if !is_explorer_relock {
            g.mask_app(exe_name);
            if let Some(pkg) = uwp_package_prefix_from_path(&ev.image_path) {
                g.mask_app(&pkg);
            }
        }
    }
}

fn handle_session_lock(
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let cleared_keys = unlocked_tracker
        .lock()
        .map(|mut t| t.invalidate_all())
        .unwrap_or_default();
    if let Ok(mut g) = notif_guard.lock() {
        for keys in cleared_keys {
            for k in keys {
                g.mask_app(&k);
            }
        }
    }
    queue_service_invalidate_locks();
    emit_agent_diag(
        "session_lock",
        0,
        "*",
        None,
        "session",
        "invalidated_all_unlocks",
        0,
    );
}

fn handle_destroyed_window_event(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    hwnd_to_pid: &WindowOwnerMap,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    ev: &applock_sys::winevent::WindowEvent,
) {
    let maybe_pipe = active_overlays.lock().ok().and_then(|map| {
        map.get(&ev.hwnd)
            .map(|e| (e.pipe_name.clone(), e.last_rect))
    });
    if let Some((pipe_name, rect)) = maybe_pipe {
        send_overlay_update(&pipe_name, rect, WindowVisibility::Hidden);
    }
    let resolved_exe = if ev.image_path.is_empty() {
        hwnd_to_pid
            .lock()
            .ok()
            .and_then(|map| map.get(&ev.hwnd).map(|r| r.exe_name.clone()))
            .unwrap_or_default()
    } else {
        Path::new(&ev.image_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string()
    };
    let exe_for_relock = if resolved_exe.is_empty() {
        "<unknown>"
    } else {
        resolved_exe.as_str()
    };
    relock_on_hide_event(
        unlocked_tracker,
        hwnd_to_pid,
        notif_guard,
        ev,
        exe_for_relock,
    );
    if resolved_exe.is_empty() || resolved_exe.eq_ignore_ascii_case("explorer.exe") {
        trigger_explorer_reconcile();
    }
}

fn handle_window_event(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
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
    if ev.kind == WindowEventKind::SessionLock {
        handle_session_lock(unlocked_tracker, notif_guard);
        trigger_explorer_reconcile();
        return;
    }
    if ev.kind == WindowEventKind::Destroyed {
        handle_destroyed_window_event(
            active_overlays,
            unlocked_tracker,
            hwnd_to_pid,
            notif_guard,
            ev,
        );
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
            if exe_name.eq_ignore_ascii_case("explorer.exe") {
                trigger_explorer_reconcile();
            }
            let maybe_update = active_overlays.lock().ok().and_then(|mut map| {
                let entry = map.get_mut(&ev.hwnd)?;
                let bounds = ev.bounds.or_else(|| get_window_bounds(ev.hwnd))?;
                let rect = to_window_rect(bounds);
                if rect == entry.last_rect {
                    return None;
                }
                entry.last_rect = rect;
                Some((entry.pipe_name.clone(), rect))
            });
            if let Some((pipe_name, rect)) = maybe_update {
                send_overlay_update(&pipe_name, rect, WindowVisibility::Visible);
            }
        }
        WindowEventKind::Minimized | WindowEventKind::Hidden => {
            if ev.kind == WindowEventKind::Hidden && exe_name.eq_ignore_ascii_case("explorer.exe") {
                trigger_explorer_reconcile();
            }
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
            relock_on_hide_event(unlocked_tracker, hwnd_to_pid, notif_guard, ev, exe_name);
        }
        WindowEventKind::Foreground | WindowEventKind::Shown => {
            if exe_name.eq_ignore_ascii_case("explorer.exe") {
                trigger_explorer_reconcile();
            }
            if !should_skip_event(exe_name, ev.hwnd) {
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
                unlocked_tracker,
                notif_guard,
                ev,
                exe_name,
            );
        }
        WindowEventKind::Destroyed
        | WindowEventKind::SessionLock
        | WindowEventKind::EmergencyExit => {}
    }
}

fn notify_unfocused_overlays(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    focused_hwnd: isize,
) {
    let unfocused: Vec<(String, WindowRect)> = active_overlays
        .lock()
        .map(|map| {
            if map.is_empty() {
                return Vec::new();
            }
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

fn rehide_existing_overlay(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    ev: &applock_sys::winevent::WindowEvent,
    is_explorer: bool,
) -> bool {
    let existing = active_overlays.lock().ok().and_then(|mut map| {
        let entry = if is_explorer {
            map.get_mut(&ev.hwnd)?
        } else {
            let key = if map.contains_key(&ev.hwnd) {
                ev.hwnd
            } else {
                map.iter()
                    .find(|(_, o)| {
                        !o.is_explorer && (o.pid == ev.pid || o.extra_pids.contains(&ev.pid))
                    })
                    .map(|(&k, _)| k)?
            };
            map.get_mut(&key)?
        };
        if !entry.hidden_hwnds.contains(&ev.hwnd) {
            entry.hidden_hwnds.push(ev.hwnd);
        }
        if let Some(bounds) = ev.bounds.or_else(|| get_window_bounds(ev.hwnd)) {
            entry.last_rect = to_window_rect(bounds);
        }
        Some((entry.pipe_name.clone(), entry.last_rect))
    });
    if let Some((pipe_name, rect)) = existing {
        // Re-hide immediately so clicking a locked app's icon again never flashes or opens it.
        hide_window(ev.hwnd);
        send_overlay_update(&pipe_name, rect, WindowVisibility::Visible);
        return true;
    }
    false
}

fn handle_foreground_event(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    ev: &applock_sys::winevent::WindowEvent,
    exe_name: &str,
) {
    reconcile_hidden_unlocked_apps(unlocked_tracker, notif_guard);

    if !exe_name.eq_ignore_ascii_case("applock-lockui.exe") {
        notify_unfocused_overlays(active_overlays, ev.hwnd);
    }
    if exe_name.eq_ignore_ascii_case("explorer.exe") {
        maybe_intercept_locked_folder_dialog(ev.hwnd);
    }
    if should_skip_event(exe_name, ev.hwnd) {
        return;
    }

    let is_explorer = exe_name.eq_ignore_ascii_case("explorer.exe");
    let start_key = query_process_start_key(ev.pid).unwrap_or(0);
    let parent_pid = if is_explorer {
        0
    } else {
        query_parent_pid(ev.pid).unwrap_or(0)
    };
    if unlocked_tracker.lock().is_ok_and(|mut t| {
        t.is_unlocked_or_parent_with_key(ev.pid, parent_pid, start_key, ev.hwnd, is_explorer)
    }) {
        return;
    }

    let uwp_pkg = uwp_package_prefix_from_path(&ev.image_path);
    let is_locked = query_service_locked(exe_name) == LockDecision::Locked
        || uwp_pkg
            .as_deref()
            .is_some_and(|pkg| query_service_locked(pkg) == LockDecision::Locked);
    if !is_locked {
        if let Ok(mut tracker) = unlocked_tracker.lock() {
            if is_explorer {
                let _ = tracker.relock_explorer_hwnd(ev.hwnd);
            } else {
                let _ = tracker.relock_pid(ev.pid);
            }
        }
        return;
    }
    if !is_explorer {
        let svc_unlocked = query_service_pid_unlocked(ev.pid, exe_name) == LockDecision::Allowed
            || uwp_pkg.as_deref().is_some_and(|pkg| {
                query_service_pid_unlocked(ev.pid, pkg) == LockDecision::Allowed
            });
        if svc_unlocked {
            let mut keys = vec![exe_name.to_string()];
            if let Some(ref pkg) = uwp_pkg {
                keys.push(pkg.clone());
            }
            if let Ok(mut tracker) = unlocked_tracker.lock() {
                tracker.mark_unlocked_with_key(ev.pid, start_key, false, &[ev.hwnd], keys);
            }
            if let Ok(mut guard) = active_overlays.lock() {
                guard.retain(|_, o| {
                    o.is_explorer || (o.pid != ev.pid && !o.extra_pids.contains(&ev.pid))
                });
            }
            return;
        }
    }

    if rehide_existing_overlay(active_overlays, ev, is_explorer) {
        return;
    }
    emit_agent_diag(
        "fg_window_lock",
        ev.pid,
        exe_name,
        uwp_pkg.as_deref(),
        strategy_name(exe_name),
        "locking_window",
        0,
    );

    start_foreground_lock(
        active_overlays,
        active_lockuis,
        unlocked_tracker,
        notif_guard,
        ev,
        exe_name,
        uwp_pkg,
        is_explorer,
    );
}

#[allow(clippy::too_many_arguments)]
fn start_foreground_lock(
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
    ev: &applock_sys::winevent::WindowEvent,
    exe_name: &str,
    uwp_pkg: Option<String>,
    is_explorer: bool,
) {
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
    let normalized_app_id = exe_name.to_ascii_lowercase();

    hide_window(ev.hwnd);
    let mut hidden_hwnds = if is_explorer {
        Vec::new()
    } else {
        hide_process_windows(ev.pid)
    };
    if !hidden_hwnds.contains(&ev.hwnd) {
        hidden_hwnds.push(ev.hwnd);
    }

    {
        let Ok(mut guard) = active_overlays.lock() else {
            return;
        };
        if try_attach_to_active_overlay(
            &mut guard,
            ev.pid,
            ev.hwnd,
            &normalized_app_id,
            is_explorer,
        ) {
            return;
        }
        guard.insert(
            ev.hwnd,
            ActiveOverlay {
                pid: ev.pid,
                app_id: normalized_app_id,
                is_explorer,
                pipe_name: pipe_name.clone(),
                last_rect: rect,
                hidden_hwnds,
                extra_pids: Vec::new(),
            },
        );
    }

    let mut matched_keys = vec![exe_name.to_string()];
    if let Some(pkg) = uwp_pkg {
        matched_keys.push(pkg);
    }
    if !is_explorer {
        if let Ok(mut g) = notif_guard.lock() {
            for key in &matched_keys {
                g.mask_app(key);
            }
        }
    }

    let overlays_clone = Arc::clone(active_overlays);
    let lockuis_clone = Arc::clone(active_lockuis);
    let unlocked_clone = Arc::clone(unlocked_tracker);
    let notifs_clone = Arc::clone(notif_guard);
    let display_name = if is_explorer {
        "File Explorer".to_string()
    } else {
        exe_name
            .strip_suffix(".exe")
            .unwrap_or(exe_name)
            .to_string()
    };
    let hwnd = ev.hwnd;
    let pid = ev.pid;

    let spawned = thread::Builder::new()
        .name("applock-prompt".to_string())
        .spawn(move || {
            handle_background_window_lock(
                pid,
                hwnd,
                is_explorer,
                &display_name,
                &matched_keys,
                &pipe_name,
                &overlays_clone,
                &lockuis_clone,
                &unlocked_clone,
                &notifs_clone,
            );
        });

    if spawned.is_err() {
        if is_explorer {
            close_app_window_hwnd(hwnd);
        } else {
            hide_window(hwnd);
        }
        if let Ok(mut guard) = active_overlays.lock() {
            guard.remove(&hwnd);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockUiOutcome {
    Unlocked,
    Cancelled,
    DuplicateSession,
    UnexpectedExit,
}

const fn classify_lockui_exit(code: Option<i32>) -> LockUiOutcome {
    match code {
        Some(0) => LockUiOutcome::Unlocked,
        Some(2) => LockUiOutcome::Cancelled,
        Some(3) => LockUiOutcome::DuplicateSession,
        _ => LockUiOutcome::UnexpectedExit,
    }
}

fn wake_result_pipe(pipe_name: &str) {
    if let Ok(client) = PipeClient::connect(pipe_name, 50) {
        let _ = client.write_frame(&[]);
    }
}

fn spawn_result_pipe_listener<F>(pipe_name: &str, stop_flag: &Arc<AtomicBool>, on_unlocked: F)
where
    F: FnOnce() + Send + 'static,
{
    let pipe_owned = pipe_name.to_string();
    let stop = Arc::clone(stop_flag);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<bool>(1);
    let spawn_res = thread::Builder::new()
        .name("applock-result-pipe".to_string())
        .spawn(move || {
            let Ok(server) = PipeServer::create(&pipe_owned) else {
                let _ = ready_tx.send(false);
                return;
            };
            let _ = ready_tx.send(true);
            let mut callback = Some(on_unlocked);
            while !stop.load(Ordering::Acquire) {
                if server.accept().is_err() {
                    continue;
                }
                if stop.load(Ordering::Acquire) {
                    server.disconnect();
                    break;
                }
                if let Ok(frame) = server.read_frame() {
                    if let Ok(Response::Ack { ok: true, .. }) = Response::decode(&frame) {
                        if let Some(cb) = callback.take() {
                            cb();
                        }
                        server.disconnect();
                        break;
                    }
                }
                server.disconnect();
            }
        });
    if spawn_res.is_ok() {
        let _ = ready_rx.recv();
    }
}

fn spawn_lockui_and_wait<F>(
    pid: u32,
    display_name: &str,
    rect: Option<WindowRect>,
    pipe_name: &str,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    on_preexit_unlocked: F,
) -> Option<LockUiOutcome>
where
    F: FnOnce() + Send + 'static,
{
    let result_pipe = make_result_pipe_name(pid);
    let stop_flag = Arc::new(AtomicBool::new(false));
    spawn_result_pipe_listener(&result_pipe, &stop_flag, on_preexit_unlocked);

    let lockui = resolve_lockui_path();
    let mut cmd = Command::new(lockui);
    cmd.args([
        "--app",
        display_name,
        "--pid",
        &pid.to_string(),
        "--overlay-pipe",
        pipe_name,
        "--result-pipe",
        &result_pipe,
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
        stop_flag.store(true, Ordering::Release);
        wake_result_pipe(&result_pipe);
        return None;
    };
    let child_pid = child.id();
    if let Ok(mut list) = active_lockuis.lock() {
        list.push(child_pid);
    }
    let code = child.wait().ok().and_then(|s| s.code());
    stop_flag.store(true, Ordering::Release);
    wake_result_pipe(&result_pipe);
    if let Ok(mut list) = active_lockuis.lock() {
        list.retain(|&p| p != child_pid);
    }
    Some(classify_lockui_exit(code))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockFinishAction {
    Unlock,
    UserCancelled,
    LockUiUnavailable,
}

#[allow(clippy::too_many_arguments)]
fn unlock_active_instance(
    pid: u32,
    primary_hwnd: isize,
    is_explorer: bool,
    matched_keys: &[String],
    hidden_hwnds: &[isize],
    extra_pids: &[u32],
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let mut all_hwnds = hidden_hwnds.to_vec();
    if primary_hwnd != 0 && !all_hwnds.contains(&primary_hwnd) {
        all_hwnds.push(primary_hwnd);
    }
    let start_key = query_process_start_key(pid).unwrap_or(0);
    if let Ok(mut tracker) = unlocked_tracker.lock() {
        tracker.mark_unlocked_with_key(
            pid,
            start_key,
            is_explorer,
            &all_hwnds,
            matched_keys.to_vec(),
        );
    }
    if !is_explorer {
        if let Ok(mut g) = notif_guard.lock() {
            for key in matched_keys {
                g.unmask_app(key);
            }
        }
        // Resume helper/child processes first, root process last.
        for &ep in extra_pids.iter().rev() {
            if ep != 0 && ep != pid {
                let _ = resume_process(ep);
            }
        }
        if pid != 0 {
            let _ = resume_process(pid);
        }
    }
    show_process_windows(hidden_hwnds);
    let focus_hwnd = if primary_hwnd != 0 {
        primary_hwnd
    } else {
        hidden_hwnds.first().copied().unwrap_or(0)
    };
    if focus_hwnd != 0 {
        show_and_focus_window(focus_hwnd);
    }
}

fn cancel_active_instance(
    pid: u32,
    primary_hwnd: isize,
    is_explorer: bool,
    hidden_hwnds: Vec<isize>,
    extra_pids: &[u32],
) {
    let mut all_hwnds = hidden_hwnds;
    if primary_hwnd != 0 && !all_hwnds.contains(&primary_hwnd) {
        all_hwnds.push(primary_hwnd);
    }
    if is_explorer {
        for h in all_hwnds {
            close_app_window_hwnd(h);
        }
        return;
    }
    notify_service_cancel(pid);
    if !is_protected_shell_pid(pid) {
        graceful_close_then_terminate(pid, &all_hwnds, 3000);
    }
    for &ep in extra_pids {
        if !is_protected_shell_pid(ep) {
            graceful_close_then_terminate(ep, &[], 0);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_session_unlock(
    overlay_key: isize,
    pid: u32,
    primary_hwnd: isize,
    is_explorer: bool,
    matched_keys: &[String],
    unlock_committed: &AtomicBool,
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    if unlock_committed.swap(true, Ordering::AcqRel) {
        return;
    }
    // Peek overlay details first so we mark UnlockedTracker BEFORE removing the overlay entry.
    let (hidden_hwnds, extra_pids) = active_overlays
        .lock()
        .ok()
        .and_then(|guard| {
            guard
                .get(&overlay_key)
                .map(|entry| (entry.hidden_hwnds.clone(), entry.extra_pids.clone()))
        })
        .unwrap_or_default();
    unlock_active_instance(
        pid,
        primary_hwnd,
        is_explorer,
        matched_keys,
        &hidden_hwnds,
        &extra_pids,
        unlocked_tracker,
        notif_guard,
    );
    if !is_explorer {
        let start_key = query_process_start_key(pid).unwrap_or(0);
        if let Ok(mut tracker) = unlocked_tracker.lock() {
            for &ep in &extra_pids {
                if ep != 0 && ep != pid {
                    let e_key = query_process_start_key(ep).unwrap_or(start_key);
                    tracker.mark_unlocked_with_key(
                        ep,
                        e_key,
                        false,
                        &hidden_hwnds,
                        matched_keys.to_vec(),
                    );
                }
            }
        }
    }
    if let Ok(mut guard) = active_overlays.lock() {
        guard.remove(&overlay_key);
    }
    let primary_exe = matched_keys.first().map_or("<unknown>", String::as_str);
    emit_agent_diag(
        "finish_lock",
        pid,
        primary_exe,
        None,
        strategy_name(primary_exe),
        "unlocked",
        0,
    );
}

#[allow(clippy::too_many_arguments)]
fn finish_active_lock(
    overlay_key: isize,
    pid: u32,
    primary_hwnd: isize,
    is_explorer: bool,
    matched_keys: &[String],
    action: LockFinishAction,
    unlock_committed: &AtomicBool,
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    if matches!(action, LockFinishAction::Unlock) {
        commit_session_unlock(
            overlay_key,
            pid,
            primary_hwnd,
            is_explorer,
            matched_keys,
            unlock_committed,
            active_overlays,
            unlocked_tracker,
            notif_guard,
        );
        return;
    }
    let removed = active_overlays
        .lock()
        .ok()
        .and_then(|mut guard| guard.remove(&overlay_key));
    let (hidden_hwnds, extra_pids) = removed.map_or((Vec::new(), Vec::new()), |entry| {
        (entry.hidden_hwnds, entry.extra_pids)
    });
    let primary_exe = matched_keys.first().map_or("<unknown>", String::as_str);

    match action {
        LockFinishAction::Unlock => {}
        LockFinishAction::LockUiUnavailable => {
            emit_agent_diag(
                "lockui_spawn_failed",
                pid,
                primary_exe,
                None,
                strategy_name(primary_exe),
                "kept_blocked_notified",
                0,
            );
            show_user_notice(
                "AppLock",
                "Lock screen failed to open after 3 retries. The app remains blocked.",
            );
        }
        LockFinishAction::UserCancelled => {
            emit_agent_diag(
                "finish_lock",
                pid,
                primary_exe,
                None,
                strategy_name(primary_exe),
                "cancelled_closing",
                0,
            );
            cancel_active_instance(pid, primary_hwnd, is_explorer, hidden_hwnds, &extra_pids);
        }
    }
}

const LOCKUI_MAX_RAPID_FAILURES: u8 = 3;
const LOCKUI_RAPID_FAIL_MS: u64 = 50;

fn next_lockui_crash_action(
    rapid_failures: &mut u8,
    spawn_failed: bool,
    elapsed: Duration,
) -> Option<LockFinishAction> {
    if spawn_failed || elapsed < Duration::from_millis(LOCKUI_RAPID_FAIL_MS) {
        *rapid_failures = rapid_failures.saturating_add(1);
        if *rapid_failures >= LOCKUI_MAX_RAPID_FAILURES {
            return Some(LockFinishAction::LockUiUnavailable);
        }
    } else {
        *rapid_failures = 0;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn run_lockui_retry_loop(
    pid: u32,
    overlay_key: isize,
    primary_hwnd: isize,
    is_explorer: bool,
    display_name: &str,
    matched_keys: &[String],
    rect: Option<WindowRect>,
    pipe_name: &str,
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    let mut rapid_failures = 0_u8;
    let unlock_committed = Arc::new(AtomicBool::new(false));
    let finish = |action| {
        finish_active_lock(
            overlay_key,
            pid,
            primary_hwnd,
            is_explorer,
            matched_keys,
            action,
            &unlock_committed,
            active_overlays,
            unlocked_tracker,
            notif_guard,
        );
    };
    loop {
        let started = Instant::now();
        let keys_cb = matched_keys.to_vec();
        let committed_cb = Arc::clone(&unlock_committed);
        let overlays_cb = Arc::clone(active_overlays);
        let tracker_cb = Arc::clone(unlocked_tracker);
        let notifs_cb = Arc::clone(notif_guard);
        let outcome = spawn_lockui_and_wait(
            pid,
            display_name,
            rect,
            pipe_name,
            active_lockuis,
            move || {
                commit_session_unlock(
                    overlay_key,
                    pid,
                    primary_hwnd,
                    is_explorer,
                    &keys_cb,
                    &committed_cb,
                    &overlays_cb,
                    &tracker_cb,
                    &notifs_cb,
                );
            },
        );
        match outcome {
            Some(LockUiOutcome::Unlocked) => {
                finish(LockFinishAction::Unlock);
                return;
            }
            Some(LockUiOutcome::Cancelled) => {
                finish(LockFinishAction::UserCancelled);
                return;
            }
            Some(LockUiOutcome::DuplicateSession) => {
                return;
            }
            None | Some(LockUiOutcome::UnexpectedExit) => {
                if !is_explorer && !is_pid_alive_any(pid) {
                    queue_service_relock(pid, matched_keys);
                    let _ = active_overlays.lock().map(|mut g| g.remove(&overlay_key));
                    return;
                }
                if let Some(action) = next_lockui_crash_action(
                    &mut rapid_failures,
                    outcome.is_none(),
                    started.elapsed(),
                ) {
                    finish(action);
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_background_window_lock(
    pid: u32,
    hwnd: isize,
    is_explorer: bool,
    display_name: &str,
    matched_keys: &[String],
    pipe_name: &str,
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    run_lockui_retry_loop(
        pid,
        hwnd,
        hwnd,
        is_explorer,
        display_name,
        matched_keys,
        None,
        pipe_name,
        active_overlays,
        active_lockuis,
        unlocked_tracker,
        notif_guard,
    );
}

#[allow(clippy::too_many_arguments)]
fn handle_locked_process(
    pid: u32,
    overlay_key: isize,
    display_name: &str,
    matched_keys: &[String],
    rect: Option<WindowRect>,
    pipe_name: &str,
    active_overlays: &Arc<Mutex<HashMap<isize, ActiveOverlay>>>,
    active_lockuis: &Arc<Mutex<Vec<u32>>>,
    unlocked_tracker: &Arc<Mutex<UnlockedTracker>>,
    notif_guard: &Arc<Mutex<NotificationPrivacyGuard>>,
) {
    run_lockui_retry_loop(
        pid,
        overlay_key,
        0,
        false,
        display_name,
        matched_keys,
        rect,
        pipe_name,
        active_overlays,
        active_lockuis,
        unlocked_tracker,
        notif_guard,
    );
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

fn query_service_pid_unlocked(pid: u32, app_id: &str) -> LockDecision {
    if pid == 0 {
        return LockDecision::Locked;
    }
    let mut nonce = [0_u8; 16];
    if fill_random(&mut nonce).is_err() {
        return LockDecision::Locked;
    }
    let Ok(frame) = (Request::QueryPidUnlocked {
        nonce,
        pid,
        app_id: app_id.to_string(),
    })
    .encode() else {
        return LockDecision::Locked;
    };
    let Ok(client) = PipeClient::connect(PIPE_NAME, 200) else {
        return LockDecision::Locked;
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
    fn lockui_crash_recovery_retries_and_fails_closed_after_rapid_crashes() {
        let mut rapid = 0_u8;
        assert_eq!(
            next_lockui_crash_action(&mut rapid, false, Duration::from_millis(10)),
            None
        );
        assert_eq!(
            next_lockui_crash_action(&mut rapid, false, Duration::from_millis(200)),
            None
        );
        assert_eq!(rapid, 0);
        for _ in 0..2 {
            assert_eq!(
                next_lockui_crash_action(&mut rapid, true, Duration::from_millis(0)),
                None
            );
        }
        assert_eq!(
            next_lockui_crash_action(&mut rapid, true, Duration::from_millis(0)),
            Some(LockFinishAction::LockUiUnavailable)
        );
    }

    #[test]
    fn relock_on_window_hide_clears_unlocked_pid() {
        let mut tracker = UnlockedTracker::default();
        tracker.mark_unlocked(4242, false, &[101], vec!["whatsapp.exe".to_string()]);
        tracker.mark_unlocked(9999, false, &[202], vec!["notepad.exe".to_string()]);
        assert!(tracker.is_unlocked(4242, 101, false));
        assert!(tracker.relock_pid(4242).is_some());
        assert!(!tracker.is_unlocked(4242, 101, false));
        assert!(tracker.is_unlocked(9999, 202, false));
    }

    #[test]
    fn prune_invisible_relocks_closed_or_cloaked_windows_and_explorer() {
        let mut tracker = UnlockedTracker::default();
        tracker.mark_unlocked(111, false, &[10], vec!["whatsapp.exe".to_string()]);
        tracker.mark_unlocked(222, false, &[20], vec!["notepad.exe".to_string()]);
        tracker.mark_unlocked(333, true, &[30, 31], vec!["explorer.exe".to_string()]);

        // Simulate window 10 (WhatsApp) and Explorer window 30 being hidden/cloaked.
        let expired = tracker.prune_invisible(|h| h == 20 || h == 31, |_| true);
        assert_eq!(expired, vec![(111, vec!["whatsapp.exe".to_string()])]);
        assert!(!tracker.is_unlocked(111, 10, false));
        assert!(tracker.is_unlocked(222, 20, false));
        assert!(!tracker.is_unlocked(333, 30, true));
        assert!(tracker.is_unlocked(333, 31, true));
    }

    #[test]
    fn start_key_prevents_pid_reuse_unlock_leak_and_session_lock_clears_all() {
        let mut tracker = UnlockedTracker::default();
        tracker.mark_unlocked_with_key(4040, 100_001, false, &[10], vec!["notepad.exe".into()]);
        assert!(tracker.is_unlocked_with_key(4040, 100_001, 10, false));
        // Same PID reused with a different creation timestamp must NOT stay unlocked.
        assert!(!tracker.is_unlocked_with_key(4040, 200_002, 11, false));

        tracker.mark_unlocked_with_key(5050, 300_003, false, &[20], vec!["mspaint.exe".into()]);
        let cleared = tracker.invalidate_all();
        assert_eq!(cleared.len(), 1);
        assert!(!tracker.is_unlocked_with_key(5050, 300_003, 20, false));
    }

    #[test]
    fn should_skip_exe_protects_shell_and_self_only() {
        assert!(should_skip_exe("applock-lockui.exe"));
        assert!(should_skip_exe("applock-manager.exe"));
        assert!(should_skip_exe("ApplicationFrameHost.exe"));
        assert!(should_skip_exe("svchost.exe"));
        assert!(should_skip_exe("RuntimeBroker.exe"));
        assert!(should_skip_exe("TextInputHost.exe"));
        assert!(!should_skip_exe("explorer.exe"));
        assert!(!should_skip_exe("whatsapp.exe"));
        assert!(!should_skip_exe("notepad.exe"));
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

    #[test]
    fn path_is_same_or_subpath_handles_nested_and_rejects_siblings() {
        assert!(path_is_same_or_subpath(
            r"D:\Private\Tax\",
            r"d:\private\tax"
        ));
        assert!(path_is_same_or_subpath(
            r"D:\Private\Tax\2025\Q1",
            r"D:\Private\Tax"
        ));
        assert!(!path_is_same_or_subpath(
            r"D:\Private\Tax2",
            r"D:\Private\Tax"
        ));
        assert!(path_is_same_or_subpath(r"C:\Sub", r"C:\"));
    }

    #[test]
    fn explorer_folder_tracker_waits_for_last_window_and_cancels_on_reopen() {
        let vault = vec![
            VaultPathInfo {
                path: r"D:\Vault\Secret".to_string(),
                is_dir: true,
                locked: false,
                hidden_mode: false,
                relock_code: 0,
                unlock_policy: applock_ipc::VaultUnlockPolicy::AllowHello,
                relock_error: String::new(),
            },
            VaultPathInfo {
                path: r"D:\Vault\movie.mp4".to_string(),
                is_dir: false,
                locked: false,
                hidden_mode: false,
                relock_code: 5,
                unlock_policy: applock_ipc::VaultUnlockPolicy::AllowHello,
                relock_error: String::new(),
            },
        ];
        let win_root = ExplorerWindowSnapshot {
            hwnd: 101,
            title: "Secret - File Explorer".to_string(),
            address_paths: vec![r"D:\Vault\Secret".to_string()],
        };
        let win_sub = ExplorerWindowSnapshot {
            hwnd: 102,
            title: "2025".to_string(),
            address_paths: vec![r"D:\Vault\Secret\2025".to_string()],
        };
        let t0 = Instant::now();
        let mut tracker = ExplorerFolderTracker::default();

        // Two open windows (parent + subfolder) -> closing root still keeps subfolder active.
        assert_eq!(
            tracker.reconcile(&[win_root, win_sub.clone()], &vault, t0),
            None
        );
        assert_eq!(
            tracker.reconcile(&[win_sub], &vault, t0 + Duration::from_secs(1)),
            None
        );

        // Last window closes -> arms 3s relock countdown.
        let delay = tracker.reconcile(&[], &vault, t0 + Duration::from_secs(2));
        assert_eq!(delay, Some(Duration::from_secs(3)));

        // Reopening within 3s cancels the countdown cleanly.
        let win_reopened = ExplorerWindowSnapshot {
            hwnd: 103,
            title: "Secret".to_string(),
            address_paths: vec![r"D:\Vault\Secret".to_string()],
        };
        assert_eq!(
            tracker.reconcile(&[win_reopened], &vault, t0 + Duration::from_secs(3)),
            None
        );
        let (due_reopened, _) = tracker.pop_due(t0 + Duration::from_secs(6));
        assert!(due_reopened.is_empty());

        // Close again and let full 3 seconds elapse -> emits relock path.
        assert_eq!(
            tracker.reconcile(&[], &vault, t0 + Duration::from_secs(7)),
            Some(Duration::from_secs(3))
        );
        let (due_early, _) = tracker.pop_due(t0 + Duration::from_secs(9));
        assert!(due_early.is_empty());
        let (due_final, rem) = tracker.pop_due(t0 + Duration::from_secs(10));
        assert_eq!(due_final, vec![r"D:\Vault\Secret".to_string()]);
        assert_eq!(rem, None);
    }

    #[test]
    fn auxiliary_window_hide_does_not_relock_live_visible_app() {
        let mut tracker = UnlockedTracker::default();
        let t0 = Instant::now();
        tracker.mark_unlocked_with_key_at(
            8080,
            12_345,
            false,
            &[1001],
            vec!["discord.exe".to_string()],
            t0,
        );
        let after_settle = t0 + UNLOCK_SETTLE_DURATION + Duration::from_millis(50);
        // Untracked popup/tooltip HWND 9999 closing must NOT relock while app still has visible windows.
        assert_eq!(
            tracker.handle_window_hide(9999, 8080, after_settle, |_| true),
            None
        );
        assert!(tracker.is_unlocked(8080, 1001, false));

        // Even closing tracked HWND 1001 during splash->main transition stays unlocked if another visible HWND exists.
        assert_eq!(
            tracker.handle_window_hide(1001, 8080, after_settle, |_| true),
            None
        );
        assert!(tracker.is_unlocked(8080, 1002, false));

        // Once the final tracked window closes AND no visible window remains for the PID, relock cleanly.
        assert_eq!(
            tracker.handle_window_hide(1002, 8080, after_settle, |_| false),
            Some(vec!["discord.exe".to_string()])
        );
        assert!(!tracker.is_unlocked(8080, 1002, false));
    }

    #[test]
    fn prune_invisible_respects_post_unlock_settle_window() {
        let mut tracker = UnlockedTracker::default();
        let t0 = Instant::now();
        tracker.mark_unlocked_with_key_at(
            9090,
            55_555,
            false,
            &[2001],
            vec!["obsidian.exe".to_string()],
            t0,
        );
        // Immediately after unlock, ShowWindowAsync may not have completed on frame 1.
        let early = tracker.prune_invisible_at(
            t0 + Duration::from_millis(200),
            |_| false,
            |_| true,
            |_| false,
        );
        assert!(early.is_empty());
        assert!(tracker.is_unlocked(9090, 2001, false));

        // After settle window, if all windows are invisible/closed, it relocks.
        let late = tracker.prune_invisible_at(
            t0 + UNLOCK_SETTLE_DURATION + Duration::from_millis(100),
            |_| false,
            |_| true,
            |_| false,
        );
        assert_eq!(late, vec![(9090, vec!["obsidian.exe".to_string()])]);
    }

    #[test]
    fn duplicate_session_guard_and_parent_unlock_prevent_reprompt() {
        assert_eq!(
            classify_lockui_exit(Some(3)),
            LockUiOutcome::DuplicateSession
        );

        // Single-session deduplication blocks duplicate PID, child PID, and same non-explorer app_id.
        let mut overlays = HashMap::new();
        overlays.insert(
            -100_isize,
            ActiveOverlay {
                pid: 100,
                app_id: "msedge.exe".to_string(),
                is_explorer: false,
                pipe_name: r"\\.\pipe\test".to_string(),
                last_rect: WindowRect {
                    x: 0,
                    y: 0,
                    width: 420,
                    height: 300,
                },
                hidden_hwnds: vec![11],
                extra_pids: Vec::new(),
            },
        );
        assert!(try_attach_to_active_overlay(
            &mut overlays,
            100,
            12,
            "msedge.exe",
            false
        ));
        assert!(try_attach_to_active_overlay(
            &mut overlays,
            101,
            13,
            "msedge.exe",
            false
        ));
        assert_eq!(overlays[&-100_isize].extra_pids, vec![101]);
        assert_eq!(overlays[&-100_isize].hidden_hwnds, vec![11, 12, 13]);
        assert!(!try_attach_to_active_overlay(
            &mut overlays,
            200,
            21,
            "notepad.exe",
            false
        ));

        // Unlocked parent propagates to child PID without re-prompting.
        let mut tracker = UnlockedTracker::default();
        let t0 = Instant::now();
        tracker.mark_unlocked_with_key_at(
            500,
            10_000,
            false,
            &[50],
            vec!["discord.exe".to_string()],
            t0,
        );
        assert!(tracker.is_unlocked_or_parent_with_key(501, 500, 10_001, 51, false));
        assert!(tracker.is_unlocked_with_key(501, 10_001, 51, false));

        // Untracked popup hide stays ignored during POST_UNLOCK_UNTRACKED_COOLDOWN.
        assert_eq!(
            tracker.handle_window_hide(
                999,
                500,
                t0 + UNLOCK_SETTLE_DURATION + Duration::from_millis(100),
                |_| false
            ),
            None
        );

        // Idempotent pre-exit unlock commit runs once and moves entry from active_overlays -> UnlockedTracker.
        let committed = AtomicBool::new(false);
        let active_overlays = Arc::new(Mutex::new(overlays));
        let tracker_arc = Arc::new(Mutex::new(UnlockedTracker::default()));
        let notifs = Arc::new(Mutex::new(NotificationPrivacyGuard::default()));
        commit_session_unlock(
            -100,
            100,
            11,
            false,
            &["msedge.exe".to_string()],
            &committed,
            &active_overlays,
            &tracker_arc,
            &notifs,
        );
        assert!(committed.load(Ordering::Acquire));
        assert!(active_overlays.lock().is_ok_and(|g| !g.contains_key(&-100)));
        assert!(tracker_arc
            .lock()
            .is_ok_and(|mut g| g.is_unlocked(100, 11, false)));
    }
}
