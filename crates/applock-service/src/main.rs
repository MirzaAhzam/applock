//! `AppLock` Windows service binary: ETW launch interception, named-pipe IPC, Argon2id auth, and DPAPI config.

use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use applock_core::activity::{ActivityEntry, ActivityLog};
use applock_core::auth::{hash_secret, verify_secret};
use applock_core::authenticator::{
    apply_auth_outcome, is_hello_blocked_for_app, is_hello_blocked_for_path,
    verify_hello_against_config, verify_secret_against_hashes, AuthMethod, AuthTarget,
    HelloAlgorithm, HelloKeyStatus, HelloRegistration, VerifyReject,
};
use applock_core::config::{
    append_tamper_event, clear_vault_journal, load_with_marker, read_vault_journal, save_atomic,
    write_vault_journal, AppConfig, ConfigLoadOutcome, LockedPath, RelockPolicy, VaultJournalOp,
};
use applock_core::diagnostics::{now_unix_ms, DiagnosticLog, DiagnosticRecord};
use applock_core::rules::{
    classify_app, is_critical_system_app, uwp_package_prefix_from_path, AppCategory, LockMode,
    LockedApp, RuleEngine, MULTIPROCESS_RUNTIME_MARKERS,
};
use applock_ipc::{
    Request, Response, VaultPathInfo, HELLO_OUTCOME_CANCELLED_OR_ERROR, HELLO_OUTCOME_SIGNED,
};
use applock_sys::crypto::fill_random;
use applock_sys::etw::EtwSession;
use applock_sys::pipe::{
    verify_authenticode_signature, ClientIdentity, PipeServer, EVENT_PIPE_NAME, PIPE_NAME,
};
use applock_sys::process::{
    collect_process_tree, current_cpu_time_100ns, current_private_memory_bytes, is_process_alive,
    is_process_suspended, launch_hidden_command, peak_commit_memory_bytes, query_image_path,
    query_parent_pid, query_process_start_key, resume_process, suspend_process, terminate_process,
    wait_process_exit,
};
use applock_sys::scm::{
    register_power_or_session_lock_handler, run_as_windows_service, ScmOutcome,
};
use applock_sys::security::{
    clear_install_marker, has_install_marker, set_install_marker, verify_and_repair_dir_acl,
};
use applock_sys::timer::{wait_event_or_timer, SyncEvent, WaitOutcome, WaitableTimer};
#[cfg(test)]
use applock_sys::vault_acl::quick_lock_path_reversible;
use applock_sys::vault_acl::{
    access_check_standard_user, canonicalize_lock_path, capture_sddl_and_attrs,
    enable_vault_privileges, has_applock_deny_ace, is_applock_deny_sddl, normalize_target_path,
    path_exists_privileged, quick_lock_path_verified_with_mode, quick_unlock_path_verified,
    VaultAclError, VaultErrorKind,
};

#[derive(Debug, Clone)]
struct PendingProcess {
    pid: u32,
    start_key: u64,
    strategy: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct SuspendTrackedEntry {
    start_key: u64,
    count: u32,
}

#[derive(Debug, Clone)]
struct UnlockedInstance {
    root_pid: u32,
    start_key: u64,
    tree_pids: HashSet<u32>,
}

struct VaultTimerSchedule {
    deadlines: HashMap<String, (String, Instant)>,
    relock_all_requested: bool,
}

struct VaultTimerHub {
    wake_event: Option<SyncEvent>,
    schedule: Mutex<VaultTimerSchedule>,
}

impl VaultTimerHub {
    fn new() -> Self {
        Self {
            wake_event: SyncEvent::new().ok(),
            schedule: Mutex::new(VaultTimerSchedule {
                deadlines: HashMap::new(),
                relock_all_requested: false,
            }),
        }
    }

    fn signal_wake(&self) {
        if let Some(ev) = &self.wake_event {
            ev.signal();
        }
    }

    fn schedule_or_clear(
        &self,
        path: &str,
        is_dir: bool,
        policy: RelockPolicy,
        locked: bool,
        now: Instant,
    ) {
        let key = path.to_ascii_lowercase();
        if let Ok(mut guard) = self.schedule.lock() {
            if locked {
                guard.deadlines.remove(&key);
            } else if let Some(secs) = policy.normalize_for(is_dir).delay_secs() {
                let deadline = now + Duration::from_secs(secs);
                guard.deadlines.insert(key, (path.to_string(), deadline));
            } else {
                guard.deadlines.remove(&key);
            }
        }
        self.signal_wake();
    }

    fn request_relock_all(&self) {
        if let Ok(mut guard) = self.schedule.lock() {
            guard.relock_all_requested = true;
            guard.deadlines.clear();
        }
        self.signal_wake();
    }

    fn request_clear_only(&self) {
        if let Ok(mut guard) = self.schedule.lock() {
            guard.deadlines.clear();
        }
        self.signal_wake();
    }

    fn schedule_retry(&self, path: &str, delay: Duration, now: Instant) {
        let key = path.to_ascii_lowercase();
        if let Ok(mut guard) = self.schedule.lock() {
            guard.deadlines.insert(key, (path.to_string(), now + delay));
        }
        self.signal_wake();
    }

    fn pop_due_and_next_delay(&self, now: Instant) -> (bool, Vec<String>, Option<Duration>) {
        let Ok(mut guard) = self.schedule.lock() else {
            return (false, Vec::new(), None);
        };
        let relock_all = guard.relock_all_requested;
        guard.relock_all_requested = false;
        let mut expired = Vec::new();
        guard.deadlines.retain(|_, (path, deadline)| {
            if *deadline <= now {
                expired.push(path.clone());
                false
            } else {
                true
            }
        });
        let next_delay = guard
            .deadlines
            .values()
            .map(|(_, d)| d.saturating_duration_since(now))
            .min();
        (relock_all, expired, next_delay)
    }
}

struct PendingHelloChallenge {
    sid: String,
    target_pid: u32,
    expires_at_unix_secs: u64,
}

const HELLO_CHALLENGE_TTL_SECS: u64 = 60;
const MAX_PENDING_HELLO_CHALLENGES: usize = 64;
const HELLO_BEGIN_WINDOW_SECS: u64 = 10;
const HELLO_BEGIN_MAX_ATTEMPTS: usize = 8;
const MAX_HELLO_DIAG_RETURN: usize = 40;

struct ServiceState {
    config_path: PathBuf,
    config: AppConfig,
    rules: RuleEngine,
    activity: ActivityLog,
    service_diag: DiagnosticLog,
    agent_diag: DiagnosticLog,
    tamper_locked: bool,
    pending_pids: HashMap<String, Vec<PendingProcess>>,
    suspend_counts: HashMap<u32, SuspendTrackedEntry>,
    unlocked_instances: HashMap<String, Vec<UnlockedInstance>>,
    multiprocess_dir_cache: HashMap<String, bool>,
    relock_errors: HashMap<String, String>,
    hello_challenges: HashMap<[u8; 32], PendingHelloChallenge>,
    hello_begin_history: HashMap<String, Vec<u64>>,
    vault_timer: Arc<VaultTimerHub>,
}

impl ServiceState {
    fn is_configured(&self) -> bool {
        self.tamper_locked || self.config.pin_hash.is_some() || self.config.password_hash.is_some()
    }

    fn should_lock_app(&self, app_id: &str, now_unix: u64) -> bool {
        if !self.is_configured() || is_critical_system_app(app_id) {
            return false;
        }
        self.rules.should_lock(app_id, now_unix)
    }

    fn suspend_count_for(&self, pid: u32) -> Option<u32> {
        self.suspend_counts.get(&pid).map(|e| e.count)
    }

    fn suspend_tracked(&mut self, pid: u32) -> Result<u32, u32> {
        let start_key = query_process_start_key(pid).unwrap_or(0);
        if let Some(existing) = self.suspend_counts.get(&pid) {
            if existing.count > 0 && existing.start_key == start_key {
                // Never stack multiple NtSuspendProcess calls on the same live process instance.
                return Ok(existing.count);
            }
        }
        match suspend_process(pid) {
            Ok(()) => {
                let entry = SuspendTrackedEntry {
                    start_key,
                    count: 1,
                };
                self.suspend_counts.insert(pid, entry);
                Ok(1)
            }
            Err(e) => Err(e.code),
        }
    }

    fn resume_tracked_all(&mut self, pid: u32) -> (u32, u32) {
        let Some(entry) = self.suspend_counts.remove(&pid) else {
            return (0, 0);
        };
        let count = entry.count;
        if count == 0 {
            return (0, 0);
        }
        if !is_process_alive(pid)
            || (entry.start_key != 0
                && query_process_start_key(pid).is_some_and(|k| k != entry.start_key))
        {
            return (count, 0);
        }
        let mut last_err = 0_u32;
        for _ in 0..count {
            if let Err(e) = resume_process(pid) {
                last_err = e.code;
            }
        }
        (count, last_err)
    }

    fn has_unlocked_ancestor(&mut self, app_id: &str, pid: u32) -> bool {
        let parent_pid = query_parent_pid(pid).unwrap_or(0);
        let Some(list) = self.unlocked_instances.get_mut(app_id) else {
            return false;
        };
        list.retain(|inst| {
            is_process_alive(inst.root_pid)
                && (inst.start_key == 0
                    || query_process_start_key(inst.root_pid) == Some(inst.start_key))
        });
        for inst in list.iter_mut() {
            if pid == inst.root_pid
                || inst.tree_pids.contains(&pid)
                || (parent_pid != 0
                    && (parent_pid == inst.root_pid || inst.tree_pids.contains(&parent_pid)))
            {
                inst.tree_pids.insert(pid);
                return true;
            }
        }
        false
    }

    fn record_unlocked_instance(&mut self, app_id: &str, pid: u32) {
        if pid == 0 {
            return;
        }
        let key = app_id.to_ascii_lowercase();
        let start_key = query_process_start_key(pid).unwrap_or(0);
        let mut tree_pids = HashSet::new();
        for p in collect_process_tree(pid) {
            tree_pids.insert(p);
        }
        tree_pids.insert(pid);
        let list = self.unlocked_instances.entry(key).or_default();
        list.retain(|inst| inst.root_pid != pid && is_process_alive(inst.root_pid));
        list.push(UnlockedInstance {
            root_pid: pid,
            start_key,
            tree_pids,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn log_diag(
        &self,
        event: &str,
        pid: u32,
        exe: &str,
        package_family: Option<String>,
        strategy: &str,
        suspend_count: Option<u32>,
        result: &str,
        win32_error: u32,
    ) {
        self.service_diag.append(&DiagnosticRecord {
            time_ms: now_unix_ms(),
            source: "service".to_string(),
            event: event.to_string(),
            pid,
            exe: exe.to_string(),
            package_family,
            strategy: strategy.to_string(),
            suspend_count,
            result: result.to_string(),
            win32_error,
        });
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
    if args.iter().any(|a| a == "--reset-tamper") {
        return run_reset_tamper();
    }
    let service_args = args.clone();
    match run_as_windows_service("AppLockService", move || {
        let _ = run_service(&service_args);
    }) {
        Ok(ScmOutcome::ServiceCompleted) => ExitCode::SUCCESS,
        Ok(ScmOutcome::NotStartedByScm) => run_service(&args),
        Err(e) => {
            eprintln!("SCM dispatcher failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_reset_tamper() -> ExitCode {
    let config_path = default_config_path();
    let log_path = tamper_log_path(&config_path);
    if let Err(e) = clear_install_marker() {
        eprintln!("Failed to clear install marker (run as Administrator): {e}");
        return ExitCode::FAILURE;
    }
    let _ = std::fs::remove_file(&config_path);
    let _ = std::fs::remove_file(config_path.with_extension("bin.bak"));
    let _ = std::fs::remove_file(config_path.with_extension("bin.tmp"));
    append_tamper_event(
        &log_path,
        now_unix_secs(),
        "Admin-elevated reset completed (--reset-tamper); ready for fresh credential setup",
    );
    println!("AppLock tamper state reset. Restart AppLockService and set a new credential.");
    ExitCode::SUCCESS
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn default_config_path() -> PathBuf {
    if let Ok(program_data) = env::var("ProgramData") {
        return PathBuf::from(program_data)
            .join("AppLock")
            .join("config.bin");
    }
    PathBuf::from("config.bin")
}

fn diag_dir_from_config(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("logs"), |p| p.join("logs"))
}

fn tamper_log_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("tamper.log")
}

fn override_locked_apps(apps_override: &[String]) -> Vec<LockedApp> {
    apps_override
        .iter()
        .map(|app_id| LockedApp {
            app_id: app_id.clone(),
            mode: LockMode::Always,
            require_password_only: false,
            enabled: true,
        })
        .collect()
}

fn load_or_init_config(path: &Path, apps_override: &[String]) -> (AppConfig, bool) {
    let log_path = tamper_log_path(path);
    let now = now_unix_secs();

    // Machine-scope DPAPI detects corruption only; %ProgramData%\AppLock ACL is the real tamper barrier.
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(dir);
            match verify_and_repair_dir_acl(dir) {
                Ok(true) => append_tamper_event(
                    &log_path,
                    now,
                    "Permissive ACL detected on config directory and repaired",
                ),
                Ok(false) => {}
                Err(e) => append_tamper_event(
                    &log_path,
                    now,
                    &format!("Config directory ACL verification failed: {e}"),
                ),
            }
        }
    }

    let marker_present = match has_install_marker() {
        Ok(present) => present,
        Err(e) => {
            append_tamper_event(
                &log_path,
                now,
                &format!("Install marker check failed (failing closed): {e}"),
            );
            true
        }
    };

    match load_with_marker(path, marker_present) {
        Ok(ConfigLoadOutcome::Loaded(cfg)) => (cfg, false),
        Ok(ConfigLoadOutcome::RecoveredFromBackup(cfg)) => {
            append_tamper_event(
                &log_path,
                now,
                "Primary config.bin was corrupt or tampered; restored last-known-good backup",
            );
            (cfg, false)
        }
        Ok(ConfigLoadOutcome::FreshInstall) => {
            let cfg = AppConfig {
                pin_hash: None,
                password_hash: None,
                locked_apps: override_locked_apps(apps_override),
                ..AppConfig::default()
            };
            if save_atomic(path, &cfg).is_ok() {
                if let Err(e) = set_install_marker() {
                    append_tamper_event(
                        &log_path,
                        now,
                        &format!("Failed to write HKLM install marker: {e}"),
                    );
                }
            }
            (cfg, false)
        }
        Err(_) => {
            // Fail closed: do NOT create a fresh unlocked config when install marker exists.
            append_tamper_event(
                &log_path,
                now,
                "Config and backup missing or corrupt with install marker present; failing closed",
            );
            (
                AppConfig {
                    pin_hash: None,
                    password_hash: None,
                    locked_apps: override_locked_apps(apps_override),
                    ..AppConfig::default()
                },
                true,
            )
        }
    }
}

// Serialize Argon2id checks + lockout updates across the 4 IPC workers so concurrent requests
// cannot bypass attempt limits or trigger a 4x32 MiB Argon2 RAM spike, while keeping `state`
// unlocked during hashing so ETW/`QueryAppLocked` hot paths never stall.
static AUTH_VERIFY_LOCK: Mutex<()> = Mutex::new(());

fn verify_and_update(
    state: &Arc<Mutex<ServiceState>>,
    attempt: &[u8],
    app_id: Option<&str>,
) -> (bool, u64) {
    verify_and_update_at(state, attempt, app_id, now_unix_secs())
}

fn verify_and_update_at(
    state: &Arc<Mutex<ServiceState>>,
    attempt: &[u8],
    app_id: Option<&str>,
    now: u64,
) -> (bool, u64) {
    let Ok(_verify_guard) = AUTH_VERIFY_LOCK.lock() else {
        return (false, 30);
    };
    let (pw_hash, pin_hash) = {
        let Ok(guard) = state.lock() else {
            return (false, 30);
        };
        let rem = guard.config.lockout.remaining_secs(now);
        if rem > 0 {
            return (false, rem);
        }
        (
            guard.config.password_hash.clone(),
            guard.config.pin_hash.clone(),
        )
    };

    // Run Argon2id outside the state mutex so fast `QueryAppLocked` IPC never stalls.
    let verified = verify_secret_against_hashes(pw_hash.as_deref(), pin_hash.as_deref(), attempt);

    let Ok(mut guard) = state.lock() else {
        return (false, 30);
    };
    let target = app_id.map_or(AuthTarget::Manager, |id| AuthTarget::App {
        app_id: id.to_string(),
    });
    let ServiceState {
        config,
        rules,
        config_path,
        activity,
        ..
    } = &mut *guard;
    let decision = apply_auth_outcome(config, rules, &target, verified, now);
    if decision.allowed || decision.counts_as_failure {
        let cfg_clone = config.clone();
        let path_clone = config_path.clone();
        activity.append(&ActivityEntry {
            timestamp_unix_secs: now,
            kind: "unlock".to_string(),
            target: target.activity_target().to_string(),
            result: if decision.allowed {
                "allowed".to_string()
            } else {
                "denied".to_string()
            },
        });
        let _ = save_atomic(&path_clone, &cfg_clone);
    }
    (decision.allowed, decision.lockout_remaining_secs)
}

fn current_exe_trusted_dir_and_signed() -> (Option<PathBuf>, bool) {
    let Ok(exe) = env::current_exe() else {
        return (None, false);
    };
    let signed = verify_authenticode_signature(&exe.to_string_lossy());
    let dir = exe.parent().and_then(|d| std::fs::canonicalize(d).ok());
    (dir, signed)
}

fn authorize_pipe_client(
    identity: &ClientIdentity,
    trusted_dir: Option<&Path>,
    service_signed: bool,
    allow_e2e_client: bool,
    client_signed: impl FnOnce(&str) -> bool,
) -> Result<(), &'static str> {
    if identity.pid == 0 {
        return Err("missing_pid");
    }
    if !identity.user_sid.starts_with("S-1-") {
        return Err("missing_sid");
    }
    let Some(expected_dir) = trusted_dir else {
        return Err("service_dir_unknown");
    };
    let canon_exe =
        std::fs::canonicalize(&identity.image_path).map_err(|_| "image_unresolvable")?;
    if canon_exe.parent() != Some(expected_dir) {
        return Err("untrusted_dir");
    }
    let file_name = canon_exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .ok_or("missing_exe_name")?;
    let allowed_exe = matches!(
        file_name.as_str(),
        "applock-agent.exe" | "applock-lockui.exe" | "applock-manager.exe"
    ) || (allow_e2e_client && file_name == "applock-e2e.exe");
    if !allowed_exe {
        return Err("disallowed_executable");
    }
    if service_signed && !client_signed(&identity.image_path) {
        return Err("unsigned_client");
    }
    Ok(())
}

fn reject_unauthorized_pipe_client(
    state: &Arc<Mutex<ServiceState>>,
    server: &PipeServer,
    identity: &ClientIdentity,
    reason: &'static str,
) {
    let exe_name = Path::new(&identity.image_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");
    if let Ok(guard) = state.lock() {
        guard.log_diag(
            "ipc_auth",
            identity.pid,
            exe_name,
            None,
            "pipe_acl",
            None,
            reason,
            0x8007_0005,
        );
    }
    if let Ok(bytes) = (Response::Error {
        nonce: [0_u8; 16],
        code: 403,
    })
    .encode()
    {
        let _ = server.write_frame(&bytes);
    }
    server.disconnect();
}

fn spawn_pipe_server(state: &Arc<Mutex<ServiceState>>, allow_e2e_client: bool) {
    const PIPE_WORKERS: usize = 4;
    let (trusted_dir, service_signed) = current_exe_trusted_dir_and_signed();
    for worker_idx in 0..PIPE_WORKERS {
        let worker_state = Arc::clone(state);
        let worker_dir = trusted_dir.clone();
        let _ = thread::Builder::new()
            .name(format!("applock-ipc-{worker_idx}"))
            .spawn(move || {
                let Ok(server) = PipeServer::create(PIPE_NAME) else {
                    if worker_idx == 0 {
                        eprintln!("Warning: could not bind named pipe {PIPE_NAME}");
                    }
                    return;
                };
                loop {
                    let Ok(identity) = server.accept() else {
                        continue;
                    };
                    if let Err(reason) = authorize_pipe_client(
                        &identity,
                        worker_dir.as_deref(),
                        service_signed,
                        allow_e2e_client,
                        verify_authenticode_signature,
                    ) {
                        reject_unauthorized_pipe_client(&worker_state, &server, &identity, reason);
                        continue;
                    }
                    if let Ok(frame) = server.read_frame() {
                        let resp =
                            handle_ipc_frame_with_sid(&worker_state, &identity.user_sid, &frame);
                        if let Ok(bytes) = resp.encode() {
                            let _ = server.write_frame(&bytes);
                        }
                    }
                    server.disconnect();
                }
            });
    }
}

fn handle_set_app_locked(state: &Arc<Mutex<ServiceState>>, app_id: &str, locked: bool) -> bool {
    let normalized = app_id.trim().to_ascii_lowercase();
    if normalized.is_empty() || (locked && is_critical_system_app(&normalized)) {
        return false;
    }
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    if locked {
        if let Some(existing) = guard
            .config
            .locked_apps
            .iter_mut()
            .find(|a| a.app_id.eq_ignore_ascii_case(&normalized))
        {
            existing.enabled = true;
        } else {
            guard.config.locked_apps.push(LockedApp {
                app_id: normalized.clone(),
                mode: LockMode::Always,
                require_password_only: false,
                enabled: true,
            });
        }
    } else if let Some(existing) = guard
        .config
        .locked_apps
        .iter_mut()
        .find(|a| a.app_id.eq_ignore_ascii_case(&normalized))
    {
        // Keep unlocked apps in the protected list so Lock all / Unlock all restores them.
        existing.enabled = false;
    }
    guard.rules = RuleEngine::from_apps(&guard.config.locked_apps);
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "config".to_string(),
        target: app_id.trim().to_ascii_lowercase(),
        result: if locked { "locked" } else { "unlocked" }.to_string(),
    });
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    let ok = save_atomic(&path_clone, &cfg_clone).is_ok();
    drop(guard);
    if ok && !locked {
        resume_pending_app_by_id(state, &normalized);
    }
    ok
}

fn handle_set_app_require_password(
    state: &Arc<Mutex<ServiceState>>,
    app_id: &str,
    require_password_only: bool,
) -> bool {
    let normalized = app_id.trim().to_ascii_lowercase();
    if normalized.is_empty() || is_critical_system_app(&normalized) {
        return false;
    }
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    if let Some(existing) = guard
        .config
        .locked_apps
        .iter_mut()
        .find(|a| a.app_id.eq_ignore_ascii_case(&normalized))
    {
        existing.require_password_only = require_password_only;
    } else {
        return false;
    }
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "config".to_string(),
        target: normalized,
        result: if require_password_only {
            "password_only".to_string()
        } else {
            "allow_hello".to_string()
        },
    });
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    save_atomic(&path_clone, &cfg_clone).is_ok()
}

fn list_app_password_policies_response(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
) -> Response {
    let mut apps: Vec<String> = state
        .lock()
        .map(|g| {
            g.config
                .locked_apps
                .iter()
                .filter(|a| a.enabled && a.require_password_only)
                .map(|a| a.app_id.clone())
                .collect()
        })
        .unwrap_or_default();
    apps.sort();
    Response::LockedApps { nonce, apps }
}

fn handle_set_app_mode(state: &Arc<Mutex<ServiceState>>, app_id: &str, grace_seconds: u64) -> bool {
    let normalized = app_id.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    let mode = if grace_seconds == 0 {
        LockMode::Always
    } else {
        LockMode::Grace {
            seconds: grace_seconds,
        }
    };
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    if let Some(existing) = guard
        .config
        .locked_apps
        .iter_mut()
        .find(|a| a.app_id.eq_ignore_ascii_case(&normalized))
    {
        existing.mode = mode;
    } else {
        return false;
    }
    guard.rules = RuleEngine::from_apps(&guard.config.locked_apps);
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "config".to_string(),
        target: normalized,
        result: if grace_seconds == 0 {
            "always".to_string()
        } else {
            format!("grace_{grace_seconds}s")
        },
    });
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    save_atomic(&path_clone, &cfg_clone).is_ok()
}

fn handle_change_pin(
    state: &Arc<Mutex<ServiceState>>,
    current_secret: &[u8],
    new_secret: &[u8],
) -> (bool, u64) {
    let (allowed, rem) = verify_and_update(state, current_secret, None);
    if !allowed || new_secret.len() < 4 {
        return (false, rem);
    }
    let Ok(new_hash) = hash_secret(new_secret) else {
        return (false, 0);
    };
    let Ok(mut guard) = state.lock() else {
        return (false, 0);
    };
    guard.config.pin_hash = Some(new_hash);
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    (save_atomic(&path_clone, &cfg_clone).is_ok(), 0)
}

fn resolve_app_id(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    query_image_path(pid).ok().and_then(|p| {
        Path::new(&p)
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase)
    })
}

fn find_pending_app_id(state: &Arc<Mutex<ServiceState>>, pid: u32) -> Option<String> {
    let guard = state.lock().ok()?;
    for (app_id, list) in &guard.pending_pids {
        if list.iter().any(|p| {
            p.pid == pid
                && (p.start_key == 0 || query_process_start_key(p.pid) == Some(p.start_key))
        }) {
            return Some(app_id.clone());
        }
    }
    None
}

fn resolve_matching_app_id(state: &Arc<Mutex<ServiceState>>, pid: u32, now: u64) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let Ok(path) = query_image_path(pid) else {
        return find_pending_app_id(state, pid);
    };
    let exe_name = Path::new(&path)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    let uwp_prefix = uwp_package_prefix_from_path(&path);
    if let Ok(guard) = state.lock() {
        if let Some(ref exe) = exe_name {
            if guard.should_lock_app(exe, now) {
                return Some(exe.clone());
            }
        }
        if let Some(ref pkg) = uwp_prefix {
            if guard.should_lock_app(pkg, now) {
                return Some(pkg.clone());
            }
        }
    }
    exe_name
        .or(uwp_prefix)
        .or_else(|| find_pending_app_id(state, pid))
}

fn drain_pending_pids(state: &Arc<Mutex<ServiceState>>, app_id: &str) -> Vec<PendingProcess> {
    state
        .lock()
        .ok()
        .and_then(|mut g| g.pending_pids.remove(app_id))
        .unwrap_or_default()
}

fn push_unique_pid(out: &mut Vec<u32>, pid: u32) {
    if pid != 0 && !out.contains(&pid) {
        out.push(pid);
    }
}

/// Orders processes children-first and root `target_pid` last so UI/main threads
/// never outrun suspended helper/GPU/child processes on resume.
fn order_children_first_root_last(pids: &[u32], target_pid: u32) -> Vec<u32> {
    let mut ordered = Vec::with_capacity(pids.len() + 1);
    for &pid in pids.iter().rev() {
        if pid != target_pid {
            push_unique_pid(&mut ordered, pid);
        }
    }
    push_unique_pid(&mut ordered, target_pid);
    ordered
}

fn collect_related_pids_children_first(
    guard: &mut ServiceState,
    target_pid: u32,
    resolved_app: Option<&str>,
) -> (Vec<u32>, &'static str) {
    let mut tree = collect_process_tree(target_pid);
    let mut keys_to_drain: Vec<String> = Vec::new();
    if let Some(app_id) = resolved_app {
        keys_to_drain.push(app_id.to_ascii_lowercase());
    }
    if let Some(exe) = resolve_app_id(target_pid) {
        if !keys_to_drain.iter().any(|k| k.eq_ignore_ascii_case(&exe)) {
            keys_to_drain.push(exe);
        }
    }
    for (key, list) in &guard.pending_pids {
        if list
            .iter()
            .any(|p| p.pid == target_pid || tree.contains(&p.pid))
            && !keys_to_drain.iter().any(|k| k.eq_ignore_ascii_case(key))
        {
            keys_to_drain.push(key.clone());
        }
    }

    let mut strategy = "window_gate";
    let mut raw_pids = Vec::new();
    for key in keys_to_drain {
        if let Some(list) = guard.pending_pids.remove(&key) {
            for pending in list {
                strategy = pending.strategy;
                push_unique_pid(&mut raw_pids, pending.pid);
                if !tree.contains(&pending.pid) {
                    for sub in collect_process_tree(pending.pid) {
                        push_unique_pid(&mut tree, sub);
                    }
                }
            }
        }
    }
    for pid in tree {
        push_unique_pid(&mut raw_pids, pid);
    }
    let tracked_children: Vec<u32> = guard
        .suspend_counts
        .keys()
        .copied()
        .filter(|&sp| {
            sp == target_pid
                || raw_pids.contains(&sp)
                || query_parent_pid(sp).is_some_and(|pp| pp == target_pid || raw_pids.contains(&pp))
        })
        .collect();
    for sp in tracked_children {
        push_unique_pid(&mut raw_pids, sp);
    }
    (
        order_children_first_root_last(&raw_pids, target_pid),
        strategy,
    )
}

fn force_resume_if_kernel_suspended(pid: u32) -> (u32, u32) {
    const MAX_KERNEL_RESUME_PASSES: u32 = 4;
    if pid == 0 || pid == std::process::id() || !is_process_alive(pid) {
        return (0, 0);
    }
    let mut resumed = 0_u32;
    let mut last_err = 0_u32;
    while resumed < MAX_KERNEL_RESUME_PASSES && matches!(is_process_suspended(pid), Some(true)) {
        match resume_process(pid) {
            Ok(()) => resumed = resumed.saturating_add(1),
            Err(e) => {
                last_err = e.code;
                break;
            }
        }
    }
    (resumed, last_err)
}

fn spawn_unlock_watchdog(
    state: Arc<Mutex<ServiceState>>,
    resolved_app: Option<String>,
    target_pid: u32,
    initial_pids: Vec<u32>,
) {
    let self_pid = std::process::id();
    let has_live_target = initial_pids
        .iter()
        .copied()
        .any(|pid| pid != 0 && pid != self_pid && is_process_alive(pid));
    if !has_live_target {
        return;
    }
    let _ = thread::Builder::new()
        .name("applock-unlock-watchdog".to_string())
        .spawn(move || {
            for delay_ms in [40_u64, 160_u64] {
                thread::sleep(Duration::from_millis(delay_ms));
                let mut candidates = collect_process_tree(target_pid);
                for &pid in &initial_pids {
                    push_unique_pid(&mut candidates, pid);
                }
                let ordered = order_children_first_root_last(&candidates, target_pid);
                let live_any = ordered
                    .iter()
                    .copied()
                    .any(|pid| pid != 0 && pid != self_pid && is_process_alive(pid));
                if !live_any {
                    break;
                }
                let Ok(mut guard) = state.lock() else {
                    break;
                };
                for pid in ordered {
                    if pid == 0 || pid == self_pid || !is_process_alive(pid) {
                        continue;
                    }
                    // Skip processes that have since entered a new pending lock cycle.
                    let is_pending = guard
                        .pending_pids
                        .values()
                        .any(|list| list.iter().any(|p| p.pid == pid));
                    if is_pending {
                        continue;
                    }
                    let (tracked_cnt, tracked_err) = guard.resume_tracked_all(pid);
                    let (forced_cnt, forced_err) = force_resume_if_kernel_suspended(pid);
                    if tracked_cnt > 0 || forced_cnt > 0 || tracked_err != 0 || forced_err != 0 {
                        let code = if forced_err != 0 {
                            forced_err
                        } else {
                            tracked_err
                        };
                        guard.log_diag(
                            "unlock_watchdog",
                            pid,
                            resolved_app.as_deref().unwrap_or("<unknown>"),
                            None,
                            "watchdog_forced_resume",
                            Some(tracked_cnt.saturating_add(forced_cnt)),
                            if code == 0 {
                                "watchdog_forced_resume"
                            } else {
                                "watchdog_resume_error"
                            },
                            code,
                        );
                    }
                }
            }
        });
}

fn resume_pending_app_by_id(state: &Arc<Mutex<ServiceState>>, app_id: &str) -> bool {
    let key = app_id.trim().to_ascii_lowercase();
    if key.is_empty() {
        return true;
    }
    let pending = drain_pending_pids(state, &key);
    if pending.is_empty() {
        return true;
    }
    let mut all_pids = Vec::new();
    for p in &pending {
        for tree_pid in collect_process_tree(p.pid) {
            push_unique_pid(&mut all_pids, tree_pid);
        }
        push_unique_pid(&mut all_pids, p.pid);
    }
    let root_pid = pending.first().map_or(0, |p| p.pid);
    let ordered = order_children_first_root_last(&all_pids, root_pid);
    let mut all_ok = true;
    if let Ok(mut guard) = state.lock() {
        for &pid in &ordered {
            guard.record_unlocked_instance(&key, pid);
            let (cnt, err) = guard.resume_tracked_all(pid);
            let (forced, f_err) = force_resume_if_kernel_suspended(pid);
            if err != 0 || f_err != 0 {
                all_ok = false;
            }
            if cnt > 0 || forced > 0 {
                guard.log_diag(
                    "unlock_all_release",
                    pid,
                    &key,
                    None,
                    "bulk_unlock",
                    Some(cnt.saturating_add(forced)),
                    if err == 0 && f_err == 0 {
                        "resumed"
                    } else {
                        "resume_error"
                    },
                    if f_err != 0 { f_err } else { err },
                );
            }
        }
    } else {
        all_ok = false;
    }
    all_ok
}

fn complete_app_unlock_side_effects(
    state: &Arc<Mutex<ServiceState>>,
    target_pid: u32,
    resolved_app: Option<&str>,
    allowed: bool,
) {
    if allowed && target_pid != 0 {
        let to_resume = if let Ok(mut guard) = state.lock() {
            let (ordered, strategy) =
                collect_related_pids_children_first(&mut guard, target_pid, resolved_app);
            if let Some(app_id) = resolved_app {
                guard.record_unlocked_instance(app_id, target_pid);
            }
            for &pid in &ordered {
                let (cnt, err) = guard.resume_tracked_all(pid);
                let (forced, forced_err) = force_resume_if_kernel_suspended(pid);
                if cnt > 0 || forced > 0 || pid == target_pid || err != 0 || forced_err != 0 {
                    let code = if forced_err != 0 { forced_err } else { err };
                    guard.log_diag(
                        "unlock",
                        pid,
                        resolved_app.unwrap_or("<unknown>"),
                        None,
                        strategy,
                        Some(0),
                        if code == 0 { "resumed" } else { "resume_error" },
                        code,
                    );
                }
            }
            ordered
        } else {
            Vec::new()
        };
        spawn_unlock_watchdog(
            Arc::clone(state),
            resolved_app.map(str::to_string),
            target_pid,
            to_resume,
        );
    } else if !allowed && target_pid != 0 {
        if let Ok(guard) = state.lock() {
            guard.log_diag(
                "unlock",
                target_pid,
                resolved_app.unwrap_or("<unknown>"),
                None,
                "verify",
                guard.suspend_count_for(target_pid),
                "denied",
                0,
            );
        }
    }
}

fn handle_verify_credential(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    target_pid: u32,
    secret: &[u8],
) -> Response {
    let resolved_app = resolve_matching_app_id(state, target_pid, now_unix_secs());
    let (allowed, lockout_remaining_secs) =
        verify_and_update(state, secret, resolved_app.as_deref());
    complete_app_unlock_side_effects(state, target_pid, resolved_app.as_deref(), allowed);
    Response::CredentialResult {
        nonce,
        allowed,
        lockout_remaining_secs,
    }
}

fn is_protected_shell_process(pid: u32) -> bool {
    let Some(exe) = resolve_app_id(pid) else {
        return false;
    };
    exe == "explorer.exe" || is_critical_system_app(&exe)
}

fn handle_cancel_lock(state: &Arc<Mutex<ServiceState>>, target_pid: u32) -> bool {
    if target_pid == 0 {
        return false;
    }
    let resolved_app = resolve_matching_app_id(state, target_pid, now_unix_secs());
    let pids = if let Ok(mut guard) = state.lock() {
        let (ordered, _) =
            collect_related_pids_children_first(&mut guard, target_pid, resolved_app.as_deref());
        ordered
    } else {
        order_children_first_root_last(&collect_process_tree(target_pid), target_pid)
    };
    for pid in pids {
        if is_protected_shell_process(pid) {
            continue;
        }
        if let Ok(mut guard) = state.lock() {
            let _ = guard.resume_tracked_all(pid);
            guard.log_diag(
                "cancel",
                pid,
                "<target>",
                None,
                "cancel",
                Some(0),
                "terminated",
                0,
            );
        }
        let _ = terminate_process(pid);
    }
    true
}

fn list_app_modes_response(state: &Arc<Mutex<ServiceState>>, nonce: [u8; 16]) -> Response {
    let mut apps: Vec<(String, u64)> = state
        .lock()
        .map(|g| {
            g.config
                .locked_apps
                .iter()
                .filter(|a| a.enabled)
                .map(|a| {
                    let secs = match a.mode {
                        LockMode::Always => 0,
                        LockMode::Grace { seconds } => seconds,
                    };
                    (a.app_id.clone(), secs)
                })
                .collect()
        })
        .unwrap_or_default();
    apps.sort_by(|a, b| a.0.cmp(&b.0));
    Response::AppModes { nonce, apps }
}

fn list_locked_paths_response(state: &Arc<Mutex<ServiceState>>, nonce: [u8; 16]) -> Response {
    let mut paths: Vec<(String, bool, bool)> = state
        .lock()
        .map(|g| {
            g.config
                .locked_paths
                .iter()
                .map(|p| (p.path.clone(), p.is_dir, p.locked))
                .collect()
        })
        .unwrap_or_default();
    paths.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    Response::LockedPaths { nonce, paths }
}

fn list_vault_paths_response(state: &Arc<Mutex<ServiceState>>, nonce: [u8; 16]) -> Response {
    let mut entries: Vec<VaultPathInfo> = state
        .lock()
        .map(|g| {
            g.config
                .locked_paths
                .iter()
                .map(|p| VaultPathInfo {
                    path: p.path.clone(),
                    is_dir: p.is_dir,
                    locked: p.locked,
                    hidden_mode: p.hidden_mode,
                    relock_code: p.relock_policy.normalize_for(p.is_dir).to_code(),
                    unlock_policy: applock_ipc::VaultUnlockPolicy::from_bool(
                        p.unlock_policy.is_password_only(),
                    ),
                    relock_error: g
                        .relock_errors
                        .get(&p.path.to_ascii_lowercase())
                        .cloned()
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    entries.sort_by(|a, b| {
        a.path
            .to_ascii_lowercase()
            .cmp(&b.path.to_ascii_lowercase())
    });
    Response::VaultPaths { nonce, entries }
}

fn vault_journal_path(config_path: &Path) -> PathBuf {
    config_path.with_file_name("vault.journal")
}

fn resolve_path_identity(raw_path: &str) -> (String, u32, u64, bool) {
    if let Ok(canon) = canonicalize_lock_path(raw_path) {
        (
            canon.canonical_path,
            canon.volume_serial,
            canon.file_id,
            canon.is_dir,
        )
    } else {
        let norm = normalize_target_path(raw_path);
        let is_dir = Path::new(&norm).is_dir();
        (norm, 0, 0, is_dir)
    }
}

fn classify_vault_error(err: &VaultAclError) -> (u32, &'static str) {
    let tag = match err.kind {
        VaultErrorKind::ProtectedSystemPath => "protected_system",
        VaultErrorKind::PathNotFound => "not_found",
        VaultErrorKind::NonNtfsFilesystem => "non_ntfs",
        VaultErrorKind::ControlledFolderAccess => "controlled_folder_access",
        VaultErrorKind::SharingViolation => "sharing_violation",
        VaultErrorKind::AccessOrOwnerDenied => "access_denied",
        VaultErrorKind::VerificationFailed => "verify_failed",
        VaultErrorKind::IoError => "io_error",
    };
    (err.code, tag)
}

fn find_locked_path_index(
    list: &[LockedPath],
    norm: &str,
    volume_serial: u32,
    file_id: u64,
) -> Option<usize> {
    list.iter().position(|p| {
        p.path.eq_ignore_ascii_case(norm)
            || (volume_serial != 0
                && file_id != 0
                && p.volume_serial == volume_serial
                && p.file_id == file_id)
    })
}

fn clean_saved_sddl(saved: Option<&str>) -> Option<&str> {
    saved.filter(|s| !is_applock_deny_sddl(s))
}

fn reconcile_pending_journal(guard: &mut ServiceState, j_path: &Path) -> bool {
    let Some(op) = read_vault_journal(j_path) else {
        return false;
    };
    let mut cfg_changed = false;
    match op {
        VaultJournalOp::PendingLock {
            path,
            original_sddl,
            original_attrs,
        } => {
            let committed = guard
                .config
                .locked_paths
                .iter()
                .any(|p| p.path.eq_ignore_ascii_case(&path) && p.locked);
            let target = Path::new(&path);
            if !committed && path_exists_privileged(target) {
                let clean = clean_saved_sddl(Some(&original_sddl));
                let _ = quick_unlock_path_verified(target, clean, None, Some(original_attrs));
            }
        }
        VaultJournalOp::PendingUnlock { path } => {
            if let Some(entry) = guard
                .config
                .locked_paths
                .iter_mut()
                .find(|p| p.path.eq_ignore_ascii_case(&path))
            {
                let target = Path::new(&entry.path);
                let clean = clean_saved_sddl(entry.original_sddl.as_deref());
                let ok_or_missing = !path_exists_privileged(target)
                    || quick_unlock_path_verified(
                        target,
                        clean,
                        entry.original_owner.as_deref(),
                        entry.original_attrs,
                    )
                    .is_ok();
                if ok_or_missing {
                    entry.locked = false;
                    cfg_changed = true;
                }
            }
        }
    }
    clear_vault_journal(j_path);
    cfg_changed
}

fn reconcile_vault_on_startup(state: &Arc<Mutex<ServiceState>>) {
    let Ok(mut guard) = state.lock() else {
        return;
    };
    let j_path = vault_journal_path(&guard.config_path);
    let mut cfg_changed = reconcile_pending_journal(&mut guard, &j_path);

    for lp in &mut guard.config.locked_paths {
        if lp
            .original_sddl
            .as_deref()
            .is_some_and(is_applock_deny_sddl)
        {
            lp.original_sddl = None;
            cfg_changed = true;
        }
        let target = Path::new(&lp.path);
        if !path_exists_privileged(target) {
            continue;
        }
        if !lp.locked {
            // Re-lock every previously unlocked vault item on service start / reboot.
            lp.locked = true;
            cfg_changed = true;
        }
        if lp.locked {
            if let Ok(snap) = quick_lock_path_verified_with_mode(target, lp.hidden_mode) {
                if lp.original_sddl.is_none() {
                    lp.original_sddl = snap.original_sddl.filter(|s| !is_applock_deny_sddl(s));
                    cfg_changed = true;
                }
                if lp.original_owner.is_none() {
                    lp.original_owner = snap.original_owner;
                    cfg_changed = true;
                }
                if lp.original_attrs.is_none() {
                    lp.original_attrs = Some(snap.original_attrs);
                    cfg_changed = true;
                }
            }
        } else if has_applock_deny_ace(target) {
            let clean = clean_saved_sddl(lp.original_sddl.as_deref());
            let _ = quick_unlock_path_verified(
                target,
                clean,
                lp.original_owner.as_deref(),
                lp.original_attrs,
            );
        }
    }
    if cfg_changed {
        let cfg_clone = guard.config.clone();
        let cfg_path = guard.config_path.clone();
        let _ = save_atomic(&cfg_path, &cfg_clone);
    }
}

fn record_vault_activity(
    state: &Arc<Mutex<ServiceState>>,
    kind: &str,
    target: String,
    result: String,
) {
    if let Ok(guard) = state.lock() {
        guard.activity.append(&ActivityEntry {
            timestamp_unix_secs: now_unix_secs(),
            kind: kind.to_string(),
            target,
            result,
        });
    }
}

fn upsert_locked_path_entry(
    list: &mut Vec<LockedPath>,
    snap: &applock_sys::vault_acl::LockedSecuritySnapshot,
    clean_sddl: Option<&str>,
    hidden_mode: bool,
) {
    if let Some(idx) =
        find_locked_path_index(list, &snap.canonical_path, snap.volume_serial, snap.file_id)
    {
        let existing = &mut list[idx];
        existing.path.clone_from(&snap.canonical_path);
        existing.is_dir = snap.is_dir;
        existing.locked = true;
        existing.hidden_mode = hidden_mode;
        existing.volume_serial = snap.volume_serial;
        existing.file_id = snap.file_id;
        if existing
            .original_sddl
            .as_deref()
            .is_none_or(is_applock_deny_sddl)
        {
            existing.original_sddl = clean_sddl.map(str::to_string);
        }
        if existing.original_owner.is_none() {
            existing.original_owner.clone_from(&snap.original_owner);
        }
        if existing.original_attrs.is_none() {
            existing.original_attrs = Some(snap.original_attrs);
        }
    } else {
        list.push(LockedPath {
            path: snap.canonical_path.clone(),
            is_dir: snap.is_dir,
            locked: true,
            hidden_mode,
            relock_policy: RelockPolicy::default(),
            unlock_policy: applock_core::config::PathUnlockPolicy::AllowHello,
            volume_serial: snap.volume_serial,
            file_id: snap.file_id,
            original_sddl: clean_sddl.map(str::to_string),
            original_owner: snap.original_owner.clone(),
            original_attrs: Some(snap.original_attrs),
        });
    }
}

fn reset_mode_before_relock(state: &Arc<Mutex<ServiceState>>, norm: &str, hidden_mode: bool) {
    let existing_locked_mismatch = state.lock().ok().and_then(|g| {
        let idx = find_locked_path_index(&g.config.locked_paths, norm, 0, 0)?;
        let lp = &g.config.locked_paths[idx];
        if lp.locked && lp.hidden_mode != hidden_mode {
            Some((
                lp.path.clone(),
                lp.original_sddl.clone(),
                lp.original_owner.clone(),
                lp.original_attrs,
            ))
        } else {
            None
        }
    });
    if let Some((path, sddl, owner, attrs)) = existing_locked_mismatch {
        let clean = clean_saved_sddl(sddl.as_deref());
        let _ = quick_unlock_path_verified(Path::new(&path), clean, owner.as_deref(), attrs);
    }
}

fn handle_lock_path_with_mode(
    state: &Arc<Mutex<ServiceState>>,
    raw_path: &str,
    hidden_mode: bool,
) -> (bool, u32, &'static str) {
    let norm = normalize_target_path(raw_path);
    reset_mode_before_relock(state, &norm, hidden_mode);
    let target = Path::new(&norm);
    let j_path = state
        .lock()
        .ok()
        .map(|g| vault_journal_path(&g.config_path));
    if let (Some(jp), Ok((pre_sddl, pre_attrs))) = (&j_path, capture_sddl_and_attrs(target)) {
        if !is_applock_deny_sddl(&pre_sddl) {
            let _ = write_vault_journal(
                jp,
                &VaultJournalOp::PendingLock {
                    path: norm.clone(),
                    original_sddl: pre_sddl,
                    original_attrs: pre_attrs,
                },
            );
        }
    }
    let snap = match quick_lock_path_verified_with_mode(target, hidden_mode) {
        Ok(s) => s,
        Err(err) => {
            if let Some(jp) = &j_path {
                clear_vault_journal(jp);
            }
            let (code, tag) = classify_vault_error(&err);
            record_vault_activity(state, "folder_lock", norm, format!("{tag}:{code:#010x}"));
            return (false, code, tag);
        }
    };
    let clean_sddl = snap
        .original_sddl
        .clone()
        .filter(|s| !is_applock_deny_sddl(s));
    let Ok(mut guard) = state.lock() else {
        let _ = quick_unlock_path_verified(
            Path::new(&snap.canonical_path),
            clean_sddl.as_deref(),
            snap.original_owner.as_deref(),
            Some(snap.original_attrs),
        );
        if let Some(jp) = &j_path {
            clear_vault_journal(jp);
        }
        return (false, 0, "io_error");
    };
    upsert_locked_path_entry(
        &mut guard.config.locked_paths,
        &snap,
        clean_sddl.as_deref(),
        hidden_mode,
    );
    let hub = Arc::clone(&guard.vault_timer);
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    if save_atomic(&path_clone, &cfg_clone).is_err() {
        let _ = quick_unlock_path_verified(
            Path::new(&snap.canonical_path),
            clean_sddl.as_deref(),
            snap.original_owner.as_deref(),
            Some(snap.original_attrs),
        );
        if let Some(jp) = &j_path {
            clear_vault_journal(jp);
        }
        return (false, 0, "io_error");
    }
    hub.schedule_or_clear(
        &snap.canonical_path,
        snap.is_dir,
        RelockPolicy::default(),
        true,
        Instant::now(),
    );
    guard
        .relock_errors
        .remove(&snap.canonical_path.to_ascii_lowercase());
    if let Some(jp) = &j_path {
        clear_vault_journal(jp);
    }
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "folder_lock".to_string(),
        target: snap.canonical_path,
        result: if hidden_mode { "hidden" } else { "locked" }.to_string(),
    });
    (true, 0, "ok")
}

fn handle_lock_path(state: &Arc<Mutex<ServiceState>>, raw_path: &str) -> bool {
    handle_lock_path_with_mode(state, raw_path, false).0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathActionOutcome {
    Ok,
    AuthFailed(u64),
    IoFailed,
}

impl PathActionOutcome {
    fn into_response(self, nonce: [u8; 16]) -> Response {
        match self {
            Self::Ok => Response::CredentialResult {
                nonce,
                allowed: true,
                lockout_remaining_secs: 0,
            },
            Self::AuthFailed(lockout_remaining_secs) => Response::CredentialResult {
                nonce,
                allowed: false,
                lockout_remaining_secs,
            },
            Self::IoFailed => Response::Error { nonce, code: 500 },
        }
    }
}

fn handle_unlock_path(
    state: &Arc<Mutex<ServiceState>>,
    raw_path: &str,
    secret: &[u8],
) -> PathActionOutcome {
    let (allowed, lockout_secs) = verify_and_update(state, secret, None);
    if !allowed {
        return PathActionOutcome::AuthFailed(lockout_secs);
    }
    unlock_verified_path(state, raw_path)
}

fn unlock_verified_path(state: &Arc<Mutex<ServiceState>>, raw_path: &str) -> PathActionOutcome {
    let (norm, volume_serial, file_id, _) = resolve_path_identity(raw_path);
    let (j_path, saved_sddl, saved_owner, saved_attrs, stored_path) = {
        let Ok(guard) = state.lock() else {
            return PathActionOutcome::IoFailed;
        };
        let jp = vault_journal_path(&guard.config_path);
        let idx = find_locked_path_index(&guard.config.locked_paths, &norm, volume_serial, file_id);
        let entry = idx.map(|i| &guard.config.locked_paths[i]);
        (
            jp,
            entry.and_then(|e| e.original_sddl.clone()),
            entry.and_then(|e| e.original_owner.clone()),
            entry.and_then(|e| e.original_attrs),
            entry.map_or_else(|| norm.clone(), |e| e.path.clone()),
        )
    };
    let _ = write_vault_journal(
        &j_path,
        &VaultJournalOp::PendingUnlock {
            path: stored_path.clone(),
        },
    );
    let target = Path::new(&stored_path);
    if !path_exists_privileged(target) {
        clear_vault_journal(&j_path);
        record_vault_activity(state, "folder_unlock", stored_path, "not_found".to_string());
        return PathActionOutcome::IoFailed;
    }
    let clean = clean_saved_sddl(saved_sddl.as_deref());
    if let Err(err) = quick_unlock_path_verified(target, clean, saved_owner.as_deref(), saved_attrs)
    {
        clear_vault_journal(&j_path);
        let (code, tag) = classify_vault_error(&err);
        record_vault_activity(
            state,
            "folder_unlock",
            stored_path,
            format!("{tag}:{code:#010x}"),
        );
        return PathActionOutcome::IoFailed;
    }
    let Ok(mut guard) = state.lock() else {
        clear_vault_journal(&j_path);
        return PathActionOutcome::IoFailed;
    };
    let unlocked_schedule = if let Some(idx) = find_locked_path_index(
        &guard.config.locked_paths,
        &stored_path,
        volume_serial,
        file_id,
    ) {
        let lp = &mut guard.config.locked_paths[idx];
        lp.locked = false;
        Some((lp.path.clone(), lp.is_dir, lp.relock_policy))
    } else if let Some(idx) =
        find_locked_path_index(&guard.config.locked_paths, &norm, volume_serial, file_id)
    {
        let lp = &mut guard.config.locked_paths[idx];
        lp.locked = false;
        Some((lp.path.clone(), lp.is_dir, lp.relock_policy))
    } else {
        None
    };
    let hub = Arc::clone(&guard.vault_timer);
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    let ok = save_atomic(&path_clone, &cfg_clone).is_ok();
    if ok {
        if let Some((p, is_dir, policy)) = unlocked_schedule {
            guard.relock_errors.remove(&p.to_ascii_lowercase());
            hub.schedule_or_clear(&p, is_dir, policy, false, Instant::now());
        }
    }
    clear_vault_journal(&j_path);
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "folder_unlock".to_string(),
        target: stored_path,
        result: if ok { "unlocked" } else { "error" }.to_string(),
    });
    if ok {
        PathActionOutcome::Ok
    } else {
        PathActionOutcome::IoFailed
    }
}

fn handle_remove_locked_path(
    state: &Arc<Mutex<ServiceState>>,
    raw_path: &str,
    secret: &[u8],
) -> PathActionOutcome {
    let (allowed, lockout_secs) = verify_and_update(state, secret, None);
    if !allowed {
        return PathActionOutcome::AuthFailed(lockout_secs);
    }
    let (norm, volume_serial, file_id, _) = resolve_path_identity(raw_path);
    let (saved_sddl, saved_owner, saved_attrs, stored_path, entry_locked) = {
        let Ok(guard) = state.lock() else {
            return PathActionOutcome::IoFailed;
        };
        let idx = find_locked_path_index(&guard.config.locked_paths, &norm, volume_serial, file_id);
        let entry = idx.map(|i| &guard.config.locked_paths[i]);
        (
            entry.and_then(|e| e.original_sddl.clone()),
            entry.and_then(|e| e.original_owner.clone()),
            entry.and_then(|e| e.original_attrs),
            entry.map_or_else(|| norm.clone(), |e| e.path.clone()),
            entry.is_some_and(|e| e.locked),
        )
    };
    let target = Path::new(&stored_path);
    if path_exists_privileged(target) && (entry_locked || has_applock_deny_ace(target)) {
        let clean = clean_saved_sddl(saved_sddl.as_deref());
        if let Err(err) =
            quick_unlock_path_verified(target, clean, saved_owner.as_deref(), saved_attrs)
        {
            let (code, tag) = classify_vault_error(&err);
            record_vault_activity(
                state,
                "folder_remove",
                stored_path,
                format!("{tag}:{code:#010x}"),
            );
            return PathActionOutcome::IoFailed;
        }
    }
    let Ok(mut guard) = state.lock() else {
        return PathActionOutcome::IoFailed;
    };
    guard.config.locked_paths.retain(|p| {
        !(p.path.eq_ignore_ascii_case(&stored_path)
            || (volume_serial != 0
                && file_id != 0
                && p.volume_serial == volume_serial
                && p.file_id == file_id))
    });
    guard
        .relock_errors
        .remove(&stored_path.to_ascii_lowercase());
    let hub = Arc::clone(&guard.vault_timer);
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    let ok = save_atomic(&path_clone, &cfg_clone).is_ok();
    hub.schedule_or_clear(
        &stored_path,
        false,
        RelockPolicy::Never,
        true,
        Instant::now(),
    );
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "folder_remove".to_string(),
        target: stored_path,
        result: if ok { "removed" } else { "error" }.to_string(),
    });
    if ok {
        PathActionOutcome::Ok
    } else {
        PathActionOutcome::IoFailed
    }
}

fn handle_unlock_all_filtered(
    state: &Arc<Mutex<ServiceState>>,
    mode_filter: Option<bool>,
    secret: &[u8],
) -> PathActionOutcome {
    let (allowed, lockout_secs) = verify_and_update(state, secret, None);
    if !allowed {
        return PathActionOutcome::AuthFailed(lockout_secs);
    }
    let Ok(mut guard) = state.lock() else {
        return PathActionOutcome::IoFailed;
    };
    let mut any_failed = false;
    for lp in &mut guard.config.locked_paths {
        if mode_filter.is_some_and(|m| lp.hidden_mode != m) {
            continue;
        }
        let target = Path::new(&lp.path);
        if path_exists_privileged(target) && (lp.locked || has_applock_deny_ace(target)) {
            let clean = clean_saved_sddl(lp.original_sddl.as_deref());
            match quick_unlock_path_verified(
                target,
                clean,
                lp.original_owner.as_deref(),
                lp.original_attrs,
            ) {
                Ok(()) => lp.locked = false,
                Err(_) => any_failed = true,
            }
        } else {
            lp.locked = false;
        }
    }
    let hub = Arc::clone(&guard.vault_timer);
    let now_inst = Instant::now();
    for lp in &guard.config.locked_paths {
        if !lp.locked {
            hub.schedule_or_clear(&lp.path, lp.is_dir, lp.relock_policy, false, now_inst);
        }
    }
    guard.relock_errors.clear();
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    let save_ok = save_atomic(&path_clone, &cfg_clone).is_ok();
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "folder_unlock_all".to_string(),
        target: match mode_filter {
            Some(true) => "hidden",
            Some(false) => "folders",
            None => "all",
        }
        .to_string(),
        result: if save_ok && !any_failed {
            "unlocked"
        } else {
            "partial_error"
        }
        .to_string(),
    });
    if save_ok && !any_failed {
        PathActionOutcome::Ok
    } else {
        PathActionOutcome::IoFailed
    }
}

fn repair_single_entry(lp: &mut LockedPath) -> Result<bool, VaultAclError> {
    let mut touched = false;
    if lp
        .original_sddl
        .as_deref()
        .is_some_and(is_applock_deny_sddl)
    {
        lp.original_sddl = None;
        touched = true;
    }
    let target = Path::new(&lp.path);
    if !path_exists_privileged(target) {
        if lp.locked {
            lp.locked = false;
            touched = true;
        }
        return Ok(touched);
    }
    if lp.locked {
        if !lp.hidden_mode && lp.original_attrs.is_some() {
            let clean = clean_saved_sddl(lp.original_sddl.as_deref());
            let _ = quick_unlock_path_verified(
                target,
                clean,
                lp.original_owner.as_deref(),
                lp.original_attrs,
            );
        }
        let snap = quick_lock_path_verified_with_mode(target, lp.hidden_mode)?;
        if lp.original_sddl.is_none() {
            lp.original_sddl = snap.original_sddl.filter(|s| !is_applock_deny_sddl(s));
        }
        if lp.original_owner.is_none() {
            lp.original_owner = snap.original_owner;
        }
        if lp.original_attrs.is_none() {
            lp.original_attrs = Some(snap.original_attrs);
        }
        return Ok(true);
    }
    if has_applock_deny_ace(target) || matches!(access_check_standard_user(target), Ok(false)) {
        let clean = clean_saved_sddl(lp.original_sddl.as_deref());
        quick_unlock_path_verified(
            target,
            clean,
            lp.original_owner.as_deref(),
            lp.original_attrs,
        )?;
        return Ok(true);
    }
    Ok(touched)
}

fn handle_repair_filtered(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    mode_filter: Option<bool>,
    secret: &[u8],
) -> Response {
    let (allowed, lockout_remaining_secs) = verify_and_update(state, secret, None);
    if !allowed {
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs,
        };
    }
    let Ok(mut guard) = state.lock() else {
        return Response::VaultStatus {
            nonce,
            ok: false,
            win32_code: 0,
            reason_tag: "io_error".to_string(),
            repaired_count: 0,
        };
    };
    let mut repaired_count = 0_u32;
    let mut first_err: Option<VaultAclError> = None;
    for lp in &mut guard.config.locked_paths {
        if mode_filter.is_some_and(|m| lp.hidden_mode != m) {
            continue;
        }
        match repair_single_entry(lp) {
            Ok(true) => repaired_count = repaired_count.saturating_add(1),
            Err(err) if first_err.is_none() => first_err = Some(err),
            Ok(false) | Err(_) => {}
        }
    }
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    let save_ok = save_atomic(&path_clone, &cfg_clone).is_ok();
    let (win32_code, reason_tag) = if let Some(ref err) = first_err {
        classify_vault_error(err)
    } else if !save_ok {
        (0, "io_error")
    } else {
        (0, "ok")
    };
    let ok = first_err.is_none() && save_ok;
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "folder_repair".to_string(),
        target: format!("{repaired_count}_entries"),
        result: if ok {
            "repaired".to_string()
        } else {
            format!("{reason_tag}:{win32_code:#010x}")
        },
    });
    Response::VaultStatus {
        nonce,
        ok,
        win32_code,
        reason_tag: reason_tag.to_string(),
        repaired_count,
    }
}

fn handle_setup_initial_credential(state: &Arc<Mutex<ServiceState>>, secret: &[u8]) -> bool {
    if secret.len() < 4 {
        return false;
    }
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    if guard.is_configured() {
        return false;
    }
    let Ok(new_hash) = hash_secret(secret) else {
        return false;
    };
    guard.config.pin_hash = Some(new_hash);
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    if save_atomic(&path_clone, &cfg_clone).is_err() {
        guard.config.pin_hash = None;
        return false;
    }
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "auth".to_string(),
        target: "initial_setup".to_string(),
        result: "configured".to_string(),
    });
    true
}

#[cfg(test)]
fn handle_ipc_frame(state: &Arc<Mutex<ServiceState>>, frame: &[u8]) -> Response {
    let sid = applock_sys::security::current_user_sid().unwrap_or_default();
    handle_ipc_frame_with_sid(state, &sid, frame)
}

fn handle_ipc_frame_with_sid(
    state: &Arc<Mutex<ServiceState>>,
    caller_sid: &str,
    frame: &[u8],
) -> Response {
    match Request::decode(frame) {
        Ok(Request::Ping { nonce }) => Response::Pong { nonce },
        Ok(Request::QueryAppLocked { nonce, app_id }) => {
            let locked = state
                .lock()
                .map_or(true, |g| g.should_lock_app(&app_id, now_unix_secs()));
            Response::AppLockStatus { nonce, locked }
        }
        Ok(Request::VerifyCredential {
            nonce,
            target_pid,
            secret,
        }) => handle_verify_credential(state, nonce, target_pid, &secret),
        Ok(Request::ListLockedApps { nonce }) => {
            let mut apps: Vec<String> = state
                .lock()
                .map(|g| {
                    g.config
                        .locked_apps
                        .iter()
                        .filter(|a| a.enabled)
                        .map(|a| a.app_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            apps.sort();
            Response::LockedApps { nonce, apps }
        }
        Ok(Request::SetAppLocked {
            nonce,
            app_id,
            locked,
        }) => Response::Ack {
            nonce,
            ok: handle_set_app_locked(state, &app_id, locked),
        },
        Ok(Request::ChangePin {
            nonce,
            current_secret,
            new_secret,
        }) => {
            let (allowed, lockout_remaining_secs) =
                handle_change_pin(state, &current_secret, &new_secret);
            Response::CredentialResult {
                nonce,
                allowed,
                lockout_remaining_secs,
            }
        }
        Ok(Request::SetAppMode {
            nonce,
            app_id,
            grace_seconds,
        }) => Response::Ack {
            nonce,
            ok: handle_set_app_mode(state, &app_id, grace_seconds),
        },
        Ok(Request::ListAppModes { nonce }) => list_app_modes_response(state, nonce),
        Ok(Request::ListActivityLog { nonce, limit }) => {
            list_activity_log_response(state, nonce, limit)
        }
        Ok(Request::ClearActivityLog { nonce }) => {
            let ok = state.lock().is_ok_and(|g| g.activity.clear().is_ok());
            Response::Ack { nonce, ok }
        }
        Ok(Request::HasCredential { nonce }) => {
            let configured = state.lock().map_or(true, |g| g.is_configured());
            Response::CredentialStatus { nonce, configured }
        }
        Ok(Request::SetupInitialCredential { nonce, secret }) => Response::Ack {
            nonce,
            ok: handle_setup_initial_credential(state, &secret),
        },
        Ok(Request::CancelLock { nonce, target_pid }) => Response::Ack {
            nonce,
            ok: handle_cancel_lock(state, target_pid),
        },
        Ok(other) => dispatch_extra_request(state, caller_sid, other),
        Err(_) => Response::Error {
            nonce: [0_u8; 16],
            code: 400,
        },
    }
}

fn dispatch_extra_request(
    state: &Arc<Mutex<ServiceState>>,
    caller_sid: &str,
    req: Request,
) -> Response {
    match req {
        Request::LogDiagnostic { .. }
        | Request::InvalidateLocks { .. }
        | Request::QueryPidAlive { .. }
        | Request::RelockInstance { .. } => handle_diag_or_instance_req(state, req),
        Request::ListLockedPaths { .. }
        | Request::LockPath { .. }
        | Request::UnlockPath { .. }
        | Request::RemoveLockedPath { .. }
        | Request::UnlockAllPaths { .. }
        | Request::LockPathDetailed { .. }
        | Request::RepairLockedPaths { .. }
        | Request::LockPathWithMode { .. }
        | Request::ListVaultPaths { .. }
        | Request::UnlockAllVaultMode { .. }
        | Request::RepairVaultMode { .. }
        | Request::SetPathRelockPolicy { .. }
        | Request::RelockPathNow { .. } => handle_vault_request(state, req),
        Request::HelloBegin { .. }
        | Request::HelloComplete { .. }
        | Request::HelloRegister { .. }
        | Request::HelloRevoke { .. }
        | Request::HelloStatus { .. }
        | Request::HelloSetAutoPrompt { .. }
        | Request::CanHelloUnlock { .. }
        | Request::HelloUnlockPath { .. }
        | Request::HelloBulkUnlockApps { .. } => handle_hello_request(state, caller_sid, req),
        Request::SetAppRequirePassword {
            nonce,
            app_id,
            require_password_only,
        } => Response::Ack {
            nonce,
            ok: handle_set_app_require_password(state, &app_id, require_password_only),
        },
        Request::SetPathRequirePassword {
            nonce,
            path,
            require_password_only,
        } => Response::Ack {
            nonce,
            ok: handle_set_path_require_password(state, &path, require_password_only),
        },
        Request::ListAppPasswordPolicies { nonce } => {
            list_app_password_policies_response(state, nonce)
        }
        Request::ListHelloDiagnostics { nonce } => list_hello_diagnostics_response(state, nonce),
        Request::ListProtectedAppsStatus { nonce } => {
            list_protected_apps_status_response(state, nonce)
        }
        Request::BulkSetProtectedApps {
            nonce,
            locked,
            secret,
        } => handle_bulk_set_protected_apps_at(state, nonce, locked, &secret, now_unix_secs()),
        Request::QueryPidUnlocked { nonce, pid, app_id } => {
            handle_query_pid_unlocked(state, nonce, pid, &app_id)
        }
        _ => Response::Error {
            nonce: [0_u8; 16],
            code: 400,
        },
    }
}

fn handle_hello_request(
    state: &Arc<Mutex<ServiceState>>,
    caller_sid: &str,
    req: Request,
) -> Response {
    let now = now_unix_secs();
    match req {
        Request::HelloBegin { nonce, target_pid } => {
            handle_hello_begin_at(state, nonce, target_pid, caller_sid, now)
        }
        Request::HelloComplete {
            nonce,
            target_pid,
            challenge,
            algorithm,
            outcome_tag,
            signature,
        } => handle_hello_complete_at(
            state,
            nonce,
            &HelloAttemptCtx {
                caller_sid,
                target_pid,
                challenge,
                algorithm,
                outcome_tag,
                signature: &signature,
                now,
            },
        ),
        Request::HelloRegister {
            nonce,
            secret,
            algorithm,
            public_key_blob,
        } => handle_hello_register_at(
            state,
            nonce,
            &secret,
            algorithm,
            public_key_blob,
            caller_sid,
            now,
        ),
        Request::HelloRevoke { nonce, secret } => {
            handle_hello_revoke_at(state, nonce, &secret, caller_sid, now)
        }
        Request::HelloStatus { nonce } => handle_hello_status_at(state, nonce, caller_sid),
        Request::HelloSetAutoPrompt {
            nonce,
            secret,
            enabled,
        } => handle_hello_set_auto_prompt_at(state, nonce, &secret, enabled, now),
        Request::CanHelloUnlock {
            nonce,
            target_pid,
            path,
        } => handle_can_hello_unlock_at(state, nonce, target_pid, &path, caller_sid, now),
        Request::HelloUnlockPath {
            nonce,
            path,
            challenge,
            algorithm,
            outcome_tag,
            signature,
        } => handle_hello_unlock_path_at(
            state,
            nonce,
            &path,
            &HelloAttemptCtx {
                caller_sid,
                target_pid: 0,
                challenge,
                algorithm,
                outcome_tag,
                signature: &signature,
                now,
            },
        ),
        Request::HelloBulkUnlockApps {
            nonce,
            challenge,
            algorithm,
            outcome_tag,
            signature,
        } => handle_hello_bulk_unlock_apps_at(
            state,
            nonce,
            &HelloAttemptCtx {
                caller_sid,
                target_pid: 0,
                challenge,
                algorithm,
                outcome_tag,
                signature: &signature,
                now,
            },
        ),
        _ => Response::Error {
            nonce: [0_u8; 16],
            code: 400,
        },
    }
}

fn log_hello_diag(
    state: &Arc<Mutex<ServiceState>>,
    step: &str,
    pid: u32,
    result: &'static str,
    code: u32,
) {
    if let Ok(guard) = state.lock() {
        guard.log_diag(
            step,
            pid,
            "hello",
            None,
            "windows_hello",
            None,
            result,
            code,
        );
    }
}

fn issue_pending_hello_challenge(
    guard: &mut ServiceState,
    target_pid: u32,
    caller_sid: &str,
    challenge: [u8; 32],
    now: u64,
) {
    guard
        .hello_challenges
        .retain(|_, ch| ch.expires_at_unix_secs > now);
    if guard.hello_challenges.len() >= MAX_PENDING_HELLO_CHALLENGES {
        if let Some(oldest_key) = guard
            .hello_challenges
            .iter()
            .min_by_key(|(_, c)| c.expires_at_unix_secs)
            .map(|(k, _)| *k)
        {
            guard.hello_challenges.remove(&oldest_key);
        }
    }
    guard.hello_challenges.insert(
        challenge,
        PendingHelloChallenge {
            sid: caller_sid.to_string(),
            target_pid,
            expires_at_unix_secs: now.saturating_add(HELLO_CHALLENGE_TTL_SECS),
        },
    );
    guard.log_diag(
        "hello_begin",
        target_pid,
        "hello",
        None,
        "windows_hello",
        None,
        "challenge_issued",
        0,
    );
}

fn is_hello_allowed_for_target(
    config: &AppConfig,
    app_id: Option<&str>,
    raw_path: Option<&str>,
) -> bool {
    if let Some(path) = raw_path.map(str::trim).filter(|p| !p.is_empty()) {
        return !path_requires_password_only(config, path);
    }
    !app_id.is_some_and(|id| is_hello_blocked_for_app(config, id))
}

fn record_hello_begin_rate_limit(guard: &mut ServiceState, caller_sid: &str, now: u64) -> bool {
    let cutoff = now.saturating_sub(HELLO_BEGIN_WINDOW_SECS);
    if guard.hello_begin_history.len() > 32 {
        guard.hello_begin_history.retain(|_, ts| {
            ts.retain(|&t| t >= cutoff);
            !ts.is_empty()
        });
    }
    let key = caller_sid.to_ascii_uppercase();
    let timestamps = guard.hello_begin_history.entry(key).or_default();
    timestamps.retain(|&t| t >= cutoff);
    if timestamps.len() >= HELLO_BEGIN_MAX_ATTEMPTS {
        return false;
    }
    timestamps.push(now);
    true
}

fn collect_sanitized_hello_diag_lines(path: &Path, out: &mut Vec<String>) {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return;
    };
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let relevant = lower.contains("\"event\":\"hello")
            || lower.contains("\"event\":\"ipc_auth\"")
            || lower.contains("\"strategy\":\"windows_hello\"");
        let unsafe_field = lower.contains("secret")
            || lower.contains("pin_hash")
            || lower.contains("password")
            || lower.contains("signature")
            || lower.contains("public_key");
        if relevant && !unsafe_field {
            let truncated: String = trimmed.chars().take(360).collect();
            out.push(truncated);
        }
    }
}

fn list_hello_diagnostics_response(state: &Arc<Mutex<ServiceState>>, nonce: [u8; 16]) -> Response {
    let (svc_path, agent_path) = match state.lock() {
        Ok(guard) => (
            guard.service_diag.path().to_path_buf(),
            guard.agent_diag.path().to_path_buf(),
        ),
        Err(_) => return Response::Error { nonce, code: 500 },
    };
    let mut lines = Vec::new();
    collect_sanitized_hello_diag_lines(&svc_path, &mut lines);
    collect_sanitized_hello_diag_lines(&agent_path, &mut lines);
    if lines.len() > MAX_HELLO_DIAG_RETURN {
        let start = lines.len().saturating_sub(MAX_HELLO_DIAG_RETURN);
        lines.drain(..start);
    }
    Response::DiagnosticLines { nonce, lines }
}

fn handle_hello_begin_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    target_pid: u32,
    caller_sid: &str,
    now: u64,
) -> Response {
    let resolved_app = resolve_matching_app_id(state, target_pid, now);
    let Ok(mut guard) = state.lock() else {
        return Response::Error { nonce, code: 500 };
    };
    if !is_hello_allowed_for_target(&guard.config, resolved_app.as_deref(), None) {
        guard.log_diag(
            "hello_begin",
            target_pid,
            "hello",
            None,
            "windows_hello",
            None,
            "blocked_password_only",
            403,
        );
        return Response::Error { nonce, code: 403 };
    }
    let rem = guard.config.lockout.remaining_secs(now);
    if rem > 0 {
        guard.log_diag(
            "hello_begin",
            target_pid,
            "hello",
            None,
            "windows_hello",
            None,
            "locked_out",
            423,
        );
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: rem,
        };
    }
    if !record_hello_begin_rate_limit(&mut guard, caller_sid, now) {
        guard.log_diag(
            "hello_begin",
            target_pid,
            "hello",
            None,
            "windows_hello",
            None,
            "rate_limited",
            429,
        );
        return Response::Error { nonce, code: 429 };
    }
    let Some(alg) = guard
        .config
        .hello_registrations
        .iter()
        .find(|r| r.status == HelloKeyStatus::Active && r.sid.eq_ignore_ascii_case(caller_sid))
        .map(|r| r.algorithm)
    else {
        guard.log_diag(
            "hello_begin",
            target_pid,
            "hello",
            None,
            "windows_hello",
            None,
            "not_registered",
            0x8007_0490,
        );
        return Response::Error { nonce, code: 404 };
    };
    let mut challenge = [0_u8; 32];
    if let Err(e) = fill_random(&mut challenge) {
        guard.log_diag(
            "hello_begin",
            target_pid,
            "hello",
            None,
            "windows_hello",
            None,
            "rng_error",
            e.code,
        );
        return Response::Error { nonce, code: 500 };
    }
    issue_pending_hello_challenge(&mut guard, target_pid, caller_sid, challenge, now);
    Response::HelloChallenge {
        nonce,
        challenge,
        expires_in_secs: u16::try_from(HELLO_CHALLENGE_TTL_SECS).unwrap_or(60),
        algorithm: alg.to_u8(),
    }
}

struct HelloAttemptCtx<'a> {
    caller_sid: &'a str,
    target_pid: u32,
    challenge: [u8; 32],
    algorithm: u8,
    outcome_tag: u8,
    signature: &'a [u8],
    now: u64,
}

fn handle_hello_complete_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    attempt: &HelloAttemptCtx<'_>,
) -> Response {
    let Ok(_verify_guard) = AUTH_VERIFY_LOCK.lock() else {
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 30,
        };
    };
    let resolved_app = resolve_matching_app_id(state, attempt.target_pid, attempt.now);
    let target = resolved_app
        .as_deref()
        .map_or(AuthTarget::Manager, |id| AuthTarget::App {
            app_id: id.to_string(),
        });
    let Ok(mut guard) = state.lock() else {
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 30,
        };
    };
    // Always consume challenge immediately so any replay attempt fails closed.
    let pending = guard.hello_challenges.remove(&attempt.challenge);
    if !is_hello_allowed_for_target(&guard.config, resolved_app.as_deref(), None) {
        guard.log_diag(
            "hello_complete",
            attempt.target_pid,
            "hello",
            None,
            "windows_hello",
            None,
            "blocked_password_only",
            403,
        );
        return Response::Error { nonce, code: 403 };
    }
    let outcome: Result<AuthMethod, VerifyReject> = match attempt.outcome_tag {
        HELLO_OUTCOME_CANCELLED_OR_ERROR => Err(VerifyReject::CancelledOrDeviceError),
        HELLO_OUTCOME_SIGNED => {
            verify_pending_hello_challenge(&guard.config, pending.as_ref(), attempt)
        }
        _ => Err(VerifyReject::WrongCredential),
    };

    let ServiceState {
        config,
        rules,
        config_path,
        activity,
        ..
    } = &mut *guard;
    let decision = apply_auth_outcome(config, rules, &target, outcome, attempt.now);
    if decision.allowed || decision.counts_as_failure {
        let cfg_clone = config.clone();
        let path_clone = config_path.clone();
        activity.append(&ActivityEntry {
            timestamp_unix_secs: attempt.now,
            kind: "hello_unlock".to_string(),
            target: target.activity_target().to_string(),
            result: if decision.allowed {
                "allowed".to_string()
            } else {
                "denied".to_string()
            },
        });
        let _ = save_atomic(&path_clone, &cfg_clone);
    }
    let (diag_res, diag_code) = if decision.allowed {
        ("allowed", 0_u32)
    } else if attempt.outcome_tag == HELLO_OUTCOME_CANCELLED_OR_ERROR {
        ("cancelled", 0x8007_04C7)
    } else {
        ("denied", 0x8009_0006)
    };
    guard.log_diag(
        "hello_complete",
        attempt.target_pid,
        target.activity_target(),
        None,
        "windows_hello",
        None,
        diag_res,
        diag_code,
    );
    drop(guard);
    complete_app_unlock_side_effects(
        state,
        attempt.target_pid,
        resolved_app.as_deref(),
        decision.allowed,
    );
    Response::CredentialResult {
        nonce,
        allowed: decision.allowed,
        lockout_remaining_secs: decision.lockout_remaining_secs,
    }
}

fn verify_pending_hello_challenge(
    config: &AppConfig,
    pending: Option<&PendingHelloChallenge>,
    attempt: &HelloAttemptCtx<'_>,
) -> Result<AuthMethod, VerifyReject> {
    let Some(ch) = pending else {
        return Err(VerifyReject::WrongCredential);
    };
    if ch.target_pid != attempt.target_pid
        || !ch.sid.eq_ignore_ascii_case(attempt.caller_sid)
        || attempt.now > ch.expires_at_unix_secs
    {
        return Err(VerifyReject::WrongCredential);
    }
    let Some(alg) = HelloAlgorithm::from_u8(attempt.algorithm) else {
        return Err(VerifyReject::WrongCredential);
    };
    verify_hello_against_config(
        config,
        attempt.caller_sid,
        &attempt.challenge,
        attempt.signature,
        alg,
    )
}

fn handle_hello_register_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    secret: &[u8],
    algorithm: u8,
    public_key_blob: Vec<u8>,
    caller_sid: &str,
    now: u64,
) -> Response {
    let Some(alg) = HelloAlgorithm::from_u8(algorithm) else {
        log_hello_diag(state, "hello_register", 0, "bad_algorithm", 87);
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 0,
        };
    };
    let reg = HelloRegistration {
        sid: caller_sid.to_string(),
        public_key_blob,
        algorithm: alg,
        created_unix_secs: now,
        status: HelloKeyStatus::Active,
    };
    if reg.validate().is_err() {
        log_hello_diag(state, "hello_register", 0, "bad_key_or_sid", 87);
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 0,
        };
    }
    let (allowed, lockout_remaining_secs) = verify_and_update_at(state, secret, None, now);
    if !allowed {
        log_hello_diag(state, "hello_register", 0, "password_denied", 0x8007_0005);
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs,
        };
    }
    let Ok(mut guard) = state.lock() else {
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 0,
        };
    };
    guard
        .config
        .hello_registrations
        .retain(|r| !r.sid.eq_ignore_ascii_case(caller_sid));
    guard.config.hello_registrations.push(reg);
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    if let Err(e) = save_atomic(&path_clone, &cfg_clone) {
        guard.log_diag(
            "hello_register",
            0,
            "hello",
            None,
            "windows_hello",
            None,
            "save_error",
            1,
        );
        let _ = e;
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 0,
        };
    }
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now,
        kind: "hello_register".to_string(),
        target: "windows_hello".to_string(),
        result: "registered".to_string(),
    });
    guard.log_diag(
        "hello_register",
        0,
        "hello",
        None,
        "windows_hello",
        None,
        "registered",
        0,
    );
    Response::CredentialResult {
        nonce,
        allowed: true,
        lockout_remaining_secs: 0,
    }
}

fn path_requires_password_only(config: &AppConfig, raw_path: &str) -> bool {
    let (norm, volume_serial, file_id, _) = resolve_path_identity(raw_path);
    find_locked_path_index(&config.locked_paths, &norm, volume_serial, file_id).map_or_else(
        || is_hello_blocked_for_path(config, &norm),
        |idx| config.locked_paths[idx].unlock_policy.is_password_only(),
    )
}

fn handle_can_hello_unlock_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    target_pid: u32,
    path: &str,
    caller_sid: &str,
    now: u64,
) -> Response {
    let resolved_app = resolve_matching_app_id(state, target_pid, now);
    let Ok(guard) = state.lock() else {
        return Response::Ack { nonce, ok: false };
    };
    let active_hello =
        guard.is_configured()
            && guard.config.hello_registrations.iter().any(|r| {
                r.status == HelloKeyStatus::Active && r.sid.eq_ignore_ascii_case(caller_sid)
            });
    if !active_hello {
        return Response::Ack { nonce, ok: false };
    }
    let path_opt = (!path.trim().is_empty()).then_some(path);
    Response::Ack {
        nonce,
        ok: is_hello_allowed_for_target(&guard.config, resolved_app.as_deref(), path_opt),
    }
}

fn handle_hello_unlock_path_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    raw_path: &str,
    attempt: &HelloAttemptCtx<'_>,
) -> Response {
    let Ok(_verify_guard) = AUTH_VERIFY_LOCK.lock() else {
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 30,
        };
    };
    let decision = {
        let Ok(mut guard) = state.lock() else {
            return Response::CredentialResult {
                nonce,
                allowed: false,
                lockout_remaining_secs: 30,
            };
        };
        let pending = guard.hello_challenges.remove(&attempt.challenge);
        if !is_hello_allowed_for_target(&guard.config, None, Some(raw_path)) {
            guard.log_diag(
                "hello_unlock_path",
                0,
                "vault_path",
                None,
                "windows_hello",
                None,
                "blocked_password_only",
                403,
            );
            return Response::Error { nonce, code: 403 };
        }
        let outcome = match attempt.outcome_tag {
            HELLO_OUTCOME_CANCELLED_OR_ERROR => Err(VerifyReject::CancelledOrDeviceError),
            HELLO_OUTCOME_SIGNED => {
                verify_pending_hello_challenge(&guard.config, pending.as_ref(), attempt)
            }
            _ => Err(VerifyReject::WrongCredential),
        };
        let target = AuthTarget::VaultPath {
            path: raw_path.to_string(),
        };
        let ServiceState {
            config,
            rules,
            config_path,
            activity,
            ..
        } = &mut *guard;
        let decision = apply_auth_outcome(config, rules, &target, outcome, attempt.now);
        if decision.allowed || decision.counts_as_failure {
            let cfg_clone = config.clone();
            let path_clone = config_path.clone();
            activity.append(&ActivityEntry {
                timestamp_unix_secs: attempt.now,
                kind: "hello_vault_unlock".to_string(),
                target: raw_path.to_string(),
                result: if decision.allowed {
                    "allowed".to_string()
                } else {
                    "denied".to_string()
                },
            });
            let _ = save_atomic(&path_clone, &cfg_clone);
        }
        decision
    };
    if decision.allowed {
        return unlock_verified_path(state, raw_path).into_response(nonce);
    }
    Response::CredentialResult {
        nonce,
        allowed: false,
        lockout_remaining_secs: decision.lockout_remaining_secs,
    }
}

fn list_protected_apps_status_response(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
) -> Response {
    let mut apps: Vec<(String, bool)> = state
        .lock()
        .map(|g| {
            g.config
                .locked_apps
                .iter()
                .map(|a| (a.app_id.clone(), a.enabled))
                .collect()
        })
        .unwrap_or_default();
    apps.sort_by(|a, b| a.0.cmp(&b.0));
    Response::ProtectedAppsStatus { nonce, apps }
}

fn handle_query_pid_unlocked(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    pid: u32,
    app_id: &str,
) -> Response {
    let key = app_id.trim().to_ascii_lowercase();
    let now = now_unix_secs();
    let Ok(mut guard) = state.lock() else {
        return Response::AppLockStatus {
            nonce,
            locked: true,
        };
    };
    if key.is_empty() || !guard.should_lock_app(&key, now) {
        return Response::AppLockStatus {
            nonce,
            locked: false,
        };
    }
    if pid != 0 && guard.has_unlocked_ancestor(&key, pid) {
        return Response::AppLockStatus {
            nonce,
            locked: false,
        };
    }
    let full_path = (pid != 0)
        .then(|| query_image_path(pid))
        .and_then(Result::ok);
    let cat = full_path.as_deref().map_or_else(
        || classify_app(&key, None),
        |p| classify_with_runtime_markers(&mut guard, &key, p),
    );
    if matches!(cat, AppCategory::UwpStore | AppCategory::MultiProcess)
        && guard
            .unlocked_instances
            .get(&key)
            .is_some_and(|list| list.iter().any(|i| is_process_alive(i.root_pid)))
    {
        return Response::AppLockStatus {
            nonce,
            locked: false,
        };
    }
    Response::AppLockStatus {
        nonce,
        locked: true,
    }
}

fn apply_bulk_app_state(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    locked: bool,
    now: u64,
    activity_kind: &str,
) -> Response {
    let (changed_count, mut failed_apps, affected_unlocked_ids) = {
        let Ok(mut guard) = state.lock() else {
            return Response::BulkAppsResult {
                nonce,
                ok: false,
                lockout_remaining_secs: 0,
                changed_count: 0,
                failed_apps: Vec::new(),
            };
        };
        let prev_apps = guard.config.locked_apps.clone();
        let mut changed = 0_u32;
        let mut failed = Vec::new();
        let mut unlocked_ids = Vec::new();
        for app in &mut guard.config.locked_apps {
            if locked && is_critical_system_app(&app.app_id) {
                failed.push(app.app_id.clone());
                continue;
            }
            if app.enabled != locked {
                app.enabled = locked;
                changed = changed.saturating_add(1);
            }
            if !locked {
                unlocked_ids.push(app.app_id.clone());
            }
        }
        guard.rules = RuleEngine::from_apps(&guard.config.locked_apps);
        let cfg_clone = guard.config.clone();
        let path_clone = guard.config_path.clone();
        if save_atomic(&path_clone, &cfg_clone).is_err() {
            guard.config.locked_apps = prev_apps;
            guard.rules = RuleEngine::from_apps(&guard.config.locked_apps);
            return Response::BulkAppsResult {
                nonce,
                ok: false,
                lockout_remaining_secs: 0,
                changed_count: 0,
                failed_apps: guard
                    .config
                    .locked_apps
                    .iter()
                    .map(|a| a.app_id.clone())
                    .collect(),
            };
        }
        guard.activity.append(&ActivityEntry {
            timestamp_unix_secs: now,
            kind: activity_kind.to_string(),
            target: "*apps".to_string(),
            result: if locked { "locked_all" } else { "unlocked_all" }.to_string(),
        });
        (changed, failed, unlocked_ids)
    };
    if !locked {
        for app_id in affected_unlocked_ids {
            if !resume_pending_app_by_id(state, &app_id) {
                failed_apps.push(app_id);
            }
        }
    }
    Response::BulkAppsResult {
        nonce,
        ok: true,
        lockout_remaining_secs: 0,
        changed_count,
        failed_apps,
    }
}

fn handle_bulk_set_protected_apps_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    locked: bool,
    secret: &[u8],
    now: u64,
) -> Response {
    if locked {
        return apply_bulk_app_state(state, nonce, true, now, "bulk_lock");
    }
    let configured = state.lock().is_ok_and(|g| g.is_configured());
    if !configured {
        return Response::BulkAppsResult {
            nonce,
            ok: false,
            lockout_remaining_secs: 0,
            changed_count: 0,
            failed_apps: Vec::new(),
        };
    }
    let (allowed, lockout_remaining_secs) = verify_and_update_at(state, secret, None, now);
    if !allowed {
        return Response::BulkAppsResult {
            nonce,
            ok: false,
            lockout_remaining_secs,
            changed_count: 0,
            failed_apps: Vec::new(),
        };
    }
    apply_bulk_app_state(state, nonce, false, now, "bulk_unlock")
}

fn handle_hello_bulk_unlock_apps_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    attempt: &HelloAttemptCtx<'_>,
) -> Response {
    let Ok(_verify_guard) = AUTH_VERIFY_LOCK.lock() else {
        return Response::BulkAppsResult {
            nonce,
            ok: false,
            lockout_remaining_secs: 30,
            changed_count: 0,
            failed_apps: Vec::new(),
        };
    };
    let decision = {
        let Ok(mut guard) = state.lock() else {
            return Response::BulkAppsResult {
                nonce,
                ok: false,
                lockout_remaining_secs: 30,
                changed_count: 0,
                failed_apps: Vec::new(),
            };
        };
        let pending = guard.hello_challenges.remove(&attempt.challenge);
        let password_only_app_active = guard
            .config
            .locked_apps
            .iter()
            .any(|a| a.enabled && a.require_password_only);
        if password_only_app_active {
            guard.log_diag(
                "hello_bulk_unlock",
                0,
                "*apps",
                None,
                "windows_hello",
                None,
                "blocked_password_only",
                403,
            );
            return Response::Error { nonce, code: 403 };
        }
        let outcome = match attempt.outcome_tag {
            HELLO_OUTCOME_CANCELLED_OR_ERROR => Err(VerifyReject::CancelledOrDeviceError),
            HELLO_OUTCOME_SIGNED => {
                verify_pending_hello_challenge(&guard.config, pending.as_ref(), attempt)
            }
            _ => Err(VerifyReject::WrongCredential),
        };
        let target = AuthTarget::Manager;
        let ServiceState {
            config,
            rules,
            config_path,
            activity,
            ..
        } = &mut *guard;
        let decision = apply_auth_outcome(config, rules, &target, outcome, attempt.now);
        if decision.allowed || decision.counts_as_failure {
            let cfg_clone = config.clone();
            let path_clone = config_path.clone();
            activity.append(&ActivityEntry {
                timestamp_unix_secs: attempt.now,
                kind: "hello_bulk_unlock".to_string(),
                target: "*apps".to_string(),
                result: if decision.allowed {
                    "allowed".to_string()
                } else {
                    "denied".to_string()
                },
            });
            let _ = save_atomic(&path_clone, &cfg_clone);
        }
        decision
    };
    if decision.allowed {
        return apply_bulk_app_state(state, nonce, false, attempt.now, "hello_bulk_unlock");
    }
    Response::BulkAppsResult {
        nonce,
        ok: false,
        lockout_remaining_secs: decision.lockout_remaining_secs,
        changed_count: 0,
        failed_apps: Vec::new(),
    }
}

fn handle_set_path_require_password(
    state: &Arc<Mutex<ServiceState>>,
    raw_path: &str,
    require_password_only: bool,
) -> bool {
    let (norm, volume_serial, file_id, _) = resolve_path_identity(raw_path);
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    let Some(idx) =
        find_locked_path_index(&guard.config.locked_paths, &norm, volume_serial, file_id)
    else {
        return false;
    };
    let canonical = {
        let lp = &mut guard.config.locked_paths[idx];
        lp.unlock_policy = applock_core::config::PathUnlockPolicy::from_bool(require_password_only);
        lp.path.clone()
    };
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    if save_atomic(&path_clone, &cfg_clone).is_err() {
        return false;
    }
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "vault_policy".to_string(),
        target: canonical,
        result: if require_password_only {
            "password_only".to_string()
        } else {
            "allow_hello".to_string()
        },
    });
    true
}

fn handle_hello_revoke_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    secret: &[u8],
    caller_sid: &str,
    now: u64,
) -> Response {
    let (allowed, lockout_remaining_secs) = verify_and_update_at(state, secret, None, now);
    if !allowed {
        log_hello_diag(state, "hello_revoke", 0, "password_denied", 0x8007_0005);
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs,
        };
    }
    let Ok(mut guard) = state.lock() else {
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 0,
        };
    };
    let mut found = false;
    for reg in &mut guard.config.hello_registrations {
        if reg.sid.eq_ignore_ascii_case(caller_sid) {
            reg.status = HelloKeyStatus::Revoked;
            found = true;
        }
    }
    guard
        .hello_challenges
        .retain(|_, c| !c.sid.eq_ignore_ascii_case(caller_sid));
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    let _ = save_atomic(&path_clone, &cfg_clone);
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now,
        kind: "hello_revoke".to_string(),
        target: "windows_hello".to_string(),
        result: if found { "revoked" } else { "not_registered" }.to_string(),
    });
    guard.log_diag(
        "hello_revoke",
        0,
        "hello",
        None,
        "windows_hello",
        None,
        if found { "revoked" } else { "not_found" },
        if found { 0 } else { 0x8007_0490 },
    );
    Response::CredentialResult {
        nonce,
        allowed: found,
        lockout_remaining_secs: 0,
    }
}

fn handle_hello_status_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    caller_sid: &str,
) -> Response {
    let Ok(guard) = state.lock() else {
        return Response::Error { nonce, code: 500 };
    };
    let rec = guard
        .config
        .hello_registrations
        .iter()
        .find(|r| r.sid.eq_ignore_ascii_case(caller_sid));
    let (registered, revoked, created_unix_secs, algorithm) = match rec {
        Some(r) => (
            r.status == HelloKeyStatus::Active,
            r.status == HelloKeyStatus::Revoked,
            r.created_unix_secs,
            r.algorithm.to_u8(),
        ),
        None => (false, false, 0, 0),
    };
    guard.log_diag(
        "hello_status",
        0,
        "hello",
        None,
        "windows_hello",
        None,
        if registered { "active" } else { "inactive" },
        0,
    );
    Response::HelloStatusInfo {
        nonce,
        registered,
        revoked,
        created_unix_secs,
        algorithm,
        auto_prompt: guard.config.hello_auto_prompt,
    }
}

fn handle_hello_set_auto_prompt_at(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    secret: &[u8],
    enabled: bool,
    now: u64,
) -> Response {
    let (allowed, lockout_remaining_secs) = verify_and_update_at(state, secret, None, now);
    if !allowed {
        log_hello_diag(
            state,
            "hello_set_auto_prompt",
            0,
            "password_denied",
            0x8007_0005,
        );
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs,
        };
    }
    let Ok(mut guard) = state.lock() else {
        return Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 0,
        };
    };
    guard.config.hello_auto_prompt = enabled;
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    let _ = save_atomic(&path_clone, &cfg_clone);
    guard.log_diag(
        "hello_set_auto_prompt",
        0,
        "hello",
        None,
        "windows_hello",
        None,
        if enabled { "enabled" } else { "disabled" },
        0,
    );
    Response::CredentialResult {
        nonce,
        allowed: true,
        lockout_remaining_secs: 0,
    }
}

fn handle_diag_or_instance_req(state: &Arc<Mutex<ServiceState>>, req: Request) -> Response {
    match req {
        Request::LogDiagnostic { nonce, entry_json } => {
            let ok = state.lock().is_ok_and(|g| {
                g.agent_diag.append_raw_line(&entry_json);
                true
            });
            Response::Ack { nonce, ok }
        }
        Request::InvalidateLocks { nonce } => {
            let ok = state.lock().is_ok_and(|mut g| {
                g.rules.invalidate_all();
                g.unlocked_instances.clear();
                g.log_diag(
                    "invalidate",
                    0,
                    "*",
                    None,
                    "state_machine",
                    None,
                    "relocked_all",
                    0,
                );
                true
            });
            let _ = relock_all_vault_paths(state);
            Response::Ack { nonce, ok }
        }
        Request::QueryPidAlive { nonce, pid } => Response::Ack {
            nonce,
            ok: is_process_alive(pid),
        },
        Request::RelockInstance { nonce, app_id, pid } => {
            let ok = state.lock().is_ok_and(|mut g| {
                let key = app_id.trim().to_ascii_lowercase();
                if pid == 0 {
                    g.unlocked_instances.remove(&key);
                } else if let Some(list) = g.unlocked_instances.get_mut(&key) {
                    list.retain(|inst| inst.root_pid != pid && !inst.tree_pids.contains(&pid));
                }
                g.log_diag(
                    "relock",
                    pid,
                    &key,
                    None,
                    "state_machine",
                    None,
                    "relocked",
                    0,
                );
                true
            });
            Response::Ack { nonce, ok }
        }
        _ => Response::Error {
            nonce: [0_u8; 16],
            code: 400,
        },
    }
}

fn list_activity_log_response(
    state: &Arc<Mutex<ServiceState>>,
    nonce: [u8; 16],
    limit: u16,
) -> Response {
    let entries = state
        .lock()
        .map(|g| {
            g.activity
                .read_recent(usize::from(limit))
                .into_iter()
                .map(|e| (e.timestamp_unix_secs, e.kind, e.target, e.result))
                .collect()
        })
        .unwrap_or_default();
    Response::ActivityLogEntries { nonce, entries }
}

fn handle_vault_request(state: &Arc<Mutex<ServiceState>>, req: Request) -> Response {
    match req {
        Request::ListLockedPaths { nonce } => list_locked_paths_response(state, nonce),
        Request::ListVaultPaths { nonce } => list_vault_paths_response(state, nonce),
        Request::LockPath { nonce, path } => Response::Ack {
            nonce,
            ok: handle_lock_path(state, &path),
        },
        Request::UnlockPath {
            nonce,
            path,
            secret,
        } => handle_unlock_path(state, &path, &secret).into_response(nonce),
        Request::RemoveLockedPath {
            nonce,
            path,
            secret,
        } => handle_remove_locked_path(state, &path, &secret).into_response(nonce),
        Request::UnlockAllPaths { nonce, secret } => {
            handle_unlock_all_filtered(state, None, &secret).into_response(nonce)
        }
        Request::UnlockAllVaultMode {
            nonce,
            hidden_mode,
            secret,
        } => handle_unlock_all_filtered(state, Some(hidden_mode), &secret).into_response(nonce),
        Request::LockPathDetailed { nonce, path } => {
            let (ok, win32_code, reason_tag) = handle_lock_path_with_mode(state, &path, false);
            Response::VaultStatus {
                nonce,
                ok,
                win32_code,
                reason_tag: reason_tag.to_string(),
                repaired_count: 0,
            }
        }
        Request::LockPathWithMode {
            nonce,
            path,
            hidden_mode,
        } => {
            let (ok, win32_code, reason_tag) =
                handle_lock_path_with_mode(state, &path, hidden_mode);
            Response::VaultStatus {
                nonce,
                ok,
                win32_code,
                reason_tag: reason_tag.to_string(),
                repaired_count: 0,
            }
        }
        Request::RepairLockedPaths { nonce, secret } => {
            handle_repair_filtered(state, nonce, None, &secret)
        }
        Request::RepairVaultMode {
            nonce,
            hidden_mode,
            secret,
        } => handle_repair_filtered(state, nonce, Some(hidden_mode), &secret),
        Request::SetPathRelockPolicy {
            nonce,
            path,
            relock_code,
        } => Response::Ack {
            nonce,
            ok: handle_set_path_relock_policy(state, &path, relock_code),
        },
        Request::RelockPathNow { nonce, path } => Response::Ack {
            nonce,
            ok: relock_unlocked_entry_now(state, &path, true, "window_close_relock"),
        },
        _ => Response::Error {
            nonce: [0_u8; 16],
            code: 400,
        },
    }
}

fn handle_set_path_relock_policy(
    state: &Arc<Mutex<ServiceState>>,
    raw_path: &str,
    relock_code: u16,
) -> bool {
    let Some(parsed) = RelockPolicy::from_code(relock_code) else {
        return false;
    };
    let (norm, volume_serial, file_id, _) = resolve_path_identity(raw_path);
    let Ok(mut guard) = state.lock() else {
        return false;
    };
    let Some(idx) =
        find_locked_path_index(&guard.config.locked_paths, &norm, volume_serial, file_id)
    else {
        return false;
    };
    let (canonical, is_dir, locked, effective) = {
        let lp = &mut guard.config.locked_paths[idx];
        if !lp.is_dir && matches!(parsed, RelockPolicy::OnWindowClose) {
            return false;
        }
        lp.relock_policy = parsed.normalize_for(lp.is_dir);
        (lp.path.clone(), lp.is_dir, lp.locked, lp.relock_policy)
    };
    let hub = Arc::clone(&guard.vault_timer);
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    if save_atomic(&path_clone, &cfg_clone).is_err() {
        return false;
    }
    hub.schedule_or_clear(&canonical, is_dir, effective, locked, Instant::now());
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: "vault_policy".to_string(),
        target: canonical,
        result: format!("code_{}", effective.to_code()),
    });
    true
}

fn record_relock_failure(
    state: &Arc<Mutex<ServiceState>>,
    canonical: &str,
    tag: &str,
    activity_kind: &str,
) {
    if let Ok(mut guard) = state.lock() {
        guard
            .relock_errors
            .insert(canonical.to_ascii_lowercase(), tag.to_string());
        guard.activity.append(&ActivityEntry {
            timestamp_unix_secs: now_unix_secs(),
            kind: activity_kind.to_string(),
            target: canonical.to_string(),
            result: format!("relock_failed:{tag}"),
        });
    }
}

struct RelockSnapshot {
    j_path: PathBuf,
    canonical: String,
    hidden_mode: bool,
    is_dir: bool,
    clean_sddl: Option<String>,
    saved_owner: Option<String>,
    saved_attrs: Option<u32>,
}

fn commit_relocked_entry(
    state: &Arc<Mutex<ServiceState>>,
    meta: &RelockSnapshot,
    snap: applock_sys::vault_acl::LockedSecuritySnapshot,
    activity_kind: &str,
) -> bool {
    let target = Path::new(&meta.canonical);
    let Ok(mut guard) = state.lock() else {
        let _ = quick_unlock_path_verified(
            target,
            meta.clean_sddl.as_deref(),
            meta.saved_owner.as_deref(),
            meta.saved_attrs,
        );
        clear_vault_journal(&meta.j_path);
        return false;
    };
    let idx = find_locked_path_index(
        &guard.config.locked_paths,
        &snap.canonical_path,
        snap.volume_serial,
        snap.file_id,
    );
    if let Some(i) = idx {
        let lp = &mut guard.config.locked_paths[i];
        lp.locked = true;
        if lp.original_sddl.is_none() {
            lp.original_sddl = snap.original_sddl.filter(|s| !is_applock_deny_sddl(s));
        }
        if lp.original_owner.is_none() {
            lp.original_owner = snap.original_owner;
        }
        if lp.original_attrs.is_none() {
            lp.original_attrs = Some(snap.original_attrs);
        }
    }
    let cfg_clone = guard.config.clone();
    let path_clone = guard.config_path.clone();
    if save_atomic(&path_clone, &cfg_clone).is_err() {
        if let Some(i) = idx {
            guard.config.locked_paths[i].locked = false;
        }
        let _ = quick_unlock_path_verified(
            target,
            meta.clean_sddl.as_deref(),
            meta.saved_owner.as_deref(),
            meta.saved_attrs,
        );
        clear_vault_journal(&meta.j_path);
        drop(guard);
        record_relock_failure(state, &meta.canonical, "io_error", activity_kind);
        return false;
    }
    guard
        .relock_errors
        .remove(&meta.canonical.to_ascii_lowercase());
    let hub = Arc::clone(&guard.vault_timer);
    hub.schedule_or_clear(
        &meta.canonical,
        meta.is_dir,
        RelockPolicy::Never,
        true,
        Instant::now(),
    );
    clear_vault_journal(&meta.j_path);
    guard.activity.append(&ActivityEntry {
        timestamp_unix_secs: now_unix_secs(),
        kind: activity_kind.to_string(),
        target: meta.canonical.clone(),
        result: if meta.hidden_mode { "hidden" } else { "locked" }.to_string(),
    });
    true
}

fn relock_unlocked_entry_now(
    state: &Arc<Mutex<ServiceState>>,
    raw_path: &str,
    require_window_close_policy: bool,
    activity_kind: &str,
) -> bool {
    let (norm, volume_serial, file_id, _) = resolve_path_identity(raw_path);
    let meta = {
        let Ok(mut guard) = state.lock() else {
            return false;
        };
        let Some(idx) =
            find_locked_path_index(&guard.config.locked_paths, &norm, volume_serial, file_id)
        else {
            return false;
        };
        let lp = &guard.config.locked_paths[idx];
        if lp.locked {
            let k = lp.path.to_ascii_lowercase();
            guard.relock_errors.remove(&k);
            return true;
        }
        if require_window_close_policy
            && (!lp.is_dir || lp.relock_policy != RelockPolicy::OnWindowClose)
        {
            return false;
        }
        RelockSnapshot {
            j_path: vault_journal_path(&guard.config_path),
            canonical: lp.path.clone(),
            hidden_mode: lp.hidden_mode,
            is_dir: lp.is_dir,
            clean_sddl: lp
                .original_sddl
                .clone()
                .filter(|s| !is_applock_deny_sddl(s)),
            saved_owner: lp.original_owner.clone(),
            saved_attrs: lp.original_attrs,
        }
    };
    let target = Path::new(&meta.canonical);
    if !path_exists_privileged(target) {
        record_relock_failure(state, &meta.canonical, "not_found", activity_kind);
        return false;
    }
    if let Ok((pre_sddl, pre_attrs)) = capture_sddl_and_attrs(target) {
        if !is_applock_deny_sddl(&pre_sddl) {
            let _ = write_vault_journal(
                &meta.j_path,
                &VaultJournalOp::PendingLock {
                    path: meta.canonical.clone(),
                    original_sddl: pre_sddl,
                    original_attrs: pre_attrs,
                },
            );
        }
    }
    match quick_lock_path_verified_with_mode(target, meta.hidden_mode) {
        Ok(snap) => commit_relocked_entry(state, &meta, snap, activity_kind),
        Err(err) => {
            clear_vault_journal(&meta.j_path);
            let (_, tag) = classify_vault_error(&err);
            record_relock_failure(state, &meta.canonical, tag, activity_kind);
            false
        }
    }
}

fn relock_all_vault_paths(state: &Arc<Mutex<ServiceState>>) -> u32 {
    let candidates: Vec<String> = state
        .lock()
        .map(|g| {
            g.config
                .locked_paths
                .iter()
                .filter(|lp| !lp.locked)
                .map(|lp| lp.path.clone())
                .collect()
        })
        .unwrap_or_default();
    let mut relocked_count = 0_u32;
    for path in candidates {
        if relock_unlocked_entry_now(state, &path, false, "session_relock") {
            relocked_count = relocked_count.saturating_add(1);
        }
    }
    if let Ok(guard) = state.lock() {
        guard.vault_timer.request_clear_only();
    }
    relocked_count
}

fn spawn_vault_timer_worker(state: &Arc<Mutex<ServiceState>>) {
    let Ok(hub) = state.lock().map(|g| Arc::clone(&g.vault_timer)) else {
        return;
    };
    let worker_state = Arc::clone(state);
    let _ = thread::Builder::new()
        .name("applock-vault-timer".to_string())
        .spawn(move || {
            let Ok(timer) = WaitableTimer::new() else {
                return;
            };
            loop {
                let (relock_all, expired, _) = hub.pop_due_and_next_delay(Instant::now());
                if relock_all {
                    if let Ok(mut g) = worker_state.lock() {
                        g.rules.invalidate_all();
                        g.unlocked_instances.clear();
                    }
                    let _ = relock_all_vault_paths(&worker_state);
                } else {
                    for path in expired {
                        if !relock_unlocked_entry_now(
                            &worker_state,
                            &path,
                            false,
                            "auto_relock_timer",
                        ) {
                            let still_unlocked = worker_state.lock().is_ok_and(|g| {
                                find_locked_path_index(&g.config.locked_paths, &path, 0, 0)
                                    .is_some_and(|i| !g.config.locked_paths[i].locked)
                            });
                            if still_unlocked {
                                hub.schedule_retry(&path, Duration::from_secs(30), Instant::now());
                            }
                        }
                    }
                }
                let (_, _, next_delay) = hub.pop_due_and_next_delay(Instant::now());
                match (next_delay, &hub.wake_event) {
                    (Some(delay), Some(ev)) => {
                        let _ = timer.set_once(delay.max(Duration::from_millis(1)));
                        if let WaitOutcome::Failed(_) = wait_event_or_timer(ev, &timer) {
                            break;
                        }
                    }
                    (None, Some(ev)) => {
                        timer.cancel();
                        if !ev.wait_forever() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        });
}

fn parse_service_args(args: &[String]) -> (PathBuf, Option<PathBuf>, Vec<String>) {
    let mut config_path = default_config_path();
    let mut diag_dir = None;
    let mut apps_override = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => {
                if let Some(val) = it.next() {
                    config_path = PathBuf::from(val);
                }
            }
            "--diag-dir" => {
                if let Some(val) = it.next() {
                    diag_dir = Some(PathBuf::from(val));
                }
            }
            other => apps_override.push(other.to_ascii_lowercase()),
        }
    }
    (config_path, diag_dir, apps_override)
}

fn handle_etw_process_start(
    state_etw: &Arc<Mutex<ServiceState>>,
    tx: &std::sync::mpsc::Sender<(u32, String)>,
    pid: u32,
    path: &str,
) {
    let exe_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let uwp_prefix = uwp_package_prefix_from_path(path);
    if exe_name.is_empty() && uwp_prefix.is_none() {
        return;
    }
    if is_critical_system_app(&exe_name) || exe_name == "explorer.exe" {
        return;
    }

    let now = now_unix_secs();
    let Ok(mut guard) = state_etw.lock() else {
        return;
    };
    let matched_id = if !exe_name.is_empty() && guard.should_lock_app(&exe_name, now) {
        exe_name.clone()
    } else if let Some(pkg) = uwp_prefix
        .as_ref()
        .filter(|p| guard.should_lock_app(p, now))
    {
        pkg.clone()
    } else {
        return;
    };

    if guard.has_unlocked_ancestor(&matched_id, pid) {
        guard.log_diag(
            "etw_start",
            pid,
            &exe_name,
            uwp_prefix,
            "inherit_unlock",
            Some(0),
            "allowed_child",
            0,
        );
        return;
    }

    let category = classify_with_runtime_markers(&mut guard, &exe_name, path);
    if matches!(category, AppCategory::UwpStore | AppCategory::MultiProcess) {
        queue_window_gated_etw(
            &mut guard,
            tx,
            pid,
            &exe_name,
            uwp_prefix,
            &matched_id,
            category.strategy_name(),
        );
        return;
    }

    suspend_classic_or_tree_etw(&mut guard, tx, pid, &exe_name, uwp_prefix, &matched_id);
}

fn classify_with_runtime_markers(
    guard: &mut ServiceState,
    exe_name: &str,
    full_path: &str,
) -> AppCategory {
    let base = classify_app(exe_name, Some(full_path));
    if !matches!(base, AppCategory::ClassicSingleProcess) {
        return base;
    }
    let Some(dir) = Path::new(full_path).parent() else {
        return base;
    };
    let dir_key = dir.to_string_lossy().to_ascii_lowercase();
    if dir_key.is_empty() {
        return base;
    }
    let is_multiprocess_dir = if let Some(&cached) = guard.multiprocess_dir_cache.get(&dir_key) {
        cached
    } else {
        let detected = MULTIPROCESS_RUNTIME_MARKERS
            .iter()
            .any(|marker| dir.join(marker).exists());
        if guard.multiprocess_dir_cache.len() >= 256 {
            guard.multiprocess_dir_cache.clear();
        }
        guard.multiprocess_dir_cache.insert(dir_key, detected);
        detected
    };
    if is_multiprocess_dir {
        AppCategory::MultiProcess
    } else {
        AppCategory::ClassicSingleProcess
    }
}

fn queue_window_gated_etw(
    guard: &mut ServiceState,
    tx: &std::sync::mpsc::Sender<(u32, String)>,
    pid: u32,
    exe_name: &str,
    uwp_prefix: Option<String>,
    matched_id: &str,
    strategy: &'static str,
) {
    let has_live_unlocked = guard
        .unlocked_instances
        .get(matched_id)
        .is_some_and(|list| list.iter().any(|i| is_process_alive(i.root_pid)));
    if has_live_unlocked {
        guard.log_diag(
            "etw_start",
            pid,
            exe_name,
            uwp_prefix,
            strategy,
            Some(0),
            "sibling_already_unlocked",
            0,
        );
        return;
    }
    let start_key = query_process_start_key(pid).unwrap_or(0);
    let list = guard
        .pending_pids
        .entry(matched_id.to_string())
        .or_default();
    list.retain(|p| is_process_alive(p.pid));
    list.push(PendingProcess {
        pid,
        start_key,
        strategy,
    });
    let should_prompt = list.len() == 1;
    guard.log_diag(
        "etw_start",
        pid,
        exe_name,
        uwp_prefix,
        strategy,
        Some(0),
        if should_prompt {
            "prompt_queued"
        } else {
            "grouped_pending"
        },
        0,
    );
    if should_prompt {
        let _ = tx.send((pid, matched_id.to_string()));
    }
}

fn record_pending_tree(
    guard: &mut ServiceState,
    matched_id: &str,
    pid: u32,
    suspended_pids: &[u32],
    strategy: &'static str,
) {
    let start_key = query_process_start_key(pid).unwrap_or(0);
    let list = guard
        .pending_pids
        .entry(matched_id.to_string())
        .or_default();
    list.retain(|p| is_process_alive(p.pid));
    for &sp in suspended_pids {
        if !list.iter().any(|p| p.pid == sp) {
            list.push(PendingProcess {
                pid: sp,
                start_key: query_process_start_key(sp).unwrap_or(0),
                strategy,
            });
        }
    }
    if !list.iter().any(|p| p.pid == pid) {
        list.push(PendingProcess {
            pid,
            start_key,
            strategy,
        });
    }
}

fn suspend_classic_or_tree_etw(
    guard: &mut ServiceState,
    tx: &std::sync::mpsc::Sender<(u32, String)>,
    pid: u32,
    exe_name: &str,
    uwp_prefix: Option<String>,
    matched_id: &str,
) {
    if !is_process_alive(pid) {
        return;
    }
    let already_pending = guard
        .pending_pids
        .get(matched_id)
        .is_some_and(|l| l.iter().any(|p| p.pid == pid && is_process_alive(p.pid)));
    if already_pending {
        guard.log_diag(
            "etw_start",
            pid,
            exe_name,
            uwp_prefix,
            "pending_skip",
            guard.suspend_count_for(pid),
            "already_pending",
            0,
        );
        return;
    }

    let parent_pid = query_parent_pid(pid).unwrap_or(0);
    let parent_pending = parent_pid != 0
        && guard
            .pending_pids
            .get(matched_id)
            .is_some_and(|l| l.iter().any(|p| p.pid == parent_pid));
    let had_live_pending = guard
        .pending_pids
        .get(matched_id)
        .is_some_and(|l| l.iter().any(|p| is_process_alive(p.pid)));

    let tree: Vec<u32> = collect_process_tree(pid)
        .into_iter()
        .filter(|&target| target == pid || !is_protected_shell_process(target))
        .collect();
    let mut strategy = if tree.len() > 1 {
        "tree_suspend"
    } else {
        "classic_suspend"
    };
    let mut suspended_pids = Vec::new();
    let mut err_code = 0_u32;
    for target in tree {
        match guard.suspend_tracked(target) {
            Ok(_) => suspended_pids.push(target),
            Err(code) => {
                err_code = code;
                for prev in suspended_pids.drain(..) {
                    let _ = guard.resume_tracked_all(prev);
                }
                strategy = "window_gate_fallback";
                break;
            }
        }
    }

    record_pending_tree(guard, matched_id, pid, &suspended_pids, strategy);
    let sc = guard.suspend_count_for(pid);
    let should_prompt = !had_live_pending && !parent_pending;
    guard.log_diag(
        "etw_start",
        pid,
        exe_name,
        uwp_prefix,
        strategy,
        sc,
        if err_code == 0 {
            if should_prompt {
                "suspended_prompt"
            } else {
                "suspended_grouped"
            }
        } else {
            "suspend_failed_fallback"
        },
        err_code,
    );
    if should_prompt {
        let _ = tx.send((pid, matched_id.to_string()));
    }
}

fn run_service(args: &[String]) -> ExitCode {
    let (config_path, diag_override, apps_override) = parse_service_args(args);
    let allow_e2e_client = diag_override.is_some();
    let (config, tamper_locked) = load_or_init_config(&config_path, &apps_override);
    let rules = RuleEngine::from_apps(&config.locked_apps);
    let diag_dir = diag_override.unwrap_or_else(|| diag_dir_from_config(&config_path));
    let activity = ActivityLog::new(diag_dir.join("activity.log"));
    let service_diag = DiagnosticLog::new(diag_dir.join("service-diag.jsonl"));
    let agent_diag = DiagnosticLog::new(diag_dir.join("agent-diag.jsonl"));

    println!("AppLock Service running (ETW + DPAPI config + Argon2id + Named Pipe).");
    println!("Config: {}", config_path.display());

    let vault_timer = Arc::new(VaultTimerHub::new());
    let hub_scm = Arc::clone(&vault_timer);
    register_power_or_session_lock_handler(move || {
        hub_scm.request_relock_all();
    });

    let state = Arc::new(Mutex::new(ServiceState {
        config_path,
        config,
        rules,
        activity,
        service_diag,
        agent_diag,
        tamper_locked,
        pending_pids: HashMap::new(),
        suspend_counts: HashMap::new(),
        unlocked_instances: HashMap::new(),
        multiprocess_dir_cache: HashMap::new(),
        relock_errors: HashMap::new(),
        hello_challenges: HashMap::new(),
        hello_begin_history: HashMap::new(),
        vault_timer,
    }));
    enable_vault_privileges();
    reconcile_vault_on_startup(&state);
    spawn_vault_timer_worker(&state);

    spawn_pipe_server(&state, allow_e2e_client);

    let (tx, rx) = std::sync::mpsc::channel::<(u32, String)>();
    let state_etw = Arc::clone(&state);

    let _session = match EtwSession::start(move |pid, path| {
        handle_etw_process_start(&state_etw, &tx, pid, path);
    }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to start ETW session (run as Administrator): {e}");
            return ExitCode::FAILURE;
        }
    };

    dispatch_lock_events(rx, &state);

    ExitCode::SUCCESS
}

fn resume_on_event_pipe_error(state: &Arc<Mutex<ServiceState>>, pid: u32, exe_name: &str) {
    if let Ok(mut guard) = state.lock() {
        let _ = guard.resume_tracked_all(pid);
        guard.log_diag(
            "event_pipe",
            pid,
            exe_name,
            None,
            "etw_dispatch",
            Some(0),
            "pipe_send_failed",
            0,
        );
    }
}

fn dispatch_lock_events(
    rx: std::sync::mpsc::Receiver<(u32, String)>,
    state: &Arc<Mutex<ServiceState>>,
) {
    let Ok(server) = PipeServer::create(EVENT_PIPE_NAME) else {
        eprintln!("Warning: could not bind event pipe {EVENT_PIPE_NAME}");
        for (pid, exe_name) in rx {
            for extra in drain_pending_pids(state, &exe_name) {
                resume_on_event_pipe_error(state, extra.pid, &exe_name);
            }
            resume_on_event_pipe_error(state, pid, &exe_name);
        }
        return;
    };

    let mut connected = false;
    for (pid, exe_name) in rx {
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            resume_on_event_pipe_error(state, pid, &exe_name);
            continue;
        }
        let Ok(frame) = (Response::LockEvent {
            nonce,
            pid,
            app_id: exe_name.clone(),
        })
        .encode() else {
            resume_on_event_pipe_error(state, pid, &exe_name);
            continue;
        };

        if !connected {
            connected = server.accept().is_ok();
        }
        if connected && server.write_frame(&frame).is_ok() {
            continue;
        }
        server.disconnect();
        connected = server.accept().is_ok();
        if !(connected && server.write_frame(&frame).is_ok()) {
            server.disconnect();
            connected = false;
            resume_on_event_pipe_error(state, pid, &exe_name);
        }
    }
}

fn run_bench_m0() -> ExitCode {
    let pending: Arc<Mutex<HashMap<u32, Instant>>> = Arc::new(Mutex::new(HashMap::new()));
    let latencies_us: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));

    let pending_cb = Arc::clone(&pending);
    let lat_cb = Arc::clone(&latencies_us);

    let mut session = match EtwSession::start(move |pid, _path| {
        let launch_time = match pending_cb.lock() {
            Ok(mut guard) => guard.remove(&pid),
            Err(_) => None,
        };
        if let Some(t0) = launch_time {
            let _ = suspend_process(pid);
            let elapsed_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
            let _ = resume_process(pid);
            if let Ok(mut lats) = lat_cb.lock() {
                lats.push(elapsed_us);
            }
        }
    }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ETW start failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    thread::sleep(Duration::from_millis(200));

    let total_runs = 60_usize;
    for _ in 0..total_runs {
        let t0 = Instant::now();
        match launch_hidden_command("cmd.exe /c exit 0") {
            Ok(pid) => {
                if let Ok(mut guard) = pending.lock() {
                    guard.insert(pid, t0);
                }
                thread::sleep(Duration::from_millis(35));
                wait_process_exit(pid, 100);
            }
            Err(e) => {
                eprintln!("launch_hidden_command failed: {e}");
            }
        }
    }

    session.stop();
    thread::sleep(Duration::from_millis(300));

    let ram_bytes = current_private_memory_bytes().unwrap_or(0);
    let cpu_samples = measure_idle_cpu_samples_with_waitable_timer(3);
    let mut sorted_cpu = cpu_samples.clone();
    sorted_cpu.sort_by(f64::total_cmp);
    let idle_cpu_pct = sorted_cpu.get(sorted_cpu.len() / 2).copied().unwrap_or(0.0);
    let (peak_ram_bytes, after_verify_ram_bytes) = measure_serialized_argon2_ram_spike();

    let mut samples = match latencies_us.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => Vec::new(),
    };
    samples.sort_unstable();

    if samples.is_empty() {
        eprintln!("No ETW ProcessStart events captured for launched child processes.");
        return ExitCode::FAILURE;
    }

    let median_micros = percentile(&samples, 50);
    let tail_micros = percentile(&samples, 95);
    let p50_ms = f64::from(u32::try_from(median_micros).unwrap_or(u32::MAX)) / 1000.0;
    let p95_ms = f64::from(u32::try_from(tail_micros).unwrap_or(u32::MAX)) / 1000.0;
    let ram_mb = bytes_to_mib(ram_bytes);
    let peak_mb = bytes_to_mib(peak_ram_bytes);
    let after_mb = bytes_to_mib(after_verify_ram_bytes);

    println!("M0 Service Benchmark Results:");
    println!("  captured_runs: {}/{total_runs}", samples.len());
    println!("  detect_to_frozen_p50_ms: {p50_ms:.2}");
    println!("  detect_to_frozen_p95_ms: {p95_ms:.2}");
    println!("  service_idle_ram_bytes: {ram_bytes} ({ram_mb:.2} MiB)");
    println!("  service_peak_ram_bytes: {peak_ram_bytes} ({peak_mb:.2} MiB)");
    println!("  service_after_verify_ram_bytes: {after_verify_ram_bytes} ({after_mb:.2} MiB)");
    println!(
        "  service_idle_cpu_samples_pct: [{:.3}%, {:.3}%, {:.3}%]",
        cpu_samples.first().copied().unwrap_or(0.0),
        cpu_samples.get(1).copied().unwrap_or(0.0),
        cpu_samples.get(2).copied().unwrap_or(0.0),
    );
    println!("  service_idle_cpu_pct: {idle_cpu_pct:.3}%");

    ExitCode::SUCCESS
}

fn bytes_to_mib(bytes: u64) -> f64 {
    f64::from(u32::try_from(bytes).unwrap_or(u32::MAX)) / (1024.0 * 1024.0)
}

fn measure_idle_cpu_samples_with_waitable_timer(count: usize) -> Vec<f64> {
    let wake = SyncEvent::new().ok().map(Arc::new);
    let timer_thread = wake.as_ref().and_then(|ev| {
        let ev_clone = Arc::clone(ev);
        thread::Builder::new()
            .name("m0-waitable-idle".to_string())
            .spawn(move || {
                if let Ok(t) = WaitableTimer::new() {
                    let _ = t.set_once(Duration::from_secs(3600));
                    let _ = wait_event_or_timer(&ev_clone, &t);
                }
            })
            .ok()
    });
    thread::sleep(Duration::from_millis(100));
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let cpu_before = current_cpu_time_100ns().unwrap_or(0);
        let wall_before = Instant::now();
        thread::sleep(Duration::from_secs(1));
        let cpu_after = current_cpu_time_100ns().unwrap_or(cpu_before);
        let wall_100ns =
            u64::try_from(wall_before.elapsed().as_nanos() / 100).unwrap_or(10_000_000);
        let cpu_delta = cpu_after.saturating_sub(cpu_before);
        let pct = (f64::from(u32::try_from(cpu_delta).unwrap_or(u32::MAX))
            / f64::from(u32::try_from(wall_100ns.max(1)).unwrap_or(u32::MAX)))
            * 100.0;
        out.push(pct);
    }
    if let Some(ev) = wake {
        ev.signal();
    }
    if let Some(h) = timer_thread {
        let _ = h.join();
    }
    out
}

fn measure_serialized_argon2_ram_spike() -> (u64, u64) {
    let Ok(phc) = hash_secret(b"482910") else {
        return (
            peak_commit_memory_bytes().unwrap_or(0),
            current_private_memory_bytes().unwrap_or(0),
        );
    };
    let shared_phc = Arc::new(phc);
    let barrier = Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
        let h_clone = Arc::clone(&shared_phc);
        let b_clone = Arc::clone(&barrier);
        if let Ok(handle) = thread::Builder::new()
            .name("m0-argon2-worker".to_string())
            .spawn(move || {
                b_clone.wait();
                if let Ok(_guard) = AUTH_VERIFY_LOCK.lock() {
                    let _ = verify_secret(&h_clone, b"000000");
                }
            })
        {
            handles.push(handle);
        }
    }
    for h in handles {
        let _ = h.join();
    }
    (
        peak_commit_memory_bytes().unwrap_or(0),
        current_private_memory_bytes().unwrap_or(0),
    )
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1) * pct) / 100;
    sorted.get(idx).copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_service_state(pin: &[u8]) -> Option<(Arc<Mutex<ServiceState>>, PathBuf)> {
        let mut nonce = [0_u8; 16];
        let _ = applock_sys::crypto::fill_random(&mut nonce);
        let dir = std::env::temp_dir().join(format!("applock_svc_test_{:02x?}", &nonce[..4]));
        std::fs::create_dir_all(&dir).ok()?;
        let cfg_path = dir.join("config.bin");
        let cfg = AppConfig {
            pin_hash: Some(hash_secret(pin).ok()?),
            ..Default::default()
        };
        let activity = ActivityLog::new(dir.join("activity.log"));
        let service_diag = DiagnosticLog::new(dir.join("service-diag.jsonl"));
        let agent_diag = DiagnosticLog::new(dir.join("agent-diag.jsonl"));
        let state = Arc::new(Mutex::new(ServiceState {
            config: cfg,
            config_path: cfg_path,
            rules: RuleEngine::from_apps(&[]),
            pending_pids: HashMap::new(),
            suspend_counts: HashMap::new(),
            unlocked_instances: HashMap::new(),
            multiprocess_dir_cache: HashMap::new(),
            activity,
            service_diag,
            agent_diag,
            tamper_locked: false,
            relock_errors: HashMap::new(),
            hello_challenges: HashMap::new(),
            hello_begin_history: HashMap::new(),
            vault_timer: Arc::new(VaultTimerHub::new()),
        }));
        Some((state, dir))
    }

    fn send_test_req(state: &Arc<Mutex<ServiceState>>, req: &Request) -> Option<Response> {
        let frame = req.encode().ok()?;
        Some(handle_ipc_frame(state, &frame))
    }

    #[test]
    fn single_credential_works_across_all_paths() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let target_dir = dir.join("SecretFolder");
        assert!(std::fs::create_dir_all(&target_dir).is_ok());
        let path_str = target_dir.to_string_lossy().to_string();
        let nonce = [7_u8; 16];

        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPath {
                    nonce,
                    path: path_str.clone(),
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: path_str.clone(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::VerifyCredential {
                    nonce,
                    target_pid: 0,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::RemoveLockedPath {
                    nonce,
                    path: path_str,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_lockout_and_change_pin_apply_across_all_paths() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let target_dir = dir.join("SecretFolder");
        assert!(std::fs::create_dir_all(&target_dir).is_ok());
        let path_str = target_dir.to_string_lossy().to_string();
        let nonce = [8_u8; 16];

        let new_pw = "  پاس ورڈ 99  ".as_bytes().to_vec();
        assert!(matches!(
            send_test_req(
                &state,
                &Request::ChangePin {
                    nonce,
                    current_secret: b"1111".to_vec(),
                    new_secret: new_pw.clone(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: path_str.clone(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: false, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::VerifyCredential {
                    nonce,
                    target_pid: 0,
                    secret: b"wrong".to_vec(),
                }
            ),
            Some(Response::CredentialResult {
                allowed: false,
                lockout_remaining_secs: 0,
                ..
            })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::RemoveLockedPath {
                    nonce,
                    path: path_str.clone(),
                    secret: b"wrong".to_vec(),
                }
            ),
            Some(Response::CredentialResult {
                allowed: false,
                lockout_remaining_secs,
                ..
            }) if lockout_remaining_secs > 0
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: path_str,
                    secret: new_pw,
                }
            ),
            Some(Response::CredentialResult {
                allowed: false,
                lockout_remaining_secs,
                ..
            }) if lockout_remaining_secs > 0
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlock_path_io_failure_never_reports_wrong_credential() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let missing = dir.join("DoesNotExist").to_string_lossy().to_string();
        let resp = send_test_req(
            &state,
            &Request::UnlockPath {
                nonce: [9_u8; 16],
                path: missing,
                secret: b"1111".to_vec(),
            },
        );
        assert!(matches!(resp, Some(Response::Error { code: 500, .. })));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_journal_pending_lock_rolls_back_on_startup() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let target = dir.join("CrashDir");
        assert!(std::fs::create_dir_all(&target).is_ok());
        let Ok((orig_sddl, orig_attrs)) = quick_lock_path_reversible(&target) else {
            return;
        };
        assert!(std::fs::read_dir(&target).is_err());

        let j_path = dir.join("vault.journal");
        assert!(write_vault_journal(
            &j_path,
            &VaultJournalOp::PendingLock {
                path: target.to_string_lossy().to_string(),
                original_sddl: orig_sddl,
                original_attrs: orig_attrs,
            }
        )
        .is_ok());

        reconcile_vault_on_startup(&state);
        assert!(std::fs::read_dir(&target).is_ok());
        assert_eq!(read_vault_journal(&j_path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlock_all_paths_unlocks_every_locked_item() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let d1 = dir.join("One");
        let d2 = dir.join("Two");
        assert!(std::fs::create_dir_all(&d1).is_ok());
        assert!(std::fs::create_dir_all(&d2).is_ok());
        let nonce = [10_u8; 16];

        for d in [&d1, &d2] {
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::LockPath {
                        nonce,
                        path: d.to_string_lossy().to_string(),
                    }
                ),
                Some(Response::Ack { ok: true, .. })
            ));
        }
        assert!(std::fs::read_dir(&d1).is_err());
        assert!(std::fs::read_dir(&d2).is_err());

        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockAllPaths {
                    nonce,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(std::fs::read_dir(&d1).is_ok());
        assert!(std::fs::read_dir(&d2).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_lock_unlock_and_grace_mode_ipc_flow() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let nonce = [11_u8; 16];

        assert!(matches!(
            send_test_req(&state, &Request::HasCredential { nonce }),
            Some(Response::CredentialStatus {
                configured: true,
                ..
            })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetAppLocked {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                    locked: true,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::QueryAppLocked {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                }
            ),
            Some(Response::AppLockStatus { locked: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetAppMode {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                    grace_seconds: 300,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(&state, &Request::ListAppModes { nonce }),
            Some(Response::AppModes { apps, .. }) if apps == vec![("notepad.exe".to_string(), 300)]
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::VerifyCredential {
                    nonce,
                    target_pid: 0,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetAppLocked {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                    locked: false,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::QueryAppLocked {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                }
            ),
            Some(Response::AppLockStatus { locked: false, .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_initial_credential_and_lockout_persist_across_reload() {
        let mut nonce = [0_u8; 16];
        let _ = applock_sys::crypto::fill_random(&mut nonce);
        let dir = std::env::temp_dir().join(format!("applock_svc_init_{:02x?}", &nonce[..4]));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        let cfg_path = dir.join("config.bin");
        let state = Arc::new(Mutex::new(ServiceState {
            config: AppConfig::default(),
            config_path: cfg_path.clone(),
            rules: RuleEngine::from_apps(&[]),
            pending_pids: HashMap::new(),
            suspend_counts: HashMap::new(),
            unlocked_instances: HashMap::new(),
            multiprocess_dir_cache: HashMap::new(),
            activity: ActivityLog::new(dir.join("activity.log")),
            service_diag: DiagnosticLog::new(dir.join("service-diag.jsonl")),
            agent_diag: DiagnosticLog::new(dir.join("agent-diag.jsonl")),
            tamper_locked: false,
            relock_errors: HashMap::new(),
            hello_challenges: HashMap::new(),
            hello_begin_history: HashMap::new(),
            vault_timer: Arc::new(VaultTimerHub::new()),
        }));
        assert!(matches!(
            send_test_req(&state, &Request::HasCredential { nonce }),
            Some(Response::CredentialStatus {
                configured: false,
                ..
            })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetupInitialCredential {
                    nonce,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(&state, &Request::HasCredential { nonce }),
            Some(Response::CredentialStatus {
                configured: true,
                ..
            })
        ));
        // Second initial setup must fail closed once configured.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetupInitialCredential {
                    nonce,
                    secret: b"9999".to_vec(),
                }
            ),
            Some(Response::Ack { ok: false, .. })
        ));
        for _ in 0..3 {
            let _ = send_test_req(
                &state,
                &Request::VerifyCredential {
                    nonce,
                    target_pid: 0,
                    secret: b"wrong".to_vec(),
                },
            );
        }
        if let Ok(ConfigLoadOutcome::Loaded(cfg)) = load_with_marker(&cfg_path, false) {
            assert_eq!(cfg.lockout.failed_count, 3);
            assert!(cfg.lockout.locked_until_unix_secs.is_some());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_path_detailed_classifies_protected_and_missing_paths() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let nonce = [12_u8; 16];
        let missing = dir.join("DoesNotExistFolder");
        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathDetailed {
                    nonce,
                    path: missing.to_string_lossy().to_string(),
                }
            ),
            Some(Response::VaultStatus {
                ok: false,
                ref reason_tag,
                ..
            }) if reason_tag == "not_found"
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathDetailed {
                    nonce,
                    path: r"C:\Windows".to_string(),
                }
            ),
            Some(Response::VaultStatus {
                ok: false,
                ref reason_tag,
                ..
            }) if reason_tag == "protected_system"
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlock_path_and_repair_heal_stuck_deny_and_share_lockout() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let nonce = [13_u8; 16];
        let folder = dir.join("WorkProject");
        assert!(std::fs::create_dir_all(&folder).is_ok());

        // Lock succeeds via LockPathDetailed.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathDetailed {
                    nonce,
                    path: folder.to_string_lossy().to_string(),
                }
            ),
            Some(Response::VaultStatus { ok: true, .. })
        ));
        // Wrong credential in Repair increments shared lockout counter; 3 wrong -> lockout!
        for _ in 0..2 {
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::RepairLockedPaths {
                        nonce,
                        secret: b"0000".to_vec(),
                    }
                ),
                Some(Response::CredentialResult {
                    allowed: false,
                    lockout_remaining_secs: 0,
                    ..
                })
            ));
        }
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: folder.to_string_lossy().to_string(),
                    secret: b"0000".to_vec(),
                }
            ),
            Some(Response::CredentialResult {
                allowed: false,
                lockout_remaining_secs,
                ..
            }) if lockout_remaining_secs > 0
        ));

        // Reset lockout directly in test state and verify UnlockPath + RepairLockedPaths with 1111.
        if let Ok(mut guard) = state.lock() {
            guard.config.lockout = applock_core::lockout::LockoutState::default();
        }
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: folder.to_string_lossy().to_string(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(std::fs::read_dir(&folder).is_ok());

        // Simulate a stale stuck deny ACE while config marks entry unlocked -> Repair heals it!
        assert!(quick_lock_path_verified_with_mode(&folder, false).is_ok());
        assert!(matches!(
            send_test_req(
                &state,
                &Request::RepairLockedPaths {
                    nonce,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::VaultStatus {
                ok: true,
                repaired_count,
                ..
            }) if repaired_count >= 1
        ));
        assert!(std::fs::read_dir(&folder).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn folders_lock_only_and_hidden_mode_stay_isolated_and_reversible() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let visible_folder = dir.join("LockedOnlyFolder");
        let hidden_folder = dir.join("SecretHiddenFolder");
        assert!(std::fs::create_dir_all(&visible_folder).is_ok());
        assert!(std::fs::create_dir_all(&hidden_folder).is_ok());
        let nonce = [15_u8; 16];

        // Task 2: Folders lock-only locks without setting HIDDEN or SYSTEM attributes.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathWithMode {
                    nonce,
                    path: visible_folder.to_string_lossy().to_string(),
                    hidden_mode: false,
                }
            ),
            Some(Response::VaultStatus { ok: true, .. })
        ));
        if let Ok((_, attrs)) = capture_sddl_and_attrs(&visible_folder) {
            assert_eq!(attrs & 0x06, 0); // FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM == 0
        }
        assert!(std::fs::read_dir(&visible_folder).is_err());

        // Task 1: Hidden section hides (HIDDEN | SYSTEM) and blocks access.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathWithMode {
                    nonce,
                    path: hidden_folder.to_string_lossy().to_string(),
                    hidden_mode: true,
                }
            ),
            Some(Response::VaultStatus { ok: true, .. })
        ));
        if let Ok((_, attrs)) = capture_sddl_and_attrs(&hidden_folder) {
            assert_eq!(attrs & 0x06, 0x06); // FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM set
        }
        assert!(std::fs::read_dir(&hidden_folder).is_err());

        // ListVaultPaths separates hidden_mode entries cleanly.
        let list_resp = send_test_req(&state, &Request::ListVaultPaths { nonce });
        assert!(matches!(
            &list_resp,
            Some(Response::VaultPaths { entries, .. })
                if entries.iter().any(|e| !e.hidden_mode && e.locked)
                    && entries.iter().any(|e| e.hidden_mode && e.locked)
        ));

        // Unhide all affects only Hidden items; Folders item stays locked.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockAllVaultMode {
                    nonce,
                    hidden_mode: true,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        if let Ok((_, attrs)) = capture_sddl_and_attrs(&hidden_folder) {
            assert_eq!(attrs & 0x06, 0);
        }
        assert!(std::fs::read_dir(&hidden_folder).is_ok());
        assert!(std::fs::read_dir(&visible_folder).is_err());

        // Unlock all Folders opens the visible locked folder.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockAllVaultMode {
                    nonce,
                    hidden_mode: false,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(std::fs::read_dir(&visible_folder).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn critical_system_apps_are_refused_and_state_machine_handles_relock() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let nonce = [5_u8; 16];

        // Critical system processes must be refused by SetAppLocked and never locked.
        for critical in [
            "svchost.exe",
            "RuntimeBroker.exe",
            "dwm.exe",
            "TextInputHost.exe",
        ] {
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::SetAppLocked {
                        nonce,
                        app_id: critical.to_string(),
                        locked: true,
                    }
                ),
                Some(Response::Ack { ok: false, .. })
            ));
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::QueryAppLocked {
                        nonce,
                        app_id: critical.to_string(),
                    }
                ),
                Some(Response::AppLockStatus { locked: false, .. })
            ));
        }

        // LogDiagnostic, QueryPidAlive, RelockInstance, InvalidateLocks all succeed cleanly.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::LogDiagnostic {
                    nonce,
                    entry_json: r#"{"event":"test","pid":1}"#.to_string(),
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(dir.join("agent-diag.jsonl").exists());

        assert!(matches!(
            send_test_req(
                &state,
                &Request::QueryPidAlive {
                    nonce,
                    pid: std::process::id(),
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(&state, &Request::InvalidateLocks { nonce }),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::RelockInstance {
                    nonce,
                    app_id: "whatsapp.exe".to_string(),
                    pid: 0,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn verify_timer_and_manual_relock(
        state: &Arc<Mutex<ServiceState>>,
        nonce: [u8; 16],
        f_str: &str,
        file_str: &str,
        folder: &Path,
        file: &Path,
    ) {
        assert!(matches!(
            send_test_req(
                state,
                &Request::UnlockPath {
                    nonce,
                    path: file_str.to_string(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        let Ok(hub) = state.lock().map(|g| Arc::clone(&g.vault_timer)) else {
            return;
        };
        let (all_now, expired_now, next_now) =
            hub.pop_due_and_next_delay(Instant::now() + Duration::from_secs(30));
        assert!(!all_now && expired_now.is_empty() && next_now.is_some());
        let (_, expired_later, _) =
            hub.pop_due_and_next_delay(Instant::now() + Duration::from_secs(65));
        assert_eq!(expired_later.len(), 1);
        assert!(relock_unlocked_entry_now(
            state,
            &expired_later[0],
            false,
            "auto_relock_timer"
        ));
        assert!(std::fs::read(file).is_err());

        assert!(matches!(
            send_test_req(
                state,
                &Request::UnlockPath {
                    nonce,
                    path: f_str.to_string(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                state,
                &Request::RelockPathNow {
                    nonce,
                    path: f_str.to_string(),
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(std::fs::read_dir(folder).is_err());
    }

    #[test]
    fn vault_auto_relock_timer_and_window_close_work() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let folder = dir.join("AutoFolder");
        let file = dir.join("AutoFile.txt");
        assert!(std::fs::create_dir_all(&folder).is_ok());
        assert!(std::fs::write(&file, b"secret").is_ok());
        let f_str = folder.to_string_lossy().to_string();
        let file_str = file.to_string_lossy().to_string();
        let nonce = [12_u8; 16];

        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathDetailed {
                    nonce,
                    path: f_str.clone(),
                }
            ),
            Some(Response::VaultStatus { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathDetailed {
                    nonce,
                    path: file_str.clone(),
                }
            ),
            Some(Response::VaultStatus { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetPathRelockPolicy {
                    nonce,
                    path: file_str.clone(),
                    relock_code: 0,
                }
            ),
            Some(Response::Ack { ok: false, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetPathRelockPolicy {
                    nonce,
                    path: f_str.clone(),
                    relock_code: 0,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetPathRelockPolicy {
                    nonce,
                    path: file_str.clone(),
                    relock_code: 1,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        verify_timer_and_manual_relock(&state, nonce, &f_str, &file_str, &folder, &file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_session_startup_and_fail_rollback_work() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let folder = dir.join("SessionFolder");
        assert!(std::fs::create_dir_all(&folder).is_ok());
        let raw_f = folder.to_string_lossy().to_string();
        let canonical_f =
            canonicalize_lock_path(&raw_f).map_or_else(|_| raw_f.clone(), |c| c.canonical_path);
        let nonce = [13_u8; 16];

        assert!(matches!(
            send_test_req(
                &state,
                &Request::LockPathDetailed {
                    nonce,
                    path: canonical_f.clone(),
                }
            ),
            Some(Response::VaultStatus { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetPathRelockPolicy {
                    nonce,
                    path: canonical_f.clone(),
                    relock_code: u16::MAX,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: canonical_f.clone(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(matches!(
            send_test_req(&state, &Request::InvalidateLocks { nonce }),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(std::fs::read_dir(&folder).is_err());

        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: canonical_f.clone(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        reconcile_vault_on_startup(&state);
        assert!(std::fs::read_dir(&folder).is_err());

        assert!(matches!(
            send_test_req(
                &state,
                &Request::UnlockPath {
                    nonce,
                    path: canonical_f.clone(),
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::CredentialResult { allowed: true, .. })
        ));
        assert!(std::fs::remove_dir_all(&folder).is_ok());
        assert!(!relock_unlocked_entry_now(
            &state,
            &canonical_f,
            false,
            "auto_relock_timer"
        ));
        if let Some(Response::VaultPaths { entries, .. }) =
            send_test_req(&state, &Request::ListVaultPaths { nonce })
        {
            assert_eq!(entries[0].path, canonical_f);
            assert!(!entries[0].locked);
            assert_eq!(entries[0].relock_error, "not_found");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn run_four_concurrent_wrong_guesses(
        state: &Arc<Mutex<ServiceState>>,
        now: u64,
    ) -> Vec<(bool, u64)> {
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::with_capacity(4);
        for _ in 0..4 {
            let st = Arc::clone(state);
            let br = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                br.wait();
                verify_and_update_at(&st, b"0000", Some("notepad.exe"), now)
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    }

    #[test]
    fn concurrent_pipe_workers_cannot_bypass_escalating_lockout() {
        let Some((state, dir)) = test_service_state(b"9999") else {
            return;
        };
        let batch1 = run_four_concurrent_wrong_guesses(&state, 10_000);
        assert_eq!(batch1.len(), 4);
        assert!(batch1.iter().all(|(allowed, _)| !allowed));
        assert_eq!(state.lock().map_or(0, |g| g.config.lockout.failed_count), 3);
        assert_eq!(
            state
                .lock()
                .map_or(0, |g| g.config.lockout.remaining_secs(10_000)),
            30
        );

        let batch2 = run_four_concurrent_wrong_guesses(&state, 10_035);
        assert!(batch2.iter().all(|(allowed, _)| !allowed));
        assert_eq!(state.lock().map_or(0, |g| g.config.lockout.failed_count), 4);
        assert_eq!(
            state
                .lock()
                .map_or(0, |g| g.config.lockout.remaining_secs(10_035)),
            60
        );

        let batch3 = run_four_concurrent_wrong_guesses(&state, 10_100);
        assert!(batch3.iter().all(|(allowed, _)| !allowed));
        assert_eq!(state.lock().map_or(0, |g| g.config.lockout.failed_count), 5);
        assert_eq!(
            state
                .lock()
                .map_or(0, |g| g.config.lockout.remaining_secs(10_100)),
            300
        );

        let batch4 = run_four_concurrent_wrong_guesses(&state, 10_500);
        assert!(batch4.iter().all(|(allowed, _)| !allowed));
        assert_eq!(state.lock().map_or(0, |g| g.config.lockout.failed_count), 6);
        assert_eq!(
            state
                .lock()
                .map_or(0, |g| g.config.lockout.remaining_secs(10_500)),
            1800
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hello_register_auth_sid_isolation_and_cancel_rules() -> Result<(), Box<dyn std::error::Error>>
    {
        use applock_sys::crypto::TestRsaKeyPair;

        let Some((state, dir)) = test_service_state(b"4321") else {
            return Ok(());
        };
        let kp = TestRsaKeyPair::generate_rsa2048()?;
        let sid_a = "S-1-5-21-111-222-333-1001";
        let sid_b = "S-1-5-21-111-222-333-1002";
        let nonce = [21_u8; 16];

        assert!(matches!(
            handle_ipc_frame_with_sid(&state, sid_a, b"badframe"),
            Response::Error { code: 400, .. }
        ));

        let bad_reg = handle_hello_register_at(
            &state,
            nonce,
            b"wrong",
            1,
            kp.public_blob.clone(),
            sid_a,
            1_000,
        );
        assert!(matches!(
            bad_reg,
            Response::CredentialResult { allowed: false, .. }
        ));
        assert_eq!(state.lock().map_or(0, |g| g.config.lockout.failed_count), 1);

        let ok_reg = handle_hello_register_at(
            &state,
            nonce,
            b"4321",
            1,
            kp.public_blob.clone(),
            sid_a,
            1_001,
        );
        assert!(matches!(
            ok_reg,
            Response::CredentialResult { allowed: true, .. }
        ));
        assert_eq!(state.lock().map_or(0, |g| g.config.lockout.failed_count), 0);

        assert!(matches!(
            handle_hello_status_at(&state, nonce, sid_a),
            Response::HelloStatusInfo {
                registered: true,
                auto_prompt: true,
                ..
            }
        ));
        assert!(matches!(
            handle_hello_set_auto_prompt_at(&state, nonce, b"4321", false, 1_001),
            Response::CredentialResult { allowed: true, .. }
        ));
        assert!(matches!(
            handle_hello_status_at(&state, nonce, sid_a),
            Response::HelloStatusInfo {
                registered: true,
                auto_prompt: false,
                ..
            }
        ));
        assert!(matches!(
            handle_hello_set_auto_prompt_at(&state, nonce, b"4321", true, 1_001),
            Response::CredentialResult { allowed: true, .. }
        ));
        assert!(matches!(
            handle_hello_status_at(&state, nonce, sid_b),
            Response::HelloStatusInfo {
                registered: false,
                ..
            }
        ));
        assert!(matches!(
            handle_hello_begin_at(&state, nonce, 0, sid_b, 1_002),
            Response::Error { code: 404, .. }
        ));

        verify_hello_cancel_and_unlock(&state, nonce, sid_a, &kp)?;
        verify_password_only_policy_blocks_hello(&state, nonce, sid_a, &kp)?;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn verify_password_only_policy_blocks_hello(
        state: &Arc<Mutex<ServiceState>>,
        nonce: [u8; 16],
        sid_a: &str,
        kp: &applock_sys::crypto::TestRsaKeyPair,
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert!(handle_set_app_locked(state, "notepad.exe", true));
        assert!(handle_set_app_require_password(state, "notepad.exe", true));
        let Response::LockedApps { apps, .. } = list_app_password_policies_response(state, nonce)
        else {
            return Err("expected LockedApps".into());
        };
        assert_eq!(apps, vec!["notepad.exe".to_string()]);
        assert!(matches!(
            handle_can_hello_unlock_at(state, nonce, 0, "", sid_a, 1_010),
            Response::Ack { ok: true, .. }
        ));

        let test_path = r"C:\Users\Test\PasswordOnlyFolder";
        if let Ok(mut g) = state.lock() {
            g.config.locked_paths.push(LockedPath {
                path: test_path.to_string(),
                is_dir: true,
                locked: true,
                hidden_mode: false,
                relock_policy: RelockPolicy::default(),
                unlock_policy: applock_core::config::PathUnlockPolicy::AllowHello,
                volume_serial: 0,
                file_id: 0,
                original_sddl: None,
                original_owner: None,
                original_attrs: None,
            });
        }
        assert!(handle_set_path_require_password(state, test_path, true));
        assert!(matches!(
            handle_can_hello_unlock_at(state, nonce, 0, test_path, sid_a, 1_010),
            Response::Ack { ok: false, .. }
        ));
        let Response::HelloChallenge {
            challenge: c_path, ..
        } = handle_hello_begin_at(state, nonce, 0, sid_a, 1_011)
        else {
            return Err("expected HelloChallenge for path".into());
        };
        let sig_path = kp.sign(&c_path, applock_sys::crypto::HelloSigAlg::RsaPkcs1Sha256)?;
        assert!(matches!(
            handle_hello_unlock_path_at(
                state,
                nonce,
                test_path,
                &HelloAttemptCtx {
                    caller_sid: sid_a,
                    target_pid: 0,
                    challenge: c_path,
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig_path,
                    now: 1_012,
                },
            ),
            Response::Error { code: 403, .. }
        ));
        Ok(())
    }

    fn verify_hello_cancel_and_unlock(
        state: &Arc<Mutex<ServiceState>>,
        nonce: [u8; 16],
        sid_a: &str,
        kp: &applock_sys::crypto::TestRsaKeyPair,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let Response::HelloChallenge { challenge, .. } =
            handle_hello_begin_at(state, nonce, 0, sid_a, 1_003)
        else {
            return Err("expected HelloChallenge".into());
        };
        let cancel_resp = handle_hello_complete_at(
            state,
            nonce,
            &HelloAttemptCtx {
                caller_sid: sid_a,
                target_pid: 0,
                challenge,
                algorithm: 1,
                outcome_tag: HELLO_OUTCOME_CANCELLED_OR_ERROR,
                signature: &[],
                now: 1_004,
            },
        );
        assert!(matches!(
            cancel_resp,
            Response::CredentialResult {
                allowed: false,
                lockout_remaining_secs: 0,
                ..
            }
        ));
        assert_eq!(
            state.lock().map_or(99, |g| g.config.lockout.failed_count),
            0
        );

        let Response::HelloChallenge { challenge: c2, .. } =
            handle_hello_begin_at(state, nonce, 0, sid_a, 1_005)
        else {
            return Err("expected HelloChallenge".into());
        };
        let sig2 = kp.sign(&c2, applock_sys::crypto::HelloSigAlg::RsaPkcs1Sha256)?;
        let unlock_resp = handle_hello_complete_at(
            state,
            nonce,
            &HelloAttemptCtx {
                caller_sid: sid_a,
                target_pid: 0,
                challenge: c2,
                algorithm: 1,
                outcome_tag: HELLO_OUTCOME_SIGNED,
                signature: &sig2,
                now: 1_006,
            },
        );
        assert!(matches!(
            unlock_resp,
            Response::CredentialResult { allowed: true, .. }
        ));
        Ok(())
    }

    #[test]
    fn hello_rejects_wrong_sid_replay_expired_wrong_key_old_nonce_and_logs(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use applock_sys::crypto::{HelloSigAlg, TestRsaKeyPair};

        let Some((state, dir)) = test_service_state(b"4321") else {
            return Ok(());
        };
        let kp1 = TestRsaKeyPair::generate_rsa2048()?;
        let kp_wrong = TestRsaKeyPair::generate_rsa2048()?;
        let sid_a = "S-1-5-21-555-666-777-1001";
        let sid_b = "S-1-5-21-555-666-777-1002";
        let nonce = [22_u8; 16];

        assert!(matches!(
            handle_hello_register_at(
                &state,
                nonce,
                b"4321",
                2,
                kp1.public_blob.clone(),
                sid_a,
                2_000,
            ),
            Response::CredentialResult { allowed: true, .. }
        ));

        let Response::HelloChallenge { challenge: c1, .. } =
            handle_hello_begin_at(&state, nonce, 0, sid_a, 2_001)
        else {
            return Err("expected challenge".into());
        };
        let sig1 = kp1.sign(&c1, HelloSigAlg::RsaPssSha256)?;
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid_b,
                    target_pid: 0,
                    challenge: c1,
                    algorithm: 2,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig1,
                    now: 2_002,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid_a,
                    target_pid: 0,
                    challenge: c1,
                    algorithm: 2,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig1,
                    now: 2_003,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));

        let Response::HelloChallenge {
            challenge: c_exp, ..
        } = handle_hello_begin_at(&state, nonce, 0, sid_a, 2_004)
        else {
            return Err("expected challenge".into());
        };
        let sig_exp = kp1.sign(&c_exp, HelloSigAlg::RsaPssSha256)?;
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid_a,
                    target_pid: 0,
                    challenge: c_exp,
                    algorithm: 2,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig_exp,
                    now: 2_065,
                },
            ),
            Response::CredentialResult {
                allowed: false,
                lockout_remaining_secs: 30,
                ..
            }
        ));

        verify_hello_wrong_key_old_nonce_and_revoke(&state, nonce, sid_a, &kp1, &kp_wrong)?;
        let diag_text = std::fs::read_to_string(dir.join("service-diag.jsonl"))?;
        assert!(diag_text.contains("hello_register") && diag_text.contains("hello_complete"));
        assert!(!diag_text.contains("4321"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn verify_hello_wrong_key_old_nonce_and_revoke(
        state: &Arc<Mutex<ServiceState>>,
        nonce: [u8; 16],
        sid_a: &str,
        kp1: &applock_sys::crypto::TestRsaKeyPair,
        kp_wrong: &applock_sys::crypto::TestRsaKeyPair,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use applock_sys::crypto::HelloSigAlg;

        let unknown_sig = kp1.sign(&[88_u8; 32], HelloSigAlg::RsaPssSha256)?;
        assert!(matches!(
            handle_hello_complete_at(
                state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid_a,
                    target_pid: 0,
                    challenge: [88_u8; 32],
                    algorithm: 2,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &unknown_sig,
                    now: 2_100,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));
        let Response::HelloChallenge {
            challenge: c_wk, ..
        } = handle_hello_begin_at(state, nonce, 0, sid_a, 2_170)
        else {
            return Err("expected challenge".into());
        };
        let wrong_sig = kp_wrong.sign(&c_wk, HelloSigAlg::RsaPssSha256)?;
        assert!(matches!(
            handle_hello_complete_at(
                state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid_a,
                    target_pid: 0,
                    challenge: c_wk,
                    algorithm: 2,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &wrong_sig,
                    now: 2_171,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));
        assert!(matches!(
            handle_hello_revoke_at(state, nonce, b"wrong", sid_a, 2_500),
            Response::CredentialResult { allowed: false, .. }
        ));
        assert!(matches!(
            handle_hello_revoke_at(state, nonce, b"4321", sid_a, 4_350),
            Response::CredentialResult { allowed: true, .. }
        ));
        Ok(())
    }

    #[test]
    fn hello_rejects_modified_pending_nonce_and_tampered_sig(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use applock_sys::crypto::{HelloSigAlg, TestRsaKeyPair};

        let Some((state, dir)) = test_service_state(b"4321") else {
            return Ok(());
        };
        let kp = TestRsaKeyPair::generate_rsa2048()?;
        let sid = "S-1-5-21-888-999-111-1001";
        let nonce = [33_u8; 16];
        assert!(matches!(
            handle_hello_register_at(&state, nonce, b"4321", 1, kp.public_blob.clone(), sid, 100),
            Response::CredentialResult { allowed: true, .. }
        ));

        let Response::HelloChallenge { challenge: c1, .. } =
            handle_hello_begin_at(&state, nonce, 0, sid, 101)
        else {
            return Err("expected challenge".into());
        };
        let sig1 = kp.sign(&c1, HelloSigAlg::RsaPkcs1Sha256)?;
        let mut modified = c1;
        modified[0] ^= 0xFF;
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid,
                    target_pid: 0,
                    challenge: modified,
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig1,
                    now: 102,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));

        let Response::HelloChallenge { challenge: c2, .. } =
            handle_hello_begin_at(&state, nonce, 0, sid, 103)
        else {
            return Err("expected challenge".into());
        };
        let mut sig2 = kp.sign(&c2, HelloSigAlg::RsaPkcs1Sha256)?;
        sig2[0] ^= 0xFF;
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid,
                    target_pid: 0,
                    challenge: c2,
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig2,
                    now: 104,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn hello_concurrent_pids_fast_switch_and_restart_fail_closed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use applock_sys::crypto::{HelloSigAlg, TestRsaKeyPair};

        let Some((state, dir)) = test_service_state(b"4321") else {
            return Ok(());
        };
        let kp = TestRsaKeyPair::generate_rsa2048()?;
        let sid = "S-1-5-21-777-888-999-1001";
        let sid_other = "S-1-5-21-777-888-999-1002";
        let nonce = [41_u8; 16];
        assert!(matches!(
            handle_hello_register_at(&state, nonce, b"4321", 1, kp.public_blob.clone(), sid, 100),
            Response::CredentialResult { allowed: true, .. }
        ));

        let Response::HelloChallenge { challenge: c_a, .. } =
            handle_hello_begin_at(&state, nonce, 101, sid, 200)
        else {
            return Err("expected challenge for pid 101".into());
        };
        let Response::HelloChallenge { challenge: c_b, .. } =
            handle_hello_begin_at(&state, nonce, 202, sid, 200)
        else {
            return Err("expected challenge for pid 202".into());
        };
        assert_ne!(c_a, c_b);
        let sig_a = kp.sign(&c_a, HelloSigAlg::RsaPkcs1Sha256)?;
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid,
                    target_pid: 202,
                    challenge: c_a,
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig_a,
                    now: 201,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));
        let sig_b = kp.sign(&c_b, HelloSigAlg::RsaPkcs1Sha256)?;
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid_other,
                    target_pid: 202,
                    challenge: c_b,
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig_b,
                    now: 201,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));

        let Response::HelloChallenge {
            challenge: stale_before_restart,
            ..
        } = handle_hello_begin_at(&state, nonce, 303, sid, 300)
        else {
            return Err("expected pre-restart challenge".into());
        };
        let stale_sig = kp.sign(&stale_before_restart, HelloSigAlg::RsaPkcs1Sha256)?;
        if let Ok(mut g) = state.lock() {
            g.hello_challenges.clear();
        }
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid,
                    target_pid: 303,
                    challenge: stale_before_restart,
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &stale_sig,
                    now: 301,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn hello_rate_limit_revoked_key_and_diag_sanitization() -> Result<(), Box<dyn std::error::Error>>
    {
        use applock_sys::crypto::{HelloSigAlg, TestRsaKeyPair};

        let Some((state, dir)) = test_service_state(b"4321") else {
            return Ok(());
        };
        let kp = TestRsaKeyPair::generate_rsa2048()?;
        let sid = "S-1-5-21-777-888-999-1001";
        let nonce = [42_u8; 16];
        assert!(matches!(
            handle_hello_register_at(&state, nonce, b"4321", 1, kp.public_blob.clone(), sid, 100),
            Response::CredentialResult { allowed: true, .. }
        ));

        for i in 0..HELLO_BEGIN_MAX_ATTEMPTS {
            let pid = 400 + u32::try_from(i).unwrap_or(0);
            assert!(matches!(
                handle_hello_begin_at(&state, nonce, pid, sid, 500),
                Response::HelloChallenge { .. }
            ));
        }
        assert!(matches!(
            handle_hello_begin_at(&state, nonce, 499, sid, 500),
            Response::Error { code: 429, .. }
        ));
        assert_eq!(
            state
                .lock()
                .map_or(0, |g| g.config.lockout.remaining_secs(500)),
            0
        );

        let Response::HelloChallenge {
            challenge: c_pre_revoke,
            ..
        } = handle_hello_begin_at(&state, nonce, 555, sid, 600)
        else {
            return Err("expected pre-revoke challenge".into());
        };
        let sig_pre_revoke = kp.sign(&c_pre_revoke, HelloSigAlg::RsaPkcs1Sha256)?;
        assert!(matches!(
            handle_hello_revoke_at(&state, nonce, b"4321", sid, 601),
            Response::CredentialResult { allowed: true, .. }
        ));
        assert!(matches!(
            handle_hello_complete_at(
                &state,
                nonce,
                &HelloAttemptCtx {
                    caller_sid: sid,
                    target_pid: 555,
                    challenge: c_pre_revoke,
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: &sig_pre_revoke,
                    now: 602,
                },
            ),
            Response::CredentialResult { allowed: false, .. }
        ));

        if let Ok(g) = state.lock() {
            g.agent_diag
                .append_raw_line(r#"{"time":1,"event":"hello_ui","secret":"must_not_leak"}"#);
        }
        let Response::DiagnosticLines { lines, .. } =
            list_hello_diagnostics_response(&state, nonce)
        else {
            return Err("expected DiagnosticLines".into());
        };
        assert!(!lines.is_empty());
        assert!(lines.iter().all(|l| !l.contains("must_not_leak")));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn authorize_pipe_client_enforces_fr_tamp_05() -> Result<(), Box<dyn std::error::Error>> {
        let mut nonce = [0_u8; 16];
        let _ = applock_sys::crypto::fill_random(&mut nonce);
        let dir = std::env::temp_dir().join(format!("applock_ipc_auth_{:02x?}", &nonce[..4]));
        let other_dir = dir.join("other");
        std::fs::create_dir_all(&other_dir)?;
        let trusted = std::fs::canonicalize(&dir)?;
        let lockui_exe = dir.join("applock-lockui.exe");
        let e2e_exe = dir.join("applock-e2e.exe");
        let unknown_exe = dir.join("evil.exe");
        let foreign_lockui = other_dir.join("applock-lockui.exe");
        for p in [&lockui_exe, &e2e_exe, &unknown_exe, &foreign_lockui] {
            std::fs::write(p, b"stub")?;
        }

        let id_ok = ClientIdentity {
            pid: 42,
            image_path: lockui_exe.to_string_lossy().into_owned(),
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        };
        assert!(authorize_pipe_client(&id_ok, Some(&trusted), false, false, |_| false).is_ok());
        assert_eq!(
            authorize_pipe_client(&id_ok, Some(&trusted), true, false, |_| false),
            Err("unsigned_client")
        );
        assert!(authorize_pipe_client(&id_ok, Some(&trusted), true, false, |_| true).is_ok());

        let mut zero_pid_id = id_ok.clone();
        zero_pid_id.pid = 0;
        assert_eq!(
            authorize_pipe_client(&zero_pid_id, Some(&trusted), false, false, |_| true),
            Err("missing_pid")
        );

        let mut empty_sid_id = id_ok.clone();
        empty_sid_id.user_sid.clear();
        assert_eq!(
            authorize_pipe_client(&empty_sid_id, Some(&trusted), false, false, |_| true),
            Err("missing_sid")
        );

        let mut wrong_dir = id_ok.clone();
        wrong_dir.image_path = foreign_lockui.to_string_lossy().into_owned();
        assert_eq!(
            authorize_pipe_client(&wrong_dir, Some(&trusted), false, false, |_| true),
            Err("untrusted_dir")
        );

        let mut evil = id_ok.clone();
        evil.image_path = unknown_exe.to_string_lossy().into_owned();
        assert_eq!(
            authorize_pipe_client(&evil, Some(&trusted), false, false, |_| true),
            Err("disallowed_executable")
        );

        let e2e = ClientIdentity {
            pid: 99,
            image_path: e2e_exe.to_string_lossy().into_owned(),
            user_sid: "S-1-5-21-1-2-3-1001".to_string(),
        };
        assert_eq!(
            authorize_pipe_client(&e2e, Some(&trusted), false, false, |_| true),
            Err("disallowed_executable")
        );
        assert!(authorize_pipe_client(&e2e, Some(&trusted), false, true, |_| true).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn bulk_lock_and_unlock_all_preserve_protected_list_and_enforce_auth() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let nonce = [77_u8; 16];

        for app in ["notepad.exe", "calc.exe"] {
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::SetAppLocked {
                        nonce,
                        app_id: app.to_string(),
                        locked: true,
                    }
                ),
                Some(Response::Ack { ok: true, .. })
            ));
        }

        // Wrong credential must never unlock protected apps.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::BulkSetProtectedApps {
                    nonce,
                    locked: false,
                    secret: b"0000".to_vec(),
                }
            ),
            Some(Response::BulkAppsResult { ok: false, .. })
        ));
        assert!(matches!(
            send_test_req(&state, &Request::ListLockedApps { nonce }),
            Some(Response::LockedApps { apps, .. }) if apps == vec!["calc.exe", "notepad.exe"]
        ));

        // Valid credential unlocks all apps while keeping them in protected status list.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::BulkSetProtectedApps {
                    nonce,
                    locked: false,
                    secret: b"1111".to_vec(),
                }
            ),
            Some(Response::BulkAppsResult {
                ok: true,
                changed_count: 2,
                failed_apps,
                ..
            }) if failed_apps.is_empty()
        ));
        assert!(matches!(
            send_test_req(&state, &Request::ListLockedApps { nonce }),
            Some(Response::LockedApps { apps, .. }) if apps.is_empty()
        ));
        assert!(matches!(
            send_test_req(&state, &Request::ListProtectedAppsStatus { nonce }),
            Some(Response::ProtectedAppsStatus { apps, .. })
                if apps == vec![("calc.exe".to_string(), false), ("notepad.exe".to_string(), false)]
        ));

        // Lock all requires NO secret and re-enables every app in the protected list.
        assert!(matches!(
            send_test_req(
                &state,
                &Request::BulkSetProtectedApps {
                    nonce,
                    locked: true,
                    secret: Vec::new(),
                }
            ),
            Some(Response::BulkAppsResult {
                ok: true,
                changed_count: 2,
                failed_apps,
                ..
            }) if failed_apps.is_empty()
        ));
        assert!(matches!(
            send_test_req(&state, &Request::ListProtectedAppsStatus { nonce }),
            Some(Response::ProtectedAppsStatus { apps, .. })
                if apps == vec![("calc.exe".to_string(), true), ("notepad.exe".to_string(), true)]
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hello_bulk_unlock_fails_closed_when_password_only_active() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let nonce = [78_u8; 16];
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetAppLocked {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                    locked: true,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetAppRequirePassword {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                    require_password_only: true,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));
        assert!(matches!(
            send_test_req(
                &state,
                &Request::HelloBulkUnlockApps {
                    nonce,
                    challenge: [9_u8; 32],
                    algorithm: 1,
                    outcome_tag: HELLO_OUTCOME_SIGNED,
                    signature: vec![1; 32],
                }
            ),
            Some(Response::Error { code: 403, .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn order_children_first_puts_root_last_and_avoids_double_suspend() {
        assert_eq!(
            order_children_first_root_last(&[100, 200, 300], 100),
            vec![300, 200, 100]
        );
        assert_eq!(
            order_children_first_root_last(&[500, 600, 500], 500),
            vec![600, 500]
        );

        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let runtime_dir = dir.join("custom-electron-app");
        assert!(std::fs::create_dir_all(&runtime_dir).is_ok());
        assert!(std::fs::write(runtime_dir.join("chrome_elf.dll"), b"stub").is_ok());
        let app_exe = runtime_dir.join("MyCustomApp.exe");
        if let Ok(mut guard) = state.lock() {
            assert_eq!(
                classify_with_runtime_markers(
                    &mut guard,
                    "mycustomapp.exe",
                    &app_exe.to_string_lossy()
                ),
                AppCategory::MultiProcess
            );
        }

        if let Ok(mut child) = std::process::Command::new("cmd")
            .args(["/C", "ping", "-n", "3", "127.0.0.1", ">nul"])
            .spawn()
        {
            let pid = child.id();
            if let Ok(mut guard) = state.lock() {
                assert_eq!(guard.suspend_tracked(pid), Ok(1));
                assert_eq!(guard.suspend_tracked(pid), Ok(1));
                assert_eq!(guard.suspend_count_for(pid), Some(1));
                let (cnt, err) = guard.resume_tracked_all(pid);
                assert_eq!((cnt, err), (1, 0));
                assert_eq!(guard.suspend_count_for(pid), None);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_pid_unlocked_tracks_live_unlocked_pid_and_relocks_after_exit() {
        let Some((state, dir)) = test_service_state(b"1111") else {
            return;
        };
        let nonce = [88_u8; 16];
        assert!(matches!(
            send_test_req(
                &state,
                &Request::SetAppLocked {
                    nonce,
                    app_id: "notepad.exe".to_string(),
                    locked: true,
                }
            ),
            Some(Response::Ack { ok: true, .. })
        ));

        if let Ok(mut child) = std::process::Command::new("cmd")
            .args(["/C", "ping", "-n", "4", "127.0.0.1", ">nul"])
            .spawn()
        {
            let pid = child.id();
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::QueryPidUnlocked {
                        nonce,
                        pid,
                        app_id: "notepad.exe".to_string(),
                    }
                ),
                Some(Response::AppLockStatus { locked: true, .. })
            ));
            if let Ok(mut guard) = state.lock() {
                guard.record_unlocked_instance("notepad.exe", pid);
            }
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::QueryPidUnlocked {
                        nonce,
                        pid,
                        app_id: "notepad.exe".to_string(),
                    }
                ),
                Some(Response::AppLockStatus { locked: false, .. })
            ));
            let _ = child.kill();
            let _ = child.wait();
            assert!(matches!(
                send_test_req(
                    &state,
                    &Request::QueryPidUnlocked {
                        nonce,
                        pid,
                        app_id: "notepad.exe".to_string(),
                    }
                ),
                Some(Response::AppLockStatus { locked: true, .. })
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
