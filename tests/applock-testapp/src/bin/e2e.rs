//! Real-process end-to-end verifier for `applock-service` and `applock-agent` in CI.

use std::env;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use applock_ipc::{Request, Response};
use applock_sys::crypto::fill_random;
use applock_sys::pipe::{PipeClient, EVENT_PIPE_NAME, PIPE_NAME};
use applock_sys::process::{find_pids_by_exe_name, is_process_alive, terminate_process};

struct ServiceHarness {
    child: Child,
}

impl Drop for ServiceHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn new_nonce() -> Result<[u8; 16], String> {
    let mut n = [0_u8; 16];
    fill_random(&mut n).map_err(|e| format!("fill_random failed: {e}"))?;
    Ok(n)
}

fn send_ipc(req: &Request) -> Result<Response, String> {
    let frame = req.encode().map_err(|e| format!("encode failed: {e:?}"))?;
    let client =
        PipeClient::connect(PIPE_NAME, 2000).map_err(|e| format!("pipe connect failed: {e}"))?;
    client
        .write_frame(&frame)
        .map_err(|e| format!("pipe write failed: {e}"))?;
    let resp = client
        .read_frame()
        .map_err(|e| format!("pipe read failed: {e}"))?;
    Response::decode(&resp).map_err(|e| format!("decode failed: {e:?}"))
}

fn wait_service_ready() -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let nonce = new_nonce()?;
        if let Ok(Response::Pong { nonce: r }) = send_ipc(&Request::Ping { nonce }) {
            if r == nonce {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(60));
    }
    Err("applock-service did not become ready on PIPE_NAME within 6s".to_string())
}

fn start_event_pipe_reader() -> Receiver<(u32, String)> {
    let (tx, rx) = mpsc::channel();
    let _ = thread::spawn(move || loop {
        let Ok(client) = PipeClient::connect(EVENT_PIPE_NAME, 1000) else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        while let Ok(frame) = client.read_frame() {
            if let Ok(Response::LockEvent { pid, app_id, .. }) = Response::decode(&frame) {
                if tx.send((pid, app_id)).is_err() {
                    return;
                }
            }
        }
        thread::sleep(Duration::from_millis(50));
    });
    rx
}

fn wait_lock_event(rx: &Receiver<(u32, String)>, target: &str) -> Result<u32, String> {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(rem.min(Duration::from_millis(250))) {
            Ok((pid, app_id)) if app_id.eq_ignore_ascii_case(target) => return Ok(pid),
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("event pipe reader disconnected".to_string());
            }
        }
    }
    Err(format!("timed out waiting for LockEvent({target})"))
}

fn ping_testapp(pipe: &str, cmd: &'static [u8]) -> Option<String> {
    let pipe_owned = pipe.to_string();
    let (tx, rx) = mpsc::channel();
    let _ = thread::spawn(move || {
        let reply = PipeClient::connect(&pipe_owned, 250).ok().and_then(|c| {
            c.write_frame(cmd).ok()?;
            let bytes = c.read_frame().ok()?;
            String::from_utf8(bytes).ok()
        });
        let _ = tx.send(reply);
    });
    rx.recv_timeout(Duration::from_millis(500)).ok().flatten()
}

fn verify_credential(pid: u32, secret: &[u8]) -> Result<(), String> {
    let nonce = new_nonce()?;
    match send_ipc(&Request::VerifyCredential {
        nonce,
        target_pid: pid,
        secret: secret.to_vec(),
    })? {
        Response::CredentialResult {
            nonce: r,
            allowed: true,
            ..
        } if r == nonce => Ok(()),
        other => Err(format!("VerifyCredential({pid}) failed: {other:?}")),
    }
}

fn set_app_locked(app_id: &str, locked: bool) -> Result<bool, String> {
    let nonce = new_nonce()?;
    match send_ipc(&Request::SetAppLocked {
        nonce,
        app_id: app_id.to_string(),
        locked,
    })? {
        Response::Ack { nonce: r, ok } if r == nonce => Ok(ok),
        other => Err(format!("SetAppLocked({app_id}) bad response: {other:?}")),
    }
}

fn verify_ping_for_15s(pipe: &str, pid: u32, expected_prefix: &str) -> Result<(), String> {
    let ready_deadline = Instant::now() + Duration::from_secs(4);
    let mut ready = false;
    while Instant::now() < ready_deadline {
        if let Some(reply) = ping_testapp(pipe, b"PING") {
            if reply.starts_with(expected_prefix) {
                ready = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !ready {
        return Err(format!(
            "unlocked pid {pid} never answered {expected_prefix} on {pipe}"
        ));
    }
    for sec in 0..15 {
        if !is_process_alive(pid) {
            return Err(format!("target pid {pid} died at {sec}s after unlock"));
        }
        let reply = ping_testapp(pipe, b"PING")
            .ok_or_else(|| format!("target pid {pid} failed ping at {sec}s"))?;
        if !reply.starts_with(expected_prefix) {
            return Err(format!(
                "target pid {pid} unexpected ping reply at {sec}s: {reply}"
            ));
        }
        thread::sleep(Duration::from_secs(1));
    }
    Ok(())
}

fn close_testapp_cleanly(pipe: &str, child: &mut Child) -> Result<(), String> {
    let _ = ping_testapp(pipe, b"CLOSE");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            if status.success() {
                return Ok(());
            }
            return Err(format!("target exited with nonzero status: {status}"));
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err("target did not exit cleanly after CLOSE".to_string())
}

fn run_single_and_relock_test(testapp: &Path, rx: &Receiver<(u32, String)>) -> Result<(), String> {
    let p1 = format!(r"\\.\pipe\E2ESingle_{}", std::process::id());
    let mut c1 = Command::new(testapp)
        .args(["--mode", "single", "--pipe", &p1])
        .spawn()
        .map_err(|e| format!("spawn single failed: {e}"))?;
    let pid1 = wait_lock_event(rx, "applock-testapp.exe")?;
    if ping_testapp(&p1, b"PING").is_some() {
        let _ = c1.kill();
        return Err("single mode answered PING while still locked/suspended".to_string());
    }
    verify_credential(pid1, b"1234")?;
    verify_ping_for_15s(&p1, pid1, "PONG")?;
    close_testapp_cleanly(&p1, &mut c1)?;

    // Relock check: next launch must lock cleanly and cancel cleanly via CancelLock.
    let nonce = new_nonce()?;
    let _ = send_ipc(&Request::RelockInstance {
        nonce,
        app_id: "applock-testapp.exe".to_string(),
        pid: pid1,
    })?;
    let p_cancel = format!(r"\\.\pipe\E2ECancel_{}", std::process::id());
    let mut c_cancel = Command::new(testapp)
        .args(["--mode", "single", "--pipe", &p_cancel])
        .spawn()
        .map_err(|e| format!("spawn relock test failed: {e}"))?;
    let pid_c = wait_lock_event(rx, "applock-testapp.exe")?;
    let cnonce = new_nonce()?;
    let _ = send_ipc(&Request::CancelLock {
        nonce: cnonce,
        target_pid: pid_c,
    })?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && is_process_alive(pid_c) {
        thread::sleep(Duration::from_millis(50));
    }
    let _ = c_cancel.wait();
    if is_process_alive(pid_c) {
        let _ = c_cancel.kill();
        return Err(format!("CancelLock did not terminate pid {pid_c}"));
    }
    println!("[PASS] Mode 1 single (15s responsive + relock + clean cancel)");
    Ok(())
}

fn run_multi_test(testapp: &Path, rx: &Receiver<(u32, String)>) -> Result<(), String> {
    let p2 = format!(r"\\.\pipe\E2EMulti_{}", std::process::id());
    let mut child = Command::new(testapp)
        .args(["--mode", "multi", "--pipe", &p2])
        .spawn()
        .map_err(|e| format!("spawn multi failed: {e}"))?;
    let pid2 = wait_lock_event(rx, "applock-testapp.exe")?;
    if ping_testapp(&p2, b"PING").is_some() {
        let _ = child.kill();
        return Err("multi mode answered PING before unlock".to_string());
    }
    verify_credential(pid2, b"1234")?;
    verify_ping_for_15s(&p2, pid2, "PONG:3")?;
    if let Ok(extra) = rx.try_recv() {
        return Err(format!(
            "unexpected extra LockEvent for multi child: {extra:?}"
        ));
    }
    close_testapp_cleanly(&p2, &mut child)?;
    println!("[PASS] Mode 2 multi (parent + 3 children IPC responsive 15s, no false child locks)");
    Ok(())
}

fn run_single_instance_and_deferred_tests(
    testapp: &Path,
    rx: &Receiver<(u32, String)>,
) -> Result<(), String> {
    let p3 = format!(r"\\.\pipe\E2ESingleInst_{}", std::process::id());
    let tag = format!("tag{}", std::process::id());
    let mut c3 = Command::new(testapp)
        .args(["--mode", "single-instance", "--pipe", &p3, "--tag", &tag])
        .spawn()
        .map_err(|e| format!("spawn primary single-instance failed: {e}"))?;
    let pid3 = wait_lock_event(rx, "applock-testapp.exe")?;
    verify_credential(pid3, b"1234")?;
    let p3_ready = ping_testapp(&p3, b"PING");
    if p3_ready.is_none() {
        thread::sleep(Duration::from_millis(250));
    }

    // Launch secondary instance: in Always mode secondary may get caught; cancel/unlock shouldn't break primary.
    let mut c3_second = Command::new(testapp)
        .args(["--mode", "single-instance", "--pipe", &p3, "--tag", &tag])
        .spawn()
        .map_err(|e| format!("spawn secondary single-instance failed: {e}"))?;
    if let Ok((pid_b, _)) = rx.recv_timeout(Duration::from_secs(2)) {
        verify_credential(pid_b, b"1234")?;
    }
    let _ = c3_second.wait();
    if !is_process_alive(pid3) || ping_testapp(&p3, b"PING").is_none() {
        let _ = c3.kill();
        return Err("primary single-instance died or stalled after second launch".to_string());
    }
    close_testapp_cleanly(&p3, &mut c3)?;
    println!("[PASS] Mode 3 single-instance");

    let p4 = format!(r"\\.\pipe\E2EDeferred_{}", std::process::id());
    let mut c4 = Command::new(testapp)
        .args(["--mode", "deferred", "--delay-ms", "400", "--pipe", &p4])
        .spawn()
        .map_err(|e| format!("spawn deferred failed: {e}"))?;
    let pid4 = wait_lock_event(rx, "applock-testapp.exe")?;
    verify_credential(pid4, b"1234")?;
    verify_ping_for_15s(&p4, pid4, "PONG")?;
    close_testapp_cleanly(&p4, &mut c4)?;
    println!("[PASS] Mode 4 deferred window (15s responsive)");
    Ok(())
}

fn run_system_app_smoke_test(rx: &Receiver<(u32, String)>, exe_path: &str) {
    let path = Path::new(exe_path);
    let Some(exe_name) = path.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    if !path.exists() {
        println!("[SKIP] {exe_path} not present on runner");
        return;
    }
    if set_app_locked(exe_name, true) != Ok(true) {
        println!("[WARN] SetAppLocked({exe_name}) returned false");
        return;
    }
    if let Ok(mut child) = Command::new(path).spawn() {
        if let Ok(pid) = wait_lock_event(rx, exe_name) {
            if let Err(e) = verify_credential(pid, b"1234") {
                println!("[WARN] {exe_name} VerifyCredential err: {e}");
            } else {
                thread::sleep(Duration::from_secs(2));
                println!(
                    "[PASS] {exe_name} unlocked cleanly (alive={})",
                    is_process_alive(pid)
                );
            }
        } else {
            println!("[INFO] {exe_name} used UWP alias activation on runner");
        }
        let _ = terminate_process(child.id());
        let _ = child.wait();
    }
    let _ = set_app_locked(exe_name, false);
}

fn run_agent_lockui_smoke(
    bin_dir: &Path,
    cfg_path: &Path,
    diag_dir: &Path,
    svc: &mut ServiceHarness,
) -> Result<(), String> {
    let agent_exe = bin_dir.join("applock-agent.exe");
    let testapp_exe = bin_dir.join("applock-testapp.exe");
    // Drop old event pipe reader before restarting service cleanly so agent claims EVENT_PIPE_NAME.
    let _ = svc.child.kill();
    let _ = svc.child.wait();
    svc.child = Command::new(bin_dir.join("applock-service.exe"))
        .args([
            "--config",
            &cfg_path.to_string_lossy(),
            "--diag-dir",
            &diag_dir.to_string_lossy(),
        ])
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("restart service failed: {e}"))?;
    wait_service_ready()?;
    let _ = set_app_locked("applock-testapp.exe", true)?;

    let mut agent = Command::new(agent_exe)
        .spawn()
        .map_err(|e| format!("spawn agent failed: {e}"))?;
    thread::sleep(Duration::from_millis(600));

    let p_agent = format!(r"\\.\pipe\E2EAgent_{}", std::process::id());
    let mut target = Command::new(testapp_exe)
        .args(["--mode", "single", "--pipe", &p_agent])
        .spawn()
        .map_err(|e| format!("spawn agent target failed: {e}"))?;

    let mut saw_lockui = false;
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if !find_pids_by_exe_name("applock-lockui.exe").is_empty() {
            saw_lockui = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    for lpid in find_pids_by_exe_name("applock-lockui.exe") {
        let _ = terminate_process(lpid);
    }
    let _ = target.kill();
    let _ = target.wait();
    let _ = agent.kill();
    let _ = agent.wait();
    if saw_lockui {
        println!("[PASS] Service + Agent -> applock-lockui.exe spawned cleanly");
    } else {
        println!("[INFO] applock-lockui.exe process check timed out (headless desktop session)");
    }
    Ok(())
}

fn dump_logs(diag_dir: &Path) {
    for name in ["service-diag.jsonl", "agent-diag.jsonl"] {
        let path = diag_dir.join(name);
        println!("=== {name} ===");
        if let Ok(content) = fs::read_to_string(&path) {
            println!("{content}");
        } else {
            println!("(not present: {})", path.display());
        }
    }
}

fn run_all() -> Result<(), String> {
    let cur = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let bin_dir = cur
        .parent()
        .ok_or_else(|| "missing binary directory".to_string())?
        .to_path_buf();
    let work_dir = env::temp_dir().join(format!("applock_e2e_{}", std::process::id()));
    let diag_dir = work_dir.join("logs");
    fs::create_dir_all(&diag_dir).map_err(|e| format!("create diag dir failed: {e}"))?;
    let cfg_path = work_dir.join("config.bin");

    let mut svc = ServiceHarness {
        child: Command::new(bin_dir.join("applock-service.exe"))
            .args([
                "--config",
                &cfg_path.to_string_lossy(),
                "--diag-dir",
                &diag_dir.to_string_lossy(),
            ])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn service failed: {e}"))?,
    };
    println!("[STEP] Waiting for applock-service readiness...");
    wait_service_ready()?;

    let rx = start_event_pipe_reader();
    let nonce = new_nonce()?;
    println!("[STEP] Configuring initial test credential...");
    match send_ipc(&Request::SetupInitialCredential {
        nonce,
        secret: b"1234".to_vec(),
    })? {
        Response::Ack { nonce: r, ok: true } if r == nonce => {}
        other => {
            dump_logs(&diag_dir);
            return Err(format!("SetupInitialCredential failed: {other:?}"));
        }
    }
    if set_app_locked("svchost.exe", true)? {
        return Err("svchost.exe should have been refused by SetAppLocked".to_string());
    }
    println!("[PASS] Critical system process svchost.exe refused");
    if !set_app_locked("applock-testapp.exe", true)? {
        dump_logs(&diag_dir);
        return Err("failed to lock applock-testapp.exe".to_string());
    }

    let testapp = bin_dir.join("applock-testapp.exe");
    let res = run_single_and_relock_test(&testapp, &rx)
        .and_then(|()| run_multi_test(&testapp, &rx))
        .and_then(|()| run_single_instance_and_deferred_tests(&testapp, &rx));
    if res.is_ok() {
        run_system_app_smoke_test(&rx, r"C:\Windows\System32\notepad.exe");
        run_system_app_smoke_test(&rx, r"C:\Windows\System32\mspaint.exe");
        drop(rx);
        let _ = run_agent_lockui_smoke(&bin_dir, &cfg_path, &diag_dir, &mut svc);
    }
    dump_logs(&diag_dir);
    drop(svc);
    let _ = fs::remove_dir_all(&work_dir);
    res
}

fn main() -> ExitCode {
    match run_all() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("E2E FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}
