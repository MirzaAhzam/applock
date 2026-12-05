//! Dev-only multi-mode test target application for verifying `AppLock` locking stability.

use std::env;
use std::process::{Child, Command, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use applock_sys::pipe::{PipeClient, PipeServer};
use applock_sys::process::try_acquire_singleton;
use applock_sys::window::{close_app_window_hwnd, run_basic_test_window};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Args {
    mode: String,
    pipe: String,
    tag: String,
    delay_ms: u64,
}

fn parse_args() -> Args {
    let mut mode = "single".to_string();
    let mut pipe = format!(r"\\.\pipe\AppLockTestPing_{}", std::process::id());
    let mut tag = "default".to_string();
    let mut delay_ms = 400_u64;

    let mut it = env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--mode" => {
                if let Some(v) = it.next() {
                    mode = v;
                }
            }
            "--pipe" => {
                if let Some(v) = it.next() {
                    pipe = v;
                }
            }
            "--tag" => {
                if let Some(v) = it.next() {
                    tag = v;
                }
            }
            "--delay-ms" => {
                if let Some(v) = it.next() {
                    delay_ms = v.parse::<u64>().unwrap_or(400);
                }
            }
            _ => {}
        }
    }
    Args {
        mode,
        pipe,
        tag,
        delay_ms,
    }
}

fn spawn_ping_server(
    pipe_name: String,
    stop: Arc<AtomicBool>,
    hwnd_slot: Arc<AtomicIsize>,
    activations: Arc<AtomicU32>,
    child_count: Arc<AtomicU32>,
) {
    let _ = thread::Builder::new()
        .name("testapp-ping".to_string())
        .spawn(move || {
            let Ok(server) = PipeServer::create(&pipe_name) else {
                return;
            };
            while !stop.load(Ordering::Acquire) {
                if server.accept().is_err() {
                    thread::sleep(Duration::from_millis(20));
                    continue;
                }
                if let Ok(req) = server.read_frame() {
                    if req == b"ACTIVATE" {
                        let count = activations.fetch_add(1, Ordering::AcqRel) + 1;
                        let _ = server.write_frame(format!("PONG:{count}").as_bytes());
                    } else if req == b"CLOSE" {
                        let _ = server.write_frame(b"CLOSING");
                        stop.store(true, Ordering::Release);
                        let h = hwnd_slot.load(Ordering::Acquire);
                        if h != 0 {
                            close_app_window_hwnd(h);
                        }
                        server.disconnect();
                        break;
                    } else {
                        let kids = child_count.load(Ordering::Acquire);
                        let msg = if kids > 0 {
                            format!("PONG:{kids}")
                        } else {
                            "PONG".to_string()
                        };
                        let _ = server.write_frame(msg.as_bytes());
                    }
                }
                server.disconnect();
            }
        });
}

fn run_multi_child(hb_pipe: &str) -> ExitCode {
    let mut connected_once = false;
    let start = Instant::now();
    let mut last_ok = Instant::now();
    loop {
        match PipeClient::connect(hb_pipe, 1000) {
            Ok(client) => {
                if client.write_frame(b"HB").is_ok()
                    && client.read_frame().is_ok_and(|r| r == b"HB_OK")
                {
                    connected_once = true;
                    last_ok = Instant::now();
                } else if connected_once && last_ok.elapsed() > Duration::from_millis(3000) {
                    return ExitCode::from(42);
                }
            }
            Err(_) => {
                let limit = if connected_once {
                    Duration::from_millis(3000)
                } else {
                    Duration::from_millis(5000)
                };
                if connected_once && last_ok.elapsed() > limit {
                    return ExitCode::from(42);
                }
                if !connected_once && start.elapsed() > limit {
                    return ExitCode::from(42);
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
}

fn spawn_hb_servers(hb_pipe: &str, stop: &Arc<AtomicBool>) {
    for idx in 0..3 {
        let pipe_clone = hb_pipe.to_string();
        let stop_clone = Arc::clone(stop);
        let _ = thread::Builder::new()
            .name(format!("hb-srv-{idx}"))
            .spawn(move || {
                let Ok(server) = PipeServer::create(&pipe_clone) else {
                    return;
                };
                while !stop_clone.load(Ordering::Acquire) {
                    if server.accept().is_err() {
                        thread::sleep(Duration::from_millis(20));
                        continue;
                    }
                    if let Ok(req) = server.read_frame() {
                        if req == b"HB" {
                            let _ = server.write_frame(b"HB_OK");
                        }
                    }
                    server.disconnect();
                }
            });
    }
}

fn spawn_multi_children(hb_pipe: &str) -> Vec<Child> {
    let Ok(exe) = env::current_exe() else {
        return Vec::new();
    };
    let mut children = Vec::with_capacity(3);
    for _ in 0..3 {
        if let Ok(child) = Command::new(&exe)
            .args(["--mode", "multi-child", "--pipe", hb_pipe])
            .spawn()
        {
            children.push(child);
        }
    }
    children
}

fn run_single_instance(args: &Args) -> ExitCode {
    let mutex_name = format!("Local\\AppLockTestSingle_{}", args.tag);
    if let Some(_guard) = try_acquire_singleton(&mutex_name) {
        let stop = Arc::new(AtomicBool::new(false));
        let hwnd_slot = Arc::new(AtomicIsize::new(0));
        let activations = Arc::new(AtomicU32::new(0));
        let kids = Arc::new(AtomicU32::new(0));
        spawn_ping_server(
            args.pipe.clone(),
            Arc::clone(&stop),
            Arc::clone(&hwnd_slot),
            activations,
            kids,
        );
        let hwnd_ready = Arc::clone(&hwnd_slot);
        let _ = run_basic_test_window("AppLock TestApp SingleInstance", move |h| {
            hwnd_ready.store(h, Ordering::Release);
        });
        stop.store(true, Ordering::Release);
        return ExitCode::SUCCESS;
    }
    if let Ok(client) = PipeClient::connect(&args.pipe, 1500) {
        let _ = client.write_frame(b"ACTIVATE");
        let _ = client.read_frame();
    }
    ExitCode::SUCCESS
}

fn run_multi_parent(args: &Args) -> ExitCode {
    let hb_pipe = format!(r"\\.\pipe\AppLockTestHB_{}", std::process::id());
    let stop = Arc::new(AtomicBool::new(false));
    let hwnd_slot = Arc::new(AtomicIsize::new(0));
    let activations = Arc::new(AtomicU32::new(0));
    let alive_kids = Arc::new(AtomicU32::new(0));

    spawn_hb_servers(&hb_pipe, &stop);
    let mut children = spawn_multi_children(&hb_pipe);
    alive_kids.store(
        u32::try_from(children.len()).unwrap_or(0),
        Ordering::Release,
    );
    spawn_ping_server(
        args.pipe.clone(),
        Arc::clone(&stop),
        Arc::clone(&hwnd_slot),
        activations,
        Arc::clone(&alive_kids),
    );

    let child_crashed = Arc::new(AtomicBool::new(false));
    let stop_mon = Arc::clone(&stop);
    let crashed_mon = Arc::clone(&child_crashed);
    let hwnd_mon = Arc::clone(&hwnd_slot);
    let kids_mon = Arc::clone(&alive_kids);
    let monitor = thread::spawn(move || {
        while !stop_mon.load(Ordering::Acquire) {
            let mut running = 0_u32;
            for child in &mut children {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            crashed_mon.store(true, Ordering::Release);
                            stop_mon.store(true, Ordering::Release);
                            let h = hwnd_mon.load(Ordering::Acquire);
                            if h != 0 {
                                close_app_window_hwnd(h);
                            }
                        }
                    }
                    Ok(None) => running += 1,
                    Err(_) => {}
                }
            }
            kids_mon.store(running, Ordering::Release);
            thread::sleep(Duration::from_millis(100));
        }
        for child in &mut children {
            let _ = child.kill();
            let _ = child.wait();
        }
    });

    let hwnd_ready = Arc::clone(&hwnd_slot);
    let _ = run_basic_test_window("AppLock TestApp MultiParent", move |h| {
        hwnd_ready.store(h, Ordering::Release);
    });
    stop.store(true, Ordering::Release);
    let _ = monitor.join();
    if child_crashed.load(Ordering::Acquire) {
        ExitCode::from(42)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let args = parse_args();
    match args.mode.as_str() {
        "multi-child" => run_multi_child(&args.pipe),
        "multi" => run_multi_parent(&args),
        "single-instance" => run_single_instance(&args),
        "deferred" => {
            thread::sleep(Duration::from_millis(args.delay_ms));
            let stop = Arc::new(AtomicBool::new(false));
            let hwnd_slot = Arc::new(AtomicIsize::new(0));
            spawn_ping_server(
                args.pipe,
                Arc::clone(&stop),
                Arc::clone(&hwnd_slot),
                Arc::new(AtomicU32::new(0)),
                Arc::new(AtomicU32::new(0)),
            );
            let hwnd_ready = Arc::clone(&hwnd_slot);
            let _ = run_basic_test_window("AppLock TestApp Deferred", move |h| {
                hwnd_ready.store(h, Ordering::Release);
            });
            stop.store(true, Ordering::Release);
            ExitCode::SUCCESS
        }
        _ => {
            let stop = Arc::new(AtomicBool::new(false));
            let hwnd_slot = Arc::new(AtomicIsize::new(0));
            spawn_ping_server(
                args.pipe,
                Arc::clone(&stop),
                Arc::clone(&hwnd_slot),
                Arc::new(AtomicU32::new(0)),
                Arc::new(AtomicU32::new(0)),
            );
            let hwnd_ready = Arc::clone(&hwnd_slot);
            let _ = run_basic_test_window("AppLock TestApp Single", move |h| {
                hwnd_ready.store(h, Ordering::Release);
            });
            stop.store(true, Ordering::Release);
            ExitCode::SUCCESS
        }
    }
}
