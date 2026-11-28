# AppLock for Windows

[![CI](https://github.com/MirzaAhzam/applock/actions/workflows/ci.yml/badge.svg)](https://github.com/MirzaAhzam/applock/actions/workflows/ci.yml)
[![Security](https://github.com/MirzaAhzam/applock/actions/workflows/security.yml/badge.svg)](https://github.com/MirzaAhzam/applock/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/MirzaAhzam/applock?label=download)](https://github.com/MirzaAhzam/applock/releases/latest)

Lock individual Windows apps behind a PIN or password. Lightweight, event-driven, no background polling.

> **Pre-release notice:** AppLock is in active testing. Installers are currently published as pre-releases on GitHub.

---

## Download

- **[→ Latest Release (GitHub Releases)](https://github.com/MirzaAhzam/applock/releases/latest)**
- **[→ Current Pre-release (v0.2.0)](https://github.com/MirzaAhzam/applock/releases/tag/v0.2.0)** — all installers, portable zips, and `SHA256SUMS.txt`

### Available packages (x64 and ARM64)

| File | Description |
|---|---|
| `applock-<version>-x64-setup.exe` | Full installer — automatically installs and starts `AppLockService` and `applock-agent` |
| `applock-<version>-arm64-setup.exe` | Full installer for Windows on ARM64 |
| `applock-<version>-x64-portable.zip` | Portable — no install needed; requires running `applock-service.exe` (as Admin) and `applock-agent.exe` manually |
| `SHA256SUMS.txt` | File checksums — verify before running |

### Installation steps (installer)

1. Download the `*-setup.exe` installer from the release page above.
2. Right-click → **Run as administrator**.
3. The installer automatically registers and starts `AppLockService` (`LocalSystem`) and `applock-agent.exe` (user session) — **no terminal commands are needed**.
4. Open **AppLock Manager** from the Start menu and create your PIN or password on the first-run setup screen.
5. Toggle the apps you want to lock from the **Apps** tab.

### Testing emergency exit shortcut

If a lock overlay covers your screen during testing:
- Press **`Ctrl + Shift + Alt + Q`** anywhere in Windows to immediately close all lock overlays, terminate any frozen target app (fail-closed), and stop `applock-agent.exe`.
- Or press **`Esc`** / **`Ctrl + Shift + Q`** while the Lock UI window is focused to cancel and close the locked app.

---

## Honest Security Limits

AppLock protects against casual and standard-user access on an unlocked Windows session. It **cannot** stop:

- An account with **Administrator** rights on the same machine
- **Safe Mode** boot (services do not start)
- **Offline disk access** — anyone with physical access to your drive can read files directly

For those threats: use a **standard (non-admin) daily account**, enable **BitLocker**, and set a **BIOS password**. Full details are in [PRD.md](PRD.md) section 9.

---

## Architecture

```mermaid
flowchart LR
    W["Windows (ETW ProcessStart)"] -->|Event| S["applock-service (SYSTEM)"]
    A["applock-agent (User Session)"] -->|SetWinEventHook Foreground| S
    S -->|NtSuspendProcess| T["Target App (Frozen)"]
    S -->|Lock Request| L["applock-lockui (On Demand)"]
    L -->|Credential Attempt| S
    S -->|"Valid: NtResumeProcess / Cancel: TerminateProcess"| T
```

- **Privilege separation:** Only `applock-service` runs as `SYSTEM` and decides allow/deny. UI processes never receive password hashes or the full rule table.
- **Event-driven:** Uses ETW (`Microsoft-Windows-Kernel-Process`) and `SetWinEventHook` (`EVENT_SYSTEM_FOREGROUND`) with zero polling loops and no async runtime in the service or agent.
- **Fail closed:** Errors, crashes, or closing the lock prompt keep the protected app blocked.

---

## Visual Direction

UI design follows [DESIGN.md](DESIGN.md):
- **Icons:** System **Segoe Fluent Icons** and real target app icons (no bundled icon packs or decorative illustrations).
- **Typography:** System **Segoe UI Variable** (English) and **Urdu Typesetting / Nirmala UI** (Urdu RTL).
- **Palette:** Calm neutral surfaces (`#F6F5F2` light / `#121413` dark) with a single teal-green accent (`#0B6B5D` light / `#4FD1B5` dark), 1 px borders, and WCAG AA contrast.
- **Lock screen:** Borderless topmost `#121413` overlay scoped strictly to the locked window's bounds, showing the app name, PIN/password input, and "Cancel and close app".

---

## Measured Performance

Measured on GitHub Actions (`windows-2025`, `10.0.26100` x64):

| Metric | Limit (`PRD.md` 7.1) | Measured |
|---|---|---|
| `applock-service` idle RAM | ≤ 8.00 MiB | 1.74 MiB |
| `applock-agent` idle RAM | ≤ 3.00 MiB | 0.98 MiB |
| Idle CPU (service + agent) | ~0% | 0.000% |
| `applock-service.exe` size | ≤ 2.50 MiB | 0.30 MiB |
| `applock-agent.exe` size | ≤ 1.00 MiB | 0.28 MiB |
| `applock-lockui.exe` size | ≤ 6.00 MiB | 2.00 MiB |
| `applock-manager.exe` size | ≤ 8.00 MiB | 2.27 MiB |
| Installer size | ≤ 10.0 MiB | ~3.0 MiB |

---

## Workspace Crates

| Crate | Role | `unsafe` |
|---|---|---|
| `crates/applock-core` | Rules engine, config model, auth and lockout logic | Forbidden |
| `crates/applock-ipc` | Versioned IPC messages and validation | Forbidden |
| `crates/applock-sys` | Thin Windows API wrappers (ETW, suspend/resume, WinEventHook) | Allowed (only here) |
| `crates/applock-service` | Background Windows service binary | Forbidden |
| `crates/applock-agent` | Hidden user-session foreground watcher | Forbidden |
| `crates/applock-lockui` | Lock screen UI (Slint, software renderer) | Forbidden |
| `crates/applock-manager` | Manager UI (Slint, PIN gate, Apps/Security/Limits tabs) | Forbidden |
| `xtask` | CI budget checks and packaging helpers | Forbidden |

---

## Documentation

- [PRD.md](PRD.md) — Product requirements and performance budgets
- [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) — Crate layout and CI/CD pipelines
- [DESIGN.md](DESIGN.md) — Visual, typography, color, and copywriting rules
- [AGENTS.md](AGENTS.md) — Engineering and security rules
- [CONTEXT.md](CONTEXT.md) — Current milestone state and next steps
- [MEMORY.md](MEMORY.md) — Session memory and technical findings
