# AppLock Codemap

## Crates & Key Files
- `crates/applock-core`: Rules, DPAPI config (`v10`), Argon2id auth, unified `authenticator.rs`, lockout, activity & diagnostic logs.
  - `auth.rs`: Argon2id password/PIN hashing and constant-time comparison.
  - `config.rs`: Atomic DPAPI config storage with last-known-good fallback (`FR-TAMP-04`).
  - `lockout.rs`: Escalating wrong-attempt lockout state machine (`FR-AUTH-04`).
  - `rules.rs`: Per-app locking rules and grace-period evaluation (`FR-APP-05`).
  - `activity.rs`: Local rotated activity log (`FR-GEN-03`).
- `crates/applock-ipc`: Pure IPC message definitions, framing, and strict parser.
- `crates/applock-sys`: All `unsafe` Win32 wrappers (`etw.rs`, `hello.rs`, `winevent.rs`, `pipe.rs`, `process.rs`, `scm.rs`, `security.rs`, `crypto.rs`, `apps.rs`, `notifications.rs`, `timer.rs`, `window.rs`, `vault_acl.rs`, `lock_dialog.rs`).
- `crates/applock-service`: SYSTEM service (ETW launch intercept, named-pipe IPC, auth, config).
- `crates/applock-agent`: User-session agent (`SetWinEventHook` watcher, lock UI launcher).
- `crates/applock-lockui`: Software-rendered Slint lock screen (`ui/lockui/lock.slint`, `hello.rs` Windows Hello challenge-response UI).
- `crates/applock-manager`: Software-rendered Slint Manager UI (`ui/manager/manager.slint`, `hello.rs` Windows Hello Security setup & settings shortcuts).
- `crates/applock-i18n`: Localization loader (`locales/en.toml`, `locales/ur.toml`, RTL helpers).
- `xtask` & `tests/perf/budgets.toml`: Build, budget verification, and packaging helpers.
- `tests/applock-testapp`: Dev-only multi-mode test target (`dummy-target`), CI E2E runner (`applock-e2e`), and Hello diagnostics (`hello-diag`).
- `.github/workflows/`: `ci.yml`, `release.yml`, `pr-title.yml`, `security.yml`.

## Key Subsystems
- **Folder/file locking (Vault):** `crates/applock-sys/src/vault_acl.rs` (NTFS Quick Lock ACL deny, Hidden/System attributes, file/folder pickers, Explorer shell verb), wired through `applock-service` and `applock-manager`.
- **Credential system:** `crates/applock-core/src/auth.rs` (Argon2id + `subtle` constant-time verify), `crates/applock-core/src/lockout.rs` (lockout), `crates/applock-core/src/config.rs` (DPAPI storage), verified solely in `crates/applock-service/src/main.rs`.

## Recent Work
- App Icon selector (Phase 2) & LockUI cold-start fix: `assets/icon/icons.toml` 5-icon catalog (`hooded`, `shield_lock`, `round_lock`, `folder_lock`, `fingerprint_lock`) with `16..256` `.ico` files (text-free `16/24/32`), Manager `07 App Icon` tab (`en`/`ur` + RTL), HKCU `AppIcon` persistence + fallback, instant Manager/LockUI window & COM `IShellLinkW` shortcut icon updates, and slim `<=48px` DIB resource + post-show lazy icon apply in `applock-lockui`.
- App icon (`assets/icon/`): transparent 1024px & small (hood+padlock) PNGs, 7-size `applock.ico`, Win32 `.res` resource embedding in all 4 executables (`build.rs` + `embed_icon.rs`), `WM_SETICON` on Manager/LockUI windows (`apply_window_icon_from_exe`), Inno Setup installer/shortcut/uninstall icons (`installer/applock.iss`), and PE `.rsrc` icon verification in `xtask`.
- Popup glitch & re-prompt elimination: per-target `Local\AppLockLockUi*` session mutex (`DuplicateSession` exit `3`), durable `--result-pipe` pre-exit unlock ack committing `UnlockedTracker` before `active_overlays` removal, `QueryPidUnlocked` service check for multi-process children, `3s` untracked-popup cooldown, and `apply_overlay_update` suppression during Hello/shutdown.
- App unlock crash/lag/self-suspend hardening & Manager bulk Lock all / Unlock all (`v10` config): expanded multi-process classification + cached Chromium/Electron/CEF/WebView2 runtime markers, anti-double-suspend `(pid, start_key)` tracking, child-first/parent-last process tree resume + post-unlock suspended-thread watchdog (`NtQuerySystemInformation`), auxiliary/splash window hide & 1.2s settle guards in `applock-agent`, and `ListProtectedAppsStatus`/`BulkSetProtectedApps`/`HelloBulkUnlockApps` powering the credential/Hello-gated `"Lock all"` / `"Unlock all"` control in Manager (`en`/`ur`).
- Windows Hello hardening, `FR-TAMP-05` IPC client verification & diagnostics: `SM_REMOTESESSION` RDP fallback, `IAsyncInfo::Cancel()` on popup close/password unlock, client (`1.2s`) & service (`8/10s` HTTP `429`) Hello rate-limits, shared `is_hello_allowed_for_target`, PID+SID+same-dir+`WinVerifyTrust` pipe ACL checks, LockUI crash-retry unit coverage, and Manager/CLI `"Save Hello diagnostic"` (`--hello-diag`) secret-free export.
- Manager Windows Hello setup & per-item password-only policy (`v9` config): Security tab live hardware/key status, WinBio fingerprint count when available, password-gated Enable/Disable/Re-register & auto-prompt toggle, `ms-settings:` shortcuts + honest note, `require_password_only` policy on apps/folders/hidden enforced in service & LockUI.
- Lock popup Windows Hello (`v8` config + `hello_auto_prompt`): async startup check, `hello.rs` `HelloAuthenticator` challenge-response flow, Win32 foreground/TOPMOST yield + `IInitializeWithWindow`, `420x372` `"Use Windows Hello"` button & 10 en/ur states, password/Esc coexistence, and LockUI `--bench-m0`.
- Windows Hello real-PC verification (`PR #68`): `hello-diag --test-key` (`RequestCreateAsync`/`OpenAsync`/`RetrievePublicKey`/`RequestSignAsync`/`DeleteAsync`), CNG `STATUS_INVALID_PARAMETER` (`0xC000000D`) rejection hardening, mutated-nonce service test, and ADR-0002 hardware-verified status.
- Windows Hello foundation (`v7` config + migration, ADR-0002): unified `authenticator.rs`, per-SID `HelloRegistration`, Windows CNG `BCryptVerifySignature`, single-use 60s challenge-response IPC (`HelloBegin`/`HelloComplete`/`HelloRegister`/`HelloRevoke`/`HelloStatus`), security tests, and dev `hello-diag`.
- Service concurrency & audit fixes: serialized Argon2id verify (`AUTH_VERIFY_LOCK`) for atomic 4-worker lockout and 1x peak RAM, 3-sample waitable-timer M0 idle CPU + peak RAM metrics, and Store-app honest limits in `PRD.md` and Manager UI.
- Vault auto-relock (`v6` config + migration): per-item relock policy dropdown (`5m` default, `1..60m`, `Never`, folders `When window closes`), waitable-timer service relock + startup/lock/sleep relock, and `EVENT_OBJECT_DESTROY` 3s Explorer window-close watcher.
- Manager diagnostic render modes (`docs/testing-manager-render.md`): temporary `--render-mode=default|opaque|gdi-fallback` CLI flags with Win32 DWM/ex-style hardening, solid `WM_ERASEBKGND`, DPI/sleep/session triggers, and `SetDIBitsToDevice` `0xFF`-alpha fallback.
- Manager transparent glitch fix: removed synchronous `RDW_UPDATENOW`, stripped `WS_EX_LAYERED`, suppressed `WM_ERASEBKGND`, and added unconditional Slint opaque base + Win32 lifecycle repaint hook.
- App-locking stability: JSON-lines diagnostics (`1 MiB x 3`), `AppCategory` strategies, `(pid, start_key)` instance state machine, critical-app refusal, 3-retry LockUI safety, `WM_CLOSE`+3s cancel, and real-process E2E harness.
- Added remote-build (section 12) & lean mode (section 13) in `AGENTS.md` and created `docs/CODEMAP.md` ([PR #56](https://github.com/MirzaAhzam/applock/pull/56)).
- `0.5.0` (#55): Release PR; separate visible lock-only folders and dedicated hidden tab (#54).
- `0.4.3` (#53): Lock and unlock folders reliably without locking out the service (#52).
- `0.4.2` (#48): Reliable folder unlock (#50), Explorer permission dialog intercept (#49), Manager repaint fix (#47).
- `0.4.1` (#46): Lock Desktop, known folders, and all drives reliably (#45).
