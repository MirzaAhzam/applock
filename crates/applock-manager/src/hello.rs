//! Windows Hello setup controller, status mapping, and testable backend trait for Manager.

use std::fmt::Write as _;

use applock_i18n::{LockStrings, ManagerStrings};
use applock_ipc::{Request, Response};
use applock_sys::crypto::fill_random;
use applock_sys::hello::{
    check_hello_key_present, delete_hello_credential, enroll_hello_credential_for_hwnd,
    probe_hello_environment, HelloDiagReport, HelloEnrollOutcome, HelloKeyPresence,
};
use applock_sys::pipe::{PipeClient, PIPE_NAME};

/// Official Microsoft Learn `ms-settings:` URIs for Windows 10 and 11 sign-in setup.
pub const URI_SIGNIN_OPTIONS: &str = "ms-settings:signinoptions";
/// Microsoft Learn URI that launches Windows Hello Fingerprint enrollment directly.
pub const URI_FINGERPRINT_SETUP: &str = "ms-settings:signinoptions-launchfingerprintenrollment";
/// Microsoft Learn URI that launches Windows Hello Face enrollment directly.
pub const URI_FACE_SETUP: &str = "ms-settings:signinoptions-launchfaceenrollment";

/// Service registration snapshot returned by `HelloStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceHelloState {
    /// Whether this SID currently has an active registered key in `config.bin`.
    pub registered: bool,
    /// Whether this SID previously registered and revoked Hello.
    pub revoked: bool,
    /// Auto-start setting (`true` by default).
    pub auto_prompt: bool,
}

/// Password pre-check result against `applock-service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordCheck {
    /// Secret accepted.
    Allowed,
    /// Wrong credential (no lockout triggered yet).
    Wrong,
    /// Account currently in escalating lockout.
    LockedOut(u64),
    /// Service unreachable or IPC error.
    Offline,
}

/// Service call error when registering, revoking, or updating auto-prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloServiceErr {
    /// Password rejected (with optional lockout seconds).
    Denied(u64),
    /// Pipe unavailable or malformed response.
    Offline,
}

/// Combined raw Hello state rendered into the Manager Security tab.
#[derive(Debug, Clone)]
pub struct ManagerHelloSnapshot {
    /// Whether a master PIN or password exists.
    pub has_credential: bool,
    /// Service Hello registration info (`None` if service offline).
    pub service: Option<ServiceHelloState>,
    /// Local `WinRT` & `WinBio` probe output.
    pub local_diag: HelloDiagReport,
    /// Silent check on `AppLock.WindowsHello.V1` key presence.
    pub key_presence: HelloKeyPresence,
}

/// Registration state shown in Manager Security -> Windows Hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloRegistrationUi {
    /// No active registration (never enabled or previously disabled).
    Off,
    /// Active key registered in config and present in Windows Hello.
    Active,
    /// Config has an active key, but Windows Hello no longer holds it.
    ResetNeeded,
}

/// Rendered UI strings & flags for Manager Security -> Windows Hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerHelloUiModel {
    /// Hardware/account availability line.
    pub hw_status: String,
    /// Severity for hardware line (`0 = neutral/muted, 1 = good/accent, 2 = warning/error`).
    pub hw_level: i32,
    /// `AppLock` registration line (`Registered`, `Off`, `Re-setup required`, ...).
    pub reg_status: String,
    /// Severity for registration line (`0 = muted, 1 = good/accent, 2 = warning/error`).
    pub reg_level: i32,
    /// Real `WinBio` enrolled fingerprint count line (empty when no `WinBio` unit or error).
    pub finger_count_text: String,
    /// Combined registration / reset state in Manager UI.
    pub reg_state: HelloRegistrationUi,
    /// Hardware & credential both allow enabling Hello.
    pub can_enable: bool,
    /// Current `hello_auto_prompt` toggle state.
    pub auto_prompt: bool,
}

/// Result of an Enable / Disable / Re-register / Auto-prompt action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloActionOutcome {
    /// `true` if operation succeeded cleanly.
    pub ok: bool,
    /// Localized user status text.
    pub message: String,
    /// When `true`, callers should clear the PIN/password box after consuming it.
    pub clear_secret: bool,
}

/// Dependency boundary for testing all Security tab Windows Hello flows without hardware.
pub trait ManagerHelloBackend: Send + Sync + 'static {
    /// Checks whether a master PIN or password is already configured.
    fn has_credential(&self) -> Option<bool>;
    /// Queries service `HelloStatus`.
    fn query_service_hello(&self) -> Option<ServiceHelloState>;
    /// Probes local `WinRT` + `WinBio` capabilities and `AppLock.WindowsHello.V1` presence.
    fn probe_local(&self) -> (HelloDiagReport, HelloKeyPresence);
    /// Verifies caller's master PIN/password before launching Hello enrollment.
    fn verify_password(&self, secret: &str) -> PasswordCheck;
    /// Prompts Windows Hello (`RequestCreateAsync`) and exports verified CNG key blob.
    fn enroll_local(&self, hwnd: isize) -> HelloEnrollOutcome;
    /// Sends `HelloRegister` to `applock-service`.
    fn register_service(
        &self,
        secret: &str,
        algorithm: u8,
        blob: &[u8],
    ) -> Result<(), HelloServiceErr>;
    /// Sends `HelloRevoke` to `applock-service`.
    fn revoke_service(&self, secret: &str) -> Result<(), HelloServiceErr>;
    /// Best-effort local deletion of `AppLock.WindowsHello.V1`.
    fn delete_local_key(&self);
    /// Updates `hello_auto_prompt` in `applock-service`.
    fn set_auto_prompt(&self, secret: &str, enabled: bool) -> Result<(), HelloServiceErr>;
    /// Queries sanitized recent Hello/IPC-auth diagnostic lines from `applock-service`.
    fn query_service_hello_diag(&self) -> Vec<String>;
}

/// Real `Win32`/`WinRT` + named-pipe backend used by `applock-manager`.
pub struct RealManagerHelloBackend;

fn send_ipc_manager(req: &Request) -> Option<Response> {
    let bytes = req.encode().ok()?;
    let client = PipeClient::connect(PIPE_NAME, 1500).ok()?;
    client.write_frame(&bytes).ok()?;
    let resp_bytes = client.read_frame().ok()?;
    Response::decode(&resp_bytes).ok()
}

impl ManagerHelloBackend for RealManagerHelloBackend {
    fn has_credential(&self) -> Option<bool> {
        let mut nonce = [0_u8; 16];
        fill_random(&mut nonce).ok()?;
        match send_ipc_manager(&Request::HasCredential { nonce }) {
            Some(Response::CredentialStatus {
                nonce: r_nonce,
                configured,
            }) if r_nonce == nonce => Some(configured),
            _ => None,
        }
    }

    fn query_service_hello(&self) -> Option<ServiceHelloState> {
        let mut nonce = [0_u8; 16];
        fill_random(&mut nonce).ok()?;
        match send_ipc_manager(&Request::HelloStatus { nonce }) {
            Some(Response::HelloStatusInfo {
                nonce: r_nonce,
                registered,
                revoked,
                auto_prompt,
                ..
            }) if r_nonce == nonce => Some(ServiceHelloState {
                registered,
                revoked,
                auto_prompt,
            }),
            _ => None,
        }
    }

    fn probe_local(&self) -> (HelloDiagReport, HelloKeyPresence) {
        let report = probe_hello_environment();
        let presence = check_hello_key_present();
        (report, presence)
    }

    fn verify_password(&self, secret: &str) -> PasswordCheck {
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            return PasswordCheck::Offline;
        }
        let req = Request::VerifyCredential {
            nonce,
            target_pid: 0,
            secret: secret.as_bytes().to_vec(),
        };
        match send_ipc_manager(&req) {
            Some(Response::CredentialResult {
                nonce: r_nonce,
                allowed: true,
                ..
            }) if r_nonce == nonce => PasswordCheck::Allowed,
            Some(Response::CredentialResult {
                nonce: r_nonce,
                allowed: false,
                lockout_remaining_secs,
            }) if r_nonce == nonce => {
                if lockout_remaining_secs > 0 {
                    PasswordCheck::LockedOut(lockout_remaining_secs)
                } else {
                    PasswordCheck::Wrong
                }
            }
            _ => PasswordCheck::Offline,
        }
    }

    fn enroll_local(&self, hwnd: isize) -> HelloEnrollOutcome {
        enroll_hello_credential_for_hwnd(hwnd)
    }

    fn register_service(
        &self,
        secret: &str,
        algorithm: u8,
        blob: &[u8],
    ) -> Result<(), HelloServiceErr> {
        let mut nonce = [0_u8; 16];
        fill_random(&mut nonce).map_err(|_| HelloServiceErr::Offline)?;
        let req = Request::HelloRegister {
            nonce,
            secret: secret.as_bytes().to_vec(),
            algorithm,
            public_key_blob: blob.to_vec(),
        };
        parse_cred_result(send_ipc_manager(&req).as_ref(), nonce)
    }

    fn revoke_service(&self, secret: &str) -> Result<(), HelloServiceErr> {
        let mut nonce = [0_u8; 16];
        fill_random(&mut nonce).map_err(|_| HelloServiceErr::Offline)?;
        let req = Request::HelloRevoke {
            nonce,
            secret: secret.as_bytes().to_vec(),
        };
        parse_cred_result(send_ipc_manager(&req).as_ref(), nonce)
    }

    fn delete_local_key(&self) {
        let _ = delete_hello_credential();
    }

    fn set_auto_prompt(&self, secret: &str, enabled: bool) -> Result<(), HelloServiceErr> {
        let mut nonce = [0_u8; 16];
        fill_random(&mut nonce).map_err(|_| HelloServiceErr::Offline)?;
        let req = Request::HelloSetAutoPrompt {
            nonce,
            secret: secret.as_bytes().to_vec(),
            enabled,
        };
        parse_cred_result(send_ipc_manager(&req).as_ref(), nonce)
    }

    fn query_service_hello_diag(&self) -> Vec<String> {
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            return Vec::new();
        }
        match send_ipc_manager(&Request::ListHelloDiagnostics { nonce }) {
            Some(Response::DiagnosticLines {
                nonce: r_nonce,
                lines,
            }) if r_nonce == nonce => lines,
            _ => Vec::new(),
        }
    }
}

fn parse_cred_result(
    resp: Option<&Response>,
    expected_nonce: [u8; 16],
) -> Result<(), HelloServiceErr> {
    match resp {
        Some(Response::CredentialResult {
            nonce,
            allowed: true,
            ..
        }) if *nonce == expected_nonce => Ok(()),
        Some(Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs,
        }) if *nonce == expected_nonce => Err(HelloServiceErr::Denied(*lockout_remaining_secs)),
        _ => Err(HelloServiceErr::Offline),
    }
}

/// Maps raw local & service snapshots into Manager Security display state.
#[must_use]
pub fn compute_hello_ui_model(
    snap: &ManagerHelloSnapshot,
    mgr_s: &ManagerStrings,
    lock_s: &LockStrings,
) -> ManagerHelloUiModel {
    let hw_avail = snap.local_diag.key_credential_supported == Some(true)
        && snap.local_diag.consent_verifier_availability == Some(0);
    let (hw_status, hw_level) = if snap.local_diag.key_credential_supported == Some(false) {
        (mgr_s.hello_hw_not_present.clone(), 2)
    } else {
        match snap.local_diag.consent_verifier_availability {
            Some(0) => {
                if snap.local_diag.key_credential_supported == Some(true) {
                    (mgr_s.hello_hw_available.clone(), 1)
                } else {
                    (mgr_s.hello_hw_not_present.clone(), 2)
                }
            }
            Some(2) => (mgr_s.hello_hw_not_configured.clone(), 2),
            Some(3) => (mgr_s.hello_hw_disabled_policy.clone(), 2),
            Some(4) => (mgr_s.hello_hw_busy.clone(), 2),
            _ => (mgr_s.hello_hw_not_present.clone(), 2),
        }
    };

    let (registered, revoked, auto_prompt) = match snap.service {
        Some(s) => (s.registered, s.revoked, s.auto_prompt),
        None => (false, false, true),
    };

    let reset_needed =
        registered && (!hw_avail || matches!(snap.key_presence, HelloKeyPresence::NotFound));

    let (reg_status, reg_level) = if snap.service.is_none() {
        (lock_s.service_offline.clone(), 2)
    } else if reset_needed {
        (mgr_s.hello_reg_reset_needed.clone(), 2)
    } else if registered {
        (mgr_s.hello_reg_active.clone(), 1)
    } else if revoked {
        (mgr_s.hello_reg_revoked.clone(), 0)
    } else {
        (mgr_s.hello_reg_none.clone(), 0)
    };

    let finger_count_text =
        if snap.local_diag.winbio_hr >= 0 && snap.local_diag.winbio_fingerprint_units > 0 {
            format!(
                "{} {}",
                mgr_s.hello_finger_count_prefix, snap.local_diag.winbio_enrolled_fingers
            )
        } else {
            String::new()
        };

    let reg_state = if reset_needed {
        HelloRegistrationUi::ResetNeeded
    } else if registered {
        HelloRegistrationUi::Active
    } else {
        HelloRegistrationUi::Off
    };

    ManagerHelloUiModel {
        hw_status,
        hw_level,
        reg_status,
        reg_level,
        finger_count_text,
        reg_state,
        can_enable: snap.has_credential && hw_avail && snap.service.is_some(),
        auto_prompt,
    }
}

fn format_service_err(err: HelloServiceErr, lock_s: &LockStrings) -> String {
    match err {
        HelloServiceErr::Denied(rem) if rem > 0 => {
            let mins = rem / 60;
            let secs = rem % 60;
            format!("{} {mins}:{secs:02}.", lock_s.lockout_prefix)
        }
        HelloServiceErr::Denied(_) => lock_s.wrong_credential.clone(),
        HelloServiceErr::Offline => lock_s.service_offline.clone(),
    }
}

/// Runs `"Enable Windows Hello"` or `"Re-register"`: verifies password first, creates Hello key, then registers.
#[must_use]
pub fn execute_enable_or_reregister(
    backend: &dyn ManagerHelloBackend,
    hwnd: isize,
    secret: &str,
    mgr_s: &ManagerStrings,
    lock_s: &LockStrings,
) -> HelloActionOutcome {
    if secret.is_empty() {
        return HelloActionOutcome {
            ok: false,
            message: mgr_s.hello_need_password_first.clone(),
            clear_secret: false,
        };
    }
    match backend.has_credential() {
        Some(false) => {
            return HelloActionOutcome {
                ok: false,
                message: mgr_s.hello_no_credential_set.clone(),
                clear_secret: false,
            };
        }
        None => {
            return HelloActionOutcome {
                ok: false,
                message: lock_s.service_offline.clone(),
                clear_secret: false,
            };
        }
        Some(true) => {}
    }
    match backend.verify_password(secret) {
        PasswordCheck::Allowed => {}
        PasswordCheck::Wrong => {
            return HelloActionOutcome {
                ok: false,
                message: lock_s.wrong_credential.clone(),
                clear_secret: true,
            };
        }
        PasswordCheck::LockedOut(rem) => {
            return HelloActionOutcome {
                ok: false,
                message: format_service_err(HelloServiceErr::Denied(rem), lock_s),
                clear_secret: true,
            };
        }
        PasswordCheck::Offline => {
            return HelloActionOutcome {
                ok: false,
                message: lock_s.service_offline.clone(),
                clear_secret: false,
            };
        }
    }

    map_enroll_outcome(backend.enroll_local(hwnd), secret, backend, mgr_s, lock_s)
}

fn map_enroll_outcome(
    outcome: HelloEnrollOutcome,
    secret: &str,
    backend: &dyn ManagerHelloBackend,
    mgr_s: &ManagerStrings,
    lock_s: &LockStrings,
) -> HelloActionOutcome {
    match outcome {
        HelloEnrollOutcome::Enrolled {
            public_key_blob,
            algorithm,
        } => match backend.register_service(secret, algorithm, &public_key_blob) {
            Ok(()) => HelloActionOutcome {
                ok: true,
                message: mgr_s.hello_enabled_ok.clone(),
                clear_secret: true,
            },
            Err(err) => HelloActionOutcome {
                ok: false,
                message: format_service_err(err, lock_s),
                clear_secret: true,
            },
        },
        HelloEnrollOutcome::Cancelled { .. } => HelloActionOutcome {
            ok: false,
            message: lock_s.hello_status_cancelled.clone(),
            clear_secret: false,
        },
        HelloEnrollOutcome::PackageIdentityRequired { .. } => HelloActionOutcome {
            ok: false,
            message: mgr_s.hello_err_package_id.clone(),
            clear_secret: false,
        },
        HelloEnrollOutcome::DeviceNotPresent { .. } => HelloActionOutcome {
            ok: false,
            message: lock_s.hello_status_device_not_present.clone(),
            clear_secret: false,
        },
        HelloEnrollOutcome::NotConfiguredForUser { .. } => HelloActionOutcome {
            ok: false,
            message: lock_s.hello_status_not_configured.clone(),
            clear_secret: false,
        },
        HelloEnrollOutcome::DisabledByPolicy { .. } => HelloActionOutcome {
            ok: false,
            message: lock_s.hello_status_disabled_by_policy.clone(),
            clear_secret: false,
        },
        HelloEnrollOutcome::DeviceBusy { .. } => HelloActionOutcome {
            ok: false,
            message: lock_s.hello_status_device_busy.clone(),
            clear_secret: false,
        },
        HelloEnrollOutcome::RetriesExhausted { .. } => HelloActionOutcome {
            ok: false,
            message: lock_s.hello_status_retries_exhausted.clone(),
            clear_secret: false,
        },
        HelloEnrollOutcome::Failed { .. } => HelloActionOutcome {
            ok: false,
            message: mgr_s.hello_err_register.clone(),
            clear_secret: false,
        },
    }
}

/// Runs `"Disable Windows Hello"`: verifies password via `HelloRevoke` and removes local key.
#[must_use]
pub fn execute_disable_hello(
    backend: &dyn ManagerHelloBackend,
    secret: &str,
    mgr_s: &ManagerStrings,
    lock_s: &LockStrings,
) -> HelloActionOutcome {
    if secret.is_empty() {
        return HelloActionOutcome {
            ok: false,
            message: mgr_s.hello_need_password_first.clone(),
            clear_secret: false,
        };
    }
    match backend.revoke_service(secret) {
        Ok(()) => {
            backend.delete_local_key();
            HelloActionOutcome {
                ok: true,
                message: mgr_s.hello_disabled_ok.clone(),
                clear_secret: true,
            }
        }
        Err(err) => HelloActionOutcome {
            ok: false,
            message: format_service_err(err, lock_s),
            clear_secret: true,
        },
    }
}

/// Updates the `"Auto-start Windows Hello"` preference in `applock-service`.
#[must_use]
pub fn execute_toggle_auto_prompt(
    backend: &dyn ManagerHelloBackend,
    secret: &str,
    enabled: bool,
    mgr_s: &ManagerStrings,
    lock_s: &LockStrings,
) -> HelloActionOutcome {
    if secret.is_empty() {
        return HelloActionOutcome {
            ok: false,
            message: mgr_s.hello_need_password_first.clone(),
            clear_secret: false,
        };
    }
    match backend.set_auto_prompt(secret, enabled) {
        Ok(()) => HelloActionOutcome {
            ok: true,
            message: mgr_s.hello_auto_prompt_saved.clone(),
            clear_secret: true,
        },
        Err(err) => HelloActionOutcome {
            ok: false,
            message: format_service_err(err, lock_s),
            clear_secret: true,
        },
    }
}

/// Loads full Manager Hello snapshot from service and local OS probes.
#[must_use]
pub fn fetch_manager_hello_snapshot(backend: &dyn ManagerHelloBackend) -> ManagerHelloSnapshot {
    let has_credential = backend.has_credential().unwrap_or(false);
    let service = backend.query_service_hello();
    let (local_diag, key_presence) = backend.probe_local();
    ManagerHelloSnapshot {
        has_credential,
        service,
        local_diag,
        key_presence,
    }
}

/// Builds a sanitized, human-readable Windows Hello diagnostic report with zero secrets.
#[must_use]
pub fn build_hello_diagnostic_report(backend: &dyn ManagerHelloBackend) -> String {
    let snap = fetch_manager_hello_snapshot(backend);
    let diag_lines = backend.query_service_hello_diag();
    let d = &snap.local_diag;
    let mut out = String::with_capacity(1024);
    let _ = writeln!(out, "AppLock Windows Hello Diagnostic Report");
    let _ = writeln!(out, "=======================================");
    let _ = writeln!(
        out,
        "Version                  : {}",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(out, "Remote Desktop Session   : {}", d.remote_session);
    let _ = writeln!(
        out,
        "Package Identity         : code={} name={}",
        d.package_identity_code,
        d.package_full_name.as_deref().unwrap_or("Unpackaged")
    );
    let _ = writeln!(
        out,
        "KeyCredentialManager     : supported={:?} hresult=0x{:08X}",
        d.key_credential_supported, d.key_credential_hr
    );
    let _ = writeln!(
        out,
        "UserConsentVerifier      : {} code={:?} hresult=0x{:08X}",
        d.consent_verifier_label, d.consent_verifier_availability, d.consent_verifier_hr
    );
    let _ = writeln!(
        out,
        "WinBio (Fingerprint WBF) : units={} enrolled_fingers={} hresult=0x{:08X}",
        d.winbio_fingerprint_units, d.winbio_enrolled_fingers, d.winbio_hr
    );
    let _ = writeln!(out, "Hello Key Presence       : {:?}", snap.key_presence);
    let _ = writeln!(out, "Master Credential Set    : {}", snap.has_credential);
    match snap.service {
        Some(svc) => {
            let _ = writeln!(
                out,
                "Service Registration     : registered={} revoked={} auto_prompt={}",
                svc.registered, svc.revoked, svc.auto_prompt
            );
        }
        None => {
            let _ = writeln!(out, "Service Registration     : service_offline");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "Recent Sanitized Hello & IPC Auth Events");
    let _ = writeln!(out, "----------------------------------------");
    let mut appended = 0_usize;
    for line in diag_lines {
        let lower = line.to_ascii_lowercase();
        if lower.contains("secret")
            || lower.contains("password")
            || lower.contains("pin_hash")
            || lower.contains("signature")
            || lower.contains("public_key")
        {
            continue;
        }
        let _ = writeln!(out, "{line}");
        appended += 1;
    }
    if appended == 0 {
        let _ = writeln!(out, "(none recorded)");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use applock_i18n::Language;

    use super::*;

    struct MockManagerBackend {
        has_cred: Option<bool>,
        svc: Option<ServiceHelloState>,
        diag: HelloDiagReport,
        presence: HelloKeyPresence,
        pw_check: PasswordCheck,
        enroll_res: HelloEnrollOutcome,
        enroll_called: AtomicBool,
        register_called: AtomicBool,
        revoke_called: AtomicBool,
        delete_called: AtomicBool,
    }

    impl MockManagerBackend {
        fn available() -> Self {
            Self {
                has_cred: Some(true),
                svc: Some(ServiceHelloState {
                    registered: false,
                    revoked: false,
                    auto_prompt: true,
                }),
                diag: HelloDiagReport {
                    package_identity_code: 15700,
                    package_full_name: None,
                    key_credential_hr: 0,
                    key_credential_supported: Some(true),
                    consent_verifier_hr: 0,
                    consent_verifier_availability: Some(0),
                    consent_verifier_label: "Available",
                    remote_session: false,
                    winbio_hr: 0,
                    winbio_fingerprint_units: 1,
                    winbio_enrolled_fingers: 2,
                },
                presence: HelloKeyPresence::Present,
                pw_check: PasswordCheck::Allowed,
                enroll_res: HelloEnrollOutcome::Enrolled {
                    public_key_blob: vec![1; 32],
                    algorithm: 1,
                },
                enroll_called: AtomicBool::new(false),
                register_called: AtomicBool::new(false),
                revoke_called: AtomicBool::new(false),
                delete_called: AtomicBool::new(false),
            }
        }
    }

    impl ManagerHelloBackend for MockManagerBackend {
        fn has_credential(&self) -> Option<bool> {
            self.has_cred
        }
        fn query_service_hello(&self) -> Option<ServiceHelloState> {
            self.svc
        }
        fn probe_local(&self) -> (HelloDiagReport, HelloKeyPresence) {
            (self.diag.clone(), self.presence)
        }
        fn verify_password(&self, _secret: &str) -> PasswordCheck {
            self.pw_check
        }
        fn enroll_local(&self, _hwnd: isize) -> HelloEnrollOutcome {
            self.enroll_called.store(true, Ordering::Release);
            self.enroll_res.clone()
        }
        fn register_service(
            &self,
            _secret: &str,
            _alg: u8,
            _blob: &[u8],
        ) -> Result<(), HelloServiceErr> {
            self.register_called.store(true, Ordering::Release);
            Ok(())
        }
        fn revoke_service(&self, _secret: &str) -> Result<(), HelloServiceErr> {
            self.revoke_called.store(true, Ordering::Release);
            Ok(())
        }
        fn delete_local_key(&self) {
            self.delete_called.store(true, Ordering::Release);
        }
        fn set_auto_prompt(&self, _secret: &str, _enabled: bool) -> Result<(), HelloServiceErr> {
            Ok(())
        }
        fn query_service_hello_diag(&self) -> Vec<String> {
            vec![
                r#"{"time":10,"event":"hello_begin","result":"rate_limited","win32_error":429}"#
                    .to_string(),
                r#"{"time":11,"secret":"leak_attempt"}"#.to_string(),
            ]
        }
    }

    #[test]
    fn status_mapping_covers_hardware_enrollment_winbio_count_and_reset_needed() {
        let mgr_s = ManagerStrings::load(Language::En);
        let lock_s = LockStrings::load(Language::En);

        let mut snap = fetch_manager_hello_snapshot(&MockManagerBackend::available());
        let ready = compute_hello_ui_model(&snap, &mgr_s, &lock_s);
        assert_eq!(ready.hw_status, mgr_s.hello_hw_available);
        assert_eq!(ready.reg_status, mgr_s.hello_reg_none);
        assert_eq!(
            ready.finger_count_text,
            "Windows fingerprints registered: 2"
        );
        assert!(ready.can_enable);
        assert_eq!(ready.reg_state, HelloRegistrationUi::Off);

        // When no WBF fingerprint unit exists or WinBio failed, count must be omitted.
        snap.local_diag.winbio_fingerprint_units = 0;
        let no_wbf = compute_hello_ui_model(&snap, &mgr_s, &lock_s);
        assert!(no_wbf.finger_count_text.is_empty());

        // When service is active/registered but key was deleted in Windows, report re-setup needed.
        snap.service = Some(ServiceHelloState {
            registered: true,
            revoked: false,
            auto_prompt: true,
        });
        snap.key_presence = HelloKeyPresence::NotFound;
        let reset = compute_hello_ui_model(&snap, &mgr_s, &lock_s);
        assert_eq!(reset.reg_state, HelloRegistrationUi::ResetNeeded);
        assert_eq!(reset.reg_status, mgr_s.hello_reg_reset_needed);

        for (code, expected) in [
            (1, mgr_s.hello_hw_not_present.as_str()),
            (2, mgr_s.hello_hw_not_configured.as_str()),
            (3, mgr_s.hello_hw_disabled_policy.as_str()),
        ] {
            snap.local_diag.consent_verifier_availability = Some(code);
            let model = compute_hello_ui_model(&snap, &mgr_s, &lock_s);
            assert_eq!(model.hw_status, expected);
            assert!(!model.can_enable);
        }
    }

    #[test]
    fn enable_rejects_missing_or_wrong_password_before_key_creation_and_disable_cleans_up() {
        let mgr_s = ManagerStrings::load(Language::En);
        let lock_s = LockStrings::load(Language::En);

        let no_cred = MockManagerBackend {
            has_cred: Some(false),
            ..MockManagerBackend::available()
        };
        let r1 = execute_enable_or_reregister(&no_cred, 0, "1234", &mgr_s, &lock_s);
        assert!(!r1.ok);
        assert_eq!(r1.message, mgr_s.hello_no_credential_set);
        assert!(!no_cred.enroll_called.load(Ordering::Acquire));

        let empty_pw = MockManagerBackend::available();
        let r2 = execute_enable_or_reregister(&empty_pw, 0, "", &mgr_s, &lock_s);
        assert!(!r2.ok);
        assert_eq!(r2.message, mgr_s.hello_need_password_first);
        assert!(!empty_pw.enroll_called.load(Ordering::Acquire));

        let wrong_pw = MockManagerBackend {
            pw_check: PasswordCheck::Wrong,
            ..MockManagerBackend::available()
        };
        let r3 = execute_enable_or_reregister(&wrong_pw, 0, "bad", &mgr_s, &lock_s);
        assert!(!r3.ok);
        assert_eq!(r3.message, lock_s.wrong_credential);
        assert!(!wrong_pw.enroll_called.load(Ordering::Acquire));

        let good = MockManagerBackend::available();
        let r4 = execute_enable_or_reregister(&good, 0, "4321", &mgr_s, &lock_s);
        assert!(r4.ok);
        assert_eq!(r4.message, mgr_s.hello_enabled_ok);
        assert!(good.enroll_called.load(Ordering::Acquire));
        assert!(good.register_called.load(Ordering::Acquire));

        let dis = execute_disable_hello(&good, "4321", &mgr_s, &lock_s);
        assert!(dis.ok);
        assert_eq!(dis.message, mgr_s.hello_disabled_ok);
        assert!(good.revoke_called.load(Ordering::Acquire));
        assert!(good.delete_called.load(Ordering::Acquire));
    }

    #[test]
    fn diagnostic_report_includes_hello_fields_and_filters_secrets() {
        let mock = MockManagerBackend::available();
        let report = build_hello_diagnostic_report(&mock);
        assert!(report.contains("Remote Desktop Session   : false"));
        assert!(report.contains("WinBio (Fingerprint WBF) : units=1 enrolled_fingers=2"));
        assert!(report.contains("rate_limited"));
        assert!(!report.contains("leak_attempt"));
    }
}
