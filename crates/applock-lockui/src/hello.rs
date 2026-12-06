//! Windows Hello challenge-response controller, state mapping, and diagnostic logging for `LockUI`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use applock_i18n::LockStrings;
use applock_ipc::{Request, Response, HELLO_OUTCOME_CANCELLED_OR_ERROR, HELLO_OUTCOME_SIGNED};
use applock_sys::crypto::fill_random;
use applock_sys::hello::{
    probe_hello_availability_fast, sign_hello_challenge_for_hwnd,
    sign_hello_challenge_for_hwnd_cancellable, HelloSignOutcome,
};
use applock_sys::pipe::{PipeClient, PIPE_NAME};

/// Service-side enrollment status for the calling Windows user's SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloServiceStatus {
    /// No active or revoked registration exists for this Windows user.
    NotRegistered,
    /// User previously registered Hello and has since revoked it.
    Revoked,
    /// User has an active key registered with the service.
    Active {
        /// Whether Hello should start automatically when the lock popup opens.
        auto_prompt: bool,
        /// Registered cryptographic algorithm tag (`1 = PKCS1-SHA256`, `2 = PSS-SHA256`).
        algorithm: u8,
    },
    /// This app or folder is configured to always require master PIN/password.
    PasswordOnlyRequired,
    /// Service IPC is offline or returned an unexpected error.
    Unavailable,
}

/// Combined snapshot from service registration query and local `WinRT` capability check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloCapabilitySnapshot {
    /// Enrollment status reported by `applock-service`.
    pub service_status: HelloServiceStatus,
    /// `KeyCredentialManager.IsSupportedAsync` result.
    pub key_credential_supported: Option<bool>,
    /// `UserConsentVerifier.CheckAvailabilityAsync` result (`0..=4`).
    pub consent_availability: Option<u32>,
    /// Last `HRESULT` or Win32 error code for diagnostics.
    pub diag_code: i32,
}

/// Discrete UI states displayed in the lock popup's Hello status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloUiState {
    /// Hello is inactive/unregistered; button stays hidden with no status message.
    Hidden,
    /// Hello is enabled, registered, and ready.
    Available,
    /// Hello system prompt is currently displayed.
    Prompting,
    /// User cancelled the Hello prompt or chose password instead.
    Cancelled,
    /// Biometric reader/camera hardware is not present.
    DeviceNotPresent,
    /// Windows Hello is not configured in Windows Settings for this user.
    NotConfiguredForUser,
    /// Windows Hello is disabled by system or group policy.
    DisabledByPolicy,
    /// Biometric hardware is busy with another operation.
    DeviceBusy,
    /// Too many failed biometric scans; PIN/password fallback required.
    RetriesExhausted,
    /// Registered `KeyCredential` is missing/invalid and must be re-enrolled in Manager.
    KeyInvalid,
    /// Service communication timed out or verification could not finish.
    ServiceTimeout,
}

/// Startup UI decision derived from `HelloCapabilitySnapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialHelloPlan {
    /// Whether the `"Use Windows Hello"` secondary button should be displayed.
    pub button_visible: bool,
    /// Whether Hello should auto-start immediately once after startup.
    pub auto_prompt: bool,
    /// Status message state to display (`Hidden` means empty line).
    pub ui_state: HelloUiState,
}

/// Service response from requesting a Windows Hello login challenge (`HelloBegin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloBeginResult {
    /// Fresh single-use 32-byte nonce issued by service.
    Challenge {
        /// Random challenge bytes.
        challenge: [u8; 32],
        /// Registered algorithm tag (`1` or `2`).
        algorithm: u8,
    },
    /// Lockout timer is active (`remaining_secs > 0`).
    LockedOut {
        /// Remaining lockout seconds.
        remaining_secs: u64,
    },
    /// Calling SID does not have an active registered key.
    NotRegistered,
    /// Service policy requires master PIN/password for this item.
    BlockedByPolicy,
    /// Too many Hello attempts in a short window (`HTTP 429`).
    RateLimited,
    /// Service IPC unreachable or timed out.
    TimeoutOrOffline {
        /// Diagnostic error code.
        code: i32,
    },
}

/// Service response after submitting `HelloComplete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloCompleteResult {
    /// Cryptographic signature verified and target app unlocked.
    Allowed,
    /// Lockout is active (`remaining_secs > 0`).
    LockedOut {
        /// Remaining lockout seconds.
        remaining_secs: u64,
    },
    /// Signature rejected or key missing (`code` e.g. `401` or `404`).
    Rejected {
        /// Service status code.
        code: u16,
    },
    /// Service IPC unreachable or timed out.
    TimeoutOrOffline {
        /// Diagnostic error code.
        code: i32,
    },
}

/// Terminal UI outcome from one Hello attempt (`begin -> sign -> complete`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloRoundtripResult {
    /// Unlock succeeded; lock popup should close cleanly with exit code `0`.
    Unlocked,
    /// Lockout triggered; lock popup should show countdown timer.
    LockedOut {
        /// Remaining lockout seconds.
        remaining_secs: u64,
    },
    /// Non-unlocking state with optional button hide (e.g. hardware removed or key invalid).
    State {
        /// State message to show to the user.
        ui_state: HelloUiState,
        /// Whether to hide the `"Use Windows Hello"` button until fixed.
        hide_button: bool,
    },
}

/// Dependency boundary separating `LockUI` Hello flow from WinRT/IPC implementations for testing.
pub trait HelloAuthenticator: Send + Sync + 'static {
    /// Queries service enrollment status plus fast local Windows Hello device availability.
    fn query_capability(&self) -> HelloCapabilitySnapshot;
    /// Requests a single-use cryptographic challenge nonce from the service.
    fn begin_challenge(&self, target_pid: u32) -> HelloBeginResult;
    /// Signs `challenge` with the enrolled Windows Hello key parented/anchored to `hwnd`.
    fn sign_challenge(&self, hwnd: isize, challenge: &[u8]) -> HelloSignOutcome;
    /// Signs `challenge` while watching `cancel` so popup close/unlock aborts pending `WinRT` work.
    fn sign_challenge_cancellable(
        &self,
        hwnd: isize,
        challenge: &[u8],
        _cancel: &Arc<AtomicBool>,
    ) -> HelloSignOutcome {
        self.sign_challenge(hwnd, challenge)
    }
    /// Submits the signature or clean cancel/error notification to the service.
    fn complete_challenge(
        &self,
        target_pid: u32,
        challenge: [u8; 32],
        algorithm: u8,
        outcome_tag: u8,
        signature: &[u8],
    ) -> HelloCompleteResult;
    /// Records a sanitized diagnostic event (never includes secrets, keys, or signatures).
    fn log_hello_event(&self, step: &str, target_pid: u32, result: &str, code: i32);
}

/// Minimum cooldown between consecutive manual Hello attempts after one finishes.
pub const HELLO_RETRY_COOLDOWN_MS: u64 = 1_200;

/// Tracks single-shot startup auto-prompt, re-entrancy protection, and retry cooldown.
#[derive(Debug, Default)]
pub struct HelloPromptGate {
    auto_prompt_consumed: AtomicBool,
    in_flight: AtomicBool,
    current_is_auto: AtomicBool,
    last_manual_finish_at: Mutex<Option<Instant>>,
}

impl HelloPromptGate {
    /// Creates an idle prompt gate.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            auto_prompt_consumed: AtomicBool::new(false),
            in_flight: AtomicBool::new(false),
            current_is_auto: AtomicBool::new(false),
            last_manual_finish_at: Mutex::new(None),
        }
    }

    /// Consumes the single-shot startup auto-prompt right to start, returning `true` at most once.
    pub fn claim_auto_prompt(&self, should_auto_prompt: bool) -> bool {
        if !should_auto_prompt {
            return false;
        }
        if self.auto_prompt_consumed.swap(true, Ordering::AcqRel) {
            return false;
        }
        if self.in_flight.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.current_is_auto.store(true, Ordering::Release);
        true
    }

    /// Attempts to start a manual Hello prompt when none is active and cooldown elapsed.
    pub fn try_enter_prompt(&self) -> bool {
        self.try_enter_prompt_at(Instant::now())
    }

    /// Deterministic clock variant of [`Self::try_enter_prompt`].
    pub fn try_enter_prompt_at(&self, now: Instant) -> bool {
        if self.in_flight.swap(true, Ordering::AcqRel) {
            return false;
        }
        let in_cooldown = self
            .last_manual_finish_at
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|last| {
                now.saturating_duration_since(last) < Duration::from_millis(HELLO_RETRY_COOLDOWN_MS)
            });
        if in_cooldown {
            self.in_flight.store(false, Ordering::Release);
            return false;
        }
        self.current_is_auto.store(false, Ordering::Release);
        true
    }

    /// Marks the active Hello prompt finished.
    pub fn finish_prompt(&self) {
        self.finish_prompt_at(Instant::now());
    }

    /// Deterministic clock variant of [`Self::finish_prompt`].
    pub fn finish_prompt_at(&self, now: Instant) {
        let was_auto = self.current_is_auto.swap(false, Ordering::AcqRel);
        if !was_auto {
            if let Ok(mut g) = self.last_manual_finish_at.lock() {
                *g = Some(now);
            }
        }
        self.in_flight.store(false, Ordering::Release);
    }

    /// Returns `true` while a Windows Hello system prompt is active.
    #[must_use]
    pub fn is_in_flight(&self) -> bool {
        self.in_flight.load(Ordering::Acquire)
    }
}

/// Computes initial button visibility, auto-prompt decision, and status message from capabilities.
#[must_use]
pub const fn evaluate_initial_hello_state(snap: HelloCapabilitySnapshot) -> InitialHelloPlan {
    let HelloServiceStatus::Active { auto_prompt, .. } = snap.service_status else {
        return InitialHelloPlan {
            button_visible: false,
            auto_prompt: false,
            ui_state: HelloUiState::Hidden,
        };
    };

    if matches!(snap.key_credential_supported, Some(false)) {
        return InitialHelloPlan {
            button_visible: false,
            auto_prompt: false,
            ui_state: HelloUiState::DeviceNotPresent,
        };
    }

    match snap.consent_availability {
        Some(0) => {
            let supported = matches!(snap.key_credential_supported, Some(true));
            InitialHelloPlan {
                button_visible: supported,
                auto_prompt: supported && auto_prompt,
                ui_state: if supported {
                    HelloUiState::Available
                } else {
                    HelloUiState::Hidden
                },
            }
        }
        Some(1) => InitialHelloPlan {
            button_visible: false,
            auto_prompt: false,
            ui_state: HelloUiState::DeviceNotPresent,
        },
        Some(2) => InitialHelloPlan {
            button_visible: false,
            auto_prompt: false,
            ui_state: HelloUiState::NotConfiguredForUser,
        },
        Some(3) => InitialHelloPlan {
            button_visible: false,
            auto_prompt: false,
            ui_state: HelloUiState::DisabledByPolicy,
        },
        Some(4) => InitialHelloPlan {
            button_visible: true,
            auto_prompt: false,
            ui_state: HelloUiState::DeviceBusy,
        },
        _ => InitialHelloPlan {
            button_visible: false,
            auto_prompt: false,
            ui_state: HelloUiState::Hidden,
        },
    }
}

/// Maps a `HelloUiState` to the localized string from `LockStrings`.
#[must_use]
pub fn message_for_hello_state(state: HelloUiState, strings: &LockStrings) -> String {
    match state {
        HelloUiState::Hidden => String::new(),
        HelloUiState::Available => strings.hello_status_available.clone(),
        HelloUiState::Prompting => strings.hello_status_prompting.clone(),
        HelloUiState::Cancelled => strings.hello_status_cancelled.clone(),
        HelloUiState::DeviceNotPresent => strings.hello_status_device_not_present.clone(),
        HelloUiState::NotConfiguredForUser => strings.hello_status_not_configured.clone(),
        HelloUiState::DisabledByPolicy => strings.hello_status_disabled_by_policy.clone(),
        HelloUiState::DeviceBusy => strings.hello_status_device_busy.clone(),
        HelloUiState::RetriesExhausted => strings.hello_status_retries_exhausted.clone(),
        HelloUiState::KeyInvalid => strings.hello_status_key_invalid.clone(),
        HelloUiState::ServiceTimeout => strings.hello_status_service_timeout.clone(),
    }
}

/// Executes the full challenge-response roundtrip (`HelloBegin` -> `WinRT` sign -> `HelloComplete`).
#[cfg(test)]
pub fn perform_hello_unlock_roundtrip(
    auth: &dyn HelloAuthenticator,
    hwnd: isize,
    target_pid: u32,
) -> HelloRoundtripResult {
    let cancel = Arc::new(AtomicBool::new(false));
    perform_hello_unlock_roundtrip_cancellable(auth, hwnd, target_pid, &cancel)
}

/// Cancellable variant of [`perform_hello_unlock_roundtrip`] watched by popup close/unlock hooks.
pub fn perform_hello_unlock_roundtrip_cancellable(
    auth: &dyn HelloAuthenticator,
    hwnd: isize,
    target_pid: u32,
    cancel: &Arc<AtomicBool>,
) -> HelloRoundtripResult {
    if cancel.load(Ordering::Acquire) {
        return HelloRoundtripResult::State {
            ui_state: HelloUiState::Cancelled,
            hide_button: false,
        };
    }
    let (challenge, registered_alg) = match auth.begin_challenge(target_pid) {
        HelloBeginResult::Challenge {
            challenge,
            algorithm,
        } => (challenge, algorithm),
        HelloBeginResult::LockedOut { remaining_secs } => {
            auth.log_hello_event("lockui_hello_begin", target_pid, "locked_out", 423);
            return HelloRoundtripResult::LockedOut { remaining_secs };
        }
        HelloBeginResult::NotRegistered => {
            auth.log_hello_event("lockui_hello_begin", target_pid, "not_registered", 404);
            return HelloRoundtripResult::State {
                ui_state: HelloUiState::KeyInvalid,
                hide_button: true,
            };
        }
        HelloBeginResult::BlockedByPolicy => {
            auth.log_hello_event(
                "lockui_hello_begin",
                target_pid,
                "blocked_password_only",
                403,
            );
            return HelloRoundtripResult::State {
                ui_state: HelloUiState::Hidden,
                hide_button: true,
            };
        }
        HelloBeginResult::RateLimited => {
            auth.log_hello_event("lockui_hello_begin", target_pid, "rate_limited", 429);
            return HelloRoundtripResult::State {
                ui_state: HelloUiState::DeviceBusy,
                hide_button: false,
            };
        }
        HelloBeginResult::TimeoutOrOffline { code } => {
            auth.log_hello_event("lockui_hello_begin", target_pid, "service_timeout", code);
            return HelloRoundtripResult::State {
                ui_state: HelloUiState::ServiceTimeout,
                hide_button: false,
            };
        }
    };

    let sign_outcome = auth.sign_challenge_cancellable(hwnd, &challenge, cancel);
    match sign_outcome {
        HelloSignOutcome::Signed {
            signature,
            detected_algorithm,
        } => {
            let alg = detected_algorithm.unwrap_or(registered_alg);
            finish_signed_hello(auth, target_pid, challenge, alg, &signature)
        }
        other => {
            retire_cancelled_or_error_hello(auth, target_pid, challenge, registered_alg, &other)
        }
    }
}

fn finish_signed_hello(
    auth: &dyn HelloAuthenticator,
    target_pid: u32,
    challenge: [u8; 32],
    algorithm: u8,
    signature: &[u8],
) -> HelloRoundtripResult {
    match auth.complete_challenge(
        target_pid,
        challenge,
        algorithm,
        HELLO_OUTCOME_SIGNED,
        signature,
    ) {
        HelloCompleteResult::Allowed => {
            auth.log_hello_event("lockui_hello_complete", target_pid, "allowed", 0);
            HelloRoundtripResult::Unlocked
        }
        HelloCompleteResult::LockedOut { remaining_secs } => {
            auth.log_hello_event("lockui_hello_complete", target_pid, "locked_out", 423);
            HelloRoundtripResult::LockedOut { remaining_secs }
        }
        HelloCompleteResult::Rejected { code } => {
            auth.log_hello_event(
                "lockui_hello_complete",
                target_pid,
                "rejected_re_setup_needed",
                i32::from(code),
            );
            HelloRoundtripResult::State {
                ui_state: if code == 403 {
                    HelloUiState::Hidden
                } else {
                    HelloUiState::KeyInvalid
                },
                hide_button: matches!(code, 403 | 404),
            }
        }
        HelloCompleteResult::TimeoutOrOffline { code } => {
            auth.log_hello_event("lockui_hello_complete", target_pid, "service_timeout", code);
            HelloRoundtripResult::State {
                ui_state: HelloUiState::ServiceTimeout,
                hide_button: false,
            }
        }
    }
}

fn retire_cancelled_or_error_hello(
    auth: &dyn HelloAuthenticator,
    target_pid: u32,
    challenge: [u8; 32],
    algorithm: u8,
    outcome: &HelloSignOutcome,
) -> HelloRoundtripResult {
    let _ = auth.complete_challenge(
        target_pid,
        challenge,
        algorithm,
        HELLO_OUTCOME_CANCELLED_OR_ERROR,
        &[],
    );
    let (step_result, diag_code, ui_state, hide_button) = match outcome {
        HelloSignOutcome::Cancelled { hresult } => {
            ("cancelled", *hresult, HelloUiState::Cancelled, false)
        }
        HelloSignOutcome::KeyNotFoundOrInvalid { hresult, .. } => {
            ("key_invalid", *hresult, HelloUiState::KeyInvalid, true)
        }
        HelloSignOutcome::DeviceNotPresent { hresult } => (
            "device_not_present",
            *hresult,
            HelloUiState::DeviceNotPresent,
            true,
        ),
        HelloSignOutcome::NotConfiguredForUser { hresult } => (
            "not_configured",
            *hresult,
            HelloUiState::NotConfiguredForUser,
            true,
        ),
        HelloSignOutcome::DisabledByPolicy { hresult } => (
            "disabled_by_policy",
            *hresult,
            HelloUiState::DisabledByPolicy,
            true,
        ),
        HelloSignOutcome::DeviceBusy { hresult } => {
            ("device_busy", *hresult, HelloUiState::DeviceBusy, false)
        }
        HelloSignOutcome::RetriesExhausted { hresult } => (
            "retries_exhausted",
            *hresult,
            HelloUiState::RetriesExhausted,
            false,
        ),
        HelloSignOutcome::Failed { hresult, .. } => {
            ("sign_failed", *hresult, HelloUiState::ServiceTimeout, false)
        }
        HelloSignOutcome::Signed { .. } => ("unexpected", 0, HelloUiState::ServiceTimeout, false),
    };
    auth.log_hello_event("lockui_hello_sign", target_pid, step_result, diag_code);
    HelloRoundtripResult::State {
        ui_state,
        hide_button,
    }
}

/// Real IPC + `WinRT` implementation of `HelloAuthenticator` used by `applock-lockui`.
pub struct ServiceHelloAuthenticator {
    target_pid: u32,
    target_path: Option<String>,
}

impl ServiceHelloAuthenticator {
    /// Creates an authenticator targeting an app process (`target_pid`).
    #[must_use]
    pub const fn for_app(target_pid: u32) -> Self {
        Self {
            target_pid,
            target_path: None,
        }
    }

    /// Creates an authenticator targeting a locked vault folder or file path.
    #[must_use]
    pub const fn for_path(path: String) -> Self {
        Self {
            target_pid: 0,
            target_path: Some(path),
        }
    }
}

fn send_ipc_with_timeout(req: &Request, timeout_ms: u32) -> Option<Response> {
    let bytes = req.encode().ok()?;
    let client = PipeClient::connect(PIPE_NAME, timeout_ms).ok()?;
    client.write_frame(&bytes).ok()?;
    let resp_bytes = client.read_frame().ok()?;
    Response::decode(&resp_bytes).ok()
}

fn sanitize_json_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

impl HelloAuthenticator for ServiceHelloAuthenticator {
    fn query_capability(&self) -> HelloCapabilitySnapshot {
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            return HelloCapabilitySnapshot {
                service_status: HelloServiceStatus::Unavailable,
                key_credential_supported: None,
                consent_availability: None,
                diag_code: -1,
            };
        }
        let service_status = match send_ipc_with_timeout(&Request::HelloStatus { nonce }, 1000) {
            Some(Response::HelloStatusInfo {
                nonce: resp_nonce,
                registered,
                revoked,
                algorithm,
                auto_prompt,
                ..
            }) if resp_nonce == nonce => {
                if registered {
                    HelloServiceStatus::Active {
                        auto_prompt,
                        algorithm,
                    }
                } else if revoked {
                    HelloServiceStatus::Revoked
                } else {
                    HelloServiceStatus::NotRegistered
                }
            }
            _ => HelloServiceStatus::Unavailable,
        };

        // Enforce per-item "Always require password" policy from service and skip WinRT if blocked.
        if matches!(service_status, HelloServiceStatus::Active { .. }) {
            let mut allow_nonce = [0_u8; 16];
            if fill_random(&mut allow_nonce).is_err() {
                return HelloCapabilitySnapshot {
                    service_status: HelloServiceStatus::Unavailable,
                    key_credential_supported: None,
                    consent_availability: None,
                    diag_code: -1,
                };
            }
            let allow_req = Request::CanHelloUnlock {
                nonce: allow_nonce,
                target_pid: self.target_pid,
                path: self.target_path.clone().unwrap_or_default(),
            };
            let permitted = matches!(
                send_ipc_with_timeout(&allow_req, 1000),
                Some(Response::Ack {
                    nonce: resp_nonce,
                    ok: true,
                }) if resp_nonce == allow_nonce
            );
            if !permitted {
                return HelloCapabilitySnapshot {
                    service_status: HelloServiceStatus::PasswordOnlyRequired,
                    key_credential_supported: None,
                    consent_availability: None,
                    diag_code: 403,
                };
            }
        }

        // Avoid activating WinRT factories if the user has not enabled/registered Hello.
        if !matches!(service_status, HelloServiceStatus::Active { .. }) {
            return HelloCapabilitySnapshot {
                service_status,
                key_credential_supported: None,
                consent_availability: None,
                diag_code: 0,
            };
        }

        let fast = probe_hello_availability_fast();
        let diag_code = if fast.consent_verifier_hr < 0 {
            fast.consent_verifier_hr
        } else {
            fast.key_credential_hr
        };
        HelloCapabilitySnapshot {
            service_status,
            key_credential_supported: fast.key_credential_supported,
            consent_availability: fast.consent_verifier_availability,
            diag_code,
        }
    }

    fn begin_challenge(&self, target_pid: u32) -> HelloBeginResult {
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            return HelloBeginResult::TimeoutOrOffline { code: -1 };
        }
        match send_ipc_with_timeout(&Request::HelloBegin { nonce, target_pid }, 1500) {
            Some(Response::HelloChallenge {
                nonce: resp_nonce,
                challenge,
                algorithm,
                ..
            }) if resp_nonce == nonce => HelloBeginResult::Challenge {
                challenge,
                algorithm,
            },
            Some(Response::CredentialResult {
                nonce: resp_nonce,
                allowed: false,
                lockout_remaining_secs,
            }) if resp_nonce == nonce && lockout_remaining_secs > 0 => {
                HelloBeginResult::LockedOut {
                    remaining_secs: lockout_remaining_secs,
                }
            }
            Some(Response::Error {
                nonce: resp_nonce,
                code: 403,
            }) if resp_nonce == nonce => HelloBeginResult::BlockedByPolicy,
            Some(Response::Error {
                nonce: resp_nonce,
                code: 404,
            }) if resp_nonce == nonce => HelloBeginResult::NotRegistered,
            Some(Response::Error {
                nonce: resp_nonce,
                code: 429,
            }) if resp_nonce == nonce => HelloBeginResult::RateLimited,
            _ => HelloBeginResult::TimeoutOrOffline { code: 0x5B4 },
        }
    }

    fn sign_challenge(&self, hwnd: isize, challenge: &[u8]) -> HelloSignOutcome {
        sign_hello_challenge_for_hwnd(hwnd, challenge)
    }

    fn sign_challenge_cancellable(
        &self,
        hwnd: isize,
        challenge: &[u8],
        cancel: &Arc<AtomicBool>,
    ) -> HelloSignOutcome {
        sign_hello_challenge_for_hwnd_cancellable(hwnd, challenge, cancel)
    }

    fn complete_challenge(
        &self,
        target_pid: u32,
        challenge: [u8; 32],
        algorithm: u8,
        outcome_tag: u8,
        signature: &[u8],
    ) -> HelloCompleteResult {
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            return HelloCompleteResult::TimeoutOrOffline { code: -1 };
        }
        let req = match &self.target_path {
            Some(path) => Request::HelloUnlockPath {
                nonce,
                path: path.clone(),
                challenge,
                algorithm,
                outcome_tag,
                signature: signature.to_vec(),
            },
            None => Request::HelloComplete {
                nonce,
                target_pid,
                challenge,
                algorithm,
                outcome_tag,
                signature: signature.to_vec(),
            },
        };
        match send_ipc_with_timeout(&req, 2000) {
            Some(Response::CredentialResult {
                nonce: resp_nonce,
                allowed: true,
                ..
            }) if resp_nonce == nonce => HelloCompleteResult::Allowed,
            Some(Response::CredentialResult {
                nonce: resp_nonce,
                allowed: false,
                lockout_remaining_secs,
            }) if resp_nonce == nonce && lockout_remaining_secs > 0 => {
                HelloCompleteResult::LockedOut {
                    remaining_secs: lockout_remaining_secs,
                }
            }
            Some(Response::CredentialResult {
                nonce: resp_nonce,
                allowed: false,
                ..
            }) if resp_nonce == nonce => HelloCompleteResult::Rejected { code: 401 },
            Some(Response::Error {
                nonce: resp_nonce,
                code,
            }) if resp_nonce == nonce => HelloCompleteResult::Rejected { code },
            _ => HelloCompleteResult::TimeoutOrOffline { code: 0x5B4 },
        }
    }

    fn log_hello_event(&self, step: &str, target_pid: u32, result: &str, code: i32) {
        let mut nonce = [0_u8; 16];
        if fill_random(&mut nonce).is_err() {
            return;
        }
        let safe_step = sanitize_json_token(step);
        let safe_res = sanitize_json_token(result);
        let entry_json = format!(
            "{{\"source\":\"lockui\",\"step\":\"{safe_step}\",\"pid\":{target_pid},\"result\":\"{safe_res}\",\"code\":{code}}}"
        );
        let _ = send_ipc_with_timeout(&Request::LogDiagnostic { nonce, entry_json }, 500);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use applock_i18n::Language;

    use super::*;

    struct MockHelloAuth {
        cap: HelloCapabilitySnapshot,
        begin: HelloBeginResult,
        sign: HelloSignOutcome,
        complete: HelloCompleteResult,
        logs: Mutex<Vec<(String, String, i32)>>,
        completed_tags: Mutex<Vec<u8>>,
    }

    impl MockHelloAuth {
        fn new(
            cap: HelloCapabilitySnapshot,
            begin: HelloBeginResult,
            sign: HelloSignOutcome,
            complete: HelloCompleteResult,
        ) -> Self {
            Self {
                cap,
                begin,
                sign,
                complete,
                logs: Mutex::new(Vec::new()),
                completed_tags: Mutex::new(Vec::new()),
            }
        }
    }

    impl HelloAuthenticator for MockHelloAuth {
        fn query_capability(&self) -> HelloCapabilitySnapshot {
            self.cap
        }

        fn begin_challenge(&self, _target_pid: u32) -> HelloBeginResult {
            self.begin
        }

        fn sign_challenge(&self, _hwnd: isize, _challenge: &[u8]) -> HelloSignOutcome {
            self.sign.clone()
        }

        fn sign_challenge_cancellable(
            &self,
            _hwnd: isize,
            _challenge: &[u8],
            cancel: &Arc<AtomicBool>,
        ) -> HelloSignOutcome {
            if cancel.load(Ordering::Acquire) {
                return HelloSignOutcome::Cancelled {
                    hresult: -2_147_023_673,
                };
            }
            self.sign.clone()
        }

        fn complete_challenge(
            &self,
            _target_pid: u32,
            _challenge: [u8; 32],
            _algorithm: u8,
            outcome_tag: u8,
            _signature: &[u8],
        ) -> HelloCompleteResult {
            if let Ok(mut g) = self.completed_tags.lock() {
                g.push(outcome_tag);
            }
            self.complete
        }

        fn log_hello_event(&self, step: &str, _target_pid: u32, result: &str, code: i32) {
            if let Ok(mut g) = self.logs.lock() {
                g.push((step.to_string(), result.to_string(), code));
            }
        }
    }

    #[test]
    fn visibility_matrix_shows_button_only_when_registered_and_available() {
        let base_active = HelloServiceStatus::Active {
            auto_prompt: true,
            algorithm: 1,
        };

        let hidden_cases = [
            HelloCapabilitySnapshot {
                service_status: HelloServiceStatus::NotRegistered,
                key_credential_supported: Some(true),
                consent_availability: Some(0),
                diag_code: 0,
            },
            HelloCapabilitySnapshot {
                service_status: HelloServiceStatus::Revoked,
                key_credential_supported: Some(true),
                consent_availability: Some(0),
                diag_code: 0,
            },
            HelloCapabilitySnapshot {
                service_status: HelloServiceStatus::PasswordOnlyRequired,
                key_credential_supported: Some(true),
                consent_availability: Some(0),
                diag_code: 403,
            },
            HelloCapabilitySnapshot {
                service_status: HelloServiceStatus::Unavailable,
                key_credential_supported: Some(true),
                consent_availability: Some(0),
                diag_code: 0,
            },
            HelloCapabilitySnapshot {
                service_status: base_active,
                key_credential_supported: Some(false),
                consent_availability: Some(0),
                diag_code: 0,
            },
            HelloCapabilitySnapshot {
                service_status: base_active,
                key_credential_supported: Some(true),
                consent_availability: Some(1),
                diag_code: 0,
            },
            HelloCapabilitySnapshot {
                service_status: base_active,
                key_credential_supported: Some(true),
                consent_availability: Some(2),
                diag_code: 0,
            },
            HelloCapabilitySnapshot {
                service_status: base_active,
                key_credential_supported: Some(true),
                consent_availability: Some(3),
                diag_code: 0,
            },
        ];

        for snap in hidden_cases {
            let plan = evaluate_initial_hello_state(snap);
            assert!(!plan.button_visible);
            assert!(!plan.auto_prompt);
        }

        let visible_ready = evaluate_initial_hello_state(HelloCapabilitySnapshot {
            service_status: base_active,
            key_credential_supported: Some(true),
            consent_availability: Some(0),
            diag_code: 0,
        });
        assert!(visible_ready.button_visible);
        assert!(visible_ready.auto_prompt);
        assert_eq!(visible_ready.ui_state, HelloUiState::Available);

        let busy_ready = evaluate_initial_hello_state(HelloCapabilitySnapshot {
            service_status: base_active,
            key_credential_supported: Some(true),
            consent_availability: Some(4),
            diag_code: 0,
        });
        assert!(busy_ready.button_visible);
        assert!(!busy_ready.auto_prompt);
        assert_eq!(busy_ready.ui_state, HelloUiState::DeviceBusy);
    }

    #[test]
    fn auto_prompt_gate_fires_at_most_once_and_resets_prompt_state() {
        let gate = HelloPromptGate::new();
        assert!(!gate.claim_auto_prompt(false));
        assert!(!gate.is_in_flight());

        assert!(gate.claim_auto_prompt(true));
        assert!(gate.is_in_flight());
        // Duplicate manual click while in-flight is rejected; second auto-prompt is also rejected.
        assert!(!gate.try_enter_prompt());
        gate.finish_prompt();
        assert!(!gate.is_in_flight());

        // After cancelling auto-prompt, auto-prompt must never fire again.
        assert!(!gate.claim_auto_prompt(true));
        // Manual click still works cleanly after auto-prompt finishes.
        assert!(gate.try_enter_prompt());
        gate.finish_prompt();
        assert!(!gate.is_in_flight());
    }

    #[test]
    fn roundtrip_covers_ok_cancel_and_timeout_states() {
        let active_snap = HelloCapabilitySnapshot {
            service_status: HelloServiceStatus::Active {
                auto_prompt: true,
                algorithm: 1,
            },
            key_credential_supported: Some(true),
            consent_availability: Some(0),
            diag_code: 0,
        };
        let challenge_ok = HelloBeginResult::Challenge {
            challenge: [9_u8; 32],
            algorithm: 1,
        };

        let ok_mock = MockHelloAuth::new(
            active_snap,
            challenge_ok,
            HelloSignOutcome::Signed {
                signature: vec![1, 2, 3],
                detected_algorithm: Some(1),
            },
            HelloCompleteResult::Allowed,
        );
        assert_eq!(
            perform_hello_unlock_roundtrip(&ok_mock, 100, 42),
            HelloRoundtripResult::Unlocked
        );

        let cancel_mock = MockHelloAuth::new(
            active_snap,
            challenge_ok,
            HelloSignOutcome::Cancelled {
                hresult: -2_147_023_673,
            },
            HelloCompleteResult::Rejected { code: 401 },
        );
        assert_eq!(
            perform_hello_unlock_roundtrip(&cancel_mock, 100, 42),
            HelloRoundtripResult::State {
                ui_state: HelloUiState::Cancelled,
                hide_button: false,
            }
        );
        assert_eq!(
            cancel_mock
                .completed_tags
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default(),
            vec![HELLO_OUTCOME_CANCELLED_OR_ERROR]
        );

        let timeout_begin = MockHelloAuth::new(
            active_snap,
            HelloBeginResult::TimeoutOrOffline { code: 0x5B4 },
            HelloSignOutcome::Cancelled { hresult: 0 },
            HelloCompleteResult::Allowed,
        );
        assert_eq!(
            perform_hello_unlock_roundtrip(&timeout_begin, 100, 42),
            HelloRoundtripResult::State {
                ui_state: HelloUiState::ServiceTimeout,
                hide_button: false,
            }
        );
    }

    #[test]
    fn roundtrip_covers_hardware_policy_and_key_errors() {
        let active_snap = HelloCapabilitySnapshot {
            service_status: HelloServiceStatus::Active {
                auto_prompt: true,
                algorithm: 1,
            },
            key_credential_supported: Some(true),
            consent_availability: Some(0),
            diag_code: 0,
        };
        let challenge_ok = HelloBeginResult::Challenge {
            challenge: [9_u8; 32],
            algorithm: 1,
        };

        let error_cases = [
            (
                HelloSignOutcome::DeviceNotPresent { hresult: -1 },
                HelloUiState::DeviceNotPresent,
                true,
            ),
            (
                HelloSignOutcome::NotConfiguredForUser { hresult: -2 },
                HelloUiState::NotConfiguredForUser,
                true,
            ),
            (
                HelloSignOutcome::DisabledByPolicy { hresult: -3 },
                HelloUiState::DisabledByPolicy,
                true,
            ),
            (
                HelloSignOutcome::DeviceBusy { hresult: -4 },
                HelloUiState::DeviceBusy,
                false,
            ),
            (
                HelloSignOutcome::RetriesExhausted { hresult: -5 },
                HelloUiState::RetriesExhausted,
                false,
            ),
            (
                HelloSignOutcome::KeyNotFoundOrInvalid {
                    status: Some(2),
                    hresult: -6,
                },
                HelloUiState::KeyInvalid,
                true,
            ),
        ];

        for (outcome, expected_ui, expected_hide) in error_cases {
            let mock = MockHelloAuth::new(
                active_snap,
                challenge_ok,
                outcome,
                HelloCompleteResult::Allowed,
            );
            assert_eq!(
                perform_hello_unlock_roundtrip(&mock, 100, 42),
                HelloRoundtripResult::State {
                    ui_state: expected_ui,
                    hide_button: expected_hide,
                }
            );
            assert_eq!(mock.logs.lock().map(|g| g.len()).unwrap_or(0), 1);
        }
    }

    #[test]
    fn all_hello_state_messages_exist_and_are_unique_in_en_and_ur() {
        let states = [
            HelloUiState::Available,
            HelloUiState::Prompting,
            HelloUiState::Cancelled,
            HelloUiState::DeviceNotPresent,
            HelloUiState::NotConfiguredForUser,
            HelloUiState::DisabledByPolicy,
            HelloUiState::DeviceBusy,
            HelloUiState::RetriesExhausted,
            HelloUiState::KeyInvalid,
            HelloUiState::ServiceTimeout,
        ];
        for lang in [Language::En, Language::Ur] {
            let strings = LockStrings::load(lang);
            let mut rendered = Vec::with_capacity(states.len());
            for state in states {
                let msg = message_for_hello_state(state, &strings);
                assert!(!msg.trim().is_empty());
                assert!(!rendered.contains(&msg), "duplicate message: {msg}");
                rendered.push(msg);
            }
        }
    }

    #[test]
    fn retry_cooldown_rate_limit_and_mid_sign_cancel_behave_cleanly() {
        let gate = HelloPromptGate::new();
        let t0 = Instant::now();
        assert!(gate.try_enter_prompt_at(t0));
        gate.finish_prompt_at(t0);
        // Immediate retry inside 1200ms cooldown is blocked.
        assert!(!gate.try_enter_prompt_at(t0 + Duration::from_millis(500)));
        // Retry once cooldown passes is allowed.
        assert!(gate.try_enter_prompt_at(t0 + Duration::from_millis(HELLO_RETRY_COOLDOWN_MS)));
        gate.finish_prompt_at(t0 + Duration::from_millis(HELLO_RETRY_COOLDOWN_MS));

        let active_snap = HelloCapabilitySnapshot {
            service_status: HelloServiceStatus::Active {
                auto_prompt: true,
                algorithm: 1,
            },
            key_credential_supported: Some(true),
            consent_availability: Some(0),
            diag_code: 0,
        };
        let mock_rate_limited = MockHelloAuth::new(
            active_snap,
            HelloBeginResult::RateLimited,
            HelloSignOutcome::Cancelled {
                hresult: -2_147_023_673,
            },
            HelloCompleteResult::Allowed,
        );
        assert_eq!(
            perform_hello_unlock_roundtrip(&mock_rate_limited, 0, 77),
            HelloRoundtripResult::State {
                ui_state: HelloUiState::DeviceBusy,
                hide_button: false,
            }
        );

        let cancel_flag = Arc::new(AtomicBool::new(true));
        let mock_cancel = MockHelloAuth::new(
            active_snap,
            HelloBeginResult::Challenge {
                challenge: [3_u8; 32],
                algorithm: 1,
            },
            HelloSignOutcome::Signed {
                signature: vec![1; 256],
                detected_algorithm: Some(1),
            },
            HelloCompleteResult::Allowed,
        );
        assert_eq!(
            perform_hello_unlock_roundtrip_cancellable(&mock_cancel, 0, 88, &cancel_flag),
            HelloRoundtripResult::State {
                ui_state: HelloUiState::Cancelled,
                hide_button: false,
            }
        );
        assert!(mock_cancel
            .completed_tags
            .lock()
            .map(|t| t.is_empty())
            .unwrap_or(false));
    }
}
