//! Unified `Authenticator` abstraction for password, PIN, and Windows Hello verification.
//!
//! All credential methods route through a single policy evaluator so lockout thresholds
//! (`30s -> 1m -> 5m -> 30m`), per-app grace periods, and vault/manager unlock decisions stay
//! identical regardless of how the user authenticated.

use applock_sys::crypto::{
    validate_cng_rsa_public_blob, verify_cng_rsa_sha256_signature, HelloSigAlg,
};

use crate::auth::verify_secret;
use crate::config::AppConfig;
use crate::rules::RuleEngine;
use crate::CoreError;

/// Supported authentication mechanisms in `AppLock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    /// Master password verified via Argon2id.
    Password,
    /// Numeric PIN verified via Argon2id.
    Pin,
    /// Windows Hello asymmetric challenge signature verified via Windows CNG.
    WindowsHello,
}

/// Asymmetric signature algorithm used for Windows Hello registration & verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HelloAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaPkcs1Sha256 = 1,
    /// RSASSA-PSS with SHA-256 (32-byte salt).
    RsaPssSha256 = 2,
}

impl HelloAlgorithm {
    /// Parses a wire/config byte tag (`1` = PKCS1-SHA256, `2` = PSS-SHA256).
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::RsaPkcs1Sha256),
            2 => Some(Self::RsaPssSha256),
            _ => None,
        }
    }

    /// Converts to its wire/config byte tag.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Converts to the corresponding `applock-sys` CNG verifier algorithm.
    #[must_use]
    pub const fn to_sys(self) -> HelloSigAlg {
        match self {
            Self::RsaPkcs1Sha256 => HelloSigAlg::RsaPkcs1Sha256,
            Self::RsaPssSha256 => HelloSigAlg::RsaPssSha256,
        }
    }
}

/// Registration lifecycle state for a per-SID Windows Hello public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HelloKeyStatus {
    /// Actively registered and accepted for `HelloBegin` / `HelloComplete`.
    Active = 1,
    /// Revoked by the user; kept in audit record until re-registered.
    Revoked = 2,
}

impl HelloKeyStatus {
    /// Parses a config status byte tag (`1` = Active, `2` = Revoked).
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Active),
            2 => Some(Self::Revoked),
            _ => None,
        }
    }

    /// Converts to its config status byte tag.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Persistent per-Windows-user (SID) Windows Hello public key entry stored in `AppConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloRegistration {
    /// Calling Windows user SID string (e.g. `S-1-5-21-...`).
    pub sid: String,
    /// CNG `BCRYPT_RSAPUBLIC_BLOB` public key (`RSA1`, `>= 2048` bits).
    pub public_key_blob: Vec<u8>,
    /// Signature algorithm paired with this key.
    pub algorithm: HelloAlgorithm,
    /// Registration creation Unix timestamp in seconds.
    pub created_unix_secs: u64,
    /// Whether this registration is `Active` or `Revoked`.
    pub status: HelloKeyStatus,
}

impl HelloRegistration {
    /// Validates the SID and CNG public key blob (`RSA1`, `2048..=4096` bits) before storage.
    ///
    /// # Errors
    /// Returns `CoreError::CorruptConfig` if the SID is invalid or the key blob fails CNG validation.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.sid.is_empty() || !self.sid.starts_with("S-1-") || self.sid.len() > 184 {
            return Err(CoreError::CorruptConfig);
        }
        validate_cng_rsa_public_blob(&self.public_key_blob).map_err(CoreError::Sys)
    }
}

/// Protected resource targeted by an authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthTarget {
    /// Protected desktop/UWP application (applies `RuleEngine` grace period on success).
    App {
        /// Normalized app executable/package ID.
        app_id: String,
    },
    /// Vault folder/file unlock or remove action.
    VaultPath {
        /// Target path label for activity logging.
        path: String,
    },
    /// Opening `AppLock` Manager or changing credentials.
    Manager,
}

impl AuthTarget {
    /// Activity log target string (`app_id`, vault path, or `"manager"`).
    #[must_use]
    pub fn activity_target(&self) -> &str {
        match self {
            Self::App { app_id } => app_id,
            Self::VaultPath { path } => path,
            Self::Manager => "manager",
        }
    }
}

/// Reason a verification attempt did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyReject {
    /// Supplied credential/signature/challenge did not verify; advances lockout counter.
    WrongCredential,
    /// User cancelled Hello prompt or biometric hardware failed; leaves lockout counter intact.
    CancelledOrDeviceError,
}

/// Unified outcome produced by [`apply_auth_outcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthDecision {
    /// `true` when access is granted.
    pub allowed: bool,
    /// Remaining lockout seconds after evaluating this attempt (`0` when unlocked).
    pub lockout_remaining_secs: u64,
    /// `true` when this attempt incremented `LockoutState` (false on cancel/device error or already locked).
    pub counts_as_failure: bool,
    /// Method that authenticated the user when `allowed == true`.
    pub method: Option<AuthMethod>,
}

/// Input credential evidence evaluated by the unified authenticator.
pub enum AuthEvidence<'a> {
    /// Plaintext password or PIN bytes (verified outside `ServiceState` mutex).
    Secret(&'a [u8]),
    /// Windows Hello challenge-response proof bound to `sid`.
    HelloSignature {
        /// Kernel-verified caller Windows SID.
        sid: &'a str,
        /// Single-use 32-byte server challenge.
        challenge: &'a [u8],
        /// Signature bytes produced by Windows Hello / CNG.
        signature: &'a [u8],
        /// Signature algorithm presented by the caller.
        algorithm: HelloAlgorithm,
    },
    /// Explicit cancellation or biometric hardware unavailable signal from Hello prompt.
    HelloCancelledOrError,
}

/// Verifies `secret` against configured password/PIN hashes (`Argon2id`).
///
/// # Errors
///
/// Returns [`VerifyReject::WrongCredential`] when neither stored hash matches `secret`.
pub fn verify_secret_against_hashes(
    password_hash: Option<&str>,
    pin_hash: Option<&str>,
    secret: &[u8],
) -> Result<AuthMethod, VerifyReject> {
    if password_hash.is_some_and(|h| verify_secret(h, secret)) {
        return Ok(AuthMethod::Password);
    }
    if pin_hash.is_some_and(|h| verify_secret(h, secret)) {
        return Ok(AuthMethod::Pin);
    }
    Err(VerifyReject::WrongCredential)
}

/// Verifies a Windows Hello challenge signature for `caller_sid` using Windows CNG (`BCryptVerifySignature`).
///
/// # Errors
///
/// Returns [`VerifyReject::WrongCredential`] when the caller has no active registration, the algorithm mismatches, or the CNG signature check fails.
pub fn verify_hello_against_config(
    config: &AppConfig,
    caller_sid: &str,
    challenge: &[u8],
    signature: &[u8],
    algorithm: HelloAlgorithm,
) -> Result<AuthMethod, VerifyReject> {
    if caller_sid.is_empty() || challenge.len() != 32 {
        return Err(VerifyReject::WrongCredential);
    }
    let Some(reg) = config
        .hello_registrations
        .iter()
        .find(|r| r.status == HelloKeyStatus::Active && r.sid.eq_ignore_ascii_case(caller_sid))
    else {
        return Err(VerifyReject::WrongCredential);
    };
    if reg.algorithm != algorithm {
        return Err(VerifyReject::WrongCredential);
    }
    match verify_cng_rsa_sha256_signature(
        &reg.public_key_blob,
        challenge,
        signature,
        algorithm.to_sys(),
    ) {
        Ok(true) => Ok(AuthMethod::WindowsHello),
        Ok(false) | Err(_) => Err(VerifyReject::WrongCredential),
    }
}

/// Returns `true` when `app_id` requires master password/PIN (Windows Hello skipped).
#[must_use]
pub fn is_hello_blocked_for_app(config: &AppConfig, app_id: &str) -> bool {
    let target = app_id.trim();
    if target.is_empty() {
        return false;
    }
    config
        .locked_apps
        .iter()
        .any(|a| a.require_password_only && a.app_id.eq_ignore_ascii_case(target))
}

/// Returns `true` when canonical/normalized `path` requires master password/PIN (Windows Hello skipped).
#[must_use]
pub fn is_hello_blocked_for_path(config: &AppConfig, path: &str) -> bool {
    let target = path.trim();
    if target.is_empty() {
        return false;
    }
    config
        .locked_paths
        .iter()
        .any(|p| p.unlock_policy.is_password_only() && p.path.eq_ignore_ascii_case(target))
}

/// Evaluates an authentication result through the single lockout, grace, and target-policy pipeline.
pub fn apply_auth_outcome(
    config: &mut AppConfig,
    rules: &mut RuleEngine,
    target: &AuthTarget,
    outcome: Result<AuthMethod, VerifyReject>,
    now_unix_secs: u64,
) -> AuthDecision {
    let active_lockout = config.lockout.remaining_secs(now_unix_secs);
    if active_lockout > 0 {
        return AuthDecision {
            allowed: false,
            lockout_remaining_secs: active_lockout,
            counts_as_failure: false,
            method: None,
        };
    }

    match outcome {
        Ok(method) => {
            config.lockout.record_success();
            if let AuthTarget::App { app_id } = target {
                rules.record_unlock(app_id, now_unix_secs);
            }
            AuthDecision {
                allowed: true,
                lockout_remaining_secs: 0,
                counts_as_failure: false,
                method: Some(method),
            }
        }
        Err(VerifyReject::CancelledOrDeviceError) => AuthDecision {
            allowed: false,
            lockout_remaining_secs: 0,
            counts_as_failure: false,
            method: None,
        },
        Err(VerifyReject::WrongCredential) => {
            config.lockout.record_failure(now_unix_secs);
            let new_rem = config.lockout.remaining_secs(now_unix_secs);
            AuthDecision {
                allowed: false,
                lockout_remaining_secs: new_rem,
                counts_as_failure: true,
                method: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{LockMode, LockedApp};
    use applock_sys::crypto::TestRsaKeyPair;

    #[test]
    fn unified_policy_updates_lockout_and_grace_and_ignores_hello_cancel(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let kp = TestRsaKeyPair::generate_rsa2048()?;
        let mut cfg = AppConfig::default();
        cfg.hello_registrations.push(HelloRegistration {
            sid: "S-1-5-21-1001".to_string(),
            public_key_blob: kp.public_blob.clone(),
            algorithm: HelloAlgorithm::RsaPkcs1Sha256,
            created_unix_secs: 100,
            status: HelloKeyStatus::Active,
        });
        let mut rules = RuleEngine::from_apps(&[LockedApp {
            app_id: "notepad.exe".to_string(),
            mode: LockMode::Grace { seconds: 300 },
            require_password_only: true,
            enabled: true,
        }]);
        cfg.locked_apps.push(LockedApp {
            app_id: "notepad.exe".to_string(),
            mode: LockMode::Grace { seconds: 300 },
            require_password_only: true,
            enabled: true,
        });
        assert!(is_hello_blocked_for_app(&cfg, "Notepad.exe"));
        assert!(!is_hello_blocked_for_app(&cfg, "calc.exe"));
        let app_target = AuthTarget::App {
            app_id: "notepad.exe".to_string(),
        };

        // Cancel / device error never advances lockout.
        for _ in 0..5 {
            let d = apply_auth_outcome(
                &mut cfg,
                &mut rules,
                &app_target,
                Err(VerifyReject::CancelledOrDeviceError),
                1000,
            );
            assert!(!d.allowed && !d.counts_as_failure);
            assert_eq!(cfg.lockout.failed_count, 0);
        }

        // Valid Hello signature unlocks app and starts grace window.
        let ch = [42_u8; 32];
        let sig = kp.sign(&ch, HelloSigAlg::RsaPkcs1Sha256)?;
        let res = verify_hello_against_config(
            &cfg,
            "S-1-5-21-1001",
            &ch,
            &sig,
            HelloAlgorithm::RsaPkcs1Sha256,
        );
        let ok = apply_auth_outcome(&mut cfg, &mut rules, &app_target, res, 1005);
        assert!(ok.allowed);
        assert_eq!(ok.method, Some(AuthMethod::WindowsHello));
        assert!(!rules.should_lock("notepad.exe", 1100));
        assert!(rules.should_lock("notepad.exe", 1400));

        // Wrong SID rejects.
        assert_eq!(
            verify_hello_against_config(
                &cfg,
                "S-1-5-21-9999",
                &ch,
                &sig,
                HelloAlgorithm::RsaPkcs1Sha256,
            ),
            Err(VerifyReject::WrongCredential)
        );
        Ok(())
    }
}
