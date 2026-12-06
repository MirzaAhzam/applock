//! `WinRT` / `WinBio` runtime capability probing helpers for Windows Hello diagnostics.
//!
//! Uses `LoadLibraryW` / `GetProcAddress` on `kernel32.dll`, `combase.dll`, and `winbio.dll`
//! so machines missing optional biometric drivers still report structured diagnostic status.

use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HMODULE, HWND};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetSystemMetrics, PeekMessageW, TranslateMessage, MSG, PM_REMOVE,
    SM_REMOTESESSION,
};

use crate::crypto::{
    fill_random, validate_cng_rsa_public_blob, verify_cng_rsa_sha256_signature, HelloSigAlg,
    TestRsaKeyPair,
};
use crate::to_wide_null;

const S_OK: i32 = 0;
const RO_INIT_SINGLETHREADED: u32 = 0;
const RO_INIT_MULTITHREADED: u32 = 1;
const RPC_E_CHANGED_MODE: i32 = -2_147_417_850; // 0x80010106
const ASYNC_STATUS_STARTED: i32 = 0;
const ASYNC_STATUS_COMPLETED: i32 = 1;
const KEY_CREDENTIAL_REPLACE_EXISTING: u32 = 0;
const BLOB_TYPE_BCRYPT_PUBLIC_KEY: u32 = 2;
const WINBIO_TYPE_FINGERPRINT: u32 = 0x0000_0008;
const WINBIO_POOL_SYSTEM: u32 = 1;
const WINBIO_FLAG_DEFAULT: u32 = 0x0000_0000;
const WINBIO_ID_TYPE_SID: u32 = 3;

const IID_IKEY_CREDENTIAL_MANAGER_STATICS: GUID = GUID {
    data1: 0x6AAC_468B,
    data2: 0x0EF1,
    data3: 0x4CE0,
    data4: [0x82, 0x90, 0x41, 0x06, 0xDA, 0x6A, 0x63, 0xB5],
};

const IID_ICRYPTOGRAPHIC_BUFFER_STATICS: GUID = GUID {
    data1: 0x320B_7E22,
    data2: 0x3CB0,
    data3: 0x4CDF,
    data4: [0x86, 0x63, 0x1D, 0x28, 0x91, 0x00, 0x65, 0xEB],
};

const IID_IBUFFER_BYTE_ACCESS: GUID = GUID {
    data1: 0x905A_0FEF,
    data2: 0xBC53,
    data3: 0x11DF,
    data4: [0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA],
};

const IID_IUSER_CONSENT_VERIFIER_STATICS: GUID = GUID {
    data1: 0xAF4F_3F91,
    data2: 0x564C,
    data3: 0x4DDC,
    data4: [0xB8, 0xB5, 0x97, 0x34, 0x47, 0x62, 0x7C, 0x65],
};

const IID_IASYNC_INFO: GUID = GUID {
    data1: 0x0000_0036,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

const IID_IINITIALIZE_WITH_WINDOW: GUID = GUID {
    data1: 0x3E68_D4BD,
    data2: 0x7135,
    data3: 0x4D10,
    data4: [0x80, 0x18, 0x9F, 0xB6, 0xD9, 0xF3, 0x3F, 0xA1],
};

/// Production key name used by `AppLock` in Windows `KeyCredentialManager`.
pub const APPLOCK_HELLO_KEY_NAME: &str = "AppLock.WindowsHello.V1";

/// Fast startup capability snapshot for lock UI (skips `winbio.dll` driver enumeration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloFastCapability {
    /// `HRESULT` from querying `KeyCredentialManager.IsSupportedAsync`.
    pub key_credential_hr: i32,
    /// Result of `KeyCredentialManager.IsSupportedAsync`.
    pub key_credential_supported: Option<bool>,
    /// `HRESULT` from querying `UserConsentVerifier.CheckAvailabilityAsync`.
    pub consent_verifier_hr: i32,
    /// `UserConsentVerifierAvailability` (`0=Available, 1=DeviceNotPresent, 2=NotConfiguredForUser, 3=DisabledByPolicy, 4=DeviceBusy`).
    pub consent_verifier_availability: Option<u32>,
}

/// Outcome of requesting a Windows Hello signature on the lock screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloSignOutcome {
    /// Signature obtained from `KeyCredential.RequestSignAsync`.
    Signed {
        /// Raw RSA signature bytes.
        signature: Vec<u8>,
        /// CNG algorithm matched locally against the exported public key, if checked (`1` or `2`).
        detected_algorithm: Option<u8>,
    },
    /// User cancelled the Windows Hello prompt or chose password instead.
    Cancelled {
        /// Diagnostic `HRESULT` (or `0`).
        hresult: i32,
    },
    /// Enrolled key was missing (`NotFound`), invalidated, or unusable; re-setup is required.
    KeyNotFoundOrInvalid {
        /// Optional `KeyCredentialStatus` code.
        status: Option<u32>,
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Hardware/biometric sensor is not present on this device or session.
    DeviceNotPresent {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Windows Hello is not configured for the signed-in Windows user.
    NotConfiguredForUser {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Windows Hello is disabled by system/group policy.
    DisabledByPolicy {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Biometric hardware is busy with another request.
    DeviceBusy {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Too many failed biometric attempts; device requires PIN/password fallback.
    RetriesExhausted {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Unexpected `WinRT` / COM failure (safe fallback to password).
    Failed {
        /// Optional `KeyCredentialStatus` code.
        status: Option<u32>,
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
}

/// Silent metadata check outcome for whether `AppLock.WindowsHello.V1` exists for the current SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloKeyPresence {
    /// Enrolled key opens cleanly in `KeyCredentialManager`.
    Present,
    /// Key is absent or invalidated in `KeyCredentialManager` (re-setup needed if active in config).
    NotFound,
    /// Could not query key presence (`WinRT`/COM error).
    Failed {
        /// Optional `KeyCredentialStatus` code.
        status: Option<u32>,
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
}

/// Outcome of creating and verifying a `AppLock.WindowsHello.V1` credential during Manager setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloEnrollOutcome {
    /// Key created, public key exported (`BCRYPT_RSAPUBLIC_BLOB`), and test signature verified.
    Enrolled {
        /// Exported `BCRYPT_RSAPUBLIC_BLOB` (`RSA1`).
        public_key_blob: Vec<u8>,
        /// Detected CNG signing algorithm (`1 = PKCS1-SHA256`, `2 = PSS-SHA256`).
        algorithm: u8,
    },
    /// User cancelled setup prompt.
    Cancelled {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Windows rejected key creation because process lacks MSIX/Sparse Package identity (`0x80073D54`).
    PackageIdentityRequired {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// No biometric hardware available.
    DeviceNotPresent {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Windows Hello is not configured for this Windows user account.
    NotConfiguredForUser {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Windows Hello is disabled by system/group policy.
    DisabledByPolicy {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Biometric sensor is busy.
    DeviceBusy {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Biometric retry limit exhausted.
    RetriesExhausted {
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
    /// Key creation or verification failed unexpectedly.
    Failed {
        /// Optional `KeyCredentialStatus` code.
        status: Option<u32>,
        /// Diagnostic `HRESULT`.
        hresult: i32,
    },
}

/// Diagnostic snapshot of Windows Hello capabilities on the current machine & session.
#[derive(Debug, Clone)]
pub struct HelloDiagReport {
    /// Non-zero Win32 package-identity error (`15700` = unpackaged `APPMODEL_ERROR_NO_PACKAGE`).
    pub package_identity_code: u32,
    /// Package full name if running with MSIX/Sparse Package identity.
    pub package_full_name: Option<String>,
    /// `HRESULT` from querying `KeyCredentialManager.IsSupportedAsync`.
    pub key_credential_hr: i32,
    /// Value returned by `KeyCredentialManager.IsSupportedAsync` (`None` on `WinRT` failure).
    pub key_credential_supported: Option<bool>,
    /// `HRESULT` from querying `UserConsentVerifier.CheckAvailabilityAsync`.
    pub consent_verifier_hr: i32,
    /// Enum value (`0=Available, 1=DeviceNotPresent, 2=NotConfiguredForUser, 3=DisabledByPolicy, 4=DeviceBusy`).
    pub consent_verifier_availability: Option<u32>,
    /// Human-readable label for `consent_verifier_availability`.
    pub consent_verifier_label: &'static str,
    /// `HRESULT` from opening a `WinBio` fingerprint session (`WinBioOpenSession`).
    pub winbio_hr: i32,
    /// Number of physical fingerprint units detected (`0` if none or unavailable).
    pub winbio_fingerprint_units: u32,
    /// Number of enrolled finger sub-factors for the current user across detected units.
    pub winbio_enrolled_fingers: u32,
    /// `true` when running inside a Remote Desktop (`SM_REMOTESESSION`) session.
    pub remote_session: bool,
}

/// Dev-only report for testing real `KeyCredentialManager` key creation, open, sign, CNG verify, and delete.
#[derive(Debug, Clone, Default)]
pub struct HelloKeyTestReport {
    /// `HRESULT` from `KeyCredentialManager.RequestCreateAsync`.
    pub create_hr: i32,
    /// `KeyCredentialStatus` returned by `RequestCreateAsync` (`0 = Success`).
    pub create_status: Option<u32>,
    /// Human-readable label for `create_status`.
    pub create_status_label: &'static str,
    /// `HRESULT` from `KeyCredentialManager.OpenAsync`.
    pub open_hr: i32,
    /// `KeyCredentialStatus` returned by `OpenAsync`.
    pub open_status: Option<u32>,
    /// `HRESULT` from `KeyCredential.RetrievePublicKey(BCryptPublicKey)`.
    pub export_hr: i32,
    /// Byte length of exported `BCRYPT_RSAPUBLIC_BLOB` (`RSA1`).
    pub public_blob_len: usize,
    /// Verified RSA bit length parsed from `BCRYPT_RSAPUBLIC_BLOB`, if valid.
    pub public_key_bits: u32,
    /// `HRESULT` from `KeyCredential.RequestSignAsync`.
    pub sign_hr: i32,
    /// `KeyCredentialStatus` returned by `RequestSignAsync`.
    pub sign_status: Option<u32>,
    /// Human-readable label for `sign_status`.
    pub sign_status_label: &'static str,
    /// Signature byte length produced by Windows Hello.
    pub signature_len: usize,
    /// Matching CNG signature algorithm name (`"RSASSA-PKCS1-SHA256"` or `"RSASSA-PSS-SHA256"`).
    pub cng_matched_alg: Option<&'static str>,
    /// Whether mutating 1 byte of the nonce was rejected (`Ok(false)`) by CNG verifier.
    pub cng_rejected_modified_nonce: bool,
    /// Whether substituting an unrelated RSA-2048 public key was rejected (`Ok(false)`).
    pub cng_rejected_wrong_key: bool,
    /// Whether mutating 1 byte of the real signature was rejected (`Ok(false)`).
    pub cng_rejected_tampered_sig: bool,
    /// `HRESULT` from cleanup `KeyCredentialManager.DeleteAsync`.
    pub delete_hr: i32,
    /// Short failure context step when `full_flow_passed()` is false.
    pub failure_step: &'static str,
}

impl HelloKeyTestReport {
    /// Returns `true` when key create, open, export, sign, CNG verify, and all negative checks passed.
    #[must_use]
    pub const fn full_flow_passed(&self) -> bool {
        self.cng_matched_alg.is_some()
            && self.cng_rejected_modified_nonce
            && self.cng_rejected_wrong_key
            && self.cng_rejected_tampered_sig
            && matches!(self.create_status, Some(0))
            && matches!(self.open_status, Some(0))
            && matches!(self.sign_status, Some(0))
    }
}

#[repr(C)]
struct HStringHeader {
    reserved: [usize; 3],
}

#[repr(C)]
struct HelloWinBioIdentity {
    kind: u32,
    size: u32,
    data: [u8; 68],
}

#[repr(C)]
struct WinBioUnitSchema {
    unit_id: u32,
    _pool_type: u32,
    _biometric_factor: u32,
    _sensor_sub_type: u32,
    _capabilities: u32,
    _device_instance_id: [u16; 256],
    _description: [u16; 256],
    _manufacturer: [u16; 256],
    _model: [u16; 256],
    _serial_number: [u16; 256],
    _firmware_version_major: u32,
    _firmware_version_minor: u32,
}

type FarProc = unsafe extern "system" fn() -> isize;

/// Probes `KeyCredentialManager.IsSupportedAsync` and `UserConsentVerifier.CheckAvailabilityAsync`
/// without loading `winbio.dll`, suitable for background lock-UI startup checks.
#[must_use]
/// Returns `true` when the current session is a Remote Desktop (`SM_REMOTESESSION`) session.
#[must_use]
pub fn is_remote_desktop_session() -> bool {
    // SAFETY: `GetSystemMetrics(SM_REMOTESESSION)` is a side-effect-free OS metric query.
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

/// Fast startup capability probe for lock UI (skips `WinBio` and RDP Hello prompts).
#[must_use]
pub fn probe_hello_availability_fast() -> HelloFastCapability {
    if is_remote_desktop_session() {
        return HelloFastCapability {
            key_credential_hr: 0,
            key_credential_supported: Some(false),
            consent_verifier_hr: 0,
            consent_verifier_availability: Some(1),
        };
    }
    let com_guard = ComRuntimeGuard::init();
    if !com_guard.is_ready() {
        return HelloFastCapability {
            key_credential_hr: com_guard.init_hr,
            key_credential_supported: None,
            consent_verifier_hr: com_guard.init_hr,
            consent_verifier_availability: None,
        };
    }
    let (key_credential_hr, key_credential_supported) = probe_key_credential_supported();
    let (consent_verifier_hr, consent_verifier_availability) = probe_user_consent_availability();
    HelloFastCapability {
        key_credential_hr,
        key_credential_supported,
        consent_verifier_hr,
        consent_verifier_availability,
    }
}

/// Signs `challenge` with the calling user's enrolled `AppLock.WindowsHello.V1` key on a
/// dedicated STA thread, attempting `IInitializeWithWindow` parenting when `hwnd != 0`.
#[must_use]
pub fn sign_hello_challenge_for_hwnd(hwnd: isize, challenge: &[u8]) -> HelloSignOutcome {
    let never_cancel = Arc::new(AtomicBool::new(false));
    sign_hello_challenge_for_hwnd_cancellable(hwnd, challenge, &never_cancel)
}

/// Cancellable variant of `sign_hello_challenge_for_hwnd`: if `cancel` flips to `true` while
/// waiting on `OpenAsync` or `RequestSignAsync`, `IAsyncInfo::Cancel` is invoked immediately.
#[must_use]
pub fn sign_hello_challenge_for_hwnd_cancellable(
    hwnd: isize,
    challenge: &[u8],
    cancel: &Arc<AtomicBool>,
) -> HelloSignOutcome {
    let payload = challenge.to_vec();
    let cancel_flag = Arc::clone(cancel);
    std::thread::spawn(move || sign_hello_challenge_on_sta(hwnd, &payload, &cancel_flag))
        .join()
        .unwrap_or(HelloSignOutcome::Failed {
            status: None,
            hresult: -1,
        })
}

unsafe fn try_initialize_with_window(obj: *mut c_void, hwnd: isize) {
    type InitializeFn = unsafe extern "system" fn(*mut c_void, HWND) -> i32;
    if hwnd == 0 || obj.is_null() {
        return;
    }
    if let Ok(init_win) = com_query_interface(obj, &IID_IINITIALIZE_WITH_WINDOW) {
        let vtbl = *(init_win.cast::<*const usize>());
        let init_fn = std::mem::transmute::<usize, InitializeFn>(*vtbl.add(3));
        let _ = init_fn(init_win, hwnd as HWND);
        com_release(init_win);
    }
}

fn sign_hello_challenge_on_sta(
    hwnd: isize,
    challenge: &[u8],
    cancel: &AtomicBool,
) -> HelloSignOutcome {
    if cancel.load(Ordering::Acquire) {
        return HelloSignOutcome::Cancelled {
            hresult: -2_147_023_673,
        };
    }
    if is_remote_desktop_session() {
        return HelloSignOutcome::DeviceNotPresent { hresult: 0 };
    }
    let com = ComRuntimeGuard::init_sta();
    if !com.is_ready() {
        return HelloSignOutcome::Failed {
            status: None,
            hresult: com.init_hr,
        };
    }
    // SAFETY: STA COM is initialized for this thread and all WinRT pointers are released before return.
    unsafe {
        let (o_hr, o_st, o_cred) =
            key_credential_open_for_hwnd_cancellable(APPLOCK_HELLO_KEY_NAME, hwnd, Some(cancel));
        if o_hr < 0 || o_st != Some(0) || o_cred.is_null() {
            if !o_cred.is_null() {
                com_release(o_cred);
            }
            return classify_hello_sign_failure(o_st, o_hr, true);
        }
        try_initialize_with_window(o_cred, hwnd);
        let out = key_credential_export_and_sign_cancellable(o_cred, challenge, Some(cancel));
        com_release(o_cred);
        if out.sign_hr >= 0 && out.sign_status == Some(0) {
            if let Some(sig) = out.sig {
                let detected_algorithm = out
                    .pub_blob
                    .as_deref()
                    .and_then(|blob| detect_matching_alg(blob, challenge, &sig));
                return HelloSignOutcome::Signed {
                    signature: sig,
                    detected_algorithm,
                };
            }
        }
        classify_hello_sign_failure(out.sign_status, out.sign_hr, false)
    }
}

/// Silently checks whether the calling user's `AppLock.WindowsHello.V1` key exists in
/// `KeyCredentialManager` without prompting the user.
#[must_use]
pub fn check_hello_key_present() -> HelloKeyPresence {
    std::thread::spawn(check_hello_key_present_on_sta)
        .join()
        .unwrap_or(HelloKeyPresence::Failed {
            status: None,
            hresult: -1,
        })
}

fn check_hello_key_present_on_sta() -> HelloKeyPresence {
    let com = ComRuntimeGuard::init_sta();
    if !com.is_ready() {
        return HelloKeyPresence::Failed {
            status: None,
            hresult: com.init_hr,
        };
    }
    // SAFETY: STA COM is active for this helper thread; opened key ref is released immediately.
    unsafe {
        let (o_hr, o_st, o_cred) = key_credential_open_for_hwnd(APPLOCK_HELLO_KEY_NAME, 0);
        if o_hr >= 0 && o_st == Some(0) && !o_cred.is_null() {
            com_release(o_cred);
            return HelloKeyPresence::Present;
        }
        if !o_cred.is_null() {
            com_release(o_cred);
        }
        match classify_hello_sign_failure(o_st, o_hr, true) {
            HelloSignOutcome::KeyNotFoundOrInvalid { .. }
            | HelloSignOutcome::NotConfiguredForUser { .. } => HelloKeyPresence::NotFound,
            HelloSignOutcome::Failed { status, hresult } => {
                HelloKeyPresence::Failed { status, hresult }
            }
            other => HelloKeyPresence::Failed {
                status: None,
                hresult: match other {
                    HelloSignOutcome::Cancelled { hresult }
                    | HelloSignOutcome::DeviceNotPresent { hresult }
                    | HelloSignOutcome::DisabledByPolicy { hresult }
                    | HelloSignOutcome::DeviceBusy { hresult }
                    | HelloSignOutcome::RetriesExhausted { hresult } => hresult,
                    HelloSignOutcome::Signed { .. }
                    | HelloSignOutcome::KeyNotFoundOrInvalid { .. }
                    | HelloSignOutcome::NotConfiguredForUser { .. }
                    | HelloSignOutcome::Failed { .. } => o_hr,
                },
            },
        }
    }
}

/// Creates (or replaces) the calling user's `AppLock.WindowsHello.V1` key, exports its
/// `BCRYPT_RSAPUBLIC_BLOB`, and verifies the exact signing algorithm with CNG.
#[must_use]
pub fn enroll_hello_credential_for_hwnd(hwnd: isize) -> HelloEnrollOutcome {
    std::thread::spawn(move || enroll_hello_credential_on_sta(hwnd))
        .join()
        .unwrap_or(HelloEnrollOutcome::Failed {
            status: None,
            hresult: -1,
        })
}

fn enroll_hello_credential_on_sta(hwnd: isize) -> HelloEnrollOutcome {
    let com = ComRuntimeGuard::init_sta();
    if !com.is_ready() {
        return HelloEnrollOutcome::Failed {
            status: None,
            hresult: com.init_hr,
        };
    }
    let mut challenge = [0_u8; 32];
    if fill_random(&mut challenge).is_err() {
        return HelloEnrollOutcome::Failed {
            status: None,
            hresult: -1,
        };
    }
    // SAFETY: STA COM is initialized on this dedicated thread and all WinRT pointers are released.
    unsafe {
        let (c_hr, c_st, c_cred) =
            key_credential_request_create_for_hwnd(APPLOCK_HELLO_KEY_NAME, hwnd);
        if c_hr < 0 || c_st != Some(0) || c_cred.is_null() {
            if !c_cred.is_null() {
                com_release(c_cred);
            }
            return enroll_error_from_status(c_st, c_hr);
        }
        try_initialize_with_window(c_cred, hwnd);
        let out = key_credential_export_and_sign(c_cred, &challenge);
        com_release(c_cred);
        if out.sign_hr < 0 || out.sign_status != Some(0) {
            let _ = key_credential_delete(APPLOCK_HELLO_KEY_NAME);
            return enroll_error_from_status(out.sign_status, out.sign_hr);
        }
        let (Some(pub_blob), Some(sig)) = (out.pub_blob, out.sig) else {
            let _ = key_credential_delete(APPLOCK_HELLO_KEY_NAME);
            return HelloEnrollOutcome::Failed {
                status: None,
                hresult: if out.pub_hr < 0 { out.pub_hr } else { -1 },
            };
        };
        if validate_cng_rsa_public_blob(&pub_blob).is_err() {
            let _ = key_credential_delete(APPLOCK_HELLO_KEY_NAME);
            return HelloEnrollOutcome::Failed {
                status: None,
                hresult: out.pub_hr,
            };
        }
        let Some(algorithm) = detect_matching_alg(&pub_blob, &challenge, &sig) else {
            let _ = key_credential_delete(APPLOCK_HELLO_KEY_NAME);
            return HelloEnrollOutcome::Failed {
                status: None,
                hresult: -1,
            };
        };
        HelloEnrollOutcome::Enrolled {
            public_key_blob: pub_blob,
            algorithm,
        }
    }
}

/// Deletes the calling user's `AppLock.WindowsHello.V1` credential on a dedicated STA thread.
#[must_use]
pub fn delete_hello_credential() -> i32 {
    std::thread::spawn(|| {
        let com = ComRuntimeGuard::init_sta();
        if !com.is_ready() {
            return com.init_hr;
        }
        // SAFETY: STA COM is initialized on this helper thread.
        unsafe { key_credential_delete(APPLOCK_HELLO_KEY_NAME) }
    })
    .join()
    .unwrap_or(-1)
}

fn enroll_error_from_status(status: Option<u32>, hr: i32) -> HelloEnrollOutcome {
    const HRESULT_APPMODEL_NO_PACKAGE: i32 = -2_147_009_196; // 0x80073D54
    if hr == HRESULT_APPMODEL_NO_PACKAGE {
        return HelloEnrollOutcome::PackageIdentityRequired { hresult: hr };
    }
    match classify_hello_sign_failure(status, hr, false) {
        HelloSignOutcome::Cancelled { hresult } => HelloEnrollOutcome::Cancelled { hresult },
        HelloSignOutcome::DeviceNotPresent { hresult } => {
            HelloEnrollOutcome::DeviceNotPresent { hresult }
        }
        HelloSignOutcome::NotConfiguredForUser { hresult } => {
            HelloEnrollOutcome::NotConfiguredForUser { hresult }
        }
        HelloSignOutcome::DisabledByPolicy { hresult } => {
            HelloEnrollOutcome::DisabledByPolicy { hresult }
        }
        HelloSignOutcome::DeviceBusy { hresult } => HelloEnrollOutcome::DeviceBusy { hresult },
        HelloSignOutcome::RetriesExhausted { hresult } => {
            HelloEnrollOutcome::RetriesExhausted { hresult }
        }
        HelloSignOutcome::KeyNotFoundOrInvalid { status, hresult }
        | HelloSignOutcome::Failed { status, hresult } => {
            HelloEnrollOutcome::Failed { status, hresult }
        }
        HelloSignOutcome::Signed { .. } => HelloEnrollOutcome::Failed {
            status,
            hresult: hr,
        },
    }
}

unsafe fn key_credential_open_for_hwnd(
    key_name: &str,
    hwnd: isize,
) -> (i32, Option<u32>, *mut c_void) {
    key_credential_open_for_hwnd_cancellable(key_name, hwnd, None)
}

unsafe fn key_credential_open_for_hwnd_cancellable(
    key_name: &str,
    hwnd: isize,
    cancel: Option<&AtomicBool>,
) -> (i32, Option<u32>, *mut c_void) {
    type OpenFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32;
    let Ok(name_hstr) = OwnedHString::new(key_name) else {
        return (-1, None, ptr::null_mut());
    };
    let factory = match activate_winrt_factory(
        "Windows.Security.Credentials.KeyCredentialManager",
        &IID_IKEY_CREDENTIAL_MANAGER_STATICS,
    ) {
        Ok(f) => f,
        Err(hr) => return (hr, None, ptr::null_mut()),
    };
    try_initialize_with_window(factory, hwnd);
    let vtbl = *(factory.cast::<*const usize>());
    let open_fn = std::mem::transmute::<usize, OpenFn>(*vtbl.add(9));
    let mut op: *mut c_void = ptr::null_mut();
    let hr_call = open_fn(factory, name_hstr.0, &raw mut op);
    com_release(factory);
    if hr_call < 0 || op.is_null() {
        return (hr_call, None, ptr::null_mut());
    }
    extract_key_credential_retrieval_cancellable(op, cancel)
}

fn detect_matching_alg(pub_blob: &[u8], challenge: &[u8], sig: &[u8]) -> Option<u8> {
    if verify_cng_rsa_sha256_signature(pub_blob, challenge, sig, HelloSigAlg::RsaPkcs1Sha256)
        .unwrap_or(false)
    {
        return Some(1);
    }
    if verify_cng_rsa_sha256_signature(pub_blob, challenge, sig, HelloSigAlg::RsaPssSha256)
        .unwrap_or(false)
    {
        return Some(2);
    }
    None
}

fn classify_hello_sign_failure(
    status: Option<u32>,
    hr: i32,
    during_open: bool,
) -> HelloSignOutcome {
    const HRESULT_ERROR_CANCELLED: i32 = -2_147_023_673; // 0x800704C7
    const HRESULT_NTE_BAD_KEYSET: i32 = -2_146_893_802; // 0x80090016
    const HRESULT_NTE_NOT_FOUND: i32 = -2_146_893_807; // 0x80090011
    const HRESULT_NTE_INVALID_HANDLE: i32 = -2_146_893_820; // 0x80090024 -> mask checks below

    if hr == HRESULT_ERROR_CANCELLED || matches!(status, Some(3 | 4)) {
        return HelloSignOutcome::Cancelled { hresult: hr };
    }
    if matches!(status, Some(2)) {
        return HelloSignOutcome::KeyNotFoundOrInvalid {
            status,
            hresult: hr,
        };
    }
    if matches!(status, Some(6)) {
        return HelloSignOutcome::RetriesExhausted { hresult: hr };
    }
    match probe_user_consent_availability().1 {
        Some(1) => return HelloSignOutcome::DeviceNotPresent { hresult: hr },
        Some(2) => return HelloSignOutcome::NotConfiguredForUser { hresult: hr },
        Some(3) => return HelloSignOutcome::DisabledByPolicy { hresult: hr },
        Some(4) => return HelloSignOutcome::DeviceBusy { hresult: hr },
        _ => {}
    }
    if during_open
        || hr == HRESULT_NTE_BAD_KEYSET
        || hr == HRESULT_NTE_NOT_FOUND
        || hr == HRESULT_NTE_INVALID_HANDLE
    {
        return HelloSignOutcome::KeyNotFoundOrInvalid {
            status,
            hresult: hr,
        };
    }
    HelloSignOutcome::Failed {
        status,
        hresult: hr,
    }
}

/// Probes current Windows Hello capabilities (package identity, `KeyCredentialManager`,
/// `UserConsentVerifier`, and WBF `WinBio` fingerprint units/enrollments).
#[must_use]
pub fn probe_hello_environment() -> HelloDiagReport {
    let (pkg_code, pkg_name) = query_package_identity();
    let com_guard = ComRuntimeGuard::init();
    let (kc_hr, kc_supported) = if com_guard.is_ready() {
        probe_key_credential_supported()
    } else {
        (com_guard.init_hr, None)
    };
    let (ucv_hr, ucv_avail) = if com_guard.is_ready() {
        probe_user_consent_availability()
    } else {
        (com_guard.init_hr, None)
    };
    let (winbio_hr, units, enrolled) = probe_winbio_fingerprints();
    let remote_session = is_remote_desktop_session();

    HelloDiagReport {
        package_identity_code: pkg_code,
        package_full_name: pkg_name,
        key_credential_hr: kc_hr,
        key_credential_supported: kc_supported,
        consent_verifier_hr: ucv_hr,
        consent_verifier_availability: ucv_avail,
        consent_verifier_label: availability_label(ucv_avail),
        winbio_hr,
        winbio_fingerprint_units: units,
        winbio_enrolled_fingers: enrolled,
        remote_session,
    }
}

const fn availability_label(code: Option<u32>) -> &'static str {
    match code {
        Some(0) => "Available",
        Some(1) => "DeviceNotPresent",
        Some(2) => "NotConfiguredForUser",
        Some(3) => "DisabledByPolicy",
        Some(4) => "DeviceBusy",
        Some(_) => "Unknown",
        None => "Unavailable",
    }
}

fn query_package_identity() -> (u32, Option<String>) {
    type GetPkgFn = unsafe extern "system" fn(*mut u32, *mut u16) -> i32;
    let mod_name = to_wide_null("kernel32.dll");
    // SAFETY: Loads standard OS `kernel32.dll` and checks optional `GetCurrentPackageFullName`.
    unsafe {
        let hmod = LoadLibraryW(mod_name.as_ptr());
        if hmod.is_null() {
            return (1, None);
        }
        let proc = GetProcAddress(hmod, c"GetCurrentPackageFullName".as_ptr().cast());
        let res = if let Some(addr) = proc {
            let func = std::mem::transmute::<FarProc, GetPkgFn>(addr);
            let mut len: u32 = 0;
            let rc = func(&raw mut len, ptr::null_mut());
            if rc == 122 && len > 0 && len <= 512 {
                let mut buf = vec![0_u16; usize::try_from(len).unwrap_or(0)];
                let rc2 = func(&raw mut len, buf.as_mut_ptr());
                if rc2 == 0 {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    (0, Some(String::from_utf16_lossy(&buf[..end])))
                } else {
                    (u32::from_ne_bytes(rc2.to_ne_bytes()), None)
                }
            } else {
                (u32::from_ne_bytes(rc.to_ne_bytes()), None)
            }
        } else {
            (127, None)
        };
        let _ = FreeLibrary(hmod);
        res
    }
}

struct ComRuntimeGuard {
    combase: HMODULE,
    init_hr: i32,
    should_uninit: bool,
}

impl ComRuntimeGuard {
    fn init() -> Self {
        Self::init_with_mode(RO_INIT_MULTITHREADED)
    }

    fn init_sta() -> Self {
        Self::init_with_mode(RO_INIT_SINGLETHREADED)
    }

    fn init_with_mode(mode: u32) -> Self {
        type RoInitFn = unsafe extern "system" fn(u32) -> i32;
        let name = to_wide_null("combase.dll");
        // SAFETY: Dynamically loads `combase.dll` and calls `RoInitialize`.
        unsafe {
            let combase = LoadLibraryW(name.as_ptr());
            if combase.is_null() {
                return Self {
                    combase: ptr::null_mut(),
                    init_hr: -1,
                    should_uninit: false,
                };
            }
            let Some(addr) = GetProcAddress(combase, c"RoInitialize".as_ptr().cast()) else {
                return Self {
                    combase,
                    init_hr: -1,
                    should_uninit: false,
                };
            };
            let ro_init = std::mem::transmute::<FarProc, RoInitFn>(addr);
            let hr = ro_init(mode);
            Self {
                combase,
                init_hr: hr,
                should_uninit: hr == S_OK || hr == 1,
            }
        }
    }

    const fn is_ready(&self) -> bool {
        !self.combase.is_null()
            && (self.init_hr == S_OK || self.init_hr == 1 || self.init_hr == RPC_E_CHANGED_MODE)
    }
}

impl Drop for ComRuntimeGuard {
    fn drop(&mut self) {
        type RoUninitFn = unsafe extern "system" fn();
        if self.combase.is_null() {
            return;
        }
        // SAFETY: Balances `RoInitialize` when this guard initialized COM/WinRT.
        unsafe {
            if self.should_uninit {
                if let Some(addr) = GetProcAddress(self.combase, c"RoUninitialize".as_ptr().cast())
                {
                    let uninit = std::mem::transmute::<FarProc, RoUninitFn>(addr);
                    uninit();
                }
            }
            let _ = FreeLibrary(self.combase);
        }
    }
}

unsafe fn activate_winrt_factory(class_name: &str, iid: &GUID) -> Result<*mut c_void, i32> {
    type WinCreateStrRefFn =
        unsafe extern "system" fn(*const u16, u32, *mut HStringHeader, *mut *mut c_void) -> i32;
    type RoGetFactoryFn =
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32;

    let combase_w = to_wide_null("combase.dll");
    let hmod = LoadLibraryW(combase_w.as_ptr());
    if hmod.is_null() {
        return Err(-1);
    }
    let Some(str_addr) = GetProcAddress(hmod, c"WindowsCreateStringReference".as_ptr().cast())
    else {
        let _ = FreeLibrary(hmod);
        return Err(-1);
    };
    let Some(fac_addr) = GetProcAddress(hmod, c"RoGetActivationFactory".as_ptr().cast()) else {
        let _ = FreeLibrary(hmod);
        return Err(-1);
    };
    let create_ref = std::mem::transmute::<FarProc, WinCreateStrRefFn>(str_addr);
    let get_factory = std::mem::transmute::<FarProc, RoGetFactoryFn>(fac_addr);

    let wide: Vec<u16> = class_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let len = u32::try_from(wide.len().saturating_sub(1)).unwrap_or(0);
    let mut header: HStringHeader = zeroed();
    let mut hstr: *mut c_void = ptr::null_mut();
    let hr_str = create_ref(wide.as_ptr(), len, &raw mut header, &raw mut hstr);
    if hr_str < 0 {
        let _ = FreeLibrary(hmod);
        return Err(hr_str);
    }
    let mut factory: *mut c_void = ptr::null_mut();
    let hr_fac = get_factory(hstr, ptr::from_ref(iid), &raw mut factory);
    let _ = FreeLibrary(hmod);
    if hr_fac < 0 || factory.is_null() {
        return Err(if hr_fac < 0 { hr_fac } else { -1 });
    }
    Ok(factory)
}

unsafe fn com_release(obj: *mut c_void) {
    type ReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;
    if obj.is_null() {
        return;
    }
    let vtbl = *(obj.cast::<*const usize>());
    let release = std::mem::transmute::<usize, ReleaseFn>(*vtbl.add(2));
    let _ = release(obj);
}

unsafe fn com_query_interface(obj: *mut c_void, iid: &GUID) -> Result<*mut c_void, i32> {
    type QiFn = unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32;
    let vtbl = *(obj.cast::<*const usize>());
    let qi = std::mem::transmute::<usize, QiFn>(*vtbl);
    let mut out: *mut c_void = ptr::null_mut();
    let hr = qi(obj, ptr::from_ref(iid), &raw mut out);
    if hr < 0 || out.is_null() {
        return Err(if hr < 0 { hr } else { -1 });
    }
    Ok(out)
}

unsafe fn wait_async_op_completed(op: *mut c_void) -> i32 {
    wait_async_op_with_limit(op, 200, false)
}

unsafe fn wait_async_op_with_limit(op: *mut c_void, max_iters: usize, pump_sta: bool) -> i32 {
    wait_async_op_cancellable(op, max_iters, pump_sta, None)
}

unsafe fn wait_async_op_cancellable(
    op: *mut c_void,
    max_iters: usize,
    pump_sta: bool,
    cancel: Option<&AtomicBool>,
) -> i32 {
    const HRESULT_ERROR_CANCELLED: i32 = -2_147_023_673; // 0x800704C7
    type GetStatusFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
    type GetErrFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
    type CancelAsyncFn = unsafe extern "system" fn(*mut c_void) -> i32;
    let Ok(async_info) = com_query_interface(op, &IID_IASYNC_INFO) else {
        return -1;
    };
    let vtbl = *(async_info.cast::<*const usize>());
    let get_status = std::mem::transmute::<usize, GetStatusFn>(*vtbl.add(7));
    let get_err = std::mem::transmute::<usize, GetErrFn>(*vtbl.add(8));
    let cancel_fn = std::mem::transmute::<usize, CancelAsyncFn>(*vtbl.add(9));
    let mut status = ASYNC_STATUS_STARTED;
    let mut cancelled_by_caller = false;
    for _ in 0..max_iters {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            let _ = cancel_fn(async_info);
            cancelled_by_caller = true;
            break;
        }
        if get_status(async_info, &raw mut status) < 0 {
            com_release(async_info);
            return -1;
        }
        if status != ASYNC_STATUS_STARTED {
            break;
        }
        if pump_sta {
            let mut msg: MSG = zeroed();
            while PeekMessageW(&raw mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let final_hr = if cancelled_by_caller {
        HRESULT_ERROR_CANCELLED
    } else if status == ASYNC_STATUS_COMPLETED {
        S_OK
    } else if status == ASYNC_STATUS_STARTED {
        -2_147_023_436 // ERROR_TIMEOUT HRESULT 0x800705B4
    } else {
        let mut code = -1_i32;
        let _ = get_err(async_info, &raw mut code);
        if code < 0 {
            code
        } else {
            -1
        }
    };
    com_release(async_info);
    final_hr
}

fn probe_key_credential_supported() -> (i32, Option<bool>) {
    type IsSupportedFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
    type GetResultsBoolFn = unsafe extern "system" fn(*mut c_void, *mut u8) -> i32;
    // SAFETY: Invokes `KeyCredentialManager.IsSupportedAsync` via WinRT COM vtable and releases refs.
    unsafe {
        let factory = match activate_winrt_factory(
            "Windows.Security.Credentials.KeyCredentialManager",
            &IID_IKEY_CREDENTIAL_MANAGER_STATICS,
        ) {
            Ok(f) => f,
            Err(hr) => return (hr, None),
        };
        let vtbl = *(factory.cast::<*const usize>());
        let is_supported_async = std::mem::transmute::<usize, IsSupportedFn>(*vtbl.add(6));
        let mut op: *mut c_void = ptr::null_mut();
        let hr_call = is_supported_async(factory, &raw mut op);
        com_release(factory);
        if hr_call < 0 || op.is_null() {
            return (hr_call, None);
        }
        let hr_wait = wait_async_op_completed(op);
        if hr_wait < 0 {
            com_release(op);
            return (hr_wait, None);
        }
        let op_vtbl = *(op.cast::<*const usize>());
        let get_results = std::mem::transmute::<usize, GetResultsBoolFn>(*op_vtbl.add(8));
        let mut supported: u8 = 0;
        let hr_res = get_results(op, &raw mut supported);
        com_release(op);
        if hr_res < 0 {
            (hr_res, None)
        } else {
            (S_OK, Some(supported != 0))
        }
    }
}

fn probe_user_consent_availability() -> (i32, Option<u32>) {
    type CheckAvailFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
    type GetResultsU32Fn = unsafe extern "system" fn(*mut c_void, *mut u32) -> i32;
    // SAFETY: Invokes `UserConsentVerifier.CheckAvailabilityAsync` via WinRT COM vtable.
    unsafe {
        let factory = match activate_winrt_factory(
            "Windows.Security.Credentials.UI.UserConsentVerifier",
            &IID_IUSER_CONSENT_VERIFIER_STATICS,
        ) {
            Ok(f) => f,
            Err(hr) => return (hr, None),
        };
        let vtbl = *(factory.cast::<*const usize>());
        let check_async = std::mem::transmute::<usize, CheckAvailFn>(*vtbl.add(6));
        let mut op: *mut c_void = ptr::null_mut();
        let hr_call = check_async(factory, &raw mut op);
        com_release(factory);
        if hr_call < 0 || op.is_null() {
            return (hr_call, None);
        }
        let hr_wait = wait_async_op_completed(op);
        if hr_wait < 0 {
            com_release(op);
            return (hr_wait, None);
        }
        let op_vtbl = *(op.cast::<*const usize>());
        let get_results = std::mem::transmute::<usize, GetResultsU32Fn>(*op_vtbl.add(8));
        let mut avail: u32 = 0;
        let hr_res = get_results(op, &raw mut avail);
        com_release(op);
        if hr_res < 0 {
            (hr_res, None)
        } else {
            (S_OK, Some(avail))
        }
    }
}

unsafe fn current_winbio_sid_identity() -> Option<HelloWinBioIdentity> {
    let mut token = ptr::null_mut();
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) == 0 || token.is_null() {
        return None;
    }
    let mut needed: u32 = 0;
    let _ = GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &raw mut needed);
    if needed == 0 || needed > 512 {
        let _ = CloseHandle(token);
        return None;
    }
    let mut buf = vec![0_u8; usize::try_from(needed).unwrap_or(0)];
    let ok = GetTokenInformation(
        token,
        TokenUser,
        buf.as_mut_ptr().cast(),
        needed,
        &raw mut needed,
    );
    let _ = CloseHandle(token);
    if ok == 0 {
        return None;
    }
    let tu = ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>());
    let sid_ptr = tu.User.Sid.cast::<u8>();
    if sid_ptr.is_null() {
        return None;
    }
    let subauth_count = usize::from(*sid_ptr.add(1));
    let sid_len = 8 + subauth_count * 4;
    if sid_len > 68 {
        return None;
    }
    let mut sid_bytes = [0_u8; 68];
    ptr::copy_nonoverlapping(sid_ptr, sid_bytes.as_mut_ptr(), sid_len);
    Some(HelloWinBioIdentity {
        kind: WINBIO_ID_TYPE_SID,
        size: u32::try_from(sid_len).unwrap_or(0),
        data: sid_bytes,
    })
}

fn probe_winbio_fingerprints() -> (i32, u32, u32) {
    type EnumUnitsFn =
        unsafe extern "system" fn(u32, *mut *mut WinBioUnitSchema, *mut usize) -> i32;
    type OpenSessionFn =
        unsafe extern "system" fn(u32, u32, u32, *const u32, usize, *const GUID, *mut u32) -> i32;
    type EnumEnrollFn = unsafe extern "system" fn(
        u32,
        u32,
        *mut HelloWinBioIdentity,
        *mut *mut u8,
        *mut usize,
    ) -> i32;
    type CloseSessionFn = unsafe extern "system" fn(u32) -> i32;
    type FreeFn = unsafe extern "system" fn(*mut c_void) -> i32;

    let name = to_wide_null("winbio.dll");
    // SAFETY: Dynamically loads `winbio.dll`, queries biometric unit schemas and user enrollments,
    // and frees all returned WBF allocations via `WinBioFree` / `WinBioCloseSession`.
    unsafe {
        let hmod = LoadLibraryW(name.as_ptr());
        if hmod.is_null() {
            return (-1, 0, 0);
        }
        let (Some(p_enum), Some(p_open), Some(p_enroll), Some(p_close), Some(p_free)) = (
            GetProcAddress(hmod, c"WinBioEnumBiometricUnits".as_ptr().cast()),
            GetProcAddress(hmod, c"WinBioOpenSession".as_ptr().cast()),
            GetProcAddress(hmod, c"WinBioEnumEnrollments".as_ptr().cast()),
            GetProcAddress(hmod, c"WinBioCloseSession".as_ptr().cast()),
            GetProcAddress(hmod, c"WinBioFree".as_ptr().cast()),
        ) else {
            let _ = FreeLibrary(hmod);
            return (-1, 0, 0);
        };
        let enum_units = std::mem::transmute::<FarProc, EnumUnitsFn>(p_enum);
        let open_session = std::mem::transmute::<FarProc, OpenSessionFn>(p_open);
        let enum_enroll = std::mem::transmute::<FarProc, EnumEnrollFn>(p_enroll);
        let close_session = std::mem::transmute::<FarProc, CloseSessionFn>(p_close);
        let bio_free = std::mem::transmute::<FarProc, FreeFn>(p_free);

        let mut schema_ptr: *mut WinBioUnitSchema = ptr::null_mut();
        let mut unit_count: usize = 0;
        let hr_enum = enum_units(
            WINBIO_TYPE_FINGERPRINT,
            &raw mut schema_ptr,
            &raw mut unit_count,
        );
        if hr_enum < 0 {
            let _ = FreeLibrary(hmod);
            return (hr_enum, 0, 0);
        }
        let units_u32 = u32::try_from(unit_count).unwrap_or(u32::MAX);
        let mut enrolled_total = 0_u32;
        let mut session: u32 = 0;
        let hr_sess = open_session(
            WINBIO_TYPE_FINGERPRINT,
            WINBIO_POOL_SYSTEM,
            WINBIO_FLAG_DEFAULT,
            ptr::null(),
            0,
            ptr::null(),
            &raw mut session,
        );
        if hr_sess >= 0 && session != 0 {
            if let Some(mut sid_id) = current_winbio_sid_identity() {
                let schemas = std::slice::from_raw_parts(schema_ptr, unit_count);
                for u in schemas {
                    let mut sub_ptr: *mut u8 = ptr::null_mut();
                    let mut sub_count: usize = 0;
                    let hr_e = enum_enroll(
                        session,
                        u.unit_id,
                        &raw mut sid_id,
                        &raw mut sub_ptr,
                        &raw mut sub_count,
                    );
                    if hr_e >= 0 {
                        enrolled_total =
                            enrolled_total.saturating_add(u32::try_from(sub_count).unwrap_or(0));
                    }
                    if !sub_ptr.is_null() {
                        let _ = bio_free(sub_ptr.cast());
                    }
                }
            }
            let _ = close_session(session);
        }
        if !schema_ptr.is_null() {
            let _ = bio_free(schema_ptr.cast());
        }
        let _ = FreeLibrary(hmod);
        (
            if hr_sess < 0 { hr_sess } else { S_OK },
            units_u32,
            enrolled_total,
        )
    }
}

const TEST_HELLO_KEY_NAME: &str = "AppLock.DiagTest.TempKey.V1";

const fn key_credential_status_label(status: Option<u32>) -> &'static str {
    match status {
        Some(0) => "Success",
        Some(1) => "UnknownError",
        Some(2) => "NotFound",
        Some(3) => "UserCanceled",
        Some(4) => "UserPrefersPassword",
        Some(5) => "CredentialAlreadyExists",
        Some(6) => "SecurityDeviceLocked",
        Some(_) => "Other",
        None => "Unavailable",
    }
}

struct OwnedHString(*mut c_void);

impl OwnedHString {
    fn new(text: &str) -> Result<Self, i32> {
        type CreateFn = unsafe extern "system" fn(*const u16, u32, *mut *mut c_void) -> i32;
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let len = u32::try_from(wide.len().saturating_sub(1)).unwrap_or(0);
        let name_w = to_wide_null("combase.dll");
        // SAFETY: Allocates an owned `HSTRING` via `combase.dll::WindowsCreateString`.
        unsafe {
            let hmod = LoadLibraryW(name_w.as_ptr());
            if hmod.is_null() {
                return Err(-1);
            }
            let Some(addr) = GetProcAddress(hmod, c"WindowsCreateString".as_ptr().cast()) else {
                let _ = FreeLibrary(hmod);
                return Err(-1);
            };
            let create = std::mem::transmute::<FarProc, CreateFn>(addr);
            let mut hstr: *mut c_void = ptr::null_mut();
            let hr = create(wide.as_ptr(), len, &raw mut hstr);
            let _ = FreeLibrary(hmod);
            if hr < 0 || hstr.is_null() {
                return Err(if hr < 0 { hr } else { -1 });
            }
            Ok(Self(hstr))
        }
    }
}

impl Drop for OwnedHString {
    fn drop(&mut self) {
        type DeleteFn = unsafe extern "system" fn(*mut c_void) -> i32;
        let name_w = to_wide_null("combase.dll");
        // SAFETY: Frees an `HSTRING` allocated by `WindowsCreateString`.
        unsafe {
            let hmod = LoadLibraryW(name_w.as_ptr());
            if !hmod.is_null() {
                if let Some(addr) = GetProcAddress(hmod, c"WindowsDeleteString".as_ptr().cast()) {
                    let del = std::mem::transmute::<FarProc, DeleteFn>(addr);
                    let _ = del(self.0);
                }
                let _ = FreeLibrary(hmod);
            }
        }
    }
}

unsafe fn bytes_to_ibuffer(data: &[u8]) -> Result<*mut c_void, i32> {
    type CreateFromArrFn =
        unsafe extern "system" fn(*mut c_void, u32, *const u8, *mut *mut c_void) -> i32;
    let factory = activate_winrt_factory(
        "Windows.Security.Cryptography.CryptographicBuffer",
        &IID_ICRYPTOGRAPHIC_BUFFER_STATICS,
    )?;
    let vtbl = *(factory.cast::<*const usize>());
    let create_fn = std::mem::transmute::<usize, CreateFromArrFn>(*vtbl.add(9));
    let mut ibuf: *mut c_void = ptr::null_mut();
    let len = u32::try_from(data.len()).unwrap_or(0);
    let hr = create_fn(factory, len, data.as_ptr(), &raw mut ibuf);
    com_release(factory);
    if hr < 0 || ibuf.is_null() {
        return Err(if hr < 0 { hr } else { -1 });
    }
    Ok(ibuf)
}

unsafe fn ibuffer_to_vec(ibuf: *mut c_void) -> Result<Vec<u8>, i32> {
    type GetLenFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> i32;
    type BufferFn = unsafe extern "system" fn(*mut c_void, *mut *mut u8) -> i32;
    if ibuf.is_null() {
        return Err(-1);
    }
    let vtbl = *(ibuf.cast::<*const usize>());
    let get_len = std::mem::transmute::<usize, GetLenFn>(*vtbl.add(7));
    let mut len: u32 = 0;
    let hr_len = get_len(ibuf, &raw mut len);
    if hr_len < 0 {
        return Err(hr_len);
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    if len > 65_536 {
        return Err(-2_147_024_809); // E_INVALIDARG
    }
    let byte_access = com_query_interface(ibuf, &IID_IBUFFER_BYTE_ACCESS)?;
    let ba_vtbl = *(byte_access.cast::<*const usize>());
    let get_ptr = std::mem::transmute::<usize, BufferFn>(*ba_vtbl.add(3));
    let mut raw_ptr: *mut u8 = ptr::null_mut();
    let hr_buf = get_ptr(byte_access, &raw mut raw_ptr);
    if hr_buf < 0 || raw_ptr.is_null() {
        com_release(byte_access);
        return Err(if hr_buf < 0 { hr_buf } else { -1 });
    }
    let slice = std::slice::from_raw_parts(raw_ptr, usize::try_from(len).unwrap_or(0));
    let out = slice.to_vec();
    com_release(byte_access);
    Ok(out)
}

unsafe fn extract_key_credential_retrieval(op: *mut c_void) -> (i32, Option<u32>, *mut c_void) {
    extract_key_credential_retrieval_cancellable(op, None)
}

unsafe fn extract_key_credential_retrieval_cancellable(
    op: *mut c_void,
    cancel: Option<&AtomicBool>,
) -> (i32, Option<u32>, *mut c_void) {
    type GetResultsFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
    type GetCredFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
    type GetStatusFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> i32;

    let hr_wait = wait_async_op_cancellable(op, 6_000, true, cancel);
    if hr_wait < 0 {
        com_release(op);
        return (hr_wait, None, ptr::null_mut());
    }
    let op_vtbl = *(op.cast::<*const usize>());
    let get_results = std::mem::transmute::<usize, GetResultsFn>(*op_vtbl.add(8));
    let mut res_obj: *mut c_void = ptr::null_mut();
    let hr_res = get_results(op, &raw mut res_obj);
    com_release(op);
    if hr_res < 0 || res_obj.is_null() {
        return (if hr_res < 0 { hr_res } else { -1 }, None, ptr::null_mut());
    }
    let res_vtbl = *(res_obj.cast::<*const usize>());
    let get_cred = std::mem::transmute::<usize, GetCredFn>(*res_vtbl.add(6));
    let get_status = std::mem::transmute::<usize, GetStatusFn>(*res_vtbl.add(7));
    let mut status: u32 = u32::MAX;
    let hr_st = get_status(res_obj, &raw mut status);
    let mut cred: *mut c_void = ptr::null_mut();
    if hr_st >= 0 && status == 0 {
        let _ = get_cred(res_obj, &raw mut cred);
    }
    com_release(res_obj);
    if hr_st < 0 {
        (hr_st, None, ptr::null_mut())
    } else {
        (S_OK, Some(status), cred)
    }
}

unsafe fn key_credential_request_create(key_name: &str) -> (i32, Option<u32>, *mut c_void) {
    key_credential_request_create_for_hwnd(key_name, 0)
}

unsafe fn key_credential_request_create_for_hwnd(
    key_name: &str,
    hwnd: isize,
) -> (i32, Option<u32>, *mut c_void) {
    type ReqCreateFn =
        unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut *mut c_void) -> i32;
    let Ok(name_hstr) = OwnedHString::new(key_name) else {
        return (-1, None, ptr::null_mut());
    };
    let factory = match activate_winrt_factory(
        "Windows.Security.Credentials.KeyCredentialManager",
        &IID_IKEY_CREDENTIAL_MANAGER_STATICS,
    ) {
        Ok(f) => f,
        Err(hr) => return (hr, None, ptr::null_mut()),
    };
    try_initialize_with_window(factory, hwnd);
    let vtbl = *(factory.cast::<*const usize>());
    let req_create = std::mem::transmute::<usize, ReqCreateFn>(*vtbl.add(8));
    let mut op: *mut c_void = ptr::null_mut();
    let hr_call = req_create(
        factory,
        name_hstr.0,
        KEY_CREDENTIAL_REPLACE_EXISTING,
        &raw mut op,
    );
    com_release(factory);
    if hr_call < 0 || op.is_null() {
        return (hr_call, None, ptr::null_mut());
    }
    extract_key_credential_retrieval(op)
}

unsafe fn key_credential_open(key_name: &str) -> (i32, Option<u32>, *mut c_void) {
    key_credential_open_for_hwnd(key_name, 0)
}

unsafe fn key_credential_delete(key_name: &str) -> i32 {
    type DeleteFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32;
    type GetResultsVoidFn = unsafe extern "system" fn(*mut c_void) -> i32;
    let Ok(name_hstr) = OwnedHString::new(key_name) else {
        return -1;
    };
    let factory = match activate_winrt_factory(
        "Windows.Security.Credentials.KeyCredentialManager",
        &IID_IKEY_CREDENTIAL_MANAGER_STATICS,
    ) {
        Ok(f) => f,
        Err(hr) => return hr,
    };
    let vtbl = *(factory.cast::<*const usize>());
    let del_fn = std::mem::transmute::<usize, DeleteFn>(*vtbl.add(10));
    let mut action: *mut c_void = ptr::null_mut();
    let hr_call = del_fn(factory, name_hstr.0, &raw mut action);
    com_release(factory);
    if hr_call < 0 || action.is_null() {
        return hr_call;
    }
    let hr_wait = wait_async_op_with_limit(action, 1_000, true);
    if hr_wait < 0 {
        com_release(action);
        return hr_wait;
    }
    let act_vtbl = *(action.cast::<*const usize>());
    let get_res = std::mem::transmute::<usize, GetResultsVoidFn>(*act_vtbl.add(8));
    let hr_res = get_res(action);
    com_release(action);
    hr_res
}

struct ExportAndSignOutput {
    pub_hr: i32,
    pub_blob: Option<Vec<u8>>,
    sign_hr: i32,
    sign_status: Option<u32>,
    sig: Option<Vec<u8>>,
}

unsafe fn key_credential_export_and_sign(
    cred: *mut c_void,
    challenge: &[u8],
) -> ExportAndSignOutput {
    key_credential_export_and_sign_cancellable(cred, challenge, None)
}

unsafe fn key_credential_export_and_sign_cancellable(
    cred: *mut c_void,
    challenge: &[u8],
    cancel: Option<&AtomicBool>,
) -> ExportAndSignOutput {
    type RetrieveBlobFn = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
    type SignAsyncFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32;
    type GetResultsFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
    type GetBufFn = unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
    type GetStatusFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> i32;

    let vtbl = *(cred.cast::<*const usize>());
    let retrieve_pub = std::mem::transmute::<usize, RetrieveBlobFn>(*vtbl.add(8));
    let mut pub_ibuf: *mut c_void = ptr::null_mut();
    let hr_pub = retrieve_pub(cred, BLOB_TYPE_BCRYPT_PUBLIC_KEY, &raw mut pub_ibuf);
    let pub_vec = if hr_pub >= 0 && !pub_ibuf.is_null() {
        let v = ibuffer_to_vec(pub_ibuf).ok();
        com_release(pub_ibuf);
        v
    } else {
        None
    };

    let Ok(in_ibuf) = bytes_to_ibuffer(challenge) else {
        return ExportAndSignOutput {
            pub_hr: hr_pub,
            pub_blob: pub_vec,
            sign_hr: -1,
            sign_status: None,
            sig: None,
        };
    };
    let req_sign = std::mem::transmute::<usize, SignAsyncFn>(*vtbl.add(9));
    let mut op: *mut c_void = ptr::null_mut();
    let hr_call = req_sign(cred, in_ibuf, &raw mut op);
    com_release(in_ibuf);
    if hr_call < 0 || op.is_null() {
        return ExportAndSignOutput {
            pub_hr: hr_pub,
            pub_blob: pub_vec,
            sign_hr: hr_call,
            sign_status: None,
            sig: None,
        };
    }
    let hr_wait = wait_async_op_cancellable(op, 6_000, true, cancel);
    if hr_wait < 0 {
        com_release(op);
        return ExportAndSignOutput {
            pub_hr: hr_pub,
            pub_blob: pub_vec,
            sign_hr: hr_wait,
            sign_status: None,
            sig: None,
        };
    }
    let op_vtbl = *(op.cast::<*const usize>());
    let get_results = std::mem::transmute::<usize, GetResultsFn>(*op_vtbl.add(8));
    let mut op_res: *mut c_void = ptr::null_mut();
    let hr_res = get_results(op, &raw mut op_res);
    com_release(op);
    if hr_res < 0 || op_res.is_null() {
        return ExportAndSignOutput {
            pub_hr: hr_pub,
            pub_blob: pub_vec,
            sign_hr: if hr_res < 0 { hr_res } else { -1 },
            sign_status: None,
            sig: None,
        };
    }
    let res_vtbl = *(op_res.cast::<*const usize>());
    let get_buf = std::mem::transmute::<usize, GetBufFn>(*res_vtbl.add(6));
    let get_status = std::mem::transmute::<usize, GetStatusFn>(*res_vtbl.add(7));
    let mut status: u32 = u32::MAX;
    let hr_status = get_status(op_res, &raw mut status);
    let sig_vec = if hr_status >= 0 && status == 0 {
        let mut sig_ibuf: *mut c_void = ptr::null_mut();
        let hr_sig_buf = get_buf(op_res, &raw mut sig_ibuf);
        if hr_sig_buf >= 0 && !sig_ibuf.is_null() {
            let v = ibuffer_to_vec(sig_ibuf).ok();
            com_release(sig_ibuf);
            v
        } else {
            None
        }
    } else {
        None
    };
    com_release(op_res);
    ExportAndSignOutput {
        pub_hr: hr_pub,
        pub_blob: pub_vec,
        sign_hr: if hr_status < 0 { hr_status } else { S_OK },
        sign_status: if hr_status >= 0 { Some(status) } else { None },
        sig: sig_vec,
    }
}

/// Runs a safe, dev-only real Windows Hello key creation, `OpenAsync`, `RequestSignAsync`,
/// existing CNG verification (positive + negative cases), and `DeleteAsync` cleanup on a fresh STA thread.
///
/// Writes nothing to `AppLock` production configuration or keys.
#[must_use]
pub fn run_dev_key_lifecycle_probe() -> HelloKeyTestReport {
    std::thread::spawn(run_dev_key_lifecycle_probe_on_sta)
        .join()
        .unwrap_or_else(|_| HelloKeyTestReport {
            failure_step: "thread_panic",
            ..Default::default()
        })
}

fn run_dev_key_lifecycle_probe_on_sta() -> HelloKeyTestReport {
    let mut rep = HelloKeyTestReport {
        create_status_label: "Unavailable",
        sign_status_label: "Unavailable",
        failure_step: "com_init",
        ..Default::default()
    };
    let com = ComRuntimeGuard::init_sta();
    if !com.is_ready() {
        rep.create_hr = com.init_hr;
        return rep;
    }

    let mut challenge = [0_u8; 32];
    if crate::crypto::fill_random(&mut challenge).is_err() {
        rep.failure_step = "rng";
        return rep;
    }

    // SAFETY: Running COM/WinRT lifetime sequence on a dedicated STA thread owned by this helper.
    unsafe {
        let (c_hr, c_st, c_cred) = key_credential_request_create(TEST_HELLO_KEY_NAME);
        rep.create_hr = c_hr;
        rep.create_status = c_st;
        rep.create_status_label = key_credential_status_label(c_st);
        if !c_cred.is_null() {
            com_release(c_cred);
        }
        if c_hr < 0 || c_st != Some(0) {
            rep.delete_hr = key_credential_delete(TEST_HELLO_KEY_NAME);
            rep.failure_step = "RequestCreateAsync";
            return rep;
        }

        let (o_hr, o_st, o_cred) = key_credential_open(TEST_HELLO_KEY_NAME);
        rep.open_hr = o_hr;
        rep.open_status = o_st;
        if o_hr < 0 || o_st != Some(0) || o_cred.is_null() {
            if !o_cred.is_null() {
                com_release(o_cred);
            }
            rep.delete_hr = key_credential_delete(TEST_HELLO_KEY_NAME);
            rep.failure_step = "OpenAsync";
            return rep;
        }

        let out = key_credential_export_and_sign(o_cred, &challenge);
        com_release(o_cred);
        rep.export_hr = out.pub_hr;
        rep.sign_hr = out.sign_hr;
        rep.sign_status = out.sign_status;
        rep.sign_status_label = key_credential_status_label(out.sign_status);
        rep.delete_hr = key_credential_delete(TEST_HELLO_KEY_NAME);

        verify_probe_outputs(
            &mut rep,
            out.pub_blob.as_deref(),
            &challenge,
            out.sig.as_deref(),
        );
    }
    rep
}

fn verify_probe_outputs(
    rep: &mut HelloKeyTestReport,
    pub_opt: Option<&[u8]>,
    challenge: &[u8; 32],
    sig_opt: Option<&[u8]>,
) {
    let Some(pub_blob) = pub_opt else {
        rep.failure_step = "RetrievePublicKey";
        return;
    };
    rep.public_blob_len = pub_blob.len();
    if pub_blob.len() >= 8 {
        rep.public_key_bits =
            u32::from_le_bytes([pub_blob[4], pub_blob[5], pub_blob[6], pub_blob[7]]);
    }
    let Some(sig) = sig_opt else {
        rep.failure_step = "RequestSignAsync";
        return;
    };
    rep.signature_len = sig.len();

    let pkcs1_ok =
        verify_cng_rsa_sha256_signature(pub_blob, challenge, sig, HelloSigAlg::RsaPkcs1Sha256)
            .unwrap_or(false);
    let pss_ok =
        verify_cng_rsa_sha256_signature(pub_blob, challenge, sig, HelloSigAlg::RsaPssSha256)
            .unwrap_or(false);

    let (alg, alg_label) = if pkcs1_ok {
        (HelloSigAlg::RsaPkcs1Sha256, "RSASSA-PKCS1-SHA256")
    } else if pss_ok {
        (HelloSigAlg::RsaPssSha256, "RSASSA-PSS-SHA256")
    } else {
        rep.failure_step = "CNGVerify";
        return;
    };
    rep.cng_matched_alg = Some(alg_label);

    let mut bad_nonce = *challenge;
    bad_nonce[0] ^= 0xFF;
    rep.cng_rejected_modified_nonce = matches!(
        verify_cng_rsa_sha256_signature(pub_blob, &bad_nonce, sig, alg),
        Ok(false)
    );

    rep.cng_rejected_wrong_key = TestRsaKeyPair::generate_rsa2048().is_ok_and(|other| {
        matches!(
            verify_cng_rsa_sha256_signature(&other.public_blob, challenge, sig, alg),
            Ok(false)
        )
    });

    let mut bad_sig = sig.to_vec();
    if let Some(first) = bad_sig.first_mut() {
        *first ^= 0xFF;
    }
    rep.cng_rejected_tampered_sig = matches!(
        verify_cng_rsa_sha256_signature(pub_blob, challenge, &bad_sig, alg),
        Ok(false)
    );

    if rep.cng_rejected_modified_nonce
        && rep.cng_rejected_wrong_key
        && rep.cng_rejected_tampered_sig
    {
        rep.failure_step = "none";
    } else {
        rep.failure_step = "CNGNegativeCheck";
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_hello_environment_returns_without_crashing() {
        let rep = probe_hello_environment();
        assert!(!rep.consent_verifier_label.is_empty());
        let fast = probe_hello_availability_fast();
        assert!(fast.key_credential_hr <= 0 || fast.key_credential_supported.is_some());
    }

    #[test]
    fn classify_hello_sign_failure_covers_key_and_cancel_variants() {
        assert!(matches!(
            classify_hello_sign_failure(Some(3), 0, false),
            HelloSignOutcome::Cancelled { .. }
        ));
        assert!(matches!(
            classify_hello_sign_failure(Some(4), 0, false),
            HelloSignOutcome::Cancelled { .. }
        ));
        assert!(matches!(
            classify_hello_sign_failure(Some(2), 0, true),
            HelloSignOutcome::KeyNotFoundOrInvalid {
                status: Some(2),
                ..
            }
        ));
        assert!(matches!(
            classify_hello_sign_failure(Some(6), 0, false),
            HelloSignOutcome::RetriesExhausted { .. }
        ));
        assert!(matches!(
            enroll_error_from_status(None, -2_147_009_196),
            HelloEnrollOutcome::PackageIdentityRequired { .. }
        ));
        assert!(matches!(
            enroll_error_from_status(Some(3), 0),
            HelloEnrollOutcome::Cancelled { .. }
        ));
    }

    #[test]
    fn key_credential_status_labels_cover_known_variants() {
        assert_eq!(key_credential_status_label(Some(0)), "Success");
        assert_eq!(key_credential_status_label(Some(2)), "NotFound");
        assert_eq!(key_credential_status_label(Some(3)), "UserCanceled");
        assert_eq!(key_credential_status_label(None), "Unavailable");
    }
}
