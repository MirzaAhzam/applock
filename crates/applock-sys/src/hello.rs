//! `WinRT` / `WinBio` runtime capability probing helpers for Windows Hello diagnostics.
//!
//! Uses `LoadLibraryW` / `GetProcAddress` on `kernel32.dll`, `combase.dll`, and `winbio.dll`
//! so machines missing optional biometric drivers still report structured diagnostic status.

use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HMODULE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::to_wide_null;

const S_OK: i32 = 0;
const RO_INIT_MULTITHREADED: u32 = 1;
const RPC_E_CHANGED_MODE: i32 = -2_147_417_850; // 0x80010106
const ASYNC_STATUS_STARTED: i32 = 0;
const ASYNC_STATUS_COMPLETED: i32 = 1;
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
            let hr = ro_init(RO_INIT_MULTITHREADED);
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
    type GetStatusFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
    type GetErrFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
    let Ok(async_info) = com_query_interface(op, &IID_IASYNC_INFO) else {
        return -1;
    };
    let vtbl = *(async_info.cast::<*const usize>());
    let get_status = std::mem::transmute::<usize, GetStatusFn>(*vtbl.add(7));
    let get_err = std::mem::transmute::<usize, GetErrFn>(*vtbl.add(8));
    let mut status = ASYNC_STATUS_STARTED;
    for _ in 0..200 {
        if get_status(async_info, &raw mut status) < 0 {
            com_release(async_info);
            return -1;
        }
        if status != ASYNC_STATUS_STARTED {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let final_hr = if status == ASYNC_STATUS_COMPLETED {
        S_OK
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_hello_environment_returns_without_crashing() {
        let rep = probe_hello_environment();
        assert!(!rep.consent_verifier_label.is_empty());
    }
}
