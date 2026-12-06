//! Dev-only Windows Hello diagnostic tool (`hello-diag.exe`).
//!
//! Excluded from release installers/zips and binary budgets; probes Windows Hello capabilities
//! (`KeyCredentialManager`, `UserConsentVerifier`, `WinBio` fingerprint enrollments, and CNG verify)
//! on the owner's Windows 10/11 PC.

use applock_sys::crypto::{verify_cng_rsa_sha256_signature, HelloSigAlg, TestRsaKeyPair};
use applock_sys::hello::probe_hello_environment;
use applock_sys::security::current_user_sid;

fn main() {
    let sid = current_user_sid().unwrap_or_else(|e| format!("unavailable ({e})"));
    let report = probe_hello_environment();
    let cng_self_test = run_cng_self_test();

    println!("AppLock Windows Hello Diagnostics (dev-only)");
    println!("============================================");
    println!("Current Windows User SID : {sid}");
    match report.package_full_name {
        Some(ref name) => println!("Package Identity         : Packaged ({name})"),
        None => println!(
            "Package Identity         : Unpackaged (code 0x{:08X}, 15700 = APPMODEL_ERROR_NO_PACKAGE)",
            report.package_identity_code
        ),
    }
    println!(
        "KeyCredentialManager     : supported={:?} (HRESULT 0x{:08X})",
        report.key_credential_supported,
        u32::from_ne_bytes(report.key_credential_hr.to_ne_bytes())
    );
    println!(
        "UserConsentVerifier      : {} (code={:?}, HRESULT 0x{:08X})",
        report.consent_verifier_label,
        report.consent_verifier_availability,
        u32::from_ne_bytes(report.consent_verifier_hr.to_ne_bytes())
    );
    println!(
        "WinBio (Fingerprint WBF) : units={}, enrolled_fingers={} (HRESULT 0x{:08X})",
        report.winbio_fingerprint_units,
        report.winbio_enrolled_fingers,
        u32::from_ne_bytes(report.winbio_hr.to_ne_bytes())
    );
    println!("CNG RSA-2048 Self-Test   : {cng_self_test}");
    println!(
        "Note: Windows Face (IR) uses Windows Hello/UserConsentVerifier rather than WinBio unit enum."
    );
}

fn run_cng_self_test() -> &'static str {
    let Ok(kp) = TestRsaKeyPair::generate_rsa2048() else {
        return "FAIL (keygen)";
    };
    let challenge = b"applock-hello-diag-cng-selftest!";
    let Ok(sig) = kp.sign(challenge, HelloSigAlg::RsaPkcs1Sha256) else {
        return "FAIL (sign)";
    };
    match verify_cng_rsa_sha256_signature(
        &kp.public_blob,
        challenge,
        &sig,
        HelloSigAlg::RsaPkcs1Sha256,
    ) {
        Ok(true) => "PASS (RSA-2048 SHA256 verify)",
        Ok(false) | Err(_) => "FAIL (verify)",
    }
}
