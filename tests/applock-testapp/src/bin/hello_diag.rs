//! Dev-only Windows Hello diagnostic tool (`hello-diag.exe`).
//!
//! Excluded from release installers/zips and binary budgets; probes Windows Hello capabilities
//! (`KeyCredentialManager`, `UserConsentVerifier`, `WinBio` fingerprint enrollments, and CNG verify)
//! on the owner's Windows 10/11 PC.

use applock_sys::crypto::{verify_cng_rsa_sha256_signature, HelloSigAlg, TestRsaKeyPair};
use applock_sys::hello::{probe_hello_environment, run_dev_key_lifecycle_probe};
use applock_sys::security::current_user_sid;

fn main() {
    let run_key_test = std::env::args().any(|a| a == "--test-key");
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
    if run_key_test {
        run_real_key_probe_cli();
    } else {
        println!();
        println!(
            "Tip: Run `hello-diag.exe --test-key` to probe KeyCredentialManager create/open/sign/verify."
        );
    }
}

fn hr_u32(hr: i32) -> u32 {
    u32::from_ne_bytes(hr.to_ne_bytes())
}

fn run_real_key_probe_cli() {
    println!();
    println!("Real Windows Hello Key Lifecycle Probe (--test-key)");
    println!("====================================================");
    println!("If Windows Hello prompts for fingerprint/face/PIN, complete it (60s timeout)...");
    let kt = run_dev_key_lifecycle_probe();
    println!(
        "1. RequestCreateAsync : status={:?} ({}) HRESULT=0x{:08X}",
        kt.create_status,
        kt.create_status_label,
        hr_u32(kt.create_hr)
    );
    println!(
        "2. OpenAsync          : status={:?} HRESULT=0x{:08X}",
        kt.open_status,
        hr_u32(kt.open_hr)
    );
    println!(
        "3. RetrievePublicKey  : blob_len={} bytes, rsa_bits={}, HRESULT=0x{:08X}",
        kt.public_blob_len,
        kt.public_key_bits,
        hr_u32(kt.export_hr)
    );
    println!(
        "4. RequestSignAsync   : status={:?} ({}) sig_len={} bytes, HRESULT=0x{:08X}",
        kt.sign_status,
        kt.sign_status_label,
        kt.signature_len,
        hr_u32(kt.sign_hr)
    );
    println!(
        "5. CNG Verify (real)  : matched_alg={:?}, mod_nonce_ok={}, wrong_key_ok={}, tampered_sig_ok={}",
        kt.cng_matched_alg,
        kt.cng_rejected_modified_nonce,
        kt.cng_rejected_wrong_key,
        kt.cng_rejected_tampered_sig
    );
    println!(
        "6. DeleteAsync cleanup: HRESULT=0x{:08X}",
        hr_u32(kt.delete_hr)
    );
    println!(
        "Overall Real Probe    : {} (failure_step={})",
        if kt.full_flow_passed() {
            "PASS"
        } else {
            "FAIL"
        },
        kt.failure_step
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
