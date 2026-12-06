# ADR 0002: Windows Hello Challenge-Response Foundation

- **Date:** 2026-12-06
- **Status:** Verified on owner Windows 10/11 hardware (2026-12-06 via `hello-diag.exe --test-key`)
- **Refs:** FR-AUTH-HELLO, `AGENTS.md` sections 2 & 3

---

## 1. Decision Summary

AppLock will **not** build custom biometric capture or template storage. User enrollment (fingerprint, face, PIN) remains exclusively inside Windows Settings. AppLock uses Windows Hello only for local authentication.

To ensure UI processes in the user session (`applock-lockui`, `applock-manager`) can never bypass the privileged `applock-service` (`SYSTEM`) with a spoofed `"Hello ok"` IPC claim, authentication uses **challenge-response** bound per Windows user (`SID`):

1. **Registration (`HelloRegister`):** Caller must already satisfy password/PIN verification. Service records `(user_sid, public_key_blob, algorithm, created_unix_secs, status)` in encrypted DPAPI `config.bin` (`v7`). Only the matching Windows user SID can register, query, use, or revoke their own Hello credential.
2. **Unlock (`HelloBegin` -> prompt -> `HelloComplete`):** Service issues a fresh 32-byte OS-CSPRNG challenge nonce valid for **60 seconds** and **single-use** (tied to caller PID & SID). The UI signs the challenge using Windows Hello and returns the signature. Service verifies it inside `applock-sys` via Windows CNG **`BCryptVerifySignature`**.
3. **Fallback & Lockout Semantics:** Master password/PIN always remains available as the root of trust (`Hello` is never the sole unlock method). Canceling Hello or encountering a hardware/device error does **not** advance the wrong-attempt lockout counter; submitting an invalid/forged signature **does** advance lockout (`30s -> 1m -> 5m -> 30m`).

---

## 2. Verified Facts from Microsoft Learn Documentation

| Question | Verified Finding | Source / Spec Basis |
|---|---|---|
| Does `KeyCredentialManager` work in an unpackaged Win32 `.exe`? | **Requires package identity.** Microsoft Learn documents that `Windows.Security.Credentials.KeyCredentialManager` silos asymmetric keys by app package identity; unpackaged `.exe` processes (`APPMODEL_ERROR_NO_PACKAGE` / `0x80073D54`) either fail `RequestCreateAsync` unless granted package identity via a **Sparse Package** (`AppxManifest.xml` external-location registration) or lack per-app isolation. | Microsoft Docs: Windows Hello / KeyCredentialManager / Sparse Packages |
| Key type & signing algorithm (`KeyCredential.RequestSignAsync`) | Generates an **RSA 2048-bit** TPM/platform-protected asymmetric key pair per user. Signing uses SHA-256 with **RSASSA-PKCS1-v1_5** (`BCRYPT_PAD_PKCS1`) or **RSASSA-PSS** (`BCRYPT_PAD_PSS`, 32-byte salt) depending on provider configuration. | Microsoft Learn: `KeyCredential.RequestSignAsync`, `CryptographicPublicKeyBlobType` |
| Public key export format (`KeyCredential.RetrievePublicKey`) | Returns a binary buffer controlled by `CryptographicPublicKeyBlobType`: `X509SubjectPublicKeyInfo` (ASN.1 DER SPKI, default), `Pkcs1RsaPublicKey`, or **`BCryptPublicKey`** (`BCRYPT_RSAKEY_BLOB` matching CNG `BCRYPT_RSAPUBLIC_BLOB`). | Microsoft Learn: `CryptographicPublicKeyBlobType` |
| Scoping | When packaged (MSIX / Sparse Package), keys are scoped to **(Windows user SID + App Package Family Name)**. Unpackaged callers without package identity lack per-app isolation at the WinRT layer. | Microsoft Docs: Windows Hello key credential isolation |
| Unpackaged Win32 fallback (`UserConsentVerifier`) | **`IUserConsentVerifierInterop::RequestVerificationForWindowAsync(HWND, ...)`** (Windows 11 Build >= 22000) and `UserConsentVerifier.CheckAvailabilityAsync` work from **unpackaged Win32 `.exe` processes** without package identity. | Microsoft Learn: `userconsentverifierinterop.h` |

### Empirical Verification on Owner Hardware (`hello-diag.exe --test-key`)
- **Environment:** Unpackaged Win32 `.exe` (`APPMODEL_ERROR_NO_PACKAGE` / `15700`), SID `S-1-5-21-...-1001`, WinBio `units=1, enrolled_fingers=2`, `UserConsentVerifier = Available`.
- **Actual Key Lifecycle Result (2026-12-06):**
  - `KeyCredentialManager.RequestCreateAsync`: **`Success` (`Some(0)`, `HRESULT=0x00000000`)**
  - `KeyCredentialManager.OpenAsync`: **`Success` (`Some(0)`, `HRESULT=0x00000000`)**
  - `KeyCredential.RetrievePublicKey(BCryptPublicKey)`: **`283` bytes, `2048`-bit RSA (`HRESULT=0x00000000`)**
  - `KeyCredential.RequestSignAsync`: **`Success` (`Some(0)`), `256`-byte signature (`HRESULT=0x00000000`)**
  - `AppLock` CNG `BCryptVerifySignature`: **verified PASS with `RSASSA-PKCS1-SHA256`**; modified nonce, wrong public key, and tampered signature all rejected (`Ok(false)`).
  - `KeyCredentialManager.DeleteAsync`: cleaned up (`HRESULT=0x00000000`).
- **Implication for Part 2+:** `KeyCredentialManager` RSA-2048 (`RSASSA-PKCS1-SHA256`) works on the owner's unpackaged desktop PC without requiring a Sparse Package right away. Note that Microsoft documentation states unpackaged callers still lack per-PFN app isolation at the WinRT layer (a rogue process under the same SID could open an unpackaged key by name, though TPM/Windows Hello still requires live user consent for signing); and other Windows builds/policies could return `0x80073D54`, so `UserConsentVerifier` (gated strictly by trusted-client pipe verification) remains documented as fallback if needed.

---

## 3. Fallback Strategy (`UserConsentVerifier` "Basic" Mode)

If real-PC testing or deployment shows that `KeyCredentialManager` cannot run without a Sparse Package and the MSIX Sparse Package step is not yet installed:

- **Fallback:** Use `UserConsentVerifier` (`IUserConsentVerifierInterop::RequestVerificationForWindowAsync`) **only when IPC client verification is active** (`PipeServer::accept` verifies caller PID via `GetNamedPipeClientProcessId`, image path, and OS kernel Token SID; production hardening adds Authenticode verification).
- **Security Distinction:** Unlike `KeyCredentialManager`, `UserConsentVerifier` returns only a boolean consent result (`Verified`) in the user-session UI without a hardware-signed challenge. Therefore:
  1. Manager UI must label this mode explicitly as **"Basic"** (`UserConsentVerifier` — no hardware challenge proof) rather than strong cryptographic unlock.
  2. Password/PIN remains mandatory as root of trust; users on shared/high-risk PCs should prefer Cryptographic Challenge-Response (Sparse Package + `KeyCredentialManager`) or password/PIN.

---

## 4. Consequences & Cryptographic Format Choice

- **Public Key Blob Format in Service/Config/IPC:** Store native CNG **`BCRYPT_RSAPUBLIC_BLOB`** (`RSA1` magic, minimum **2048-bit** RSA modulus), matching `CryptographicPublicKeyBlobType::BCryptPublicKey`. Verification calls Windows CNG `BCryptOpenAlgorithmProvider` (`SHA256`, `RSA`) -> `BCryptImportKeyPair` -> `BCryptVerifySignature` inside `applock-sys::crypto` with **zero new external crypto crates**.
- **Supported Verification Algorithms:** Support both `HelloAlgorithm::RsaPkcs1Sha256` and `HelloAlgorithm::RsaPssSha256` explicitly tagged in registration & completion messages so both provider padding behaviors verify cleanly without guesswork.
- **Biometric Count Disclosure (WBF vs IR Face):** When a Windows Biometric Framework (`winbio.dll`) fingerprint unit is present (`units > 0`), `WinBioEnumEnrollments` works from unpackaged user-session processes (verified on owner hardware: `units=1, enrolled_fingers=2, HRESULT=0x00000000`) and may be shown in Manager. When no WBF fingerprint unit is present or WinBio returns an error, no count is shown. Windows Hello IR Face does not enumerate templates via WinBio, so face counts are never shown or estimated.
- **Settings Limits Honesty:** Windows 10 and Windows 11 allow up to **10** biometric enrollments per device across Windows Settings ("Add a finger" / "Improve recognition"); AppLock does not enroll, modify, or cap biometric templates.
- **Part 4 Hardening & Diagnostics (`fix(core)`):**
  - Remote Desktop sessions (`GetSystemMetrics(SM_REMOTESESSION) != 0`) disable Hello cleanly and fall back to password/PIN.
  - LockUI close / `Esc` / password unlock signals `IAsyncInfo::Cancel()` on pending `WinRT` `RequestSignAsync`/`OpenAsync` calls and retires challenges cleanly.
  - Rapid repeats are rate-limited client-side (`HelloPromptGate` `1200 ms` manual cooldown) and service-side (`HelloBegin` max 8 requests / 10 s per SID -> `429`) without touching lockout.
  - `FR-TAMP-05` named-pipe checks enforce kernel PID, token SID, same-install-dir binary allowlist (`applock-e2e.exe` allowed only in `--diag-dir` test mode), and `WinVerifyTrust` Authenticode verification whenever the service binary itself is signed.
  - Shared app/folder password-only policy (`is_hello_allowed_for_target`) and Manager diagnostics export (`Save Hello diagnostic` + `applock-manager.exe --hello-diag [path]`, zero secrets).
