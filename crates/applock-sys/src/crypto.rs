//! OS CSPRNG (`BCryptGenRandom`) and Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`).

use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptDestroyKey,
    BCryptExportKey, BCryptFinalizeKeyPair, BCryptFinishHash, BCryptGenRandom,
    BCryptGenerateKeyPair, BCryptGetProperty, BCryptHashData, BCryptImportKeyPair,
    BCryptOpenAlgorithmProvider, BCryptSignHash, BCryptVerifySignature, CryptProtectData,
    CryptUnprotectData, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_KEY_HANDLE,
    BCRYPT_OBJECT_LENGTH, BCRYPT_PAD_PKCS1, BCRYPT_PAD_PSS, BCRYPT_PKCS1_PADDING_INFO,
    BCRYPT_PSS_PADDING_INFO, BCRYPT_RSAKEY_BLOB, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSAPUBLIC_MAGIC,
    BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use crate::WinError;

/// Fills `buf` with cryptographically secure random bytes from the OS CSPRNG.
///
/// # Errors
/// Returns `WinError` if `BCryptGenRandom` fails.
pub fn fill_random(buf: &mut [u8]) -> Result<(), WinError> {
    if buf.is_empty() {
        return Ok(());
    }
    let len = u32::try_from(buf.len()).map_err(|_| WinError {
        code: 87,
        context: "fill_random(length)",
    })?;
    // SAFETY: `buf` is a valid mutable slice of `len` bytes.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            buf.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(WinError {
            code: u32::from_ne_bytes(status.to_ne_bytes()),
            context: "BCryptGenRandom",
        });
    }
    Ok(())
}

/// Encrypts `plaintext` with Windows DPAPI (machine scope).
///
/// # Errors
/// Returns `WinError` if `CryptProtectData` fails.
pub fn dpapi_protect_machine(plaintext: &[u8]) -> Result<Vec<u8>, WinError> {
    let len = u32::try_from(plaintext.len()).map_err(|_| WinError {
        code: 87,
        context: "dpapi_protect(length)",
    })?;
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: `in_blob` points to `plaintext`; `out_blob.pbData` is freed via `LocalFree`.
    unsafe {
        let ok = CryptProtectData(
            &raw mut in_blob,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        );
        if ok == 0 {
            return Err(WinError {
                code: GetLastError(),
                context: "CryptProtectData",
            });
        }
        let slice = std::slice::from_raw_parts(
            out_blob.pbData,
            usize::try_from(out_blob.cbData).unwrap_or(0),
        );
        let result = slice.to_vec();
        LocalFree(out_blob.pbData as HLOCAL);
        Ok(result)
    }
}

const STATUS_INVALID_SIGNATURE: i32 = -1_073_700_864; // 0xC000A000
const MIN_RSA_BITS: u32 = 2048;
const MAX_RSA_BITS: u32 = 4096;

/// Asymmetric signature scheme supported for Windows Hello challenge-response verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HelloSigAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`BCRYPT_PAD_PKCS1`).
    RsaPkcs1Sha256 = 1,
    /// RSASSA-PSS with SHA-256 and 32-byte salt (`BCRYPT_PAD_PSS`).
    RsaPssSha256 = 2,
}

impl HelloSigAlg {
    /// Parses a wire/config algorithm byte tag (`1` = PKCS1-SHA256, `2` = PSS-SHA256).
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::RsaPkcs1Sha256),
            2 => Some(Self::RsaPssSha256),
            _ => None,
        }
    }
}

fn ntstatus_err(status: i32, context: &'static str) -> WinError {
    WinError {
        code: u32::from_ne_bytes(status.to_ne_bytes()),
        context,
    }
}

/// Validates that `blob` is a strictly well-formed CNG `BCRYPT_RSAPUBLIC_BLOB` (`RSA1`, 2048..=4096 bits).
///
/// # Errors
/// Returns `WinError` if header magic, key strength, prime counts, or total length are invalid.
pub fn validate_cng_rsa_public_blob(blob: &[u8]) -> Result<(), WinError> {
    let hdr_len = size_of::<BCRYPT_RSAKEY_BLOB>();
    if blob.len() < hdr_len || blob.len() > 2048 {
        return Err(WinError {
            code: 87,
            context: "validate_cng_rsa_public_blob(len)",
        });
    }
    let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let bit_len = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    let cb_pub_exp = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]);
    let cb_modulus = u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]);
    let cb_prime1 = u32::from_le_bytes([blob[16], blob[17], blob[18], blob[19]]);
    let cb_prime2 = u32::from_le_bytes([blob[20], blob[21], blob[22], blob[23]]);

    let expected_len = hdr_len
        .checked_add(usize::try_from(cb_pub_exp).unwrap_or(usize::MAX))
        .and_then(|n| n.checked_add(usize::try_from(cb_modulus).unwrap_or(usize::MAX)));
    if magic != BCRYPT_RSAPUBLIC_MAGIC
        || !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bit_len)
        || cb_pub_exp == 0
        || cb_pub_exp > 16
        || cb_modulus < (MIN_RSA_BITS / 8)
        || cb_prime1 != 0
        || cb_prime2 != 0
        || expected_len != Some(blob.len())
    {
        return Err(WinError {
            code: 87,
            context: "validate_cng_rsa_public_blob(header)",
        });
    }
    Ok(())
}

/// Computes the 32-byte SHA-256 digest of `data` using Windows CNG.
///
/// # Errors
/// Returns `WinError` if any CNG SHA-256 call fails.
pub fn cng_sha256(data: &[u8]) -> Result<[u8; 32], WinError> {
    let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
    let mut hash: BCRYPT_HASH_HANDLE = ptr::null_mut();
    // SAFETY: Stack pointers for `alg`, `obj_len`, `copied`, `hash`, and `digest` are valid for
    // the duration of each CNG call and closed unconditionally before returning.
    unsafe {
        let st_open = BCryptOpenAlgorithmProvider(
            &raw mut alg,
            BCRYPT_SHA256_ALGORITHM,
            ptr::null(),
            0,
        );
        if st_open < 0 || alg.is_null() {
            return Err(ntstatus_err(st_open, "BCryptOpenAlgorithmProvider(SHA256)"));
        }
        let mut obj_len: u32 = 0;
        let mut copied: u32 = 0;
        let prop_bytes = u32::try_from(size_of::<u32>()).unwrap_or(4);
        let st_prop = BCryptGetProperty(
            alg,
            BCRYPT_OBJECT_LENGTH,
            (&raw mut obj_len).cast(),
            prop_bytes,
            &raw mut copied,
            0,
        );
        if st_prop < 0 || obj_len == 0 || obj_len > 8192 {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
            return Err(ntstatus_err(st_prop, "BCryptGetProperty(OBJECT_LENGTH)"));
        }
        let mut hash_obj = vec![0_u8; usize::try_from(obj_len).unwrap_or(0)];
        let st_create = BCryptCreateHash(
            alg,
            &raw mut hash,
            hash_obj.as_mut_ptr(),
            obj_len,
            ptr::null(),
            0,
            0,
        );
        if st_create < 0 || hash.is_null() {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
            return Err(ntstatus_err(st_create, "BCryptCreateHash"));
        }
        let data_len = u32::try_from(data.len()).unwrap_or(0);
        let st_data = BCryptHashData(hash, data.as_ptr().cast_mut(), data_len, 0);
        let mut digest = [0_u8; 32];
        let st_fin = if st_data >= 0 {
            BCryptFinishHash(hash, digest.as_mut_ptr(), 32, 0)
        } else {
            st_data
        };
        let _ = BCryptDestroyHash(hash);
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
        if st_fin < 0 {
            return Err(ntstatus_err(st_fin, "BCryptFinishHash"));
        }
        Ok(digest)
    }
}

/// Verifies an RSA SHA-256 signature over `challenge` against a CNG `BCRYPT_RSAPUBLIC_BLOB`.
///
/// # Errors
/// Returns `WinError` on malformed public key blob or CNG provider error (callers fail closed).
pub fn verify_cng_rsa_sha256_signature(
    public_key_blob: &[u8],
    challenge: &[u8],
    signature: &[u8],
    alg: HelloSigAlg,
) -> Result<bool, WinError> {
    validate_cng_rsa_public_blob(public_key_blob)?;
    if signature.is_empty() || signature.len() > 1024 {
        return Ok(false);
    }
    let mut digest = cng_sha256(challenge)?;
    let mut rsa_alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
    let mut key: BCRYPT_KEY_HANDLE = ptr::null_mut();
    // SAFETY: `public_key_blob` passed strict header + size validation; handles are closed on all paths.
    unsafe {
        let st_open = BCryptOpenAlgorithmProvider(
            &raw mut rsa_alg,
            BCRYPT_RSA_ALGORITHM,
            ptr::null(),
            0,
        );
        if st_open < 0 || rsa_alg.is_null() {
            return Err(ntstatus_err(st_open, "BCryptOpenAlgorithmProvider(RSA)"));
        }
        let pub_len = u32::try_from(public_key_blob.len()).unwrap_or(0);
        let st_imp = BCryptImportKeyPair(
            rsa_alg,
            ptr::null_mut(),
            BCRYPT_RSAPUBLIC_BLOB,
            &raw mut key,
            public_key_blob.as_ptr().cast_mut(),
            pub_len,
            0,
        );
        if st_imp < 0 || key.is_null() {
            let _ = BCryptCloseAlgorithmProvider(rsa_alg, 0);
            return Err(ntstatus_err(st_imp, "BCryptImportKeyPair"));
        }
        let sig_len = u32::try_from(signature.len()).unwrap_or(0);
        let st_ver = match alg {
            HelloSigAlg::RsaPkcs1Sha256 => {
                let mut pad = BCRYPT_PKCS1_PADDING_INFO {
                    pszAlgId: BCRYPT_SHA256_ALGORITHM,
                };
                BCryptVerifySignature(
                    key,
                    (&raw mut pad).cast(),
                    digest.as_mut_ptr(),
                    32,
                    signature.as_ptr().cast_mut(),
                    sig_len,
                    BCRYPT_PAD_PKCS1,
                )
            }
            HelloSigAlg::RsaPssSha256 => {
                let mut pad = BCRYPT_PSS_PADDING_INFO {
                    pszAlgId: BCRYPT_SHA256_ALGORITHM,
                    cbSalt: 32,
                };
                BCryptVerifySignature(
                    key,
                    (&raw mut pad).cast(),
                    digest.as_mut_ptr(),
                    32,
                    signature.as_ptr().cast_mut(),
                    sig_len,
                    BCRYPT_PAD_PSS,
                )
            }
        };
        let _ = BCryptDestroyKey(key);
        let _ = BCryptCloseAlgorithmProvider(rsa_alg, 0);
        if st_ver == 0 {
            Ok(true)
        } else if st_ver == STATUS_INVALID_SIGNATURE {
            Ok(false)
        } else {
            Err(ntstatus_err(st_ver, "BCryptVerifySignature"))
        }
    }
}

/// Ephemeral software RSA-2048 CNG keypair used by security/integration tests to sign challenges.
pub struct TestRsaKeyPair {
    alg: BCRYPT_ALG_HANDLE,
    key: BCRYPT_KEY_HANDLE,
    /// Public key formatted as `BCRYPT_RSAPUBLIC_BLOB`.
    pub public_blob: Vec<u8>,
}

impl TestRsaKeyPair {
    /// Generates an ephemeral 2048-bit RSA keypair inside Windows CNG (`BCryptGenerateKeyPair`).
    ///
    /// # Errors
    /// Returns `WinError` if CNG key generation or export fails.
    pub fn generate_rsa2048() -> Result<Self, WinError> {
        let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
        let mut key: BCRYPT_KEY_HANDLE = ptr::null_mut();
        // SAFETY: Generates and exports public-only CNG keypair; `Drop` destroys both handles.
        unsafe {
            let st_open = BCryptOpenAlgorithmProvider(
                &raw mut alg,
                BCRYPT_RSA_ALGORITHM,
                ptr::null(),
                0,
            );
            if st_open < 0 || alg.is_null() {
                return Err(ntstatus_err(st_open, "BCryptOpenAlgorithmProvider(RSA)"));
            }
            let st_gen = BCryptGenerateKeyPair(alg, &raw mut key, 2048, 0);
            if st_gen < 0 || key.is_null() {
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_gen, "BCryptGenerateKeyPair"));
            }
            let st_fin = BCryptFinalizeKeyPair(key, 0);
            if st_fin < 0 {
                let _ = BCryptDestroyKey(key);
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_fin, "BCryptFinalizeKeyPair"));
            }
            let mut blob_len: u32 = 0;
            let st_sz = BCryptExportKey(
                key,
                ptr::null_mut(),
                BCRYPT_RSAPUBLIC_BLOB,
                ptr::null_mut(),
                0,
                &raw mut blob_len,
                0,
            );
            if st_sz < 0 || blob_len == 0 || blob_len > 2048 {
                let _ = BCryptDestroyKey(key);
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_sz, "BCryptExportKey(size)"));
            }
            let mut public_blob = vec![0_u8; usize::try_from(blob_len).unwrap_or(0)];
            let st_exp = BCryptExportKey(
                key,
                ptr::null_mut(),
                BCRYPT_RSAPUBLIC_BLOB,
                public_blob.as_mut_ptr(),
                blob_len,
                &raw mut blob_len,
                0,
            );
            if st_exp < 0 {
                let _ = BCryptDestroyKey(key);
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_exp, "BCryptExportKey"));
            }
            Ok(Self {
                alg,
                key,
                public_blob,
            })
        }
    }

    /// Signs `challenge` with this ephemeral keypair using SHA-256 and `sig_alg`.
    ///
    /// # Errors
    /// Returns `WinError` if hashing or `BCryptSignHash` fails.
    pub fn sign(&self, challenge: &[u8], sig_alg: HelloSigAlg) -> Result<Vec<u8>, WinError> {
        let mut digest = cng_sha256(challenge)?;
        // SAFETY: `self.key` is finalized and valid while `self` is alive.
        unsafe {
            let mut sig_len: u32 = 0;
            let st_sz = bcrypt_sign_digest(
                self.key,
                &mut digest,
                ptr::null_mut(),
                0,
                &raw mut sig_len,
                sig_alg,
            );
            if st_sz < 0 || sig_len == 0 || sig_len > 1024 {
                return Err(ntstatus_err(st_sz, "BCryptSignHash(size)"));
            }
            let mut sig = vec![0_u8; usize::try_from(sig_len).unwrap_or(0)];
            let st_sign = bcrypt_sign_digest(
                self.key,
                &mut digest,
                sig.as_mut_ptr(),
                sig_len,
                &raw mut sig_len,
                sig_alg,
            );
            if st_sign < 0 {
                return Err(ntstatus_err(st_sign, "BCryptSignHash"));
            }
            sig.truncate(usize::try_from(sig_len).unwrap_or(0));
            Ok(sig)
        }
    }
}

unsafe fn bcrypt_sign_digest(
    key: BCRYPT_KEY_HANDLE,
    digest: &mut [u8; 32],
    sig: *mut u8,
    sig_len: u32,
    written: *mut u32,
    sig_alg: HelloSigAlg,
) -> i32 {
    match sig_alg {
        HelloSigAlg::RsaPkcs1Sha256 => {
            let mut pad = BCRYPT_PKCS1_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
            };
            BCryptSignHash(
                key,
                (&raw mut pad).cast(),
                digest.as_mut_ptr(),
                32,
                sig,
                sig_len,
                written,
                BCRYPT_PAD_PKCS1,
            )
        }
        HelloSigAlg::RsaPssSha256 => {
            let mut pad = BCRYPT_PSS_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
                cbSalt: 32,
            };
            BCryptSignHash(
                key,
                (&raw mut pad).cast(),
                digest.as_mut_ptr(),
                32,
                sig,
                sig_len,
                written,
                BCRYPT_PAD_PSS,
            )
        }
    }
}

impl Drop for TestRsaKeyPair {
    fn drop(&mut self) {
        // SAFETY: Handles were allocated together in `generate_rsa2048` and are freed once.
        unsafe {
            if !self.key.is_null() {
                let _ = BCryptDestroyKey(self.key);
            }
            if !self.alg.is_null() {
                let _ = BCryptCloseAlgorithmProvider(self.alg, 0);
            }
        }
    }
}

/// Decrypts `ciphertext` encrypted with [`dpapi_protect_machine`].
///
/// # Errors
/// Returns `WinError` if `CryptUnprotectData` fails.
pub fn dpapi_unprotect_machine(ciphertext: &[u8]) -> Result<Vec<u8>, WinError> {
    let len = u32::try_from(ciphertext.len()).map_err(|_| WinError {
        code: 87,
        context: "dpapi_unprotect(length)",
    })?;
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: `in_blob` points to `ciphertext`; `out_blob.pbData` is freed via `LocalFree`.
    unsafe {
        let ok = CryptUnprotectData(
            &raw mut in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        );
        if ok == 0 {
            return Err(WinError {
                code: GetLastError(),
                context: "CryptUnprotectData",
            });
        }
        let slice = std::slice::from_raw_parts(
            out_blob.pbData,
            usize::try_from(out_blob.cbData).unwrap_or(0),
        );
        let result = slice.to_vec();
        LocalFree(out_blob.pbData as HLOCAL);
        Ok(result)
    }
}

const STATUS_INVALID_SIGNATURE: i32 = -1_073_700_864; // 0xC000A000
const MIN_RSA_BITS: u32 = 2048;
const MAX_RSA_BITS: u32 = 4096;

/// Asymmetric signature scheme supported for Windows Hello challenge-response verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HelloSigAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`BCRYPT_PAD_PKCS1`).
    RsaPkcs1Sha256 = 1,
    /// RSASSA-PSS with SHA-256 and 32-byte salt (`BCRYPT_PAD_PSS`).
    RsaPssSha256 = 2,
}

impl HelloSigAlg {
    /// Parses a wire/config algorithm byte tag (`1` = PKCS1-SHA256, `2` = PSS-SHA256).
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::RsaPkcs1Sha256),
            2 => Some(Self::RsaPssSha256),
            _ => None,
        }
    }
}

fn ntstatus_err(status: i32, context: &'static str) -> WinError {
    WinError {
        code: u32::from_ne_bytes(status.to_ne_bytes()),
        context,
    }
}

/// Validates that `blob` is a strictly well-formed CNG `BCRYPT_RSAPUBLIC_BLOB` (`RSA1`, 2048..=4096 bits).
///
/// # Errors
/// Returns `WinError` if header magic, key strength, prime counts, or total length are invalid.
pub fn validate_cng_rsa_public_blob(blob: &[u8]) -> Result<(), WinError> {
    let hdr_len = size_of::<BCRYPT_RSAKEY_BLOB>();
    if blob.len() < hdr_len || blob.len() > 2048 {
        return Err(WinError {
            code: 87,
            context: "validate_cng_rsa_public_blob(len)",
        });
    }
    let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let bit_len = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    let cb_pub_exp = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]);
    let cb_modulus = u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]);
    let cb_prime1 = u32::from_le_bytes([blob[16], blob[17], blob[18], blob[19]]);
    let cb_prime2 = u32::from_le_bytes([blob[20], blob[21], blob[22], blob[23]]);

    let expected_len = hdr_len
        .checked_add(usize::try_from(cb_pub_exp).unwrap_or(usize::MAX))
        .and_then(|n| n.checked_add(usize::try_from(cb_modulus).unwrap_or(usize::MAX)));
    if magic != BCRYPT_RSAPUBLIC_MAGIC
        || !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bit_len)
        || cb_pub_exp == 0
        || cb_pub_exp > 16
        || cb_modulus < (MIN_RSA_BITS / 8)
        || cb_prime1 != 0
        || cb_prime2 != 0
        || expected_len != Some(blob.len())
    {
        return Err(WinError {
            code: 87,
            context: "validate_cng_rsa_public_blob(header)",
        });
    }
    Ok(())
}

/// Computes the 32-byte SHA-256 digest of `data` using Windows CNG.
///
/// # Errors
/// Returns `WinError` if any CNG SHA-256 call fails.
pub fn cng_sha256(data: &[u8]) -> Result<[u8; 32], WinError> {
    let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
    let mut hash: BCRYPT_HASH_HANDLE = ptr::null_mut();
    // SAFETY: Stack pointers for `alg`, `obj_len`, `copied`, `hash`, and `digest` are valid for
    // the duration of each CNG call and closed unconditionally before returning.
    unsafe {
        let st_open = BCryptOpenAlgorithmProvider(
            &raw mut alg,
            BCRYPT_SHA256_ALGORITHM,
            ptr::null(),
            0,
        );
        if st_open < 0 || alg.is_null() {
            return Err(ntstatus_err(st_open, "BCryptOpenAlgorithmProvider(SHA256)"));
        }
        let mut obj_len: u32 = 0;
        let mut copied: u32 = 0;
        let prop_bytes = u32::try_from(size_of::<u32>()).unwrap_or(4);
        let st_prop = BCryptGetProperty(
            alg,
            BCRYPT_OBJECT_LENGTH,
            (&raw mut obj_len).cast(),
            prop_bytes,
            &raw mut copied,
            0,
        );
        if st_prop < 0 || obj_len == 0 || obj_len > 8192 {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
            return Err(ntstatus_err(st_prop, "BCryptGetProperty(OBJECT_LENGTH)"));
        }
        let mut hash_obj = vec![0_u8; usize::try_from(obj_len).unwrap_or(0)];
        let st_create = BCryptCreateHash(
            alg,
            &raw mut hash,
            hash_obj.as_mut_ptr(),
            obj_len,
            ptr::null(),
            0,
            0,
        );
        if st_create < 0 || hash.is_null() {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
            return Err(ntstatus_err(st_create, "BCryptCreateHash"));
        }
        let data_len = u32::try_from(data.len()).unwrap_or(0);
        let st_data = BCryptHashData(hash, data.as_ptr().cast_mut(), data_len, 0);
        let mut digest = [0_u8; 32];
        let st_fin = if st_data >= 0 {
            BCryptFinishHash(hash, digest.as_mut_ptr(), 32, 0)
        } else {
            st_data
        };
        let _ = BCryptDestroyHash(hash);
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
        if st_fin < 0 {
            return Err(ntstatus_err(st_fin, "BCryptFinishHash"));
        }
        Ok(digest)
    }
}

/// Verifies an RSA SHA-256 signature over `challenge` against a CNG `BCRYPT_RSAPUBLIC_BLOB`.
///
/// # Errors
/// Returns `WinError` on malformed public key blob or CNG provider error (callers fail closed).
pub fn verify_cng_rsa_sha256_signature(
    public_key_blob: &[u8],
    challenge: &[u8],
    signature: &[u8],
    alg: HelloSigAlg,
) -> Result<bool, WinError> {
    validate_cng_rsa_public_blob(public_key_blob)?;
    if signature.is_empty() || signature.len() > 1024 {
        return Ok(false);
    }
    let mut digest = cng_sha256(challenge)?;
    let mut rsa_alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
    let mut key: BCRYPT_KEY_HANDLE = ptr::null_mut();
    // SAFETY: `public_key_blob` passed strict header + size validation; handles are closed on all paths.
    unsafe {
        let st_open = BCryptOpenAlgorithmProvider(
            &raw mut rsa_alg,
            BCRYPT_RSA_ALGORITHM,
            ptr::null(),
            0,
        );
        if st_open < 0 || rsa_alg.is_null() {
            return Err(ntstatus_err(st_open, "BCryptOpenAlgorithmProvider(RSA)"));
        }
        let pub_len = u32::try_from(public_key_blob.len()).unwrap_or(0);
        let st_imp = BCryptImportKeyPair(
            rsa_alg,
            ptr::null_mut(),
            BCRYPT_RSAPUBLIC_BLOB,
            &raw mut key,
            public_key_blob.as_ptr().cast_mut(),
            pub_len,
            0,
        );
        if st_imp < 0 || key.is_null() {
            let _ = BCryptCloseAlgorithmProvider(rsa_alg, 0);
            return Err(ntstatus_err(st_imp, "BCryptImportKeyPair"));
        }
        let sig_len = u32::try_from(signature.len()).unwrap_or(0);
        let st_ver = match alg {
            HelloSigAlg::RsaPkcs1Sha256 => {
                let mut pad = BCRYPT_PKCS1_PADDING_INFO {
                    pszAlgId: BCRYPT_SHA256_ALGORITHM,
                };
                BCryptVerifySignature(
                    key,
                    (&raw mut pad).cast(),
                    digest.as_mut_ptr(),
                    32,
                    signature.as_ptr().cast_mut(),
                    sig_len,
                    BCRYPT_PAD_PKCS1,
                )
            }
            HelloSigAlg::RsaPssSha256 => {
                let mut pad = BCRYPT_PSS_PADDING_INFO {
                    pszAlgId: BCRYPT_SHA256_ALGORITHM,
                    cbSalt: 32,
                };
                BCryptVerifySignature(
                    key,
                    (&raw mut pad).cast(),
                    digest.as_mut_ptr(),
                    32,
                    signature.as_ptr().cast_mut(),
                    sig_len,
                    BCRYPT_PAD_PSS,
                )
            }
        };
        let _ = BCryptDestroyKey(key);
        let _ = BCryptCloseAlgorithmProvider(rsa_alg, 0);
        if st_ver == 0 {
            Ok(true)
        } else if st_ver == STATUS_INVALID_SIGNATURE {
            Ok(false)
        } else {
            Err(ntstatus_err(st_ver, "BCryptVerifySignature"))
        }
    }
}

/// Ephemeral software RSA-2048 CNG keypair used by security/integration tests to sign challenges.
pub struct TestRsaKeyPair {
    alg: BCRYPT_ALG_HANDLE,
    key: BCRYPT_KEY_HANDLE,
    /// Public key formatted as `BCRYPT_RSAPUBLIC_BLOB`.
    pub public_blob: Vec<u8>,
}

impl TestRsaKeyPair {
    /// Generates an ephemeral 2048-bit RSA keypair inside Windows CNG (`BCryptGenerateKeyPair`).
    ///
    /// # Errors
    /// Returns `WinError` if CNG key generation or export fails.
    pub fn generate_rsa2048() -> Result<Self, WinError> {
        let mut alg: BCRYPT_ALG_HANDLE = ptr::null_mut();
        let mut key: BCRYPT_KEY_HANDLE = ptr::null_mut();
        // SAFETY: Generates and exports public-only CNG keypair; `Drop` destroys both handles.
        unsafe {
            let st_open = BCryptOpenAlgorithmProvider(
                &raw mut alg,
                BCRYPT_RSA_ALGORITHM,
                ptr::null(),
                0,
            );
            if st_open < 0 || alg.is_null() {
                return Err(ntstatus_err(st_open, "BCryptOpenAlgorithmProvider(RSA)"));
            }
            let st_gen = BCryptGenerateKeyPair(alg, &raw mut key, 2048, 0);
            if st_gen < 0 || key.is_null() {
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_gen, "BCryptGenerateKeyPair"));
            }
            let st_fin = BCryptFinalizeKeyPair(key, 0);
            if st_fin < 0 {
                let _ = BCryptDestroyKey(key);
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_fin, "BCryptFinalizeKeyPair"));
            }
            let mut blob_len: u32 = 0;
            let st_sz = BCryptExportKey(
                key,
                ptr::null_mut(),
                BCRYPT_RSAPUBLIC_BLOB,
                ptr::null_mut(),
                0,
                &raw mut blob_len,
                0,
            );
            if st_sz < 0 || blob_len == 0 || blob_len > 2048 {
                let _ = BCryptDestroyKey(key);
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_sz, "BCryptExportKey(size)"));
            }
            let mut public_blob = vec![0_u8; usize::try_from(blob_len).unwrap_or(0)];
            let st_exp = BCryptExportKey(
                key,
                ptr::null_mut(),
                BCRYPT_RSAPUBLIC_BLOB,
                public_blob.as_mut_ptr(),
                blob_len,
                &raw mut blob_len,
                0,
            );
            if st_exp < 0 {
                let _ = BCryptDestroyKey(key);
                let _ = BCryptCloseAlgorithmProvider(alg, 0);
                return Err(ntstatus_err(st_exp, "BCryptExportKey"));
            }
            Ok(Self {
                alg,
                key,
                public_blob,
            })
        }
    }

    /// Signs `challenge` with this ephemeral keypair using SHA-256 and `sig_alg`.
    ///
    /// # Errors
    /// Returns `WinError` if hashing or `BCryptSignHash` fails.
    pub fn sign(&self, challenge: &[u8], sig_alg: HelloSigAlg) -> Result<Vec<u8>, WinError> {
        let mut digest = cng_sha256(challenge)?;
        // SAFETY: `self.key` is finalized and valid while `self` is alive.
        unsafe {
            let mut sig_len: u32 = 0;
            let st_sz = bcrypt_sign_digest(
                self.key,
                &mut digest,
                ptr::null_mut(),
                0,
                &raw mut sig_len,
                sig_alg,
            );
            if st_sz < 0 || sig_len == 0 || sig_len > 1024 {
                return Err(ntstatus_err(st_sz, "BCryptSignHash(size)"));
            }
            let mut sig = vec![0_u8; usize::try_from(sig_len).unwrap_or(0)];
            let st_sign = bcrypt_sign_digest(
                self.key,
                &mut digest,
                sig.as_mut_ptr(),
                sig_len,
                &raw mut sig_len,
                sig_alg,
            );
            if st_sign < 0 {
                return Err(ntstatus_err(st_sign, "BCryptSignHash"));
            }
            sig.truncate(usize::try_from(sig_len).unwrap_or(0));
            Ok(sig)
        }
    }
}

unsafe fn bcrypt_sign_digest(
    key: BCRYPT_KEY_HANDLE,
    digest: &mut [u8; 32],
    sig: *mut u8,
    sig_len: u32,
    written: *mut u32,
    sig_alg: HelloSigAlg,
) -> i32 {
    match sig_alg {
        HelloSigAlg::RsaPkcs1Sha256 => {
            let mut pad = BCRYPT_PKCS1_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
            };
            BCryptSignHash(
                key,
                (&raw mut pad).cast(),
                digest.as_mut_ptr(),
                32,
                sig,
                sig_len,
                written,
                BCRYPT_PAD_PKCS1,
            )
        }
        HelloSigAlg::RsaPssSha256 => {
            let mut pad = BCRYPT_PSS_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
                cbSalt: 32,
            };
            BCryptSignHash(
                key,
                (&raw mut pad).cast(),
                digest.as_mut_ptr(),
                32,
                sig,
                sig_len,
                written,
                BCRYPT_PAD_PSS,
            )
        }
    }
}

impl Drop for TestRsaKeyPair {
    fn drop(&mut self) {
        // SAFETY: Handles were allocated together in `generate_rsa2048` and are freed once.
        unsafe {
            if !self.key.is_null() {
                let _ = BCryptDestroyKey(self.key);
            }
            if !self.alg.is_null() {
                let _ = BCryptCloseAlgorithmProvider(self.alg, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_and_dpapi_round_trip() -> Result<(), WinError> {
        let mut buf = [0_u8; 32];
        fill_random(&mut buf)?;
        assert!(buf.iter().any(|&b| b != 0));

        let plain = b"applock-dpapi-test-payload";
        let sealed = dpapi_protect_machine(plain)?;
        assert_ne!(sealed.as_slice(), plain);
        let opened = dpapi_unprotect_machine(&sealed)?;
        assert_eq!(opened.as_slice(), plain);
        Ok(())
    }

    #[test]
    fn cng_rsa2048_signature_verification_covers_valid_tampered_and_wrong_key(
    ) -> Result<(), WinError> {
        let kp1 = TestRsaKeyPair::generate_rsa2048()?;
        let kp2 = TestRsaKeyPair::generate_rsa2048()?;
        let challenge = b"applock-challenge-32-byte-nonce!";

        for alg in [HelloSigAlg::RsaPkcs1Sha256, HelloSigAlg::RsaPssSha256] {
            let mut sig = kp1.sign(challenge, alg)?;
            assert!(verify_cng_rsa_sha256_signature(
                &kp1.public_blob,
                challenge,
                &sig,
                alg
            )?);
            assert!(!verify_cng_rsa_sha256_signature(
                &kp2.public_blob,
                challenge,
                &sig,
                alg
            )?);
            assert!(!verify_cng_rsa_sha256_signature(
                &kp1.public_blob,
                b"different-challenge",
                &sig,
                alg
            )?);
            sig[0] ^= 0xFF;
            assert!(!verify_cng_rsa_sha256_signature(
                &kp1.public_blob,
                challenge,
                &sig,
                alg
            )?);
        }
        assert!(verify_cng_rsa_sha256_signature(
            &[1, 2, 3],
            challenge,
            &[0; 256],
            HelloSigAlg::RsaPkcs1Sha256,
        )
        .is_err());
        Ok(())
    }
}
