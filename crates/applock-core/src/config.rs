//! Atomic DPAPI-encrypted configuration storage with last-known-good fallback (`FR-TAMP-04`).
//!
//! Security note: machine-scope DPAPI detects corruption or truncation only; the real
//! protection against tampering by standard users is the `SYSTEM`/`Administrators`-only
//! ACL on `%ProgramData%\AppLock` and `HKLM\SOFTWARE\AppLock`.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use applock_sys::crypto::{dpapi_protect_machine, dpapi_unprotect_machine};

use crate::authenticator::{HelloAlgorithm, HelloKeyStatus, HelloRegistration};
use crate::lockout::LockoutState;
use crate::rules::{LockMode, LockedApp};
use crate::CoreError;

const CONFIG_MAGIC: &[u8; 4] = b"APCF";
const CONFIG_VERSION_V1: u16 = 1;
const CONFIG_VERSION_V2: u16 = 2;
const CONFIG_VERSION_V3: u16 = 3;
const CONFIG_VERSION_V4: u16 = 4;
const CONFIG_VERSION_V5: u16 = 5;
const CONFIG_VERSION_V6: u16 = 6;
const CONFIG_VERSION_V7: u16 = 7;
const CONFIG_VERSION_V8: u16 = 8;
const CONFIG_VERSION: u16 = 9;
const MAX_TAMPER_LOG_BYTES: u64 = 256 * 1024;

/// Default auto-relock duration in minutes for newly locked/hidden vault items.
pub const DEFAULT_RELOCK_MINUTES: u16 = 5;

/// Auto-relock policy for a locked or hidden folder/file (`FR-VAULT-RELOCK`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelockPolicy {
    /// Relock 3 seconds after the last File Explorer window viewing the folder closes (folders only).
    OnWindowClose,
    /// Relock after N minutes of remaining unlocked (`1`, `5`, `15`, `30`, `60`).
    Minutes(u16),
    /// Relock only manually or on service restart, reboot, Windows lock, or sleep.
    Never,
}

impl Default for RelockPolicy {
    fn default() -> Self {
        Self::Minutes(DEFAULT_RELOCK_MINUTES)
    }
}

impl RelockPolicy {
    /// Converts the policy to its compact IPC/config code (`0` = window close, `1..=60` = mins, `65535` = never).
    #[must_use]
    pub const fn to_code(self) -> u16 {
        match self {
            Self::OnWindowClose => 0,
            Self::Minutes(m) => m,
            Self::Never => u16::MAX,
        }
    }

    /// Parses a wire/config code into a validated `RelockPolicy`.
    #[must_use]
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0 => Some(Self::OnWindowClose),
            1 | 5 | 15 | 30 | 60 => Some(Self::Minutes(code)),
            u16::MAX => Some(Self::Never),
            _ => None,
        }
    }

    /// Ensures files never hold `OnWindowClose` (files fall back to the 5-minute default timer).
    #[must_use]
    pub const fn normalize_for(self, is_dir: bool) -> Self {
        if !is_dir && matches!(self, Self::OnWindowClose) {
            Self::Minutes(DEFAULT_RELOCK_MINUTES)
        } else {
            self
        }
    }

    /// Returns the waitable-timer duration in seconds when a timed policy is configured.
    #[must_use]
    pub const fn delay_secs(self) -> Option<u64> {
        match self {
            Self::Minutes(m) => Some((m as u64).saturating_mul(60)),
            Self::OnWindowClose | Self::Never => None,
        }
    }
}

/// Persistent folder/file Quick Lock entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPath {
    /// Canonical file or directory path.
    pub path: String,
    /// `true` if directory, `false` if regular file.
    pub is_dir: bool,
    /// `true` when Quick Lock (or Hidden protection) is currently active.
    pub locked: bool,
    /// `true` when item belongs to the Hidden tab (`FILE_ATTRIBUTE_HIDDEN | SYSTEM` + Deny ACL).
    pub hidden_mode: bool,
    /// Auto-relock policy (`5` minutes default).
    pub relock_policy: RelockPolicy,
    /// When `true`, Windows Hello is skipped and master PIN/password is required (`v9+`).
    pub require_password_only: bool,
    /// Volume serial number from `GetFileInformationByHandle` (`0` if unknown).
    pub volume_serial: u32,
    /// 64-bit NTFS file index (`0` if unknown).
    pub file_id: u64,
    /// Captured original DACL SDDL string before locking (for exact restoration).
    pub original_sddl: Option<String>,
    /// Captured original Owner SDDL string (`O:<SID>`) before locking.
    pub original_owner: Option<String>,
    /// Captured original Win32 file attributes before locking.
    pub original_attrs: Option<u32>,
}

/// Result of loading configuration with install-marker awareness (`FR-TAMP-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLoadOutcome {
    /// Primary `config.bin` loaded and passed DPAPI + structural validation.
    Loaded(AppConfig),
    /// Primary `config.bin` was missing or corrupt; valid `.bak` was restored over primary.
    RecoveredFromBackup(AppConfig),
    /// Neither `config.bin` nor `.bak` exists and no install marker is present.
    FreshInstall,
}

/// Persistent `AppLock` configuration stored encrypted with machine-scope DPAPI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    /// Config format version.
    pub version: u16,
    /// Argon2id PHC hash for the master password.
    pub password_hash: Option<String>,
    /// Argon2id PHC hash for the numeric PIN.
    pub pin_hash: Option<String>,
    /// Persistent escalating lockout state.
    pub lockout: LockoutState,
    /// Protected applications and their lock modes.
    pub locked_apps: Vec<LockedApp>,
    /// Protected folders and files (Quick Lock).
    pub locked_paths: Vec<LockedPath>,
    /// Per-Windows-user (SID) Windows Hello registrations (`v7+`).
    pub hello_registrations: Vec<HelloRegistration>,
    /// Auto-start Windows Hello when the lock popup opens (`v8+`, default `true`).
    pub hello_auto_prompt: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            password_hash: None,
            pin_hash: None,
            lockout: LockoutState::default(),
            locked_apps: Vec::new(),
            locked_paths: Vec::new(),
            hello_registrations: Vec::new(),
            hello_auto_prompt: true,
        }
    }
}

impl AppConfig {
    /// Serializes this configuration into a versioned binary blob.
    ///
    /// # Errors
    /// Returns `CoreError::CorruptConfig` if a string exceeds `u16::MAX` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(CONFIG_MAGIC);
        out.extend_from_slice(&CONFIG_VERSION.to_le_bytes());
        write_opt_str(&mut out, self.password_hash.as_deref())?;
        write_opt_str(&mut out, self.pin_hash.as_deref())?;
        out.extend_from_slice(&self.lockout.failed_count.to_le_bytes());
        match self.lockout.locked_until_unix_secs {
            Some(ts) => {
                out.push(1);
                out.extend_from_slice(&ts.to_le_bytes());
            }
            None => out.push(0),
        }
        let app_count =
            u32::try_from(self.locked_apps.len()).map_err(|_| CoreError::CorruptConfig)?;
        out.extend_from_slice(&app_count.to_le_bytes());
        for app in &self.locked_apps {
            write_str(&mut out, &app.app_id)?;
            match app.mode {
                LockMode::Always => out.push(0),
                LockMode::Grace { seconds } => {
                    out.push(1);
                    out.extend_from_slice(&seconds.to_le_bytes());
                }
            }
            out.push(u8::from(app.require_password_only));
        }
        let path_count =
            u32::try_from(self.locked_paths.len()).map_err(|_| CoreError::CorruptConfig)?;
        out.extend_from_slice(&path_count.to_le_bytes());
        for lp in &self.locked_paths {
            write_str(&mut out, &lp.path)?;
            out.push(u8::from(lp.is_dir));
            out.push(u8::from(lp.locked));
            out.extend_from_slice(&lp.volume_serial.to_le_bytes());
            out.extend_from_slice(&lp.file_id.to_le_bytes());
            write_opt_str(&mut out, lp.original_sddl.as_deref())?;
            write_opt_str(&mut out, lp.original_owner.as_deref())?;
            match lp.original_attrs {
                Some(attrs) => {
                    out.push(1);
                    out.extend_from_slice(&attrs.to_le_bytes());
                }
                None => out.push(0),
            }
            out.push(u8::from(lp.hidden_mode));
            let policy_code = lp.relock_policy.normalize_for(lp.is_dir).to_code();
            out.extend_from_slice(&policy_code.to_le_bytes());
            out.push(u8::from(lp.require_password_only));
        }
        encode_hello_registrations(&mut out, &self.hello_registrations)?;
        out.push(u8::from(self.hello_auto_prompt));
        Ok(out)
    }

    /// Deserializes a configuration blob with strict version and bounds checks.
    ///
    /// # Errors
    /// Returns `CoreError::CorruptConfig` if magic, version, or payload is invalid.
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() < 6 || &bytes[..4] != CONFIG_MAGIC {
            return Err(CoreError::CorruptConfig);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if !(CONFIG_VERSION_V1..=CONFIG_VERSION).contains(&version) {
            return Err(CoreError::CorruptConfig);
        }
        let mut cur = &bytes[6..];
        let password_hash = read_opt_str(&mut cur)?;
        let pin_hash = read_opt_str(&mut cur)?;
        if cur.len() < 5 {
            return Err(CoreError::CorruptConfig);
        }
        let failed_count = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
        let has_until = cur[4];
        cur = &cur[5..];
        let locked_until_unix_secs = match has_until {
            0 => None,
            1 => {
                if cur.len() < 8 {
                    return Err(CoreError::CorruptConfig);
                }
                let ts = u64::from_le_bytes([
                    cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
                ]);
                cur = &cur[8..];
                Some(ts)
            }
            _ => return Err(CoreError::CorruptConfig),
        };
        if cur.len() < 4 {
            return Err(CoreError::CorruptConfig);
        }
        let app_count =
            usize::try_from(u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]])).unwrap_or(0);
        cur = &cur[4..];
        let mut locked_apps = Vec::with_capacity(app_count.min(4096));
        for _ in 0..app_count {
            let app_id = read_str(&mut cur)?;
            if cur.is_empty() {
                return Err(CoreError::CorruptConfig);
            }
            let mode_tag = cur[0];
            cur = &cur[1..];
            let mode = match mode_tag {
                0 => LockMode::Always,
                1 => {
                    if cur.len() < 8 {
                        return Err(CoreError::CorruptConfig);
                    }
                    let secs = u64::from_le_bytes([
                        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
                    ]);
                    cur = &cur[8..];
                    LockMode::Grace { seconds: secs }
                }
                _ => return Err(CoreError::CorruptConfig),
            };
            let require_password_only = if version >= CONFIG_VERSION {
                if cur.is_empty() {
                    return Err(CoreError::CorruptConfig);
                }
                let flag = match cur[0] {
                    0 => false,
                    1 => true,
                    _ => return Err(CoreError::CorruptConfig),
                };
                cur = &cur[1..];
                flag
            } else {
                false
            };
            locked_apps.push(LockedApp {
                app_id,
                mode,
                require_password_only,
            });
        }
        let locked_paths = if version >= CONFIG_VERSION_V2 {
            decode_locked_paths(&mut cur, version)?
        } else {
            Vec::new()
        };
        let hello_registrations = if version >= CONFIG_VERSION_V7 {
            decode_hello_registrations(&mut cur)?
        } else {
            Vec::new()
        };
        let hello_auto_prompt = if version >= CONFIG_VERSION_V8 {
            if cur.is_empty() {
                return Err(CoreError::CorruptConfig);
            }
            let flag = match cur[0] {
                0 => false,
                1 => true,
                _ => return Err(CoreError::CorruptConfig),
            };
            cur = &cur[1..];
            flag
        } else {
            true
        };
        if !cur.is_empty() {
            return Err(CoreError::CorruptConfig);
        }
        Ok(Self {
            version: CONFIG_VERSION,
            password_hash,
            pin_hash,
            lockout: LockoutState {
                failed_count,
                locked_until_unix_secs,
            },
            locked_apps,
            locked_paths,
            hello_registrations,
            hello_auto_prompt,
        })
    }
}

fn decode_locked_paths(cur: &mut &[u8], version: u16) -> Result<Vec<LockedPath>, CoreError> {
    if cur.len() < 4 {
        return Err(CoreError::CorruptConfig);
    }
    let path_count =
        usize::try_from(u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]])).unwrap_or(0);
    *cur = &cur[4..];
    let mut locked_paths = Vec::with_capacity(path_count.min(4096));
    for _ in 0..path_count {
        let path = read_str(cur)?;
        if cur.len() < 2 {
            return Err(CoreError::CorruptConfig);
        }
        let is_dir = match cur[0] {
            0 => false,
            1 => true,
            _ => return Err(CoreError::CorruptConfig),
        };
        let locked = match cur[1] {
            0 => false,
            1 => true,
            _ => return Err(CoreError::CorruptConfig),
        };
        *cur = &cur[2..];
        let (volume_serial, file_id, original_sddl, original_owner, original_attrs) =
            if version >= CONFIG_VERSION_V3 {
                if cur.len() < 12 {
                    return Err(CoreError::CorruptConfig);
                }
                let vol = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
                let fid = u64::from_le_bytes([
                    cur[4], cur[5], cur[6], cur[7], cur[8], cur[9], cur[10], cur[11],
                ]);
                *cur = &cur[12..];
                let sddl = read_opt_str(cur)?;
                let owner = if version >= CONFIG_VERSION_V4 {
                    read_opt_str(cur)?
                } else {
                    None
                };
                if cur.is_empty() {
                    return Err(CoreError::CorruptConfig);
                }
                let tag = cur[0];
                *cur = &cur[1..];
                let attrs = match tag {
                    0 => None,
                    1 => {
                        if cur.len() < 4 {
                            return Err(CoreError::CorruptConfig);
                        }
                        let a = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
                        *cur = &cur[4..];
                        Some(a)
                    }
                    _ => return Err(CoreError::CorruptConfig),
                };
                (vol, fid, sddl, owner, attrs)
            } else {
                (0, 0, None, None, None)
            };
        let hidden_mode = if version >= CONFIG_VERSION_V5 {
            if cur.is_empty() {
                return Err(CoreError::CorruptConfig);
            }
            let flag = match cur[0] {
                0 => false,
                1 => true,
                _ => return Err(CoreError::CorruptConfig),
            };
            *cur = &cur[1..];
            flag
        } else {
            false
        };
        let relock_policy = if version >= CONFIG_VERSION_V6 {
            if cur.len() < 2 {
                return Err(CoreError::CorruptConfig);
            }
            let code = u16::from_le_bytes([cur[0], cur[1]]);
            *cur = &cur[2..];
            RelockPolicy::from_code(code)
                .ok_or(CoreError::CorruptConfig)?
                .normalize_for(is_dir)
        } else {
            RelockPolicy::default()
        };
        let require_password_only = if version >= CONFIG_VERSION {
            if cur.is_empty() {
                return Err(CoreError::CorruptConfig);
            }
            let flag = match cur[0] {
                0 => false,
                1 => true,
                _ => return Err(CoreError::CorruptConfig),
            };
            *cur = &cur[1..];
            flag
        } else {
            false
        };
        locked_paths.push(LockedPath {
            path,
            is_dir,
            locked,
            hidden_mode,
            relock_policy,
            require_password_only,
            volume_serial,
            file_id,
            original_sddl,
            original_owner,
            original_attrs,
        });
    }
    Ok(locked_paths)
}

fn encode_hello_registrations(
    out: &mut Vec<u8>,
    regs: &[HelloRegistration],
) -> Result<(), CoreError> {
    let count = u32::try_from(regs.len()).map_err(|_| CoreError::CorruptConfig)?;
    out.extend_from_slice(&count.to_le_bytes());
    for reg in regs {
        reg.validate()?;
        write_str(out, &reg.sid)?;
        write_bytes_u16(out, &reg.public_key_blob)?;
        out.push(reg.algorithm.to_u8());
        out.extend_from_slice(&reg.created_unix_secs.to_le_bytes());
        out.push(reg.status.to_u8());
    }
    Ok(())
}

fn decode_hello_registrations(cur: &mut &[u8]) -> Result<Vec<HelloRegistration>, CoreError> {
    if cur.len() < 4 {
        return Err(CoreError::CorruptConfig);
    }
    let count = usize::try_from(u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]])).unwrap_or(0);
    *cur = &cur[4..];
    if count > 256 {
        return Err(CoreError::CorruptConfig);
    }
    let mut regs = Vec::with_capacity(count);
    for _ in 0..count {
        let sid = read_str(cur)?;
        let public_key_blob = read_bytes_u16(cur, 2048)?;
        if cur.len() < 10 {
            return Err(CoreError::CorruptConfig);
        }
        let algorithm = HelloAlgorithm::from_u8(cur[0]).ok_or(CoreError::CorruptConfig)?;
        let created_unix_secs = u64::from_le_bytes([
            cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7], cur[8],
        ]);
        let status = HelloKeyStatus::from_u8(cur[9]).ok_or(CoreError::CorruptConfig)?;
        *cur = &cur[10..];
        let reg = HelloRegistration {
            sid,
            public_key_blob,
            algorithm,
            created_unix_secs,
            status,
        };
        reg.validate()?;
        regs.push(reg);
    }
    Ok(regs)
}

fn write_bytes_u16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CoreError> {
    let len = u16::try_from(bytes.len()).map_err(|_| CoreError::CorruptConfig)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn read_bytes_u16(cur: &mut &[u8], max_len: usize) -> Result<Vec<u8>, CoreError> {
    if cur.len() < 2 {
        return Err(CoreError::CorruptConfig);
    }
    let len = usize::from(u16::from_le_bytes([cur[0], cur[1]]));
    *cur = &cur[2..];
    if len > max_len || cur.len() < len {
        return Err(CoreError::CorruptConfig);
    }
    let out = cur[..len].to_vec();
    *cur = &cur[len..];
    Ok(out)
}

/// Crash-recovery journal entry for in-flight Quick Lock / Unlock mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultJournalOp {
    /// Lock was started; if not committed to `config.bin`, roll back to `original_sddl`/`original_attrs`.
    PendingLock {
        /// Canonical path of item being locked.
        path: String,
        /// Original SDDL captured before locking.
        original_sddl: String,
        /// Original attributes captured before locking.
        original_attrs: u32,
    },
    /// Unlock was started; if not committed to `config.bin`, complete the unlock.
    PendingUnlock {
        /// Canonical path of item being unlocked.
        path: String,
    },
}

/// Writes a DPAPI-protected crash-recovery journal entry alongside `config.bin`.
///
/// # Errors
/// Returns `CoreError` if DPAPI protection or file I/O fails.
pub fn write_vault_journal(journal_path: &Path, op: &VaultJournalOp) -> Result<(), CoreError> {
    let mut raw = Vec::with_capacity(128);
    match op {
        VaultJournalOp::PendingLock {
            path,
            original_sddl,
            original_attrs,
        } => {
            raw.push(1);
            write_str(&mut raw, path)?;
            write_str(&mut raw, original_sddl)?;
            raw.extend_from_slice(&original_attrs.to_le_bytes());
        }
        VaultJournalOp::PendingUnlock { path } => {
            raw.push(2);
            write_str(&mut raw, path)?;
        }
    }
    let encrypted = dpapi_protect_machine(&raw)?;
    let tmp = journal_path.with_extension("journal.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&encrypted)?;
        f.sync_all()?;
    }
    if journal_path.exists() {
        let _ = fs::remove_file(journal_path);
    }
    fs::rename(&tmp, journal_path)?;
    Ok(())
}

/// Reads a pending crash-recovery journal entry if present and valid.
#[must_use]
pub fn read_vault_journal(journal_path: &Path) -> Option<VaultJournalOp> {
    let bytes = fs::read(journal_path).ok()?;
    let plain = dpapi_unprotect_machine(&bytes).ok()?;
    let mut cur = plain.as_slice();
    if cur.is_empty() {
        return None;
    }
    let tag = cur[0];
    cur = &cur[1..];
    match tag {
        1 => {
            let path = read_str(&mut cur).ok()?;
            let original_sddl = read_str(&mut cur).ok()?;
            if cur.len() != 4 {
                return None;
            }
            let original_attrs = u32::from_le_bytes([cur[0], cur[1], cur[2], cur[3]]);
            Some(VaultJournalOp::PendingLock {
                path,
                original_sddl,
                original_attrs,
            })
        }
        2 => {
            let path = read_str(&mut cur).ok()?;
            if !cur.is_empty() {
                return None;
            }
            Some(VaultJournalOp::PendingUnlock { path })
        }
        _ => None,
    }
}

/// Removes the crash-recovery journal after an operation commits cleanly.
pub fn clear_vault_journal(journal_path: &Path) {
    let _ = fs::remove_file(journal_path);
}

/// Encrypts `cfg` with DPAPI and writes it atomically, preserving a validated `.bak` copy.
///
/// A corrupt primary `config.bin` is never copied into `.bak`.
///
/// # Errors
/// Returns `CoreError` on encoding, DPAPI encryption, or filesystem error.
pub fn save_atomic(path: &Path, cfg: &AppConfig) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let plain = cfg.encode()?;
    let sealed = dpapi_protect_machine(&plain)?;

    let tmp_path = path.with_extension("bin.tmp");
    let bak_path = path.with_extension("bin.bak");
    write_synced(&tmp_path, &sealed)?;

    // Only back up the existing primary file if it passes full validation.
    if path.exists() && load_single(path).is_ok() {
        let _ = fs::copy(path, &bak_path);
    }
    fs::rename(&tmp_path, path)?;
    Ok(())
}

fn load_single_with_version(path: &Path) -> Result<(AppConfig, u16), CoreError> {
    let sealed = fs::read(path)?;
    let plain = dpapi_unprotect_machine(&sealed)?;
    let raw_ver = if plain.len() >= 6 {
        u16::from_le_bytes([plain[4], plain[5]])
    } else {
        0
    };
    let cfg = AppConfig::decode(&plain)?;
    Ok((cfg, raw_ver))
}

fn backup_legacy_version_if_needed(path: &Path, raw_version: u16) {
    if raw_version > 0 && raw_version < CONFIG_VERSION {
        let legacy_bak = path.with_extension(format!("bin.v{raw_version}.bak"));
        if !legacy_bak.exists() {
            if let Ok(bytes) = fs::read(path) {
                let _ = write_synced(&legacy_bak, &bytes);
            }
        }
    }
}

/// Loads `AppConfig` using `install_marker_present` to distinguish fresh installs from tampering.
///
/// If primary `config.bin` is corrupt/missing and `.bak` is valid, restores `.bak` over `config.bin`
/// and returns `ConfigLoadOutcome::RecoveredFromBackup`. If `install_marker_present` is `true`
/// and both files are missing or corrupt, returns `Err(CoreError::CorruptConfig)` (fail closed).
///
/// # Errors
/// Returns `CoreError::CorruptConfig` if configuration is tampered/missing on an installed system.
pub fn load_with_marker(
    path: &Path,
    install_marker_present: bool,
) -> Result<ConfigLoadOutcome, CoreError> {
    if let Ok((cfg, raw_ver)) = load_single_with_version(path) {
        backup_legacy_version_if_needed(path, raw_ver);
        return Ok(ConfigLoadOutcome::Loaded(cfg));
    }

    let bak_path = path.with_extension("bin.bak");
    if let Ok((cfg, raw_ver)) = load_single_with_version(&bak_path) {
        backup_legacy_version_if_needed(&bak_path, raw_ver);
        if let Ok(sealed) = fs::read(&bak_path) {
            let tmp_path = path.with_extension("bin.tmp");
            if write_synced(&tmp_path, &sealed).is_ok() {
                let _ = fs::rename(&tmp_path, path);
            }
        }
        return Ok(ConfigLoadOutcome::RecoveredFromBackup(cfg));
    }

    if !install_marker_present && !path.exists() && !bak_path.exists() {
        return Ok(ConfigLoadOutcome::FreshInstall);
    }

    Err(CoreError::CorruptConfig)
}

/// Loads and decrypts `AppConfig`, falling back to `.bak` if the primary file is corrupt.
///
/// # Errors
/// Returns `CoreError` if both primary and backup files are missing or corrupt.
pub fn load_fail_closed(path: &Path) -> Result<AppConfig, CoreError> {
    match load_with_marker(path, true)? {
        ConfigLoadOutcome::Loaded(cfg) | ConfigLoadOutcome::RecoveredFromBackup(cfg) => Ok(cfg),
        ConfigLoadOutcome::FreshInstall => Err(CoreError::CorruptConfig),
    }
}

/// Appends a timestamped tamper event (no secrets) to a size-capped append-only log file.
///
/// Temporary until `FR-GEN-03` (activity log) is implemented, at which point tamper events
/// will be routed into the unified activity log.
pub fn append_tamper_event(log_path: &Path, now_unix_secs: u64, event: &str) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(log_path) {
        if meta.len() >= MAX_TAMPER_LOG_BYTES {
            let rotated = log_path.with_extension("log.1");
            let _ = fs::rename(log_path, rotated);
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let _ = writeln!(file, "[{now_unix_secs}] TAMPER: {event}");
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let mut file = File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn load_single(path: &Path) -> Result<AppConfig, CoreError> {
    let sealed = fs::read(path)?;
    let plain = dpapi_unprotect_machine(&sealed)?;
    AppConfig::decode(&plain)
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) -> Result<(), CoreError> {
    match s {
        Some(val) => {
            out.push(1);
            write_str(out, val)?;
        }
        None => out.push(0),
    }
    Ok(())
}

fn write_str(out: &mut Vec<u8>, s: &str) -> Result<(), CoreError> {
    let len = u16::try_from(s.len()).map_err(|_| CoreError::CorruptConfig)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_opt_str(cur: &mut &[u8]) -> Result<Option<String>, CoreError> {
    if cur.is_empty() {
        return Err(CoreError::CorruptConfig);
    }
    let tag = cur[0];
    *cur = &cur[1..];
    match tag {
        0 => Ok(None),
        1 => Ok(Some(read_str(cur)?)),
        _ => Err(CoreError::CorruptConfig),
    }
}

fn read_str(cur: &mut &[u8]) -> Result<String, CoreError> {
    if cur.len() < 2 {
        return Err(CoreError::CorruptConfig);
    }
    let len = usize::from(u16::from_le_bytes([cur[0], cur[1]]));
    let body = &cur[2..];
    if body.len() < len {
        return Err(CoreError::CorruptConfig);
    }
    let s = std::str::from_utf8(&body[..len])
        .map_err(|_| CoreError::CorruptConfig)?
        .to_string();
    *cur = &body[len..];
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_atomic_save_and_backup_recovery_work() -> Result<(), CoreError> {
        let dir = std::env::temp_dir().join(format!("applock_cfg_test_{}", std::process::id()));
        let cfg_path = dir.join("config.bin");

        let cfg = AppConfig {
            version: CONFIG_VERSION,
            password_hash: Some("$argon2id$test".to_string()),
            pin_hash: Some("$argon2id$pin".to_string()),
            lockout: LockoutState {
                failed_count: 2,
                locked_until_unix_secs: None,
            },
            locked_apps: vec![LockedApp {
                app_id: "notepad.exe".to_string(),
                mode: LockMode::Grace { seconds: 60 },
                require_password_only: true,
            }],
            locked_paths: vec![LockedPath {
                path: r"C:\Users\Test\SecretFolder".to_string(),
                is_dir: true,
                locked: true,
                hidden_mode: true,
                relock_policy: RelockPolicy::OnWindowClose,
                require_password_only: true,
                volume_serial: 0x1234_5678,
                file_id: 42,
                original_sddl: Some("D:AI(A;OICI;FA;;;SY)".to_string()),
                original_owner: Some("O:BA".to_string()),
                original_attrs: Some(0x10),
            }],
            hello_registrations: Vec::new(),
            hello_auto_prompt: true,
        };

        save_atomic(&cfg_path, &cfg)?;
        save_atomic(&cfg_path, &cfg)?;

        let loaded = load_fail_closed(&cfg_path)?;
        assert_eq!(loaded, cfg);

        // Tamper primary config; fail-closed loader recovers last-known-good .bak and restores primary.
        fs::write(&cfg_path, b"tampered-bytes")?;
        let outcome = load_with_marker(&cfg_path, true)?;
        assert_eq!(outcome, ConfigLoadOutcome::RecoveredFromBackup(cfg.clone()));
        assert_eq!(
            load_with_marker(&cfg_path, true)?,
            ConfigLoadOutcome::Loaded(cfg)
        );

        let j_path = dir.join("vault.journal");
        let op = VaultJournalOp::PendingLock {
            path: r"C:\Users\Test\SecretFolder".to_string(),
            original_sddl: "D:AI(A;OICI;FA;;;SY)".to_string(),
            original_attrs: 0x10,
        };
        write_vault_journal(&j_path, &op)?;
        assert_eq!(read_vault_journal(&j_path), Some(op));
        clear_vault_journal(&j_path);
        assert_eq!(read_vault_journal(&j_path), None);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn corrupt_primary_does_not_overwrite_valid_backup() -> Result<(), CoreError> {
        let dir = std::env::temp_dir().join(format!("applock_bak_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg_path = dir.join("config.bin");
        let bak_path = cfg_path.with_extension("bin.bak");

        let cfg1 = AppConfig {
            pin_hash: Some("$argon2id$pin1".to_string()),
            ..AppConfig::default()
        };
        let cfg2 = AppConfig {
            pin_hash: Some("$argon2id$pin2".to_string()),
            ..AppConfig::default()
        };
        let cfg3 = AppConfig {
            pin_hash: Some("$argon2id$pin3".to_string()),
            ..AppConfig::default()
        };

        save_atomic(&cfg_path, &cfg1)?;
        save_atomic(&cfg_path, &cfg2)?;
        assert_eq!(load_single(&bak_path)?, cfg1);

        // Corrupt primary before saving cfg3: .bak must keep cfg1, not the corrupt primary.
        fs::write(&cfg_path, b"corrupt-primary")?;
        save_atomic(&cfg_path, &cfg3)?;
        assert_eq!(load_single(&bak_path)?, cfg1);
        assert_eq!(load_single(&cfg_path)?, cfg3);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn install_marker_with_deleted_configs_fails_closed() {
        let dir = std::env::temp_dir().join(format!("applock_deleted_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg_path = dir.join("config.bin");

        // Fresh install (no marker, no files) -> FreshInstall.
        let fresh = load_with_marker(&cfg_path, false);
        assert!(matches!(fresh, Ok(ConfigLoadOutcome::FreshInstall)));

        // Marker present, both files deleted -> must fail closed, never FreshInstall.
        let tampered = load_with_marker(&cfg_path, true);
        assert!(matches!(tampered, Err(CoreError::CorruptConfig)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_tamper_event_writes_without_secrets() -> Result<(), CoreError> {
        let dir = std::env::temp_dir().join(format!("applock_tlog_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("tamper.log");

        append_tamper_event(&log_path, 12345, "Primary config tampered; restored backup");
        let content = fs::read_to_string(&log_path)?;
        assert!(content.contains("[12345] TAMPER: Primary config tampered; restored backup"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn v2_and_v3_configs_migrate_cleanly_to_v4_with_backup() -> Result<(), CoreError> {
        let dir = std::env::temp_dir().join(format!("applock_migrate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        // Build a synthetic v3 payload: magic + v3 + no pw + no pin + 0 lockout + 0 apps + 1 path
        let mut v3 = Vec::new();
        v3.extend_from_slice(CONFIG_MAGIC);
        v3.extend_from_slice(&3_u16.to_le_bytes());
        v3.push(0); // password_hash None
        v3.push(0); // pin_hash None
        v3.extend_from_slice(&0_u32.to_le_bytes()); // failed_count
        v3.push(0); // locked_until None
        v3.extend_from_slice(&0_u32.to_le_bytes()); // app_count
        v3.extend_from_slice(&1_u32.to_le_bytes()); // path_count
        write_str(&mut v3, r"C:\Users\Test\LegacyDir")?;
        v3.push(1); // is_dir = true
        v3.push(1); // locked = true
        v3.extend_from_slice(&77_u32.to_le_bytes()); // volume_serial
        v3.extend_from_slice(&88_u64.to_le_bytes()); // file_id
        write_opt_str(&mut v3, Some("D:AI(A;OICI;FA;;;SY)"))?;
        v3.push(1); // attrs Some
        v3.extend_from_slice(&0x10_u32.to_le_bytes());

        let cfg_path = dir.join("config.bin");
        let sealed_v3 = dpapi_protect_machine(&v3)?;
        write_synced(&cfg_path, &sealed_v3)?;

        let outcome = load_with_marker(&cfg_path, true)?;
        let ConfigLoadOutcome::Loaded(migrated) = outcome else {
            return Err(CoreError::CorruptConfig);
        };
        assert_eq!(migrated.version, CONFIG_VERSION);
        assert_eq!(migrated.locked_paths.len(), 1);
        assert_eq!(migrated.locked_paths[0].volume_serial, 77);
        assert_eq!(migrated.locked_paths[0].file_id, 88);
        assert_eq!(migrated.locked_paths[0].original_owner, None);
        assert!(!migrated.locked_paths[0].hidden_mode);
        assert!(dir.join("config.bin.v3.bak").exists());

        // Also build a synthetic v4 payload (with original_owner, before hidden_mode existed).
        let mut v4 = Vec::new();
        v4.extend_from_slice(CONFIG_MAGIC);
        v4.extend_from_slice(&4_u16.to_le_bytes());
        v4.extend_from_slice(&v3[6..17]); // auth + lockout + app_count
        v4.extend_from_slice(&1_u32.to_le_bytes()); // path_count
        write_str(&mut v4, r"C:\Users\Test\V4Dir")?;
        v4.push(1); // is_dir
        v4.push(1); // locked
        v4.extend_from_slice(&99_u32.to_le_bytes()); // volume_serial
        v4.extend_from_slice(&100_u64.to_le_bytes()); // file_id
        write_opt_str(&mut v4, Some("D:AI(A;OICI;FA;;;SY)"))?;
        write_opt_str(&mut v4, Some("O:BA"))?;
        v4.push(1);
        v4.extend_from_slice(&0x10_u32.to_le_bytes());
        let decoded_v4 = AppConfig::decode(&v4)?;
        assert_eq!(decoded_v4.locked_paths.len(), 1);
        assert_eq!(
            decoded_v4.locked_paths[0].original_owner.as_deref(),
            Some("O:BA")
        );
        assert!(!decoded_v4.locked_paths[0].hidden_mode);

        // Also build a synthetic v2 payload and confirm decoding succeeds.
        let mut v2 = Vec::new();
        v2.extend_from_slice(CONFIG_MAGIC);
        v2.extend_from_slice(&2_u16.to_le_bytes());
        v2.extend_from_slice(&v3[6..17]); // auth + lockout + app_count
        v2.extend_from_slice(&1_u32.to_le_bytes()); // path_count
        write_str(&mut v2, r"C:\Users\Test\V2Dir")?;
        v2.push(1); // is_dir
        v2.push(1); // locked
        let decoded_v2 = AppConfig::decode(&v2)?;
        assert_eq!(decoded_v2.locked_paths.len(), 1);
        assert_eq!(decoded_v2.locked_paths[0].path, r"C:\Users\Test\V2Dir");
        assert_eq!(decoded_v2.locked_paths[0].original_sddl, None);
        assert_eq!(
            decoded_v2.locked_paths[0].relock_policy,
            RelockPolicy::Minutes(5)
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn v5_config_migrates_to_v6_with_backup_and_rejects_bad_policy() -> Result<(), CoreError> {
        let dir = std::env::temp_dir().join(format!("applock_migrate_v5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        let mut v5 = Vec::new();
        v5.extend_from_slice(CONFIG_MAGIC);
        v5.extend_from_slice(&5_u16.to_le_bytes());
        v5.push(0); // password_hash None
        v5.push(0); // pin_hash None
        v5.extend_from_slice(&0_u32.to_le_bytes()); // failed_count
        v5.push(0); // locked_until None
        v5.extend_from_slice(&0_u32.to_le_bytes()); // app_count
        v5.extend_from_slice(&1_u32.to_le_bytes()); // path_count
        write_str(&mut v5, r"C:\Users\Test\V5HiddenDir")?;
        v5.push(1); // is_dir
        v5.push(1); // locked
        v5.extend_from_slice(&99_u32.to_le_bytes()); // volume_serial
        v5.extend_from_slice(&100_u64.to_le_bytes()); // file_id
        write_opt_str(&mut v5, Some("D:AI(A;OICI;FA;;;SY)"))?;
        write_opt_str(&mut v5, Some("O:BA"))?;
        v5.push(1);
        v5.extend_from_slice(&0x10_u32.to_le_bytes());
        v5.push(1); // hidden_mode = true

        let v5_cfg_path = dir.join("config.bin");
        let sealed_v5 = dpapi_protect_machine(&v5)?;
        write_synced(&v5_cfg_path, &sealed_v5)?;
        let ConfigLoadOutcome::Loaded(migrated_v5) = load_with_marker(&v5_cfg_path, true)? else {
            return Err(CoreError::CorruptConfig);
        };
        assert_eq!(migrated_v5.version, CONFIG_VERSION);
        assert!(migrated_v5.locked_paths[0].hidden_mode);
        assert_eq!(
            migrated_v5.locked_paths[0].relock_policy,
            RelockPolicy::Minutes(5)
        );
        assert!(dir.join("config.bin.v5.bak").exists());

        let mut v6_bad = Vec::new();
        v6_bad.extend_from_slice(CONFIG_MAGIC);
        v6_bad.extend_from_slice(&6_u16.to_le_bytes());
        v6_bad.push(0);
        v6_bad.push(0);
        v6_bad.extend_from_slice(&0_u32.to_le_bytes());
        v6_bad.push(0);
        v6_bad.extend_from_slice(&0_u32.to_le_bytes());
        v6_bad.extend_from_slice(&1_u32.to_le_bytes());
        write_str(&mut v6_bad, r"C:\Users\Test\Bad")?;
        v6_bad.push(1);
        v6_bad.push(1);
        v6_bad.extend_from_slice(&0_u32.to_le_bytes());
        v6_bad.extend_from_slice(&0_u64.to_le_bytes());
        v6_bad.push(0);
        v6_bad.push(0);
        v6_bad.push(0);
        v6_bad.push(0);
        v6_bad.extend_from_slice(&999_u16.to_le_bytes());
        assert!(matches!(
            AppConfig::decode(&v6_bad),
            Err(CoreError::CorruptConfig)
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn v6_config_migrates_to_v7_with_backup_and_hello_roundtrip() -> Result<(), CoreError> {
        use applock_sys::crypto::TestRsaKeyPair;

        let dir = std::env::temp_dir().join(format!("applock_migrate_v6_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        let mut v6 = Vec::new();
        v6.extend_from_slice(CONFIG_MAGIC);
        v6.extend_from_slice(&6_u16.to_le_bytes());
        write_opt_str(&mut v6, Some("pw_phc_stub"))?;
        write_opt_str(&mut v6, None)?;
        v6.extend_from_slice(&1_u32.to_le_bytes());
        v6.push(0);
        v6.extend_from_slice(&1_u32.to_le_bytes());
        write_str(&mut v6, "notepad.exe")?;
        v6.push(1);
        v6.extend_from_slice(&120_u64.to_le_bytes());
        v6.extend_from_slice(&1_u32.to_le_bytes());
        write_str(&mut v6, r"C:\Users\Test\Tax")?;
        v6.push(1);
        v6.push(1);
        v6.extend_from_slice(&55_u32.to_le_bytes());
        v6.extend_from_slice(&66_u64.to_le_bytes());
        v6.push(0);
        v6.push(0);
        v6.push(0);
        v6.push(0); // hidden_mode = false
        v6.extend_from_slice(&0_u16.to_le_bytes()); // OnWindowClose

        let cfg_path = dir.join("config.bin");
        let sealed_v6 = dpapi_protect_machine(&v6)?;
        write_synced(&cfg_path, &sealed_v6)?;
        let ConfigLoadOutcome::Loaded(migrated) = load_with_marker(&cfg_path, true)? else {
            return Err(CoreError::CorruptConfig);
        };
        assert_eq!(migrated.version, CONFIG_VERSION);
        assert_eq!(migrated.password_hash.as_deref(), Some("pw_phc_stub"));
        assert_eq!(migrated.locked_apps.len(), 1);
        assert_eq!(
            migrated.locked_paths[0].relock_policy,
            RelockPolicy::OnWindowClose
        );
        assert!(migrated.hello_registrations.is_empty());
        assert!(migrated.hello_auto_prompt);
        assert!(dir.join("config.bin.v6.bak").exists());

        let kp = TestRsaKeyPair::generate_rsa2048()?;
        let v7 = AppConfig {
            hello_registrations: vec![HelloRegistration {
                sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
                public_key_blob: kp.public_blob.clone(),
                algorithm: HelloAlgorithm::RsaPssSha256,
                created_unix_secs: 1_700_000_123,
                status: HelloKeyStatus::Active,
            }],
            hello_auto_prompt: false,
            ..migrated
        };
        save_atomic(&cfg_path, &v7)?;
        let ConfigLoadOutcome::Loaded(reloaded) = load_with_marker(&cfg_path, true)? else {
            return Err(CoreError::CorruptConfig);
        };
        assert_eq!(reloaded.hello_registrations, v7.hello_registrations);
        assert!(!reloaded.hello_auto_prompt);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn v8_config_migrates_to_v9_with_backup_and_password_only_policy() -> Result<(), CoreError> {
        use applock_sys::crypto::TestRsaKeyPair;

        let dir = std::env::temp_dir().join(format!("applock_migrate_v8_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let cfg_path = dir.join("config.bin");

        let kp = TestRsaKeyPair::generate_rsa2048()?;
        let regs = vec![HelloRegistration {
            sid: "S-1-5-21-1000-2000-3000-1001".to_string(),
            public_key_blob: kp.public_blob,
            algorithm: HelloAlgorithm::RsaPssSha256,
            created_unix_secs: 1_700_000_123,
            status: HelloKeyStatus::Active,
        }];

        let mut raw_v8 = Vec::new();
        raw_v8.extend_from_slice(CONFIG_MAGIC);
        raw_v8.extend_from_slice(&CONFIG_VERSION_V8.to_le_bytes());
        write_opt_str(&mut raw_v8, Some("pw_v8_stub"))?;
        write_opt_str(&mut raw_v8, None)?;
        raw_v8.extend_from_slice(&0_u32.to_le_bytes());
        raw_v8.push(0); // locked_until = None
        raw_v8.extend_from_slice(&1_u32.to_le_bytes());
        write_str(&mut raw_v8, "notepad.exe")?;
        raw_v8.push(0); // Always
        raw_v8.extend_from_slice(&1_u32.to_le_bytes());
        write_str(&mut raw_v8, r"C:\Vault\Folder")?;
        raw_v8.push(1); // is_dir
        raw_v8.push(1); // locked
        raw_v8.extend_from_slice(&1_u32.to_le_bytes());
        raw_v8.extend_from_slice(&2_u64.to_le_bytes());
        write_opt_str(&mut raw_v8, None)?;
        write_opt_str(&mut raw_v8, None)?;
        raw_v8.push(0); // attrs = None
        raw_v8.push(0); // hidden_mode = false
        raw_v8.extend_from_slice(&5_u16.to_le_bytes()); // 5m relock
        encode_hello_registrations(&mut raw_v8, &regs)?;
        raw_v8.push(0); // hello_auto_prompt = false

        let sealed_v8 = dpapi_protect_machine(&raw_v8)?;
        write_synced(&cfg_path, &sealed_v8)?;
        let ConfigLoadOutcome::Loaded(mut migrated_v8) = load_with_marker(&cfg_path, true)? else {
            return Err(CoreError::CorruptConfig);
        };
        assert_eq!(migrated_v8.version, CONFIG_VERSION);
        assert_eq!(migrated_v8.hello_registrations, regs);
        assert!(!migrated_v8.hello_auto_prompt);
        assert!(!migrated_v8.locked_apps[0].require_password_only);
        assert!(!migrated_v8.locked_paths[0].require_password_only);
        assert!(dir.join("config.bin.v8.bak").exists());

        migrated_v8.locked_apps[0].require_password_only = true;
        migrated_v8.locked_paths[0].require_password_only = true;
        save_atomic(&cfg_path, &migrated_v8)?;
        let ConfigLoadOutcome::Loaded(reloaded_v9) = load_with_marker(&cfg_path, true)? else {
            return Err(CoreError::CorruptConfig);
        };
        assert!(reloaded_v9.locked_apps[0].require_password_only);
        assert!(reloaded_v9.locked_paths[0].require_password_only);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
