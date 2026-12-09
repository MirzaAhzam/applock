//! Pure IPC message definitions, framing, and strict validation for `AppLock`.

use std::fmt;

/// Current IPC protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum allowed serialized IPC message size in bytes (16 KiB).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;

const MAGIC: &[u8; 4] = b"APLK";
const HEADER_LEN: usize = 4 + 2 + 1 + 16; // magic + version + kind + nonce
const MAX_DIAGNOSTIC_LINES: usize = 64;
const RESP_DIAGNOSTIC_LINES: u8 = 115;
const MAX_PROTECTED_APPS_IPC: usize = 1024;

/// Error returned when encoding or decoding an IPC frame fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    /// Frame exceeds `MAX_MESSAGE_BYTES` or is shorter than the header.
    InvalidLength,
    /// Frame header magic bytes did not match `APLK`.
    InvalidMagic,
    /// Protocol version is not supported.
    UnsupportedVersion(u16),
    /// Unknown message kind tag.
    UnknownKind(u8),
    /// Trailing unread bytes after a valid payload.
    TrailingBytes,
    /// Malformed payload field (e.g., invalid UTF-8 or truncated string).
    MalformedPayload,
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "invalid IPC frame length"),
            Self::InvalidMagic => write!(f, "invalid IPC magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported IPC version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown IPC message kind {k}"),
            Self::TrailingBytes => write!(f, "unexpected trailing bytes in IPC frame"),
            Self::MalformedPayload => write!(f, "malformed IPC payload"),
        }
    }
}

impl std::error::Error for IpcError {}

/// Physical screen bounding rectangle of a target application window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowRect {
    /// Left coordinate in physical screen pixels.
    pub x: i32,
    /// Top coordinate in physical screen pixels.
    pub y: i32,
    /// Width in physical screen pixels.
    pub width: i32,
    /// Height in physical screen pixels.
    pub height: i32,
}

/// Visibility state of the tracked target application window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowVisibility {
    /// Target window is visible and in the foreground.
    Visible,
    /// Target window was minimized.
    Minimized,
    /// Target window was hidden or closed.
    Hidden,
    /// Another window took foreground focus.
    Unfocused,
}

/// Dynamic window-bounds and visibility update sent from `applock-agent` to `applock-lockui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayUpdate {
    /// Per-message random nonce.
    pub nonce: [u8; 16],
    /// Current target window bounding rectangle.
    pub rect: WindowRect,
    /// Current target window visibility state.
    pub visibility: WindowVisibility,
}

impl OverlayUpdate {
    /// Encodes this overlay update into a bounded binary frame.
    ///
    /// # Errors
    /// Returns `IpcError::InvalidLength` if the encoded frame exceeds `MAX_MESSAGE_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, IpcError> {
        let mut out = Vec::with_capacity(HEADER_LEN + 17);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        out.push(10);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.rect.x.to_le_bytes());
        out.extend_from_slice(&self.rect.y.to_le_bytes());
        out.extend_from_slice(&self.rect.width.to_le_bytes());
        out.extend_from_slice(&self.rect.height.to_le_bytes());
        let vis_tag = match self.visibility {
            WindowVisibility::Visible => 0_u8,
            WindowVisibility::Minimized => 1_u8,
            WindowVisibility::Hidden => 2_u8,
            WindowVisibility::Unfocused => 3_u8,
        };
        out.push(vis_tag);
        if out.len() > MAX_MESSAGE_BYTES {
            return Err(IpcError::InvalidLength);
        }
        Ok(out)
    }

    /// Decodes an `OverlayUpdate` with strict header, payload length, and trailing-byte checks.
    ///
    /// # Errors
    /// Returns `IpcError` if the frame is malformed, oversized, or has an unknown kind/tag.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcError> {
        let (kind, nonce, rest) = parse_header(bytes)?;
        if kind != 10 {
            return Err(IpcError::UnknownKind(kind));
        }
        if rest.len() != 17 {
            return Err(if rest.len() > 17 {
                IpcError::TrailingBytes
            } else {
                IpcError::MalformedPayload
            });
        }
        let x = i32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let y = i32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]);
        let width = i32::from_le_bytes([rest[8], rest[9], rest[10], rest[11]]);
        let height = i32::from_le_bytes([rest[12], rest[13], rest[14], rest[15]]);
        let visibility = match rest[16] {
            0 => WindowVisibility::Visible,
            1 => WindowVisibility::Minimized,
            2 => WindowVisibility::Hidden,
            3 => WindowVisibility::Unfocused,
            Request::QueryPidUnlocked { nonce, pid, app_id } => {
            out.push(46);
            out.extend_from_slice(nonce);
            out.extend_from_slice(&pid.to_le_bytes());
            write_bytes(out, app_id.as_bytes())?;
        }
        _ => return Err(IpcError::MalformedPayload),
        };
        Ok(Self {
            nonce,
            rect: WindowRect {
                x,
                y,
                width,
                height,
            },
            visibility,
        })
    }
}

/// Request sent from `applock-agent`, `applock-lockui`, or `applock-manager` to `applock-service`.
#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    /// Health check ping.
    Ping {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Ask the service whether an executable path is currently locked.
    QueryAppLocked {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Normalized executable path or package family name.
        app_id: String,
    },
    /// Submit a credential attempt for verification by the service.
    VerifyCredential {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target frozen process ID (0 if verifying for Manager access).
        target_pid: u32,
        /// Plaintext attempt bytes (redacted in `Debug` output).
        secret: Vec<u8>,
    },
    /// List currently locked app IDs (Manager UI).
    ListLockedApps {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Enable or disable lock for a specific app ID (Manager UI).
    SetAppLocked {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Normalized executable name (e.g. `notepad.exe`).
        app_id: String,
        /// `true` to lock, `false` to unlock.
        locked: bool,
    },
    /// Change the master PIN/password after verifying the current one.
    ChangePin {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Current PIN/password bytes (redacted in `Debug` output).
        current_secret: Vec<u8>,
        /// New PIN/password bytes (redacted in `Debug` output).
        new_secret: Vec<u8>,
    },
    /// Set per-app locking mode (`grace_seconds == 0` for Always, `> 0` for Grace).
    SetAppMode {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Normalized app identifier.
        app_id: String,
        /// Grace window in seconds (`0` = always ask).
        grace_seconds: u64,
    },
    /// List locked apps along with their configured grace seconds.
    ListAppModes {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Fetch recent local activity log entries.
    ListActivityLog {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Maximum number of entries to return.
        limit: u16,
    },
    /// Clear the local activity log.
    ClearActivityLog {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Query whether a master PIN/password has been configured yet.
    HasCredential {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Configure the initial PIN/password during first-run setup (only when none is set).
    SetupInitialCredential {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Initial PIN/password bytes (redacted in `Debug` output).
        secret: Vec<u8>,
    },
    /// Terminate a frozen target app (and its pending helper PIDs) after Cancel or 3 failed tries.
    CancelLock {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target frozen process ID.
        target_pid: u32,
    },
    /// List configured locked folders and files.
    ListLockedPaths {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Lock a folder or file with Quick Lock (NTFS Deny + Hidden).
    LockPath {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target file or directory path.
        path: String,
    },
    /// Unlock a locked folder or file after verifying the master credential.
    UnlockPath {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target file or directory path.
        path: String,
        /// Plaintext credential bytes (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Unlock (if locked) and remove a folder/file entry from the list.
    RemoveLockedPath {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target file or directory path.
        path: String,
        /// Plaintext credential bytes (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Emergency action: unlock all currently locked folder/file entries.
    UnlockAllPaths {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Plaintext credential bytes (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Lock a folder or file path and return classified failure diagnostics.
    LockPathDetailed {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target file or folder path (UTF-8).
        path: String,
    },
    /// Repair stale/broken vault lock entries after verifying the credential.
    RepairLockedPaths {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Plaintext credential bytes (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Lock or hide a path explicitly (`hidden_mode = true` hides from Explorer + locks ACL).
    LockPathWithMode {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target file or folder path (UTF-8).
        path: String,
        /// `true` for Hidden section, `false` for Folders lock-only section.
        hidden_mode: bool,
    },
    /// List configured vault items including `hidden_mode`.
    ListVaultPaths {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Unlock or unhide all entries matching `hidden_mode` after verifying credential.
    UnlockAllVaultMode {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target mode (`false` = Folders, `true` = Hidden).
        hidden_mode: bool,
        /// Plaintext credential bytes (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Repair entries matching `hidden_mode` after verifying credential.
    RepairVaultMode {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target mode (`false` = Folders, `true` = Hidden).
        hidden_mode: bool,
        /// Plaintext credential bytes (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Append one sanitized diagnostic JSON line from `applock-agent`.
    LogDiagnostic {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Single JSON-line diagnostic record (`<= 2048` bytes).
        entry_json: String,
    },
    /// Clear all active unlocked app instances and grace windows (e.g. Windows lock or sleep).
    InvalidateLocks {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Query from `applock-service` (as SYSTEM) whether `pid` is still alive.
    QueryPidAlive {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target process ID.
        pid: u32,
    },
    /// Notify `applock-service` that an unlocked app instance closed/minimized (`Always` mode).
    RelockInstance {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Normalized app ID.
        app_id: String,
        /// Instance root PID (`0` to relock all instances of `app_id`).
        pid: u32,
    },
    /// Update auto-relock policy (`0` = window close, `1|5|15|30|60` = mins, `65535` = never) for a vault path.
    SetPathRelockPolicy {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target file or folder path (UTF-8).
        path: String,
        /// Validated relock policy code.
        relock_code: u16,
    },
    /// Relock an already-registered unlocked folder/file immediately (no credential needed to lock).
    RelockPathNow {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target file or folder path (UTF-8).
        path: String,
    },
    /// Request a single-use 60-second Windows Hello challenge nonce (`kind = 31`).
    HelloBegin {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Frozen process ID (`0` when unlocking `AppLock` Manager or vault session).
        target_pid: u32,
    },
    /// Submit signed Hello challenge or explicit cancel/device-error outcome (`kind = 32`).
    HelloComplete {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Frozen process ID (`0` for Manager/vault).
        target_pid: u32,
        /// 32-byte server challenge returned by `HelloChallenge`.
        challenge: [u8; 32],
        /// Algorithm tag (`1 = RsaPkcs1Sha256`, `2 = RsaPssSha256`).
        algorithm: u8,
        /// Outcome (`0 = Signed`, `1 = CancelledOrDeviceError`).
        outcome_tag: u8,
        /// Signature bytes when `outcome_tag == 0` (must be empty when cancelled/error).
        signature: Vec<u8>,
    },
    /// Register a Windows Hello public key (`BCRYPT_RSAPUBLIC_BLOB`) for the calling user (`kind = 33`).
    HelloRegister {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Master password/PIN required to authorize registration (redacted in `Debug`).
        secret: Vec<u8>,
        /// Algorithm tag (`1 = RsaPkcs1Sha256`, `2 = RsaPssSha256`).
        algorithm: u8,
        /// Public key formatted as CNG `BCRYPT_RSAPUBLIC_BLOB` (`<= 2048` bytes).
        public_key_blob: Vec<u8>,
    },
    /// Revoke the calling user's Windows Hello registration (`kind = 34`).
    HelloRevoke {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Master password/PIN required to revoke registration (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Query Windows Hello registration status for the calling user SID (`kind = 35`).
    HelloStatus {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Enable or disable Windows Hello auto-prompt on lock popup open (`kind = 36`, requires password/PIN).
    HelloSetAutoPrompt {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Master password/PIN required to change setting (redacted in `Debug`).
        secret: Vec<u8>,
        /// Whether Windows Hello should start automatically when the lock popup opens.
        enabled: bool,
    },
    /// Require master password/PIN (skip Windows Hello) for an app (`kind = 37`).
    SetAppRequirePassword {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Normalized app ID (executable name or package prefix).
        app_id: String,
        /// Whether Windows Hello is skipped for this app.
        require_password_only: bool,
    },
    /// Require master password/PIN (skip Windows Hello) for a vault folder/file (`kind = 38`).
    SetPathRequirePassword {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Canonical filesystem path.
        path: String,
        /// Whether Windows Hello is skipped for this item.
        require_password_only: bool,
    },
    /// Query app IDs configured with `require_password_only = true` (`kind = 39`, replies `LockedApps`).
    ListAppPasswordPolicies {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Check whether Windows Hello unlock is permitted for a target PID or vault path (`kind = 40`).
    CanHelloUnlock {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target process ID (`0` when querying a vault path or generic gate).
        target_pid: u32,
        /// Target canonical path (empty when querying a process PID).
        path: String,
    },
    /// Unlock a locked/hidden vault path using a signed Windows Hello challenge (`kind = 41`).
    HelloUnlockPath {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Target canonical path.
        path: String,
        /// Matching 32-byte challenge nonce issued by `HelloBegin`.
        challenge: [u8; 32],
        /// Signature algorithm tag (`1 = PKCS1-SHA256`, `2 = PSS-SHA256`).
        algorithm: u8,
        /// Outcome tag (`0 = Signed`, `1 = Cancelled/DeviceError`).
        outcome_tag: u8,
        /// Signature bytes (empty when cancelled/errored; redacted in `Debug`).
        signature: Vec<u8>,
    },
    /// Request recent non-secret Windows Hello diagnostic records (`kind = 42`, replies `DiagnosticLines`).
    ListHelloDiagnostics {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Request all protected apps with their current lock/unlock enabled status (`kind = 43`).
    ListProtectedAppsStatus {
        /// Per-request random nonce.
        nonce: [u8; 16],
    },
    /// Lock or unlock all currently protected apps in one atomic service operation (`kind = 44`).
    BulkSetProtectedApps {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// `true` to lock all protected apps (no secret needed), `false` to unlock all protected apps.
        locked: bool,
        /// Master credential bytes required when `locked == false` (redacted in `Debug`).
        secret: Vec<u8>,
    },
    /// Unlock all currently protected apps using a signed Windows Hello challenge (`kind = 45`).
    HelloBulkUnlockApps {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Matching 32-byte challenge nonce issued by `HelloBegin`.
        challenge: [u8; 32],
        /// Signature algorithm tag (`1 = PKCS1-SHA256`, `2 = PSS-SHA256`).
        algorithm: u8,
        /// Outcome tag (`0 = Signed`, `1 = Cancelled/DeviceError`).
        outcome_tag: u8,
        /// Signature bytes (empty when cancelled/errored; redacted in `Debug`).
        signature: Vec<u8>,
    },
    /// Query whether a specific running process ID (or its unlocked tree/sibling) still requires locking (`kind = 46`).
    QueryPidUnlocked {
        /// Per-request random nonce.
        nonce: [u8; 16],
        /// Process ID observed by agent/ETW.
        pid: u32,
        /// Lowercase app executable name or UWP package prefix.
        app_id: String,
    },
}

/// Outcome tag on `HelloComplete`: cryptographic signature submitted.
pub const HELLO_OUTCOME_SIGNED: u8 = 0;
/// Outcome tag on `HelloComplete`: user cancelled or hardware unavailable (no lockout increment).
pub const HELLO_OUTCOME_CANCELLED_OR_ERROR: u8 = 1;
/// Maximum allowed Windows Hello CNG public key blob length in IPC frames.
pub const HELLO_MAX_KEY_BLOB_BYTES: usize = 2048;
/// Maximum allowed Windows Hello RSA signature length in IPC frames.
pub const HELLO_MAX_SIG_BYTES: usize = 1024;

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ping { nonce } => f.debug_struct("Ping").field("nonce", nonce).finish(),
            Self::QueryAppLocked { nonce, app_id } => f
                .debug_struct("QueryAppLocked")
                .field("nonce", nonce)
                .field("app_id", app_id)
                .finish(),
            Self::VerifyCredential {
                nonce, target_pid, ..
            } => f
                .debug_struct("VerifyCredential")
                .field("nonce", nonce)
                .field("target_pid", target_pid)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::ListLockedApps { nonce } => f
                .debug_struct("ListLockedApps")
                .field("nonce", nonce)
                .finish(),
            Self::SetAppLocked {
                nonce,
                app_id,
                locked,
            } => f
                .debug_struct("SetAppLocked")
                .field("nonce", nonce)
                .field("app_id", app_id)
                .field("locked", locked)
                .finish(),
            Self::ChangePin { nonce, .. } => f
                .debug_struct("ChangePin")
                .field("nonce", nonce)
                .field("current_secret", &"[REDACTED]")
                .field("new_secret", &"[REDACTED]")
                .finish(),
            Self::SetAppMode {
                nonce,
                app_id,
                grace_seconds,
            } => f
                .debug_struct("SetAppMode")
                .field("nonce", nonce)
                .field("app_id", app_id)
                .field("grace_seconds", grace_seconds)
                .finish(),
            Self::ListAppModes { nonce } => f
                .debug_struct("ListAppModes")
                .field("nonce", nonce)
                .finish(),
            Self::ListActivityLog { nonce, limit } => f
                .debug_struct("ListActivityLog")
                .field("nonce", nonce)
                .field("limit", limit)
                .finish(),
            Self::ClearActivityLog { nonce } => f
                .debug_struct("ClearActivityLog")
                .field("nonce", nonce)
                .finish(),
            Self::HasCredential { nonce } => f
                .debug_struct("HasCredential")
                .field("nonce", nonce)
                .finish(),
            Self::SetupInitialCredential { nonce, .. } => f
                .debug_struct("SetupInitialCredential")
                .field("nonce", nonce)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::CancelLock { nonce, target_pid } => f
                .debug_struct("CancelLock")
                .field("nonce", nonce)
                .field("target_pid", target_pid)
                .finish(),
            other => fmt_vault_request(other, f),
        }
    }
}

fn fmt_vault_request(req: &Request, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match req {
        Request::ListLockedPaths { nonce } => f
            .debug_struct("ListLockedPaths")
            .field("nonce", nonce)
            .finish(),
        Request::LockPath { nonce, path } => f
            .debug_struct("LockPath")
            .field("nonce", nonce)
            .field("path", path)
            .finish(),
        Request::UnlockPath { nonce, path, .. } => f
            .debug_struct("UnlockPath")
            .field("nonce", nonce)
            .field("path", path)
            .field("secret", &"[REDACTED]")
            .finish(),
        Request::RemoveLockedPath { nonce, path, .. } => f
            .debug_struct("RemoveLockedPath")
            .field("nonce", nonce)
            .field("path", path)
            .field("secret", &"[REDACTED]")
            .finish(),
        Request::UnlockAllPaths { nonce, .. } => f
            .debug_struct("UnlockAllPaths")
            .field("nonce", nonce)
            .field("secret", &"[REDACTED]")
            .finish(),
        Request::LockPathDetailed { nonce, path } => f
            .debug_struct("LockPathDetailed")
            .field("nonce", nonce)
            .field("path", path)
            .finish(),
        Request::RepairLockedPaths { nonce, .. } => f
            .debug_struct("RepairLockedPaths")
            .field("nonce", nonce)
            .field("secret", &"[REDACTED]")
            .finish(),
        Request::LockPathWithMode {
            nonce,
            path,
            hidden_mode,
        } => f
            .debug_struct("LockPathWithMode")
            .field("nonce", nonce)
            .field("path", path)
            .field("hidden_mode", hidden_mode)
            .finish(),
        Request::ListVaultPaths { nonce } => f
            .debug_struct("ListVaultPaths")
            .field("nonce", nonce)
            .finish(),
        Request::UnlockAllVaultMode {
            nonce, hidden_mode, ..
        } => f
            .debug_struct("UnlockAllVaultMode")
            .field("nonce", nonce)
            .field("hidden_mode", hidden_mode)
            .field("secret", &"[REDACTED]")
            .finish(),
        Request::RepairVaultMode {
            nonce, hidden_mode, ..
        } => f
            .debug_struct("RepairVaultMode")
            .field("nonce", nonce)
            .field("hidden_mode", hidden_mode)
            .field("secret", &"[REDACTED]")
            .finish(),
        other => fmt_extra_request(other, f),
    }
}

fn fmt_extra_request(req: &Request, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match req {
        Request::LogDiagnostic { nonce, entry_json } => f
            .debug_struct("LogDiagnostic")
            .field("nonce", nonce)
            .field("len", &entry_json.len())
            .finish(),
        Request::InvalidateLocks { nonce } => f
            .debug_struct("InvalidateLocks")
            .field("nonce", nonce)
            .finish(),
        Request::QueryPidAlive { nonce, pid } => f
            .debug_struct("QueryPidAlive")
            .field("nonce", nonce)
            .field("pid", pid)
            .finish(),
        Request::RelockInstance { nonce, app_id, pid } => f
            .debug_struct("RelockInstance")
            .field("nonce", nonce)
            .field("app_id", app_id)
            .field("pid", pid)
            .finish(),
        Request::SetPathRelockPolicy {
            nonce,
            path,
            relock_code,
        } => f
            .debug_struct("SetPathRelockPolicy")
            .field("nonce", nonce)
            .field("path", path)
            .field("relock_code", relock_code)
            .finish(),
        Request::RelockPathNow { nonce, path } => f
            .debug_struct("RelockPathNow")
            .field("nonce", nonce)
            .field("path", path)
            .finish(),
        other => fmt_hello_and_policy_request(other, f),
    }
}

fn fmt_hello_and_policy_request(req: &Request, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match req {
        Request::HelloBegin { nonce, target_pid } => f
            .debug_struct("HelloBegin")
            .field("nonce", nonce)
            .field("target_pid", target_pid)
            .finish(),
        Request::HelloComplete {
            nonce,
            target_pid,
            algorithm,
            outcome_tag,
            signature,
            ..
        } => f
            .debug_struct("HelloComplete")
            .field("nonce", nonce)
            .field("target_pid", target_pid)
            .field("algorithm", algorithm)
            .field("outcome_tag", outcome_tag)
            .field("signature_len", &signature.len())
            .finish(),
        Request::HelloRegister {
            nonce,
            algorithm,
            public_key_blob,
            ..
        } => f
            .debug_struct("HelloRegister")
            .field("nonce", nonce)
            .field("secret", &"[REDACTED]")
            .field("algorithm", algorithm)
            .field("key_len", &public_key_blob.len())
            .finish(),
        Request::HelloRevoke { nonce, .. } => f
            .debug_struct("HelloRevoke")
            .field("nonce", nonce)
            .field("secret", &"[REDACTED]")
            .finish(),
        Request::HelloStatus { nonce } => {
            f.debug_struct("HelloStatus").field("nonce", nonce).finish()
        }
        Request::HelloSetAutoPrompt { nonce, enabled, .. } => f
            .debug_struct("HelloSetAutoPrompt")
            .field("nonce", nonce)
            .field("secret", &"[REDACTED]")
            .field("enabled", enabled)
            .finish(),
        Request::SetAppRequirePassword {
            nonce,
            app_id,
            require_password_only,
        } => f
            .debug_struct("SetAppRequirePassword")
            .field("nonce", nonce)
            .field("app_id", app_id)
            .field("require_password_only", require_password_only)
            .finish(),
        Request::SetPathRequirePassword {
            nonce,
            path,
            require_password_only,
        } => f
            .debug_struct("SetPathRequirePassword")
            .field("nonce", nonce)
            .field("path", path)
            .field("require_password_only", require_password_only)
            .finish(),
        Request::CanHelloUnlock {
            nonce,
            target_pid,
            path,
        } => f
            .debug_struct("CanHelloUnlock")
            .field("nonce", nonce)
            .field("target_pid", target_pid)
            .field("path", path)
            .finish(),
        Request::HelloUnlockPath {
            nonce,
            path,
            algorithm,
            outcome_tag,
            signature,
            ..
        } => f
            .debug_struct("HelloUnlockPath")
            .field("nonce", nonce)
            .field("path", path)
            .field("algorithm", algorithm)
            .field("outcome_tag", outcome_tag)
            .field("signature_len", &signature.len())
            .finish(),
        other => fmt_hello_diag_request(other, f),
    }
}

fn fmt_hello_diag_request(req: &Request, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match req {
        Request::ListAppPasswordPolicies { nonce } => f
            .debug_struct("ListAppPasswordPolicies")
            .field("nonce", nonce)
            .finish(),
        Request::ListHelloDiagnostics { nonce } => f
            .debug_struct("ListHelloDiagnostics")
            .field("nonce", nonce)
            .finish(),
        Request::ListProtectedAppsStatus { nonce } => f
            .debug_struct("ListProtectedAppsStatus")
            .field("nonce", nonce)
            .finish(),
        Request::BulkSetProtectedApps { nonce, locked, .. } => f
            .debug_struct("BulkSetProtectedApps")
            .field("nonce", nonce)
            .field("locked", locked)
            .field("secret", &"[REDACTED]")
            .finish(),
        Request::HelloBulkUnlockApps {
            nonce,
            algorithm,
            outcome_tag,
            signature,
            ..
        } => f
            .debug_struct("HelloBulkUnlockApps")
            .field("nonce", nonce)
            .field("algorithm", algorithm)
            .field("outcome_tag", outcome_tag)
            .field("signature_len", &signature.len())
            .finish(),
        Request::QueryPidUnlocked { nonce, pid, app_id } => f
            .debug_struct("QueryPidUnlocked")
            .field("nonce", nonce)
            .field("pid", pid)
            .field("app_id", app_id)
            .finish(),
        _ => Ok(()),
    }
}

/// Validates an IPC/vault relock policy code (`0` allowed only when `is_dir` is `true`).
#[must_use]
pub const fn is_valid_relock_code(code: u16, is_dir: bool) -> bool {
    match code {
        0 => is_dir,
        1 | 5 | 15 | 30 | 60 | u16::MAX => true,
        _ => false,
    }
}

/// Per-item unlock policy returned by `ListVaultPaths`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultUnlockPolicy {
    /// Windows Hello (if configured) or password/PIN may unlock this item.
    #[default]
    AllowHello,
    /// Skip Windows Hello and always require password/PIN for this item.
    PasswordOnly,
}

impl VaultUnlockPolicy {
    /// Converts a boolean flag into a `VaultUnlockPolicy`.
    #[must_use]
    pub const fn from_bool(password_only: bool) -> Self {
        if password_only {
            Self::PasswordOnly
        } else {
            Self::AllowHello
        }
    }

    /// Returns `true` when Windows Hello is disabled for this item.
    #[must_use]
    pub const fn is_password_only(self) -> bool {
        matches!(self, Self::PasswordOnly)
    }
}

/// Mode-aware vault path entry returned by `ListVaultPaths`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPathInfo {
    /// Canonical filesystem path.
    pub path: String,
    /// `true` if directory, `false` if regular file.
    pub is_dir: bool,
    /// `true` when protection is active (`Locked` or `Hidden`).
    pub locked: bool,
    /// `true` when entry belongs to Hidden tab, `false` for Folders tab.
    pub hidden_mode: bool,
    /// Auto-relock code (`0` = window close, `1|5|15|30|60` = mins, `65535` = never).
    pub relock_code: u16,
    /// Whether Windows Hello is allowed or password/PIN is strictly required.
    pub unlock_policy: VaultUnlockPolicy,
    /// Empty if healthy; otherwise the sanitized failure reason from the last auto-relock attempt.
    pub relock_error: String,
}

/// Response sent from `applock-service` back to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// Reply to `Ping`.
    Pong {
        /// Matching request nonce.
        nonce: [u8; 16],
    },
    /// Reply to `QueryAppLocked`.
    AppLockStatus {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// `true` if the app must be locked right now.
        locked: bool,
    },
    /// Reply to `VerifyCredential` and `ChangePin`.
    CredentialResult {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// `true` if the credential was accepted.
        allowed: bool,
        /// Remaining lockout wait in seconds (`0` if not locked out).
        lockout_remaining_secs: u64,
    },
    /// Reply to `ListLockedApps`.
    LockedApps {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Currently locked app IDs.
        apps: Vec<String>,
    },
    /// Reply to `ListAppModes`.
    AppModes {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Pairs of `(app_id, grace_seconds)`.
        apps: Vec<(String, u64)>,
    },
    /// Reply to `ListActivityLog`.
    ActivityLogEntries {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Tuples of `(timestamp_unix_secs, kind, target, result)`.
        entries: Vec<(u64, String, String, String)>,
    },
    /// Reply to `HasCredential`.
    CredentialStatus {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// `true` if a credential is already configured (or tamper-locked).
        configured: bool,
    },
    /// Reply to `ListLockedPaths`.
    LockedPaths {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Tuples of `(path, is_dir, locked)`.
        paths: Vec<(String, bool, bool)>,
    },
    /// Service-to-agent event when ETW freezes a newly launched locked app.
    LockEvent {
        /// Per-event random nonce.
        nonce: [u8; 16],
        /// Frozen process ID.
        pid: u32,
        /// Normalized executable name (e.g. `notepad.exe`).
        app_id: String,
    },
    /// Generic acknowledgement (`SetAppLocked`).
    Ack {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// `true` if the operation succeeded.
        ok: bool,
    },
    /// Detailed vault operation result (classified reason + Win32 error code).
    VaultStatus {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Whether the operation succeeded.
        ok: bool,
        /// Win32 error code (`0` on success).
        win32_code: u32,
        /// Stable ASCII reason tag (never includes secrets or internal paths).
        reason_tag: String,
        /// Count of repaired/unlocked entries (for repair/bulk actions).
        repaired_count: u32,
    },
    /// Reply to `ListVaultPaths` including `hidden_mode`.
    VaultPaths {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Vault entries.
        entries: Vec<VaultPathInfo>,
    },
    /// Challenge issued in response to `HelloBegin` (`kind = 113`).
    HelloChallenge {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Single-use 32-byte OS-CSPRNG challenge.
        challenge: [u8; 32],
        /// Challenge validity window in seconds (default `60`).
        expires_in_secs: u16,
        /// Registered key algorithm (`1 = PKCS1-SHA256`, `2 = PSS-SHA256`).
        algorithm: u8,
    },
    /// Windows Hello status summary for the calling user (`kind = 114`).
    HelloStatusInfo {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// `true` when an active registration exists for this Windows user SID.
        registered: bool,
        /// `true` when registration existed previously and is currently revoked.
        revoked: bool,
        /// Creation Unix timestamp in seconds (`0` if never registered).
        created_unix_secs: u64,
        /// Registered algorithm tag (`0` if unregistered).
        algorithm: u8,
        /// Whether Windows Hello auto-starts when the lock popup opens (`v8+`).
        auto_prompt: bool,
    },
    /// Bounded non-secret recent diagnostic lines for Windows Hello (`kind = 115`).
    DiagnosticLines {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Sanitized diagnostic records (zero secrets).
        lines: Vec<String>,
    },
    /// Reply to `ListProtectedAppsStatus` (`kind = 116`).
    ProtectedAppsStatus {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// Sorted protected apps as `(app_id, enabled)`.
        apps: Vec<(String, bool)>,
    },
    /// Reply to `BulkSetProtectedApps` and `HelloBulkUnlockApps` (`kind = 117`).
    BulkAppsResult {
        /// Matching request nonce.
        nonce: [u8; 16],
        /// `true` if authorized and completed (see `failed_apps` for partial failures).
        ok: bool,
        /// Remaining lockout wait in seconds (`0` if not locked out).
        lockout_remaining_secs: u64,
        /// Number of protected apps that changed state or succeeded.
        changed_count: u32,
        /// App IDs that failed during the bulk operation, if any.
        failed_apps: Vec<String>,
    },
    /// Generic protocol/validation error (never reveals internals).
    Error {
        /// Matching request nonce (or zeroes if unparseable).
        nonce: [u8; 16],
        /// Stable numeric error code.
        code: u16,
    },
}

impl Request {
    /// Encodes this request into a bounded binary frame.
    ///
    /// # Errors
    /// Returns `IpcError::InvalidLength` if the encoded frame would exceed `MAX_MESSAGE_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, IpcError> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        match self {
            Self::Ping { nonce } => {
                out.push(1);
                out.extend_from_slice(nonce);
            }
            Self::QueryAppLocked { nonce, app_id } => {
                out.push(2);
                out.extend_from_slice(nonce);
                write_bytes(&mut out, app_id.as_bytes())?;
            }
            Self::VerifyCredential {
                nonce,
                target_pid,
                secret,
            } => {
                out.push(3);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&target_pid.to_le_bytes());
                write_bytes(&mut out, secret)?;
            }
            Self::ListLockedApps { nonce } => {
                out.push(4);
                out.extend_from_slice(nonce);
            }
            Self::SetAppLocked {
                nonce,
                app_id,
                locked,
            } => {
                out.push(5);
                out.extend_from_slice(nonce);
                write_bytes(&mut out, app_id.as_bytes())?;
                out.push(u8::from(*locked));
            }
            Self::ChangePin {
                nonce,
                current_secret,
                new_secret,
            } => {
                out.push(6);
                out.extend_from_slice(nonce);
                write_bytes(&mut out, current_secret)?;
                write_bytes(&mut out, new_secret)?;
            }
            Self::SetAppMode {
                nonce,
                app_id,
                grace_seconds,
            } => {
                out.push(7);
                out.extend_from_slice(nonce);
                write_bytes(&mut out, app_id.as_bytes())?;
                out.extend_from_slice(&grace_seconds.to_le_bytes());
            }
            Self::ListAppModes { nonce } => {
                out.push(8);
                out.extend_from_slice(nonce);
            }
            Self::ListActivityLog { nonce, limit } => {
                out.push(9);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&limit.to_le_bytes());
            }
            Self::ClearActivityLog { nonce } => {
                out.push(10);
                out.extend_from_slice(nonce);
            }
            Self::HasCredential { nonce } => {
                out.push(11);
                out.extend_from_slice(nonce);
            }
            Self::SetupInitialCredential { nonce, secret } => {
                out.push(12);
                out.extend_from_slice(nonce);
                write_bytes(&mut out, secret)?;
            }
            Self::CancelLock { nonce, target_pid } => {
                out.push(13);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&target_pid.to_le_bytes());
            }
            other => other.encode_vault_body(&mut out)?,
        }
        if out.len() > MAX_MESSAGE_BYTES {
            return Err(IpcError::InvalidLength);
        }
        Ok(out)
    }

    fn encode_vault_body(&self, out: &mut Vec<u8>) -> Result<(), IpcError> {
        match self {
            Self::ListLockedPaths { nonce } => {
                out.push(14);
                out.extend_from_slice(nonce);
            }
            Self::LockPath { nonce, path } => {
                out.push(15);
                out.extend_from_slice(nonce);
                write_bytes(out, path.as_bytes())?;
            }
            Self::UnlockPath {
                nonce,
                path,
                secret,
            } => {
                out.push(16);
                out.extend_from_slice(nonce);
                write_bytes(out, path.as_bytes())?;
                write_bytes(out, secret)?;
            }
            Self::RemoveLockedPath {
                nonce,
                path,
                secret,
            } => {
                out.push(17);
                out.extend_from_slice(nonce);
                write_bytes(out, path.as_bytes())?;
                write_bytes(out, secret)?;
            }
            Self::UnlockAllPaths { nonce, secret } => {
                out.push(18);
                out.extend_from_slice(nonce);
                write_bytes(out, secret)?;
            }
            Self::LockPathDetailed { nonce, path } => {
                out.push(19);
                out.extend_from_slice(nonce);
                write_bytes(out, path.as_bytes())?;
            }
            Self::RepairLockedPaths { nonce, secret } => {
                out.push(20);
                out.extend_from_slice(nonce);
                write_bytes(out, secret)?;
            }
            Self::LockPathWithMode {
                nonce,
                path,
                hidden_mode,
            } => {
                out.push(21);
                out.extend_from_slice(nonce);
                out.push(u8::from(*hidden_mode));
                write_bytes(out, path.as_bytes())?;
            }
            Self::ListVaultPaths { nonce } => {
                out.push(22);
                out.extend_from_slice(nonce);
            }
            Self::UnlockAllVaultMode {
                nonce,
                hidden_mode,
                secret,
            } => {
                out.push(23);
                out.extend_from_slice(nonce);
                out.push(u8::from(*hidden_mode));
                write_bytes(out, secret)?;
            }
            Self::RepairVaultMode {
                nonce,
                hidden_mode,
                secret,
            } => {
                out.push(24);
                out.extend_from_slice(nonce);
                out.push(u8::from(*hidden_mode));
                write_bytes(out, secret)?;
            }
            other => return other.encode_diag_and_instance_body(out),
        }
        Ok(())
    }

    fn encode_diag_and_instance_body(&self, out: &mut Vec<u8>) -> Result<(), IpcError> {
        match self {
            Self::LogDiagnostic { nonce, entry_json } => {
                if entry_json.len() > 2048 || entry_json.contains(['\r', '\n']) {
                    return Err(IpcError::MalformedPayload);
                }
                out.push(25);
                out.extend_from_slice(nonce);
                write_bytes(out, entry_json.as_bytes())?;
            }
            Self::InvalidateLocks { nonce } => {
                out.push(26);
                out.extend_from_slice(nonce);
            }
            Self::QueryPidAlive { nonce, pid } => {
                out.push(27);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&pid.to_le_bytes());
            }
            Self::RelockInstance { nonce, app_id, pid } => {
                out.push(28);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&pid.to_le_bytes());
                write_bytes(out, app_id.as_bytes())?;
            }
            Self::SetPathRelockPolicy {
                nonce,
                path,
                relock_code,
            } => {
                if !is_valid_relock_code(*relock_code, true) {
                    return Err(IpcError::MalformedPayload);
                }
                out.push(29);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&relock_code.to_le_bytes());
                write_bytes(out, path.as_bytes())?;
            }
            Self::RelockPathNow { nonce, path } => {
                out.push(30);
                out.extend_from_slice(nonce);
                write_bytes(out, path.as_bytes())?;
            }
            _ => return self.encode_hello_body(out),
        }
        Ok(())
    }

    fn encode_hello_body(&self, out: &mut Vec<u8>) -> Result<(), IpcError> {
        match self {
            Self::HelloBegin { nonce, target_pid } => {
                out.push(31);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&target_pid.to_le_bytes());
            }
            Self::HelloComplete {
                nonce,
                target_pid,
                challenge,
                algorithm,
                outcome_tag,
                signature,
            } => {
                if !matches!(*algorithm, 1 | 2) || *outcome_tag > HELLO_OUTCOME_CANCELLED_OR_ERROR {
                    return Err(IpcError::MalformedPayload);
                }
                if *outcome_tag == HELLO_OUTCOME_SIGNED
                    && (signature.is_empty() || signature.len() > HELLO_MAX_SIG_BYTES)
                {
                    return Err(IpcError::MalformedPayload);
                }
                if *outcome_tag == HELLO_OUTCOME_CANCELLED_OR_ERROR && !signature.is_empty() {
                    return Err(IpcError::MalformedPayload);
                }
                out.push(32);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&target_pid.to_le_bytes());
                out.extend_from_slice(challenge);
                out.push(*algorithm);
                out.push(*outcome_tag);
                write_bytes(out, signature)?;
            }
            Self::HelloRegister {
                nonce,
                secret,
                algorithm,
                public_key_blob,
            } => {
                if !matches!(*algorithm, 1 | 2)
                    || public_key_blob.len() < 24
                    || public_key_blob.len() > HELLO_MAX_KEY_BLOB_BYTES
                {
                    return Err(IpcError::MalformedPayload);
                }
                out.push(33);
                out.extend_from_slice(nonce);
                write_bytes(out, secret)?;
                out.push(*algorithm);
                write_bytes(out, public_key_blob)?;
            }
            Self::HelloRevoke { nonce, secret } => {
                out.push(34);
                out.extend_from_slice(nonce);
                write_bytes(out, secret)?;
            }
            Self::HelloStatus { nonce } => {
                out.push(35);
                out.extend_from_slice(nonce);
            }
            Self::HelloSetAutoPrompt {
                nonce,
                secret,
                enabled,
            } => {
                out.push(36);
                out.extend_from_slice(nonce);
                write_bytes(out, secret)?;
                out.push(u8::from(*enabled));
            }
            other => encode_hello_policy_body(other, out)?,
        }
        Ok(())
    }

    /// Decodes a `Request` from raw bytes with strict length, version, and trailing-byte checks.
    ///
    /// # Errors
    /// Returns an `IpcError` if the frame is malformed, oversized, or has an unknown version/kind.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcError> {
        let (kind, nonce, rest) = parse_header(bytes)?;
        match kind {
            1 => {
                if !rest.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::Ping { nonce })
            }
            2 => {
                let (raw, tail) = read_bytes(rest)?;
                if !tail.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                let app_id = std::str::from_utf8(raw)
                    .map_err(|_| IpcError::MalformedPayload)?
                    .to_string();
                Ok(Self::QueryAppLocked { nonce, app_id })
            }
            3 => {
                if rest.len() < 4 {
                    return Err(IpcError::MalformedPayload);
                }
                let target_pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let (secret_slice, tail) = read_bytes(&rest[4..])?;
                if !tail.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::VerifyCredential {
                    nonce,
                    target_pid,
                    secret: secret_slice.to_vec(),
                })
            }
            4 => {
                if !rest.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::ListLockedApps { nonce })
            }
            5 => decode_set_app_locked(nonce, rest),
            6 => decode_change_pin(nonce, rest),
            7 => decode_set_app_mode(nonce, rest),
            8 => {
                if !rest.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::ListAppModes { nonce })
            }
            9 => {
                if rest.len() != 2 {
                    return Err(IpcError::MalformedPayload);
                }
                let limit = u16::from_le_bytes([rest[0], rest[1]]);
                Ok(Self::ListActivityLog { nonce, limit })
            }
            10 => {
                if !rest.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::ClearActivityLog { nonce })
            }
            11 => {
                if !rest.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::HasCredential { nonce })
            }
            12 => {
                let (secret_slice, tail) = read_bytes(rest)?;
                if !tail.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::SetupInitialCredential {
                    nonce,
                    secret: secret_slice.to_vec(),
                })
            }
            13 => {
                if rest.len() != 4 {
                    return Err(IpcError::MalformedPayload);
                }
                let target_pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                Ok(Self::CancelLock { nonce, target_pid })
            }
            14..=24 => decode_vault_request(kind, nonce, rest),
            25..=30 => decode_diag_and_instance_request(kind, nonce, rest),
            31..=36 => decode_hello_request(kind, nonce, rest),
            37..=42 => decode_hello_policy_request(kind, nonce, rest),
            43..=46 => decode_bulk_apps_request(kind, nonce, rest),
            other => Err(IpcError::UnknownKind(other)),
        }
    }
}

fn decode_diag_and_instance_request(
    kind: u8,
    nonce: [u8; 16],
    rest: &[u8],
) -> Result<Request, IpcError> {
    match kind {
        25 => {
            let (raw, tail) = read_bytes(rest)?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            if raw.len() > 2048 {
                return Err(IpcError::MalformedPayload);
            }
            let entry_json = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            if entry_json.contains(['\r', '\n']) {
                return Err(IpcError::MalformedPayload);
            }
            Ok(Request::LogDiagnostic { nonce, entry_json })
        }
        26 => {
            if !rest.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::InvalidateLocks { nonce })
        }
        27 => {
            if rest.len() != 4 {
                return Err(IpcError::MalformedPayload);
            }
            let pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            Ok(Request::QueryPidAlive { nonce, pid })
        }
        28 => {
            if rest.len() < 4 {
                return Err(IpcError::MalformedPayload);
            }
            let pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let (raw, tail) = read_bytes(&rest[4..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let app_id = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::RelockInstance { nonce, app_id, pid })
        }
        29 => {
            if rest.len() < 2 {
                return Err(IpcError::MalformedPayload);
            }
            let relock_code = u16::from_le_bytes([rest[0], rest[1]]);
            if !is_valid_relock_code(relock_code, true) {
                return Err(IpcError::MalformedPayload);
            }
            let (raw, tail) = read_bytes(&rest[2..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let path = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::SetPathRelockPolicy {
                nonce,
                path,
                relock_code,
            })
        }
        30 => {
            let (raw, tail) = read_bytes(rest)?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let path = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::RelockPathNow { nonce, path })
        }
        46 => {
            if rest.len() < 4 {
                return Err(IpcError::MalformedPayload);
            }
            let pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let (raw, tail) = read_bytes(&rest[4..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let app_id = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::QueryPidUnlocked { nonce, pid, app_id })
        }
        _ => Err(IpcError::UnknownKind(kind)),
    }
}

fn decode_hello_request(kind: u8, nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    match kind {
        31 => {
            if rest.len() != 4 {
                return Err(IpcError::MalformedPayload);
            }
            let target_pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            Ok(Request::HelloBegin { nonce, target_pid })
        }
        32 => decode_hello_complete(nonce, rest),
        33 => {
            let (secret_slice, tail) = read_bytes(rest)?;
            if tail.is_empty() {
                return Err(IpcError::MalformedPayload);
            }
            let algorithm = tail[0];
            if !matches!(algorithm, 1 | 2) {
                return Err(IpcError::MalformedPayload);
            }
            let (key_slice, end) = read_bytes(&tail[1..])?;
            if !end.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            if key_slice.len() < 24 || key_slice.len() > HELLO_MAX_KEY_BLOB_BYTES {
                return Err(IpcError::MalformedPayload);
            }
            Ok(Request::HelloRegister {
                nonce,
                secret: secret_slice.to_vec(),
                algorithm,
                public_key_blob: key_slice.to_vec(),
            })
        }
        34 => {
            let (secret_slice, tail) = read_bytes(rest)?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::HelloRevoke {
                nonce,
                secret: secret_slice.to_vec(),
            })
        }
        35 => {
            if !rest.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::HelloStatus { nonce })
        }
        36 => {
            let (secret_slice, tail) = read_bytes(rest)?;
            if tail.len() > 1 {
                return Err(IpcError::TrailingBytes);
            }
            if tail.is_empty() || tail[0] > 1 {
                return Err(IpcError::MalformedPayload);
            }
            Ok(Request::HelloSetAutoPrompt {
                nonce,
                secret: secret_slice.to_vec(),
                enabled: tail[0] == 1,
            })
        }
        46 => {
            if rest.len() < 4 {
                return Err(IpcError::MalformedPayload);
            }
            let pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let (raw, tail) = read_bytes(&rest[4..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let app_id = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::QueryPidUnlocked { nonce, pid, app_id })
        }
        _ => Err(IpcError::UnknownKind(kind)),
    }
}

fn encode_hello_policy_body(req: &Request, out: &mut Vec<u8>) -> Result<(), IpcError> {
    match req {
        Request::SetAppRequirePassword {
            nonce,
            app_id,
            require_password_only,
        } => {
            out.push(37);
            out.extend_from_slice(nonce);
            write_bytes(out, app_id.as_bytes())?;
            out.push(u8::from(*require_password_only));
        }
        Request::SetPathRequirePassword {
            nonce,
            path,
            require_password_only,
        } => {
            out.push(38);
            out.extend_from_slice(nonce);
            write_bytes(out, path.as_bytes())?;
            out.push(u8::from(*require_password_only));
        }
        Request::ListAppPasswordPolicies { nonce } => {
            out.push(39);
            out.extend_from_slice(nonce);
        }
        Request::CanHelloUnlock {
            nonce,
            target_pid,
            path,
        } => {
            out.push(40);
            out.extend_from_slice(nonce);
            out.extend_from_slice(&target_pid.to_le_bytes());
            write_bytes(out, path.as_bytes())?;
        }
        Request::HelloUnlockPath {
            nonce,
            path,
            challenge,
            algorithm,
            outcome_tag,
            signature,
        } => {
            if !matches!(*algorithm, 1 | 2)
                || *outcome_tag > HELLO_OUTCOME_CANCELLED_OR_ERROR
                || (*outcome_tag == HELLO_OUTCOME_CANCELLED_OR_ERROR && !signature.is_empty())
                || signature.len() > HELLO_MAX_SIG_BYTES
            {
                return Err(IpcError::MalformedPayload);
            }
            out.push(41);
            out.extend_from_slice(nonce);
            write_bytes(out, path.as_bytes())?;
            out.extend_from_slice(challenge);
            out.push(*algorithm);
            out.push(*outcome_tag);
            write_bytes(out, signature)?;
        }
        Request::ListHelloDiagnostics { nonce } => {
            out.push(42);
            out.extend_from_slice(nonce);
        }
        Request::ListProtectedAppsStatus { .. }
        | Request::BulkSetProtectedApps { .. }
        | Request::HelloBulkUnlockApps { .. }
        | Request::QueryPidUnlocked { .. } => encode_bulk_apps_request(req, out)?,
        Request::QueryPidUnlocked { nonce, pid, app_id } => {
            out.push(46);
            out.extend_from_slice(nonce);
            out.extend_from_slice(&pid.to_le_bytes());
            write_bytes(out, app_id.as_bytes())?;
        }
        _ => return Err(IpcError::MalformedPayload),
    }
    Ok(())
}

fn decode_hello_policy_request(
    kind: u8,
    nonce: [u8; 16],
    rest: &[u8],
) -> Result<Request, IpcError> {
    match kind {
        37 => {
            let (raw, tail) = read_bytes(rest)?;
            if tail.len() > 1 {
                return Err(IpcError::TrailingBytes);
            }
            if tail.is_empty() || tail[0] > 1 {
                return Err(IpcError::MalformedPayload);
            }
            let app_id = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::SetAppRequirePassword {
                nonce,
                app_id,
                require_password_only: tail[0] == 1,
            })
        }
        38 => {
            let (raw, tail) = read_bytes(rest)?;
            if tail.len() > 1 {
                return Err(IpcError::TrailingBytes);
            }
            if tail.is_empty() || tail[0] > 1 {
                return Err(IpcError::MalformedPayload);
            }
            let path = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::SetPathRequirePassword {
                nonce,
                path,
                require_password_only: tail[0] == 1,
            })
        }
        39 => {
            if !rest.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::ListAppPasswordPolicies { nonce })
        }
        40 => {
            if rest.len() < 4 {
                return Err(IpcError::MalformedPayload);
            }
            let target_pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let (raw, tail) = read_bytes(&rest[4..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let path = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::CanHelloUnlock {
                nonce,
                target_pid,
                path,
            })
        }
        41 => decode_hello_unlock_path(nonce, rest),
        42 => {
            if !rest.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::ListHelloDiagnostics { nonce })
        }
        46 => {
            if rest.len() < 4 {
                return Err(IpcError::MalformedPayload);
            }
            let pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let (raw, tail) = read_bytes(&rest[4..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let app_id = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::QueryPidUnlocked { nonce, pid, app_id })
        }
        _ => Err(IpcError::UnknownKind(kind)),
    }
}

fn decode_hello_unlock_path(nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    let (raw_path, after_path) = read_bytes(rest)?;
    let path = std::str::from_utf8(raw_path)
        .map_err(|_| IpcError::MalformedPayload)?
        .to_string();
    if after_path.len() < 34 {
        return Err(IpcError::MalformedPayload);
    }
    let mut challenge = [0_u8; 32];
    challenge.copy_from_slice(&after_path[..32]);
    let algorithm = after_path[32];
    let outcome_tag = after_path[33];
    if !matches!(algorithm, 1 | 2) || outcome_tag > HELLO_OUTCOME_CANCELLED_OR_ERROR {
        return Err(IpcError::MalformedPayload);
    }
    let (sig_slice, tail) = read_bytes(&after_path[34..])?;
    if !tail.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    if (outcome_tag == HELLO_OUTCOME_CANCELLED_OR_ERROR && !sig_slice.is_empty())
        || sig_slice.len() > HELLO_MAX_SIG_BYTES
    {
        return Err(IpcError::MalformedPayload);
    }
    Ok(Request::HelloUnlockPath {
        nonce,
        path,
        challenge,
        algorithm,
        outcome_tag,
        signature: sig_slice.to_vec(),
    })
}

fn decode_hello_complete(nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    if rest.len() < 38 {
        return Err(IpcError::MalformedPayload);
    }
    let target_pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
    let mut challenge = [0_u8; 32];
    challenge.copy_from_slice(&rest[4..36]);
    let algorithm = rest[36];
    let outcome_tag = rest[37];
    if !matches!(algorithm, 1 | 2) || outcome_tag > HELLO_OUTCOME_CANCELLED_OR_ERROR {
        return Err(IpcError::MalformedPayload);
    }
    let (sig_slice, tail) = read_bytes(&rest[38..])?;
    if !tail.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    if outcome_tag == HELLO_OUTCOME_SIGNED
        && (sig_slice.is_empty() || sig_slice.len() > HELLO_MAX_SIG_BYTES)
    {
        return Err(IpcError::MalformedPayload);
    }
    if outcome_tag == HELLO_OUTCOME_CANCELLED_OR_ERROR && !sig_slice.is_empty() {
        return Err(IpcError::MalformedPayload);
    }
    Ok(Request::HelloComplete {
        nonce,
        target_pid,
        challenge,
        algorithm,
        outcome_tag,
        signature: sig_slice.to_vec(),
    })
}

fn decode_mode_secret(nonce: [u8; 16], rest: &[u8], is_repair: bool) -> Result<Request, IpcError> {
    if rest.is_empty() || rest[0] > 1 {
        return Err(IpcError::MalformedPayload);
    }
    let hidden_mode = rest[0] == 1;
    let (secret_slice, tail) = read_bytes(&rest[1..])?;
    if !tail.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    let secret = secret_slice.to_vec();
    if is_repair {
        Ok(Request::RepairVaultMode {
            nonce,
            hidden_mode,
            secret,
        })
    } else {
        Ok(Request::UnlockAllVaultMode {
            nonce,
            hidden_mode,
            secret,
        })
    }
}

fn decode_vault_request(kind: u8, nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    match kind {
        14 => {
            if !rest.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::ListLockedPaths { nonce })
        }
        15 => {
            let (raw, tail) = read_bytes(rest)?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let path = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::LockPath { nonce, path })
        }
        16 => decode_path_and_secret(nonce, rest, false),
        17 => decode_path_and_secret(nonce, rest, true),
        18 => {
            let (secret_slice, tail) = read_bytes(rest)?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::UnlockAllPaths {
                nonce,
                secret: secret_slice.to_vec(),
            })
        }
        19 => {
            let (raw_path, tail) = read_bytes(rest)?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let path = std::str::from_utf8(raw_path)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::LockPathDetailed { nonce, path })
        }
        20 => {
            let (secret_slice, tail) = read_bytes(rest)?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::RepairLockedPaths {
                nonce,
                secret: secret_slice.to_vec(),
            })
        }
        21 => {
            if rest.is_empty() || rest[0] > 1 {
                return Err(IpcError::MalformedPayload);
            }
            let hidden_mode = rest[0] == 1;
            let (raw_path, tail) = read_bytes(&rest[1..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let path = std::str::from_utf8(raw_path)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::LockPathWithMode {
                nonce,
                path,
                hidden_mode,
            })
        }
        22 => {
            if !rest.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::ListVaultPaths { nonce })
        }
        23 => decode_mode_secret(nonce, rest, false),
        24 => decode_mode_secret(nonce, rest, true),
        other => Err(IpcError::UnknownKind(other)),
    }
}

impl Response {
    /// Encodes this response into a bounded binary frame.
    ///
    /// # Errors
    /// Returns `IpcError::InvalidLength` if the encoded frame would exceed `MAX_MESSAGE_BYTES`.
    pub fn encode(&self) -> Result<Vec<u8>, IpcError> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        match self {
            Self::Pong { nonce } => {
                out.push(101);
                out.extend_from_slice(nonce);
            }
            Self::AppLockStatus { nonce, locked } => {
                out.push(102);
                out.extend_from_slice(nonce);
                out.push(u8::from(*locked));
            }
            Self::CredentialResult {
                nonce,
                allowed,
                lockout_remaining_secs,
            } => {
                out.push(103);
                out.extend_from_slice(nonce);
                out.push(u8::from(*allowed));
                out.extend_from_slice(&lockout_remaining_secs.to_le_bytes());
            }
            Self::LockedApps { nonce, apps } => {
                out.push(104);
                out.extend_from_slice(nonce);
                let count = u16::try_from(apps.len()).map_err(|_| IpcError::InvalidLength)?;
                out.extend_from_slice(&count.to_le_bytes());
                for app in apps {
                    write_bytes(&mut out, app.as_bytes())?;
                }
            }
            Self::AppModes { nonce, apps } => {
                out.push(106);
                out.extend_from_slice(nonce);
                let count = u16::try_from(apps.len()).map_err(|_| IpcError::InvalidLength)?;
                out.extend_from_slice(&count.to_le_bytes());
                for (app, secs) in apps {
                    write_bytes(&mut out, app.as_bytes())?;
                    out.extend_from_slice(&secs.to_le_bytes());
                }
            }
            Self::ActivityLogEntries { nonce, entries } => {
                out.push(107);
                out.extend_from_slice(nonce);
                let count = u16::try_from(entries.len()).map_err(|_| IpcError::InvalidLength)?;
                out.extend_from_slice(&count.to_le_bytes());
                for (ts, kind, target, result) in entries {
                    out.extend_from_slice(&ts.to_le_bytes());
                    write_bytes(&mut out, kind.as_bytes())?;
                    write_bytes(&mut out, target.as_bytes())?;
                    write_bytes(&mut out, result.as_bytes())?;
                }
            }
            Self::CredentialStatus { nonce, configured } => {
                out.push(108);
                out.extend_from_slice(nonce);
                out.push(u8::from(*configured));
            }
            Self::Ack { nonce, ok } => {
                out.push(105);
                out.extend_from_slice(nonce);
                out.push(u8::from(*ok));
            }
            other => other.encode_extra_response(&mut out)?,
        }
        if out.len() > MAX_MESSAGE_BYTES {
            return Err(IpcError::InvalidLength);
        }
        Ok(out)
    }

    fn encode_extra_response(&self, out: &mut Vec<u8>) -> Result<(), IpcError> {
        match self {
            Self::LockedPaths { nonce, paths } => {
                out.push(110);
                out.extend_from_slice(nonce);
                let count = u16::try_from(paths.len()).map_err(|_| IpcError::InvalidLength)?;
                out.extend_from_slice(&count.to_le_bytes());
                for (path, is_dir, locked) in paths {
                    write_bytes(out, path.as_bytes())?;
                    out.push(u8::from(*is_dir));
                    out.push(u8::from(*locked));
                }
            }
            Self::LockEvent { nonce, pid, app_id } => {
                out.push(109);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&pid.to_le_bytes());
                write_bytes(out, app_id.as_bytes())?;
            }
            Self::VaultStatus {
                nonce,
                ok,
                win32_code,
                reason_tag,
                repaired_count,
            } => {
                out.push(111);
                out.extend_from_slice(nonce);
                out.push(u8::from(*ok));
                out.extend_from_slice(&win32_code.to_le_bytes());
                out.extend_from_slice(&repaired_count.to_le_bytes());
                write_bytes(out, reason_tag.as_bytes())?;
            }
            Self::VaultPaths { nonce, entries } => {
                out.push(112);
                out.extend_from_slice(nonce);
                let count = u16::try_from(entries.len()).map_err(|_| IpcError::InvalidLength)?;
                out.extend_from_slice(&count.to_le_bytes());
                for item in entries {
                    if !is_valid_relock_code(item.relock_code, item.is_dir) {
                        return Err(IpcError::MalformedPayload);
                    }
                    write_bytes(out, item.path.as_bytes())?;
                    out.push(u8::from(item.is_dir));
                    out.push(u8::from(item.locked));
                    out.push(u8::from(item.hidden_mode));
                    out.extend_from_slice(&item.relock_code.to_le_bytes());
                    out.push(u8::from(item.unlock_policy.is_password_only()));
                    write_bytes(out, item.relock_error.as_bytes())?;
                }
            }
            Self::HelloChallenge {
                nonce,
                challenge,
                expires_in_secs,
                algorithm,
            } => {
                if !matches!(*algorithm, 1 | 2) {
                    return Err(IpcError::MalformedPayload);
                }
                out.push(113);
                out.extend_from_slice(nonce);
                out.extend_from_slice(challenge);
                out.extend_from_slice(&expires_in_secs.to_le_bytes());
                out.push(*algorithm);
            }
            Self::HelloStatusInfo {
                nonce,
                registered,
                revoked,
                created_unix_secs,
                algorithm,
                auto_prompt,
            } => {
                out.push(114);
                out.extend_from_slice(nonce);
                out.push(u8::from(*registered));
                out.push(u8::from(*revoked));
                out.extend_from_slice(&created_unix_secs.to_le_bytes());
                out.push(*algorithm);
                out.push(u8::from(*auto_prompt));
            }
            Self::DiagnosticLines { nonce, lines } => encode_diagnostic_lines(out, *nonce, lines)?,
            Self::ProtectedAppsStatus { .. } | Self::BulkAppsResult { .. } => {
                self.encode_bulk_response(out)?;
            }
            Self::Error { nonce, code } => {
                out.push(255);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&code.to_le_bytes());
            }
            Request::QueryPidUnlocked { nonce, pid, app_id } => {
            out.push(46);
            out.extend_from_slice(nonce);
            out.extend_from_slice(&pid.to_le_bytes());
            write_bytes(out, app_id.as_bytes())?;
        }
        _ => return Err(IpcError::MalformedPayload),
        }
        Ok(())
    }

    fn encode_bulk_response(&self, out: &mut Vec<u8>) -> Result<(), IpcError> {
        match self {
            Self::ProtectedAppsStatus { nonce, apps } => {
                encode_protected_apps_status(out, *nonce, apps)
            }
            Self::BulkAppsResult {
                nonce,
                ok,
                lockout_remaining_secs,
                changed_count,
                failed_apps,
            } => encode_bulk_apps_result(
                out,
                *nonce,
                *ok,
                *lockout_remaining_secs,
                *changed_count,
                failed_apps,
            ),
            _ => Err(IpcError::MalformedPayload),
        }
    }

    /// Decodes a `Response` from raw bytes with strict validation.
    ///
    /// # Errors
    /// Returns an `IpcError` if the frame is malformed, oversized, or has an unknown version/kind.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcError> {
        let (kind, nonce, rest) = parse_header(bytes)?;
        match kind {
            101 => {
                if !rest.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::Pong { nonce })
            }
            102 => {
                if rest.len() != 1 || rest[0] > 1 {
                    return Err(IpcError::MalformedPayload);
                }
                Ok(Self::AppLockStatus {
                    nonce,
                    locked: rest[0] == 1,
                })
            }
            103 => {
                if rest.len() != 9 || rest[0] > 1 {
                    return Err(IpcError::MalformedPayload);
                }
                let secs = u64::from_le_bytes([
                    rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7], rest[8],
                ]);
                Ok(Self::CredentialResult {
                    nonce,
                    allowed: rest[0] == 1,
                    lockout_remaining_secs: secs,
                })
            }
            104 => {
                if rest.len() < 2 {
                    return Err(IpcError::MalformedPayload);
                }
                let count = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
                let mut cursor = &rest[2..];
                let mut apps = Vec::with_capacity(count.min(256));
                for _ in 0..count {
                    let (raw, next) = read_bytes(cursor)?;
                    let app = std::str::from_utf8(raw)
                        .map_err(|_| IpcError::MalformedPayload)?
                        .to_string();
                    apps.push(app);
                    cursor = next;
                }
                if !cursor.is_empty() {
                    return Err(IpcError::TrailingBytes);
                }
                Ok(Self::LockedApps { nonce, apps })
            }
            105 => {
                if rest.len() != 1 || rest[0] > 1 {
                    return Err(IpcError::MalformedPayload);
                }
                Ok(Self::Ack {
                    nonce,
                    ok: rest[0] == 1,
                })
            }
            106 => decode_app_modes(nonce, rest),
            107 => decode_activity_entries(nonce, rest),
            108 => {
                if rest.len() != 1 || rest[0] > 1 {
                    return Err(IpcError::MalformedPayload);
                }
                Ok(Self::CredentialStatus {
                    nonce,
                    configured: rest[0] == 1,
                })
            }
            109 => decode_lock_event(nonce, rest),
            110 => decode_locked_paths(nonce, rest),
            111 => decode_vault_status(nonce, rest),
            112 => decode_vault_paths(nonce, rest),
            113 => decode_hello_challenge(nonce, rest),
            114 => decode_hello_status_info(nonce, rest),
            115 => decode_diagnostic_lines(nonce, rest),
            116 => decode_protected_apps_status(nonce, rest),
            117 => decode_bulk_apps_result(nonce, rest),
            255 => {
                if rest.len() != 2 {
                    return Err(IpcError::MalformedPayload);
                }
                let code = u16::from_le_bytes([rest[0], rest[1]]);
                Ok(Self::Error { nonce, code })
            }
            other => Err(IpcError::UnknownKind(other)),
        }
    }
}

fn decode_change_pin(nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    let (curr, tail) = read_bytes(rest)?;
    let (new_s, end) = read_bytes(tail)?;
    if !end.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Request::ChangePin {
        nonce,
        current_secret: curr.to_vec(),
        new_secret: new_s.to_vec(),
    })
}

fn decode_vault_status(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 9 || rest[0] > 1 {
        return Err(IpcError::MalformedPayload);
    }
    let ok = rest[0] == 1;
    let win32_code = u32::from_le_bytes([rest[1], rest[2], rest[3], rest[4]]);
    let repaired_count = u32::from_le_bytes([rest[5], rest[6], rest[7], rest[8]]);
    let (raw_reason, tail) = read_bytes(&rest[9..])?;
    if !tail.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    let reason_tag = std::str::from_utf8(raw_reason)
        .map_err(|_| IpcError::MalformedPayload)?
        .to_string();
    Ok(Response::VaultStatus {
        nonce,
        ok,
        win32_code,
        reason_tag,
        repaired_count,
    })
}

fn decode_hello_challenge(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() > 35 {
        return Err(IpcError::TrailingBytes);
    }
    if rest.len() < 35 {
        return Err(IpcError::MalformedPayload);
    }
    let mut challenge = [0_u8; 32];
    challenge.copy_from_slice(&rest[..32]);
    let expires_in_secs = u16::from_le_bytes([rest[32], rest[33]]);
    let algorithm = rest[34];
    if !matches!(algorithm, 1 | 2) {
        return Err(IpcError::MalformedPayload);
    }
    Ok(Response::HelloChallenge {
        nonce,
        challenge,
        expires_in_secs,
        algorithm,
    })
}

fn decode_hello_status_info(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() > 12 {
        return Err(IpcError::TrailingBytes);
    }
    if rest.len() < 12 || rest[0] > 1 || rest[1] > 1 || rest[11] > 1 {
        return Err(IpcError::MalformedPayload);
    }
    let created_unix_secs = u64::from_le_bytes([
        rest[2], rest[3], rest[4], rest[5], rest[6], rest[7], rest[8], rest[9],
    ]);
    let algorithm = rest[10];
    if !matches!(algorithm, 0..=2) {
        return Err(IpcError::MalformedPayload);
    }
    Ok(Response::HelloStatusInfo {
        nonce,
        registered: rest[0] == 1,
        revoked: rest[1] == 1,
        created_unix_secs,
        algorithm,
        auto_prompt: rest[11] == 1,
    })
}

fn encode_diagnostic_lines(
    out: &mut Vec<u8>,
    nonce: [u8; 16],
    lines: &[String],
) -> Result<(), IpcError> {
    if lines.len() > MAX_DIAGNOSTIC_LINES {
        return Err(IpcError::MalformedPayload);
    }
    out.push(RESP_DIAGNOSTIC_LINES);
    out.extend_from_slice(&nonce);
    let count = u16::try_from(lines.len()).unwrap_or(0);
    out.extend_from_slice(&count.to_le_bytes());
    for line in lines {
        write_bytes(out, line.as_bytes())?;
    }
    Ok(())
}

fn decode_diagnostic_lines(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 2 {
        return Err(IpcError::MalformedPayload);
    }
    let count = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
    if count > MAX_DIAGNOSTIC_LINES {
        return Err(IpcError::MalformedPayload);
    }
    let mut cursor = &rest[2..];
    let mut lines = Vec::with_capacity(count);
    for _ in 0..count {
        let (raw, next) = read_bytes(cursor)?;
        let line = std::str::from_utf8(raw)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        lines.push(line);
        cursor = next;
    }
    if !cursor.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Response::DiagnosticLines { nonce, lines })
}

fn encode_bulk_apps_request(req: &Request, out: &mut Vec<u8>) -> Result<(), IpcError> {
    match req {
        Request::ListProtectedAppsStatus { nonce } => {
            out.push(43);
            out.extend_from_slice(nonce);
        }
        Request::BulkSetProtectedApps {
            nonce,
            locked,
            secret,
        } => {
            out.push(44);
            out.extend_from_slice(nonce);
            out.push(u8::from(*locked));
            write_bytes(out, secret)?;
        }
        Request::HelloBulkUnlockApps {
            nonce,
            challenge,
            algorithm,
            outcome_tag,
            signature,
        } => {
            if !matches!(*algorithm, 1 | 2)
                || *outcome_tag > HELLO_OUTCOME_CANCELLED_OR_ERROR
                || (*outcome_tag == HELLO_OUTCOME_CANCELLED_OR_ERROR && !signature.is_empty())
                || signature.len() > HELLO_MAX_SIG_BYTES
            {
                return Err(IpcError::MalformedPayload);
            }
            out.push(45);
            out.extend_from_slice(nonce);
            out.extend_from_slice(challenge);
            out.push(*algorithm);
            out.push(*outcome_tag);
            write_bytes(out, signature)?;
        }
        Request::QueryPidUnlocked { nonce, pid, app_id } => {
            out.push(46);
            out.extend_from_slice(nonce);
            out.extend_from_slice(&pid.to_le_bytes());
            write_bytes(out, app_id.as_bytes())?;
        }
        _ => return Err(IpcError::MalformedPayload),
    }
    Ok(())
}

fn decode_bulk_apps_request(kind: u8, nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    match kind {
        43 => {
            if !rest.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::ListProtectedAppsStatus { nonce })
        }
        44 => {
            if rest.is_empty() || rest[0] > 1 {
                return Err(IpcError::MalformedPayload);
            }
            let locked = rest[0] == 1;
            let (secret_slice, tail) = read_bytes(&rest[1..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            Ok(Request::BulkSetProtectedApps {
                nonce,
                locked,
                secret: secret_slice.to_vec(),
            })
        }
        45 => {
            if rest.len() < 34 {
                return Err(IpcError::MalformedPayload);
            }
            let mut challenge = [0_u8; 32];
            challenge.copy_from_slice(&rest[..32]);
            let algorithm = rest[32];
            let outcome_tag = rest[33];
            if !matches!(algorithm, 1 | 2) || outcome_tag > HELLO_OUTCOME_CANCELLED_OR_ERROR {
                return Err(IpcError::MalformedPayload);
            }
            let (sig_slice, tail) = read_bytes(&rest[34..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            if (outcome_tag == HELLO_OUTCOME_CANCELLED_OR_ERROR && !sig_slice.is_empty())
                || sig_slice.len() > HELLO_MAX_SIG_BYTES
            {
                return Err(IpcError::MalformedPayload);
            }
            Ok(Request::HelloBulkUnlockApps {
                nonce,
                challenge,
                algorithm,
                outcome_tag,
                signature: sig_slice.to_vec(),
            })
        }
        46 => {
            if rest.len() < 4 {
                return Err(IpcError::MalformedPayload);
            }
            let pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            let (raw, tail) = read_bytes(&rest[4..])?;
            if !tail.is_empty() {
                return Err(IpcError::TrailingBytes);
            }
            let app_id = std::str::from_utf8(raw)
                .map_err(|_| IpcError::MalformedPayload)?
                .to_string();
            Ok(Request::QueryPidUnlocked { nonce, pid, app_id })
        }
        _ => Err(IpcError::UnknownKind(kind)),
    }
}

fn encode_protected_apps_status(
    out: &mut Vec<u8>,
    nonce: [u8; 16],
    apps: &[(String, bool)],
) -> Result<(), IpcError> {
    if apps.len() > MAX_PROTECTED_APPS_IPC {
        return Err(IpcError::MalformedPayload);
    }
    out.push(116);
    out.extend_from_slice(&nonce);
    let count = u16::try_from(apps.len()).map_err(|_| IpcError::MalformedPayload)?;
    out.extend_from_slice(&count.to_le_bytes());
    for (app_id, enabled) in apps {
        write_bytes(out, app_id.as_bytes())?;
        out.push(u8::from(*enabled));
    }
    Ok(())
}

fn decode_protected_apps_status(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 2 {
        return Err(IpcError::MalformedPayload);
    }
    let count = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
    if count > MAX_PROTECTED_APPS_IPC {
        return Err(IpcError::MalformedPayload);
    }
    let mut cursor = &rest[2..];
    let mut apps = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let (raw, next) = read_bytes(cursor)?;
        if next.is_empty() || next[0] > 1 {
            return Err(IpcError::MalformedPayload);
        }
        let app_id = std::str::from_utf8(raw)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        apps.push((app_id, next[0] == 1));
        cursor = &next[1..];
    }
    if !cursor.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Response::ProtectedAppsStatus { nonce, apps })
}

fn encode_bulk_apps_result(
    out: &mut Vec<u8>,
    nonce: [u8; 16],
    ok: bool,
    lockout_remaining_secs: u64,
    changed_count: u32,
    failed_apps: &[String],
) -> Result<(), IpcError> {
    if failed_apps.len() > MAX_PROTECTED_APPS_IPC {
        return Err(IpcError::MalformedPayload);
    }
    out.push(117);
    out.extend_from_slice(&nonce);
    out.push(u8::from(ok));
    out.extend_from_slice(&lockout_remaining_secs.to_le_bytes());
    out.extend_from_slice(&changed_count.to_le_bytes());
    let fail_count = u16::try_from(failed_apps.len()).map_err(|_| IpcError::MalformedPayload)?;
    out.extend_from_slice(&fail_count.to_le_bytes());
    for app_id in failed_apps {
        write_bytes(out, app_id.as_bytes())?;
    }
    Ok(())
}

fn decode_bulk_apps_result(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 15 || rest[0] > 1 {
        return Err(IpcError::MalformedPayload);
    }
    let ok = rest[0] == 1;
    let lockout_remaining_secs = u64::from_le_bytes([
        rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7], rest[8],
    ]);
    let changed_count = u32::from_le_bytes([rest[9], rest[10], rest[11], rest[12]]);
    let fail_count = usize::from(u16::from_le_bytes([rest[13], rest[14]]));
    if fail_count > MAX_PROTECTED_APPS_IPC {
        return Err(IpcError::MalformedPayload);
    }
    let mut cursor = &rest[15..];
    let mut failed_apps = Vec::with_capacity(fail_count.min(256));
    for _ in 0..fail_count {
        let (raw, next) = read_bytes(cursor)?;
        let app_id = std::str::from_utf8(raw)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        failed_apps.push(app_id);
        cursor = next;
    }
    if !cursor.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Response::BulkAppsResult {
        nonce,
        ok,
        lockout_remaining_secs,
        changed_count,
        failed_apps,
    })
}

fn decode_path_and_secret(
    nonce: [u8; 16],
    rest: &[u8],
    is_remove: bool,
) -> Result<Request, IpcError> {
    let (raw_path, after_path) = read_bytes(rest)?;
    let (secret_slice, tail) = read_bytes(after_path)?;
    if !tail.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    let path = std::str::from_utf8(raw_path)
        .map_err(|_| IpcError::MalformedPayload)?
        .to_string();
    let secret = secret_slice.to_vec();
    if is_remove {
        Ok(Request::RemoveLockedPath {
            nonce,
            path,
            secret,
        })
    } else {
        Ok(Request::UnlockPath {
            nonce,
            path,
            secret,
        })
    }
}

fn decode_locked_paths(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 2 {
        return Err(IpcError::MalformedPayload);
    }
    let count = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
    let mut cursor = &rest[2..];
    let mut paths = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let (raw, next) = read_bytes(cursor)?;
        if next.len() < 2 || next[0] > 1 || next[1] > 1 {
            return Err(IpcError::MalformedPayload);
        }
        let path = std::str::from_utf8(raw)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        paths.push((path, next[0] == 1, next[1] == 1));
        cursor = &next[2..];
    }
    if !cursor.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Response::LockedPaths { nonce, paths })
}

fn decode_vault_paths(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 2 {
        return Err(IpcError::MalformedPayload);
    }
    let count = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
    let mut cursor = &rest[2..];
    let mut entries = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let (raw, next) = read_bytes(cursor)?;
        if next.len() < 6 || next[0] > 1 || next[1] > 1 || next[2] > 1 || next[5] > 1 {
            return Err(IpcError::MalformedPayload);
        }
        let is_dir = next[0] == 1;
        let relock_code = u16::from_le_bytes([next[3], next[4]]);
        let unlock_policy = VaultUnlockPolicy::from_bool(next[5] == 1);
        if !is_valid_relock_code(relock_code, is_dir) {
            return Err(IpcError::MalformedPayload);
        }
        let path = std::str::from_utf8(raw)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        let (err_raw, rest_after_err) = read_bytes(&next[6..])?;
        let relock_error = std::str::from_utf8(err_raw)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        entries.push(VaultPathInfo {
            path,
            is_dir,
            locked: next[1] == 1,
            hidden_mode: next[2] == 1,
            relock_code,
            unlock_policy,
            relock_error,
        });
        cursor = rest_after_err;
    }
    if !cursor.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Response::VaultPaths { nonce, entries })
}

fn decode_lock_event(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 4 {
        return Err(IpcError::MalformedPayload);
    }
    let pid = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
    let (raw_id, tail) = read_bytes(&rest[4..])?;
    if !tail.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    let app_id = std::str::from_utf8(raw_id)
        .map_err(|_| IpcError::MalformedPayload)?
        .to_string();
    Ok(Response::LockEvent { nonce, pid, app_id })
}

fn decode_set_app_locked(nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    let (raw_id, tail) = read_bytes(rest)?;
    if tail.len() != 1 || tail[0] > 1 {
        return Err(IpcError::MalformedPayload);
    }
    let app_id = std::str::from_utf8(raw_id)
        .map_err(|_| IpcError::MalformedPayload)?
        .to_string();
    Ok(Request::SetAppLocked {
        nonce,
        app_id,
        locked: tail[0] == 1,
    })
}

fn decode_set_app_mode(nonce: [u8; 16], rest: &[u8]) -> Result<Request, IpcError> {
    let (raw_id, tail) = read_bytes(rest)?;
    if tail.len() != 8 {
        return Err(IpcError::MalformedPayload);
    }
    let app_id = std::str::from_utf8(raw_id)
        .map_err(|_| IpcError::MalformedPayload)?
        .to_string();
    let grace_seconds = u64::from_le_bytes([
        tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7],
    ]);
    Ok(Request::SetAppMode {
        nonce,
        app_id,
        grace_seconds,
    })
}

fn decode_app_modes(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 2 {
        return Err(IpcError::MalformedPayload);
    }
    let count = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
    let mut cursor = &rest[2..];
    let mut apps = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let (raw, next) = read_bytes(cursor)?;
        if next.len() < 8 {
            return Err(IpcError::MalformedPayload);
        }
        let app = std::str::from_utf8(raw)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        let secs = u64::from_le_bytes([
            next[0], next[1], next[2], next[3], next[4], next[5], next[6], next[7],
        ]);
        apps.push((app, secs));
        cursor = &next[8..];
    }
    if !cursor.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Response::AppModes { nonce, apps })
}

fn decode_activity_entries(nonce: [u8; 16], rest: &[u8]) -> Result<Response, IpcError> {
    if rest.len() < 2 {
        return Err(IpcError::MalformedPayload);
    }
    let count = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
    let mut cursor = &rest[2..];
    let mut entries = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        if cursor.len() < 8 {
            return Err(IpcError::MalformedPayload);
        }
        let ts = u64::from_le_bytes([
            cursor[0], cursor[1], cursor[2], cursor[3], cursor[4], cursor[5], cursor[6], cursor[7],
        ]);
        let (k_b, c1) = read_bytes(&cursor[8..])?;
        let (t_b, c2) = read_bytes(c1)?;
        let (r_b, c3) = read_bytes(c2)?;
        let kind = std::str::from_utf8(k_b)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        let target = std::str::from_utf8(t_b)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        let result = std::str::from_utf8(r_b)
            .map_err(|_| IpcError::MalformedPayload)?
            .to_string();
        entries.push((ts, kind, target, result));
        cursor = c3;
    }
    if !cursor.is_empty() {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Response::ActivityLogEntries { nonce, entries })
}

fn parse_header(bytes: &[u8]) -> Result<(u8, [u8; 16], &[u8]), IpcError> {
    if bytes.len() < HEADER_LEN || bytes.len() > MAX_MESSAGE_BYTES {
        return Err(IpcError::InvalidLength);
    }
    if &bytes[..4] != MAGIC {
        return Err(IpcError::InvalidMagic);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(version));
    }
    let kind = bytes[6];
    let mut nonce = [0_u8; 16];
    nonce.copy_from_slice(&bytes[7..23]);
    Ok((kind, nonce, &bytes[23..]))
}

fn write_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<(), IpcError> {
    let len = u16::try_from(data.len()).map_err(|_| IpcError::InvalidLength)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn read_bytes(input: &[u8]) -> Result<(&[u8], &[u8]), IpcError> {
    if input.len() < 2 {
        return Err(IpcError::MalformedPayload);
    }
    let len = usize::from(u16::from_le_bytes([input[0], input[1]]));
    let body = &input[2..];
    if body.len() < len {
        return Err(IpcError::MalformedPayload);
    }
    Ok((&body[..len], &body[len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_requests_and_responses() -> Result<(), IpcError> {
        let nonce = [7_u8; 16];
        let req = Request::VerifyCredential {
            nonce,
            target_pid: 4242,
            secret: b"1234".to_vec(),
        };
        let encoded = req.encode()?;
        let decoded = Request::decode(&encoded)?;
        assert_eq!(req, decoded);

        let resp = Response::CredentialResult {
            nonce,
            allowed: false,
            lockout_remaining_secs: 30,
        };
        let r_enc = resp.encode()?;
        let r_dec = Response::decode(&r_enc)?;
        assert_eq!(resp, r_dec);
        Ok(())
    }

    #[test]
    fn rejects_debug_secret_leak() {
        let req = Request::VerifyCredential {
            nonce: [1_u8; 16],
            target_pid: 10,
            secret: b"supersecretpin".to_vec(),
        };
        let dbg_str = format!("{req:?}");
        assert!(!dbg_str.contains("supersecretpin"));
        assert!(dbg_str.contains("[REDACTED]"));

        let cp = Request::ChangePin {
            nonce: [2_u8; 16],
            current_secret: b"oldsecret99".to_vec(),
            new_secret: b"newsecret88".to_vec(),
        };
        let cp_dbg = format!("{cp:?}");
        assert!(!cp_dbg.contains("oldsecret99"));
        assert!(!cp_dbg.contains("newsecret88"));
        assert!(cp_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn round_trip_manager_messages() -> Result<(), IpcError> {
        let nonce = [9_u8; 16];
        let msgs = [
            Request::ListLockedApps { nonce },
            Request::SetAppLocked {
                nonce,
                app_id: "whatsapp.exe".to_string(),
                locked: true,
            },
            Request::ChangePin {
                nonce,
                current_secret: b"1234".to_vec(),
                new_secret: b"5678".to_vec(),
            },
            Request::HasCredential { nonce },
            Request::SetupInitialCredential {
                nonce,
                secret: b"9876".to_vec(),
            },
            Request::CancelLock {
                nonce,
                target_pid: 4242,
            },
        ];
        for req in msgs {
            let enc = req.encode()?;
            assert_eq!(Request::decode(&enc)?, req);
        }
        let resp = Response::LockedApps {
            nonce,
            apps: vec!["notepad.exe".to_string(), "whatsapp.exe".to_string()],
        };
        assert_eq!(Response::decode(&resp.encode()?)?, resp);
        let ack = Response::Ack { nonce, ok: true };
        assert_eq!(Response::decode(&ack.encode()?)?, ack);
        let set_mode = Request::SetAppMode {
            nonce,
            app_id: "msedge.exe".to_string(),
            grace_seconds: 300,
        };
        assert_eq!(Request::decode(&set_mode.encode()?)?, set_mode);
        let list_modes = Request::ListAppModes { nonce };
        assert_eq!(Request::decode(&list_modes.encode()?)?, list_modes);
        let modes_resp = Response::AppModes {
            nonce,
            apps: vec![("msedge.exe".to_string(), 300)],
        };
        assert_eq!(Response::decode(&modes_resp.encode()?)?, modes_resp);
        let cred_status = Response::CredentialStatus {
            nonce,
            configured: false,
        };
        assert_eq!(Response::decode(&cred_status.encode()?)?, cred_status);
        let lock_ev = Response::LockEvent {
            nonce,
            pid: 4242,
            app_id: "notepad.exe".to_string(),
        };
        assert_eq!(Response::decode(&lock_ev.encode()?)?, lock_ev);
        let list_act = Request::ListActivityLog { nonce, limit: 50 };
        assert_eq!(Request::decode(&list_act.encode()?)?, list_act);
        let clear_act = Request::ClearActivityLog { nonce };
        assert_eq!(Request::decode(&clear_act.encode()?)?, clear_act);
        let act_resp = Response::ActivityLogEntries {
            nonce,
            entries: vec![(
                1_700_000_000,
                "unlock".to_string(),
                "notepad.exe".to_string(),
                "allowed".to_string(),
            )],
        };
        assert_eq!(Response::decode(&act_resp.encode()?)?, act_resp);
        Ok(())
    }

    #[test]
    fn rejects_invalid_frames_and_trailing_bytes() -> Result<(), IpcError> {
        assert_eq!(Request::decode(&[]), Err(IpcError::InvalidLength));
        let mut frame = Request::Ping { nonce: [0_u8; 16] }.encode()?;
        frame.push(0xAA);
        assert_eq!(Request::decode(&frame), Err(IpcError::TrailingBytes));

        frame.pop();
        frame[4] = 99; // bad version
        assert!(matches!(
            Request::decode(&frame),
            Err(IpcError::UnsupportedVersion(_))
        ));

        let oversized = vec![0_u8; MAX_MESSAGE_BYTES + 1];
        assert_eq!(Request::decode(&oversized), Err(IpcError::InvalidLength));
        Ok(())
    }

    #[test]
    fn round_trip_overlay_update_and_reject_invalid() -> Result<(), IpcError> {
        let nonce = [5_u8; 16];
        for vis in [
            WindowVisibility::Visible,
            WindowVisibility::Minimized,
            WindowVisibility::Hidden,
            WindowVisibility::Unfocused,
        ] {
            let msg = OverlayUpdate {
                nonce,
                rect: WindowRect {
                    x: -100,
                    y: 250,
                    width: 1280,
                    height: 720,
                },
                visibility: vis,
            };
            let enc = msg.encode()?;
            assert_eq!(OverlayUpdate::decode(&enc)?, msg);
        }

        let mut bad = OverlayUpdate {
            nonce,
            rect: WindowRect {
                x: 0,
                y: 0,
                width: 400,
                height: 300,
            },
            visibility: WindowVisibility::Visible,
        }
        .encode()?;
        if let Some(last) = bad.last_mut() {
            *last = 99;
        }
        assert_eq!(OverlayUpdate::decode(&bad), Err(IpcError::MalformedPayload));
        Ok(())
    }

    #[test]
    fn folder_lock_requests_and_response_roundtrip_and_redact_secrets() -> Result<(), IpcError> {
        let nonce = [7_u8; 16];
        let reqs = [
            Request::ListLockedPaths { nonce },
            Request::LockPath {
                nonce,
                path: r"C:\Users\Test\Secret".to_string(),
            },
            Request::UnlockPath {
                nonce,
                path: r"C:\Users\Test\Secret".to_string(),
                secret: b"1234".to_vec(),
            },
            Request::RemoveLockedPath {
                nonce,
                path: r"C:\Users\Test\Secret\file.txt".to_string(),
                secret: b"1234".to_vec(),
            },
            Request::UnlockAllPaths {
                nonce,
                secret: b"1234".to_vec(),
            },
            Request::LockPathDetailed {
                nonce,
                path: r"C:\Users\Test\OneDrive\Desktop\Work".to_string(),
            },
            Request::RepairLockedPaths {
                nonce,
                secret: b"1234".to_vec(),
            },
            Request::LockPathWithMode {
                nonce,
                path: r"C:\Users\Test\HiddenDir".to_string(),
                hidden_mode: true,
            },
            Request::ListVaultPaths { nonce },
            Request::UnlockAllVaultMode {
                nonce,
                hidden_mode: true,
                secret: b"1234".to_vec(),
            },
            Request::RepairVaultMode {
                nonce,
                hidden_mode: false,
                secret: b"1234".to_vec(),
            },
        ];
        for req in &reqs {
            let dbg = format!("{req:?}");
            assert!(!dbg.contains("1234"));
            let enc = req.encode()?;
            assert_eq!(&Request::decode(&enc)?, req);
        }
        Ok(())
    }

    #[test]
    fn vault_responses_roundtrip_and_reject_malformed() -> Result<(), IpcError> {
        let nonce = [7_u8; 16];
        let vault_resp = Response::VaultPaths {
            nonce,
            entries: vec![
                VaultPathInfo {
                    path: r"C:\Users\Test\Secret".to_string(),
                    is_dir: true,
                    locked: true,
                    hidden_mode: true,
                    relock_code: 0,
                    unlock_policy: VaultUnlockPolicy::PasswordOnly,
                    relock_error: String::new(),
                },
                VaultPathInfo {
                    path: r"C:\Users\Test\LockedOnly".to_string(),
                    is_dir: false,
                    locked: true,
                    hidden_mode: false,
                    relock_code: 5,
                    unlock_policy: VaultUnlockPolicy::AllowHello,
                    relock_error: "sharing_violation".to_string(),
                },
            ],
        };
        let enc_vp = vault_resp.encode()?;
        assert_eq!(Response::decode(&enc_vp)?, vault_resp);
        assert_eq!(
            Response::decode(&enc_vp[..enc_vp.len() - 1]),
            Err(IpcError::MalformedPayload)
        );

        let bad_file_wc = Response::VaultPaths {
            nonce,
            entries: vec![VaultPathInfo {
                path: r"C:\Users\Test\clip.mp4".to_string(),
                is_dir: false,
                locked: true,
                hidden_mode: false,
                relock_code: 0,
                unlock_policy: VaultUnlockPolicy::AllowHello,
                relock_error: String::new(),
            }],
        };
        assert_eq!(bad_file_wc.encode(), Err(IpcError::MalformedPayload));

        for req in [
            Request::SetPathRelockPolicy {
                nonce,
                path: r"C:\Users\Test\Secret".to_string(),
                relock_code: 15,
            },
            Request::RelockPathNow {
                nonce,
                path: r"C:\Users\Test\Secret".to_string(),
            },
        ] {
            let enc = req.encode()?;
            assert_eq!(Request::decode(&enc)?, req);
        }
        let bad_policy = Request::SetPathRelockPolicy {
            nonce,
            path: r"C:\Users\Test\Secret".to_string(),
            relock_code: 42,
        };
        assert_eq!(bad_policy.encode(), Err(IpcError::MalformedPayload));

        let resp = Response::LockedPaths {
            nonce,
            paths: vec![
                (r"C:\Users\Test\Secret".to_string(), true, true),
                (r"C:\Users\Test\file.txt".to_string(), false, false),
            ],
        };
        let enc_resp = resp.encode()?;
        assert_eq!(Response::decode(&enc_resp)?, resp);

        let status = Response::VaultStatus {
            nonce,
            ok: false,
            win32_code: 5,
            reason_tag: "access_denied".to_string(),
            repaired_count: 2,
        };
        let enc_status = status.encode()?;
        assert_eq!(Response::decode(&enc_status)?, status);

        // Fuzz malformed / truncated VaultStatus frames fail closed.
        assert_eq!(
            Response::decode(&enc_status[..enc_status.len() - 1]),
            Err(IpcError::MalformedPayload)
        );
        let mut bad_bool = enc_status;
        if let Some(flag) = bad_bool.get_mut(HEADER_LEN) {
            *flag = 2;
        }
        assert_eq!(Response::decode(&bad_bool), Err(IpcError::MalformedPayload));
        Ok(())
    }

    #[test]
    fn diagnostic_and_instance_requests_roundtrip_and_reject_malformed() -> Result<(), IpcError> {
        let nonce = [9_u8; 16];
        let reqs = [
            Request::LogDiagnostic {
                nonce,
                entry_json: r#"{"event":"test","pid":42}"#.to_string(),
            },
            Request::InvalidateLocks { nonce },
            Request::QueryPidAlive { nonce, pid: 1234 },
            Request::RelockInstance {
                nonce,
                app_id: "whatsapp.exe".to_string(),
                pid: 555,
            },
        ];
        for req in &reqs {
            let enc = req.encode()?;
            assert_eq!(&Request::decode(&enc)?, req);
        }
        let bad_diag = Request::LogDiagnostic {
            nonce,
            entry_json: "bad\nline".to_string(),
        };
        assert_eq!(bad_diag.encode(), Err(IpcError::MalformedPayload));
        Ok(())
    }

    #[test]
    fn hello_ipc_frames_roundtrip_reject_malformed_and_redact_secrets() -> Result<(), IpcError> {
        let nonce = [15_u8; 16];
        let challenge = [7_u8; 32];
        let reg_req = Request::HelloRegister {
            nonce,
            secret: b"super-secret-pin".to_vec(),
            algorithm: 1,
            public_key_blob: vec![0x52_u8; 32],
        };
        assert!(!format!("{reg_req:?}").contains("super-secret-pin"));

        let revoke_req = Request::HelloRevoke {
            nonce,
            secret: b"super-secret-pin".to_vec(),
        };
        assert!(!format!("{revoke_req:?}").contains("super-secret-pin"));

        for req in [
            Request::HelloBegin {
                nonce,
                target_pid: 42,
            },
            Request::HelloComplete {
                nonce,
                target_pid: 42,
                challenge,
                algorithm: 2,
                outcome_tag: HELLO_OUTCOME_SIGNED,
                signature: vec![0xAB_u8; 256],
            },
            Request::HelloComplete {
                nonce,
                target_pid: 0,
                challenge,
                algorithm: 1,
                outcome_tag: HELLO_OUTCOME_CANCELLED_OR_ERROR,
                signature: Vec::new(),
            },
            reg_req,
            revoke_req,
            Request::HelloStatus { nonce },
            Request::HelloSetAutoPrompt {
                nonce,
                secret: b"1234".to_vec(),
                enabled: false,
            },
        ] {
            let enc = req.encode()?;
            assert_eq!(Request::decode(&enc)?, req);
        }

        for resp in [
            Response::HelloChallenge {
                nonce,
                challenge,
                expires_in_secs: 60,
                algorithm: 1,
            },
            Response::HelloStatusInfo {
                nonce,
                registered: true,
                revoked: false,
                created_unix_secs: 1_700_000_000,
                algorithm: 2,
                auto_prompt: true,
            },
        ] {
            let enc = resp.encode()?;
            assert_eq!(Response::decode(&enc)?, resp);
        }

        // Reject malformed outcome / oversized key / cancel with non-empty signature.
        let bad_cancel = Request::HelloComplete {
            nonce,
            target_pid: 0,
            challenge,
            algorithm: 1,
            outcome_tag: HELLO_OUTCOME_CANCELLED_OR_ERROR,
            signature: vec![1, 2, 3],
        };
        assert_eq!(bad_cancel.encode(), Err(IpcError::MalformedPayload));

        let bad_algo = Request::HelloRegister {
            nonce,
            secret: b"1234".to_vec(),
            algorithm: 9,
            public_key_blob: vec![1; 32],
        };
        assert_eq!(bad_algo.encode(), Err(IpcError::MalformedPayload));

        let truncated_challenge = Response::HelloChallenge {
            nonce,
            challenge,
            expires_in_secs: 60,
            algorithm: 1,
        }
        .encode()?;
        assert_eq!(
            Response::decode(&truncated_challenge[..truncated_challenge.len() - 1]),
            Err(IpcError::MalformedPayload)
        );
        Ok(())
    }

    #[test]
    fn password_only_ipc_frames_roundtrip() -> Result<(), IpcError> {
        let nonce = [15_u8; 16];
        let challenge = [7_u8; 32];
        for req in [
            Request::SetAppRequirePassword {
                nonce,
                app_id: "notepad.exe".to_string(),
                require_password_only: true,
            },
            Request::SetPathRequirePassword {
                nonce,
                path: r"C:\Users\Test\Secret".to_string(),
                require_password_only: true,
            },
            Request::ListAppPasswordPolicies { nonce },
            Request::CanHelloUnlock {
                nonce,
                target_pid: 4242,
                path: String::new(),
            },
            Request::HelloUnlockPath {
                nonce,
                path: r"C:\Users\Test\Secret".to_string(),
                challenge,
                algorithm: 1,
                outcome_tag: HELLO_OUTCOME_SIGNED,
                signature: vec![9; 64],
            },
            Request::ListHelloDiagnostics { nonce },
        ] {
            let enc = req.encode()?;
            assert_eq!(Request::decode(&enc)?, req);
        }
        let diag_resp = Response::DiagnosticLines {
            nonce,
            lines: vec![r#"{"time":1,"event":"hello_begin","result":"challenge_issued"}"#.into()],
        };
        assert_eq!(Response::decode(&diag_resp.encode()?)?, diag_resp);
        Ok(())
    }

    #[test]
    fn hello_diagnostics_ipc_rejects_malformed_and_fuzz_bytes() -> Result<(), IpcError> {
        let nonce = [21_u8; 16];
        let oversized_lines = Response::DiagnosticLines {
            nonce,
            lines: vec!["line".to_string(); MAX_DIAGNOSTIC_LINES + 1],
        };
        assert_eq!(oversized_lines.encode(), Err(IpcError::MalformedPayload));

        let mut valid_req = Request::ListHelloDiagnostics { nonce }.encode()?;
        valid_req.push(0xAA);
        assert_eq!(Request::decode(&valid_req), Err(IpcError::TrailingBytes));

        let mut valid_resp = Response::DiagnosticLines {
            nonce,
            lines: vec!["ok".to_string()],
        }
        .encode()?;
        // Corrupt line count field to exceed MAX_DIAGNOSTIC_LINES.
        if valid_resp.len() > HEADER_LEN {
            valid_resp[HEADER_LEN] = u8::try_from(MAX_DIAGNOSTIC_LINES + 5).unwrap_or(u8::MAX);
        }
        assert_eq!(
            Response::decode(&valid_resp),
            Err(IpcError::MalformedPayload)
        );

        for len in 0..17 {
            let mut probe = vec![RESP_DIAGNOSTIC_LINES; len + 1];
            probe[0] = RESP_DIAGNOSTIC_LINES;
            assert!(Response::decode(&probe).is_err());
        }
        Ok(())
    }

    #[test]
    fn bulk_apps_ipc_roundtrip_and_malformed_checks() -> Result<(), IpcError> {
        let nonce = [33_u8; 16];
        let challenge = [44_u8; 32];
        for req in [
            Request::ListProtectedAppsStatus { nonce },
            Request::BulkSetProtectedApps {
                nonce,
                locked: false,
                secret: b"1234".to_vec(),
            },
            Request::BulkSetProtectedApps {
                nonce,
                locked: true,
                secret: Vec::new(),
            },
            Request::HelloBulkUnlockApps {
                nonce,
                challenge,
                algorithm: 2,
                outcome_tag: HELLO_OUTCOME_SIGNED,
                signature: vec![5; 64],
            },
        ] {
            let encoded = req.encode()?;
            assert_eq!(Request::decode(&encoded)?, req);
            let debug_text = format!("{req:?}");
            assert!(!debug_text.contains("1234"));
        }

        let status_resp = Response::ProtectedAppsStatus {
            nonce,
            apps: vec![
                ("chrome.exe".to_string(), true),
                ("notepad.exe".to_string(), false),
            ],
        };
        assert_eq!(Response::decode(&status_resp.encode()?)?, status_resp);

        let result_resp = Response::BulkAppsResult {
            nonce,
            ok: true,
            lockout_remaining_secs: 0,
            changed_count: 2,
            failed_apps: vec!["broken.exe".to_string()],
        };
        assert_eq!(Response::decode(&result_resp.encode()?)?, result_resp);

        let mut bad_bool = Request::BulkSetProtectedApps {
            nonce,
            locked: true,
            secret: Vec::new(),
        }
        .encode()?;
        bad_bool[HEADER_LEN] = 2;
        assert_eq!(Request::decode(&bad_bool), Err(IpcError::MalformedPayload));

        let mut trailing_list = Request::ListProtectedAppsStatus { nonce }.encode()?;
        trailing_list.push(0);
        assert_eq!(
            Request::decode(&trailing_list),
            Err(IpcError::TrailingBytes)
        );

        let oversized_status = Response::ProtectedAppsStatus {
            nonce,
            apps: vec![("app.exe".to_string(), true); MAX_PROTECTED_APPS_IPC + 1],
        };
        assert_eq!(oversized_status.encode(), Err(IpcError::MalformedPayload));

        let q = Request::QueryPidUnlocked {
            nonce,
            pid: 9876,
            app_id: "msedge.exe".to_string(),
        };
        let mut q_bytes = q.encode()?;
        assert_eq!(Request::decode(&q_bytes)?, q);
        q_bytes.push(1);
        assert_eq!(Request::decode(&q_bytes), Err(IpcError::TrailingBytes));
        Ok(())
    }
}
