//! Local JSON-lines diagnostic log (`1 MiB x 3` rotation) with zero secrets.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum size per diagnostic log file (`1 MiB`).
pub const DIAG_MAX_BYTES: u64 = 1_048_576;

const MAX_FIELD_CHARS: usize = 160;

/// Single lock-decision diagnostic record written as one JSON line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticRecord {
    /// Unix timestamp in milliseconds.
    pub time_ms: u64,
    /// Emitting process (`service` or `agent`).
    pub source: String,
    /// Lifecycle event (`etw_start`, `fg_event`, `shown_event`, `hide_event`, `unlock`, etc.).
    pub event: String,
    /// Target process ID (`0` if not applicable).
    pub pid: u32,
    /// Normalized executable filename (never a secret).
    pub exe: String,
    /// UWP/Store package family prefix if applicable.
    pub package_family: Option<String>,
    /// Applied locking strategy (`classic_suspend`, `tree_suspend`, `uwp_window_gate`, etc.).
    pub strategy: String,
    /// Observed or tracked suspend count (`None` if not suspended or unknown).
    pub suspend_count: Option<u32>,
    /// Short outcome tag (`suspended`, `resumed`, `unlocked`, `cancelled`, `error`, etc.).
    pub result: String,
    /// Win32 or NTSTATUS error code (`0` when successful).
    pub win32_error: u32,
}

impl DiagnosticRecord {
    /// Serializes this record as a single sanitized JSON-line string (without trailing newline).
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut out = String::with_capacity(220);
        let _ = write!(out, "{{\"time\":{},\"source\":\"", self.time_ms);
        push_json_escaped(&mut out, &self.source);
        out.push_str("\",\"event\":\"");
        push_json_escaped(&mut out, &self.event);
        let _ = write!(out, "\",\"pid\":{},\"exe\":\"", self.pid);
        push_json_escaped(&mut out, &self.exe);
        out.push_str("\",\"package_family\":");
        if let Some(ref pkg) = self.package_family {
            out.push('"');
            push_json_escaped(&mut out, pkg);
            out.push('"');
        } else {
            out.push_str("null");
        }
        out.push_str(",\"strategy\":\"");
        push_json_escaped(&mut out, &self.strategy);
        out.push_str("\",\"suspend_count\":");
        if let Some(sc) = self.suspend_count {
            let _ = write!(out, "{sc}");
        } else {
            out.push_str("null");
        }
        out.push_str(",\"result\":\"");
        push_json_escaped(&mut out, &self.result);
        let _ = write!(out, "\",\"win32_error\":{}}}", self.win32_error);
        out
    }
}

/// Returns current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Rotating JSON-lines diagnostic logger (`active`, `.1`, `.2`).
#[derive(Debug, Clone)]
pub struct DiagnosticLog {
    path: PathBuf,
    max_bytes: u64,
}

impl DiagnosticLog {
    /// Creates a `DiagnosticLog` at `path` with the standard `1 MiB` per-file cap.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_bytes: DIAG_MAX_BYTES,
        }
    }

    /// Creates a `DiagnosticLog` with a custom rotation threshold (for tests).
    #[must_use]
    pub fn with_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        Self {
            path,
            max_bytes: max_bytes.max(128),
        }
    }

    /// Returns the active diagnostic log file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one `DiagnosticRecord`, rotating `.jsonl -> .jsonl.1 -> .jsonl.2` at `max_bytes`.
    pub fn append(&self, record: &DiagnosticRecord) {
        let line = record.to_json_line();
        self.append_raw_line(&line);
    }

    /// Appends a pre-formatted single JSON line (used when forwarding agent diagnostics).
    pub fn append_raw_line(&self, line: &str) {
        let sanitized: String = line
            .chars()
            .filter(|&c| c != '\r' && c != '\n')
            .take(2048)
            .collect();
        if sanitized.is_empty() {
            return;
        }
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        self.rotate_if_needed();
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = file.write_all(sanitized.as_bytes());
            let _ = file.write_all(b"\n");
        }
    }

    fn rotate_if_needed(&self) {
        let Ok(meta) = fs::metadata(&self.path) else {
            return;
        };
        if meta.len() < self.max_bytes {
            return;
        }
        let rot1 = rotated_path(&self.path, 1);
        let rot2 = rotated_path(&self.path, 2);
        let _ = fs::remove_file(&rot2);
        if rot1.exists() {
            let _ = fs::rename(&rot1, &rot2);
        }
        let _ = fs::rename(&self.path, &rot1);
    }
}

fn rotated_path(base: &Path, index: u8) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

fn push_json_escaped(out: &mut String, input: &str) {
    for ch in input.chars().take(MAX_FIELD_CHARS) {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_log_formats_json_and_rotates_three_files() {
        let dir = std::env::temp_dir().join(format!("applock_diag_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("service-diag.jsonl");
        let log = DiagnosticLog::with_max_bytes(log_path.clone(), 200);

        for i in 0..12_u32 {
            log.append(&DiagnosticRecord {
                time_ms: 1_700_000_000_000 + u64::from(i),
                source: "service".to_string(),
                event: "etw_start".to_string(),
                pid: 1000 + i,
                exe: format!("app_{i}\"test.exe"),
                package_family: if i % 2 == 0 {
                    Some("pkg.family".to_string())
                } else {
                    None
                },
                strategy: "classic_suspend".to_string(),
                suspend_count: Some(1),
                result: "suspended".to_string(),
                win32_error: 0,
            });
        }

        assert!(log_path.exists());
        assert!(rotated_path(&log_path, 1).exists());
        assert!(rotated_path(&log_path, 2).exists());
        assert!(!rotated_path(&log_path, 3).exists());

        let content = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(!content.is_empty());
        for line in content.lines() {
            assert!(line.starts_with('{') && line.ends_with('}'));
            assert!(line.contains("\"strategy\":\"classic_suspend\""));
            assert!(line.contains("\"win32_error\":0"));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
