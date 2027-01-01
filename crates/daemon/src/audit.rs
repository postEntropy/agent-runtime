//! Secret-redacted append-only JSONL audit log.
//!
//! Writes one JSON object per line with `0600` file permissions on Unix,
//! monotonic sequence numbers, canonical decimal string `window_id` values,
//! and recursive redaction of sensitive JSON keys.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub const REDACTED: &str = "[REDACTED]";

const SENSITIVE_KEY_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "cookie",
    "authorization",
    "credential",
    "private_key",
    "passphrase",
];

/// Single structured audit log record persisted as one JSONL line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: String,
    pub request_id: String,
    pub lease_id: Option<String>,
    /// Canonical decimal string representation of a `u64` window ID.
    pub window_id: Option<String>,
    pub capability: Option<String>,
    pub outcome: String,
    pub detail: Value,
}

impl AuditEntry {
    /// Sets `window_id` using its canonical decimal string representation.
    pub fn with_window_id_u64(mut self, window_id: u64) -> Self {
        self.window_id = Some(window_id.to_string());
        self
    }
}

/// Returns true when `key` matches any sensitive key substring (case-insensitive).
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

/// Recursively replaces values for sensitive keys with `"[REDACTED]"`.
///
/// Handles arbitrarily nested JSON objects and arrays.
pub fn redact_json(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (key, v) in map.iter_mut() {
                if is_sensitive_key(key) {
                    *v = Value::String(REDACTED.to_string());
                } else {
                    redact_json(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json(item);
            }
        }
        _ => {}
    }
}

fn is_canonical_decimal_u64(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 20
        && value.bytes().all(|b| b.is_ascii_digit())
        && !(value.len() > 1 && value.starts_with('0'))
        && value.parse::<u64>().is_ok()
}

/// Append-only JSONL audit writer with strict file permissions and monotonic `seq`.
pub struct AuditLog {
    path: PathBuf,
    file: File,
    next_seq: u64,
}

impl AuditLog {
    /// Opens or creates a JSONL audit log at `path` with `0600` permissions on Unix.
    ///
    /// If the file already contains valid JSONL `AuditEntry` records, sequence
    /// numbering resumes strictly after the highest observed `seq`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();

        let mut opts = OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        opts.mode(0o600);

        let file = opts.open(&path)?;

        #[cfg(unix)]
        {
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&path, perms)?;
        }

        let reader = BufReader::new(File::open(&path)?);
        let mut max_seq: u64 = 0;
        let mut line_count: u64 = 0;
        for line in reader.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            line_count = line_count.saturating_add(1);
            if let Ok(entry) = serde_json::from_str::<AuditEntry>(trimmed)
                && entry.seq > max_seq
            {
                max_seq = entry.seq;
            }
        }

        let next_seq = max_seq.max(line_count).saturating_add(1);

        Ok(Self {
            path,
            file,
            next_seq,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Assigns the next monotonic `seq`, validates `window_id`, redacts `detail`,
    /// writes one JSONL line, and flushes immediately.
    pub fn append(&mut self, mut entry: AuditEntry) -> io::Result<AuditEntry> {
        if let Some(ref win_id) = entry.window_id
            && !is_canonical_decimal_u64(win_id)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("window_id '{win_id}' is not a canonical decimal u64 string"),
            ));
        }

        entry.seq = self.next_seq;
        redact_json(&mut entry.detail);

        let mut encoded = serde_json::to_vec(&entry)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        encoded.push(b'\n');

        self.file.write_all(&encoded)?;
        self.file.flush()?;

        self.next_seq = self.next_seq.saturating_add(1);
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_audit_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "agent-runtime-audit-{tag}-{}-{nanos}.jsonl",
            std::process::id()
        ))
    }

    #[test]
    fn audit_log_enforces_0600_monotonic_seq_and_zero_secret_leaks() {
        let path = temp_audit_path("secrets");
        let secrets = [
            "pw-super-secret-1",
            "passwd-val-2",
            "client-secret-3",
            "tok-bearer-4",
            "sk-live-apikey-5",
            "session-cookie-6",
            "Bearer auth-hdr-7",
            "cred-blob-8",
            "-----BEGIN-PRIVATE-KEY-9-----",
            "my-passphrase-10",
        ];

        let mut log = AuditLog::open(&path).expect("open audit log");

        let e1 = log
            .append(AuditEntry {
                seq: 999, // must be overwritten with monotonic seq=1
                timestamp_ms: 1_700_000_000_001,
                event: "action_validated".to_string(),
                request_id: "req-1".to_string(),
                lease_id: Some("lease-abc".to_string()),
                window_id: Some("18446744073709551615".to_string()),
                capability: Some("input".to_string()),
                outcome: "confirmed".to_string(),
                detail: json!({
                    "Password": secrets[0],
                    "user_passwd": secrets[1],
                    "nested": {
                        "clientSecret": secrets[2],
                        "access_TOKEN": secrets[3],
                        "items": [
                            { "API_KEY": secrets[4] },
                            { "Set-Cookie": secrets[5] },
                            { "AUTHORIZATION": secrets[6] },
                            { "credentials": { "raw": secrets[7] } },
                            { "ssh_private_key": secrets[8] },
                            { "keyPassphrase": secrets[9] }
                        ]
                    },
                    "safe_field": "visible-ok"
                }),
            })
            .expect("append entry 1");

        assert_eq!(e1.seq, 1);
        assert_eq!(e1.window_id.as_deref(), Some("18446744073709551615"));

        let e2 = log
            .append(AuditEntry {
                seq: 0,
                timestamp_ms: 1_700_000_000_002,
                event: "lease_revoked".to_string(),
                request_id: "req-2".to_string(),
                lease_id: Some("lease-abc".to_string()),
                window_id: None,
                capability: None,
                outcome: "revoked".to_string(),
                detail: json!({ "reason": "window_destroyed" }),
            })
            .expect("append entry 2");
        assert_eq!(e2.seq, 2);

        drop(log);

        // Verify permissions on Unix are strictly 0600.
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&path)
                .expect("stat audit file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify reopening resumes monotonic seq.
        let mut reopened = AuditLog::open(&path).expect("reopen audit log");
        assert_eq!(reopened.next_seq(), 3);
        let e3 = reopened
            .append(AuditEntry {
                seq: 0,
                timestamp_ms: 1_700_000_000_003,
                event: "status".to_string(),
                request_id: "req-3".to_string(),
                lease_id: None,
                window_id: None,
                capability: None,
                outcome: "ok".to_string(),
                detail: json!({}),
            })
            .expect("append entry 3");
        assert_eq!(e3.seq, 3);

        // Verify raw file contents are valid JSONL and leak zero secrets.
        let contents = std::fs::read_to_string(&path).expect("read audit file");
        for secret in secrets {
            assert!(
                !contents.contains(secret),
                "audit log leaked secret: {secret}"
            );
        }
        assert!(contents.contains("visible-ok"));
        assert!(contents.contains("[REDACTED]"));

        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 3);
        let parsed: Vec<AuditEntry> = lines
            .iter()
            .map(|l| serde_json::from_str(l).expect("valid JSONL line"))
            .collect();
        assert_eq!(parsed[0].seq, 1);
        assert_eq!(parsed[1].seq, 2);
        assert_eq!(parsed[2].seq, 3);
        assert_eq!(parsed[0].detail["Password"], json!("[REDACTED]"));
        assert_eq!(
            parsed[0].detail["nested"]["items"][3]["credentials"],
            json!("[REDACTED]")
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_log_rejects_non_canonical_window_id() {
        let path = temp_audit_path("bad-win-id");
        let mut log = AuditLog::open(&path).expect("open audit log");

        for bad in ["", "01", "0x1a", "-5", "18446744073709551616"] {
            let res = log.append(AuditEntry {
                seq: 0,
                timestamp_ms: 1,
                event: "test".to_string(),
                request_id: "req-bad".to_string(),
                lease_id: None,
                window_id: Some(bad.to_string()),
                capability: None,
                outcome: "ok".to_string(),
                detail: json!({}),
            });
            assert!(res.is_err(), "expected error for window_id={bad:?}");
        }

        let _ = std::fs::remove_file(&path);
    }
}
