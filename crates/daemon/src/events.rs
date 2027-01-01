//! Parser and fail-closed Socket2 reconciler for Hyprland `windowlifecycle>>`
//! events (ADR 0001 Blood spike & ADR 0003).

use crate::lease::LeaseRegistry;
use crate::server::{read_bounded_line, BoundedLineRead};
use agent_runtime_protocol::RevocationReason;
use std::env;
use std::fmt;
use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const WINDOW_LIFECYCLE_PREFIX: &str = "windowlifecycle>>";
pub const MAX_EVENT_BYTES: usize = 16 * 1024;

/// Lifecycle phase emitted on Hyprland Socket2 `windowlifecycle>>` lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecyclePhase {
    Created,
    Mapped,
    Unmapped,
    Destroyed,
}

impl LifecyclePhase {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "created" => Some(Self::Created),
            "mapped" => Some(Self::Mapped),
            "unmapped" => Some(Self::Unmapped),
            "destroyed" => Some(Self::Destroyed),
            _ => None,
        }
    }
}

/// Parsed Hyprland `windowlifecycle>>` event payload.
///
/// Wire format:
/// `windowlifecycle>><instance_id>,<seq>,<phase>,<stable_id_hex>,<surface_id>,<mapping_generation>`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowLifecycleEvent {
    pub compositor_instance_id: String,
    pub seq: u64,
    pub phase: LifecyclePhase,
    pub window_id: u64,
    pub surface_id: u64,
    pub mapping_generation: u64,
}

/// Error returned when a line cannot be parsed as a valid `windowlifecycle>>` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleParseError {
    MissingPrefix,
    WrongFieldCount { expected: usize, got: usize },
    EmptyInstanceId,
    InvalidSeq(String),
    InvalidPhase(String),
    InvalidWindowIdHex(String),
    InvalidSurfaceId(String),
    InvalidMappingGeneration(String),
}

impl fmt::Display for LifecycleParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPrefix => write!(f, "line does not start with '{WINDOW_LIFECYCLE_PREFIX}'"),
            Self::WrongFieldCount { expected, got } => {
                write!(f, "expected {expected} comma-separated fields, got {got}")
            }
            Self::EmptyInstanceId => write!(f, "compositor_instance_id must not be empty"),
            Self::InvalidSeq(raw) => write!(f, "invalid event seq '{raw}'"),
            Self::InvalidPhase(raw) => write!(f, "invalid lifecycle phase '{raw}'"),
            Self::InvalidWindowIdHex(raw) => write!(f, "invalid hex window_id '{raw}'"),
            Self::InvalidSurfaceId(raw) => write!(f, "invalid surface_id '{raw}'"),
            Self::InvalidMappingGeneration(raw) => {
                write!(f, "invalid mapping_generation '{raw}'")
            }
        }
    }
}

impl std::error::Error for LifecycleParseError {}

fn parse_decimal_u64(raw: &str) -> Option<u64> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    let trimmed = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(trimmed, 16).ok()
}

/// Parse a single Hyprland Socket2 `windowlifecycle>>` line without panicking.
///
/// Trailing `\r` and `\n` characters are stripped before parsing.
pub fn parse_window_lifecycle_line(line: &str) -> Result<WindowLifecycleEvent, LifecycleParseError> {
    let line = line.trim_end_matches(['\r', '\n']);
    let payload = line
        .strip_prefix(WINDOW_LIFECYCLE_PREFIX)
        .ok_or(LifecycleParseError::MissingPrefix)?;

    let parts: Vec<&str> = payload.split(',').collect();
    if parts.len() != 6 {
        return Err(LifecycleParseError::WrongFieldCount {
            expected: 6,
            got: parts.len(),
        });
    }

    let compositor_instance_id = parts[0];
    if compositor_instance_id.is_empty() {
        return Err(LifecycleParseError::EmptyInstanceId);
    }

    let seq = parse_decimal_u64(parts[1])
        .ok_or_else(|| LifecycleParseError::InvalidSeq(parts[1].to_owned()))?;
    let phase = LifecyclePhase::parse(parts[2])
        .ok_or_else(|| LifecycleParseError::InvalidPhase(parts[2].to_owned()))?;
    let window_id = parse_hex_u64(parts[3])
        .ok_or_else(|| LifecycleParseError::InvalidWindowIdHex(parts[3].to_owned()))?;
    let surface_id = parse_decimal_u64(parts[4])
        .ok_or_else(|| LifecycleParseError::InvalidSurfaceId(parts[4].to_owned()))?;
    let mapping_generation = parse_decimal_u64(parts[5])
        .ok_or_else(|| LifecycleParseError::InvalidMappingGeneration(parts[5].to_owned()))?;

    Ok(WindowLifecycleEvent {
        compositor_instance_id: compositor_instance_id.to_owned(),
        seq,
        phase,
        window_id,
        surface_id,
        mapping_generation,
    })
}

/// Outcome of applying a single `WindowLifecycleEvent` to a `LeaseRegistry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleOutcome {
    /// Compositor instance ID changed; all leases were revoked and stream marked desynced.
    CompositorRestarted { revoked: usize },
    /// Monotonic sequence gap detected; fail-closed overflow revoked all leases.
    EventOverflow { revoked: usize },
    /// `Unmapped` or `Destroyed` event revoked active leases for the window.
    WindowRevoked { window_id: u64, revoked: usize },
    /// `Created` or `Mapped` event validated without minting any lease.
    Observed,
}

/// Apply a validated lifecycle event to `registry` with fail-closed invariants:
/// - Instance ID mismatch -> revoke all leases (`CompositorRestart`).
/// - Monotonic `seq` gap -> revoke all leases (`EventOverflow`).
/// - `Unmapped` / `Destroyed` -> immediately revoke active leases for that window.
/// - `Created` / `Mapped` -> validate sequence only; never mint a lease.
pub fn apply_lifecycle_event(
    registry: &mut LeaseRegistry,
    event: &WindowLifecycleEvent,
) -> LifecycleOutcome {
    if event.compositor_instance_id != registry.compositor_instance_id() {
        let revoked = registry.on_compositor_restart(&event.compositor_instance_id);
        return LifecycleOutcome::CompositorRestarted { revoked };
    }

    let revocations_before = registry.revocations_total();
    if !registry.on_event_seq(event.seq) {
        let revoked = registry.revocations_total().saturating_sub(revocations_before) as usize;
        return LifecycleOutcome::EventOverflow { revoked };
    }

    match event.phase {
        LifecyclePhase::Unmapped => {
            let revoked =
                registry.revoke_window(event.window_id, RevocationReason::UnmappedOrRemapped);
            LifecycleOutcome::WindowRevoked {
                window_id: event.window_id,
                revoked,
            }
        }
        LifecyclePhase::Destroyed => {
            let revoked =
                registry.revoke_window(event.window_id, RevocationReason::WindowDestroyed);
            LifecycleOutcome::WindowRevoked {
                window_id: event.window_id,
                revoked,
            }
        }
        LifecyclePhase::Created | LifecyclePhase::Mapped => LifecycleOutcome::Observed,
    }
}

/// Outcome of reading and processing one step from `Socket2Client`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Socket2Step {
    /// A `windowlifecycle>>` line was parsed and applied.
    Lifecycle(LifecycleOutcome),
    /// A non-lifecycle Socket2 line was skipped.
    Ignored,
    /// Idle read timeout occurred; any partial line buffer was preserved.
    Timeout,
    /// A malformed or oversized `windowlifecycle>>` line triggered fail-closed overflow revocation.
    Malformed { error: String, revoked: usize },
    /// Socket2 reached EOF (including unterminated partial line) or disconnected; fail-closed overflow revocation ran.
    Disconnected { revoked: usize },
}

/// Read-only client for Hyprland's `.socket2.sock` event stream.
pub struct Socket2Client {
    path: PathBuf,
    reader: BufReader<UnixStream>,
    pending: Vec<u8>,
}

impl Socket2Client {
    /// Resolve the default `.socket2.sock` path from `XDG_RUNTIME_DIR` and
    /// `HYPRLAND_INSTANCE_SIGNATURE`.
    pub fn socket_path_from_env() -> Option<PathBuf> {
        let xrd = env::var("XDG_RUNTIME_DIR").ok()?;
        let sig = env::var("HYPRLAND_INSTANCE_SIGNATURE").ok()?;
        Some(PathBuf::from(xrd).join("hypr").join(sig).join(".socket2.sock"))
    }

    /// Connect read-only to the default `.socket2.sock` from the environment.
    pub fn from_env() -> io::Result<Self> {
        let path = Self::socket_path_from_env().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "HYPRLAND_INSTANCE_SIGNATURE or XDG_RUNTIME_DIR not set",
            )
        })?;
        Self::connect(&path)
    }

    /// Connect read-only to a `.socket2.sock` path.
    pub fn connect(path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            reader: BufReader::new(stream),
            pending: Vec::new(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.reader.get_ref().set_read_timeout(timeout)
    }

    /// Read the next newline-terminated event line and reconcile `registry`.
    ///
    /// - On `WouldBlock`/`TimedOut`, preserves any partial line in `self.pending`
    ///   and returns `Socket2Step::Timeout` without disconnecting.
    /// - On EOF (including an unterminated partial line) or fatal read error,
    ///   triggers fail-closed `registry.on_event_overflow()` and returns
    ///   `Socket2Step::Disconnected`.
    /// - On lines exceeding `MAX_EVENT_BYTES`, triggers `on_event_overflow()`
    ///   and returns `Socket2Step::Malformed`.
    pub fn next_step(&mut self, registry: &mut LeaseRegistry) -> Socket2Step {
        match read_bounded_line(&mut self.reader, &mut self.pending, MAX_EVENT_BYTES) {
            BoundedLineRead::WouldBlock => return Socket2Step::Timeout,
            BoundedLineRead::Eof | BoundedLineRead::IoError(_) => {
                self.pending.clear();
                let revoked = registry.on_event_overflow();
                return Socket2Step::Disconnected { revoked };
            }
            BoundedLineRead::TooLong => {
                self.pending.clear();
                let revoked = registry.on_event_overflow();
                return Socket2Step::Malformed {
                    error: format!("event line exceeded {MAX_EVENT_BYTES} bytes"),
                    revoked,
                };
            }
            BoundedLineRead::Line => {}
        }

        let raw = std::mem::take(&mut self.pending);
        let line = match String::from_utf8(raw) {
            Ok(s) => s,
            Err(e) => {
                let revoked = registry.on_event_overflow();
                return Socket2Step::Malformed {
                    error: format!("invalid utf-8 event line: {e}"),
                    revoked,
                };
            }
        };

        if !line.starts_with(WINDOW_LIFECYCLE_PREFIX) {
            return Socket2Step::Ignored;
        }

        match parse_window_lifecycle_line(&line) {
            Ok(event) => Socket2Step::Lifecycle(apply_lifecycle_event(registry, &event)),
            Err(err) => {
                let revoked = registry.on_event_overflow();
                Socket2Step::Malformed {
                    error: err.to_string(),
                    revoked,
                }
            }
        }
    }

    /// Drain events into `registry` until the stream disconnects or hits EOF.
    ///
    /// Returns the terminal `Socket2Step::Disconnected` outcome after
    /// triggering fail-closed `registry.on_event_overflow()`.
    pub fn run_until_disconnect(&mut self, registry: &mut LeaseRegistry) -> Socket2Step {
        loop {
            let step = self.next_step(registry);
            if matches!(step, Socket2Step::Disconnected { .. }) {
                return step;
            }
        }
    }
}
