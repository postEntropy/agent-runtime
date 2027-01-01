//! Direct Unix-socket client for the Tier 1 native `.agent.sock` interface
//! exposed by the `postEntropy/Hyprland` fork (`agent-infrastructure`).

use crate::server::{read_bounded_line, BoundedLineRead};
use agent_runtime_protocol::{u64_decimal, WindowIdentity};
use serde::{Deserialize, Serialize};
use std::env;
use std::fmt;
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

const AGENT_SOCKET_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_AGENT_RESP_BYTES: usize = 256 * 1024;

/// Active Hyprland backend capability tier detected at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendTier {
    Tier1Native,
    Tier2Stock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPingResponse {
    pub ok: bool,
    pub compositor_instance_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCaptureStats {
    pub allowed: u64,
    pub denied_disabled: u64,
    pub denied_excluded: u64,
    pub denied_unmapped: u64,
    pub denied_lease: u64,
    pub aborted_pre_export: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatusResponse {
    pub compositor_instance_id: String,
    pub socket_enabled: bool,
    pub frame_pump_enabled: bool,
    pub offscreen_capture_enabled: bool,
    pub seat_enabled: bool,
    pub session_locked: bool,
    pub seat_name: String,
    pub seat_resources: u64,
    pub pointer_resources: u64,
    pub keyboard_resources: u64,
    pub popup_grabs_withheld: u64,
    pub drags_withheld: u64,
    pub selections_withheld: u64,
    pub cursor_requests_ignored: u64,
    pub held_buttons: u64,
    pub held_keys: u64,
    pub dispatched_count: u64,
    pub refused_xwayland: u64,
    pub release_all_count: u64,
    pub active_leases: u64,
    pub revocations_total: u64,
    pub active_pumps: u64,
    pub pump_ticks_emitted: u64,
    pub capture_stats: AgentCaptureStats,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentWindowEntry {
    pub compositor_instance_id: String,
    #[serde(with = "u64_decimal")]
    pub window_id: u64,
    #[serde(with = "u64_decimal")]
    pub surface_id: u64,
    #[serde(with = "u64_decimal")]
    pub mapping_generation: u64,
    pub mapped: bool,
    pub xwayland: bool,
    pub at: [i32; 2],
    pub size: [i32; 2],
    pub class: String,
    pub title: String,
}

impl AgentWindowEntry {
    pub fn to_window_identity(&self) -> WindowIdentity {
        WindowIdentity {
            compositor_instance_id: self.compositor_instance_id.clone(),
            window_id: self.window_id,
            surface_id: self.surface_id,
            mapping_generation: self.mapping_generation,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRevokeAllResponse {
    pub ok: bool,
    pub revoked_leases: u64,
    pub stopped_pumps: u64,
    pub release_actions: u64,
    pub delivered_events: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentInputResponse {
    pub ok: bool,
    #[serde(with = "u64_decimal")]
    pub window_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keycode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<f64>,
    pub delivered_events: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReleaseResponse {
    pub ok: bool,
    pub release_actions: u64,
    pub delivered_events: u64,
}

#[derive(Debug, Deserialize)]
struct AgentErrorEnvelope {
    ok: bool,
    error: String,
}

/// Classifies `.agent.sock` failures by whether request bytes may already have
/// been written to the compositor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    /// Failed before any request bytes were written (missing socket/env,
    /// connect failure, timeout setup, or invalid client arguments).
    PreSend(String),
    /// Failed after writing began (write error/partial write, read timeout,
    /// EOF without response, oversized/invalid reply). Delivery is uncertain.
    PostSend(String),
    /// Explicit refusal envelope (`{"ok":false,"error":"..."}`) from `.agent.sock`.
    CompositorRefusal(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreSend(msg) | Self::PostSend(msg) => f.write_str(msg),
            Self::CompositorRefusal(msg) => write!(f, "agent socket error: {msg}"),
        }
    }
}

impl std::error::Error for AgentError {}

fn check_error_response(raw: &str) -> Result<(), AgentError> {
    if let Ok(err) = serde_json::from_str::<AgentErrorEnvelope>(raw)
        && !err.ok
    {
        return Err(AgentError::CompositorRefusal(err.error));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct HyprlandAgentClient {
    socket_path: Option<PathBuf>,
}

impl HyprlandAgentClient {
    pub fn from_env() -> Self {
        let sig = env::var("HYPRLAND_INSTANCE_SIGNATURE").ok();
        let xrd = env::var("XDG_RUNTIME_DIR").ok();
        let socket_path = match (xrd, sig) {
            (Some(dir), Some(s)) if !dir.is_empty() && !s.is_empty() => {
                Some(PathBuf::from(dir).join("hypr").join(s).join(".agent.sock"))
            }
            _ => None,
        };
        Self { socket_path }
    }

    pub fn with_socket_path(path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: Some(path.into()),
        }
    }

    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    pub fn is_available(&self) -> bool {
        self.socket_path.as_ref().is_some_and(|p| p.exists())
    }

    pub fn request_line(&self, command: &str) -> Result<String, String> {
        self.request_line_classified(command)
            .map_err(|e| e.to_string())
    }

    pub fn request_line_classified(&self, command: &str) -> Result<String, AgentError> {
        let path = self.socket_path.as_ref().ok_or_else(|| {
            AgentError::PreSend(
                "HYPRLAND_INSTANCE_SIGNATURE or XDG_RUNTIME_DIR not set".to_owned(),
            )
        })?;
        let mut stream = UnixStream::connect(path)
            .map_err(|e| AgentError::PreSend(format!("failed connecting to {}: {e}", path.display())))?;
        stream
            .set_read_timeout(Some(AGENT_SOCKET_TIMEOUT))
            .map_err(|e| {
                AgentError::PreSend(format!(
                    "failed setting read timeout on {}: {e}",
                    path.display()
                ))
            })?;
        stream
            .set_write_timeout(Some(AGENT_SOCKET_TIMEOUT))
            .map_err(|e| {
                AgentError::PreSend(format!(
                    "failed setting write timeout on {}: {e}",
                    path.display()
                ))
            })?;

        let payload = command.trim_end_matches('\n');
        stream
            .write_all(payload.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .map_err(|e| AgentError::PostSend(format!("agent socket write failed: {e}")))?;

        let mut reader = BufReader::new(&stream);
        let mut buf = Vec::new();
        match read_bounded_line(&mut reader, &mut buf, MAX_AGENT_RESP_BYTES) {
            BoundedLineRead::Line => {}
            BoundedLineRead::Eof if !buf.is_empty() => {}
            BoundedLineRead::Eof => {
                return Err(AgentError::PostSend(format!(
                    "agent socket closed without response for '{payload}'"
                )));
            }
            BoundedLineRead::WouldBlock => {
                return Err(AgentError::PostSend(format!(
                    "agent socket timed out waiting for response to '{payload}'"
                )));
            }
            BoundedLineRead::TooLong => {
                return Err(AgentError::PostSend(format!(
                    "agent socket response exceeded {MAX_AGENT_RESP_BYTES} bytes"
                )));
            }
            BoundedLineRead::IoError(e) => {
                return Err(AgentError::PostSend(format!(
                    "agent socket read failed: {e}"
                )));
            }
        }

        let raw = String::from_utf8(buf).map_err(|e| {
            AgentError::PostSend(format!("agent socket response is not valid utf-8: {e}"))
        })?;
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        check_error_response(trimmed)?;
        Ok(trimmed.to_owned())
    }

    pub fn ping(&self) -> Result<AgentPingResponse, String> {
        let raw = self.request_line("ping")?;
        let resp: AgentPingResponse =
            serde_json::from_str(&raw).map_err(|e| format!("invalid ping json: {e}"))?;
        if !resp.ok {
            return Err("agent socket ping returned ok=false".to_owned());
        }
        Ok(resp)
    }

    pub fn status(&self) -> Result<AgentStatusResponse, String> {
        let raw = self.request_line("status")?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid status json: {e}"))
    }

    pub fn list_windows(&self) -> Result<Vec<AgentWindowEntry>, String> {
        let raw = self.request_line("windows")?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid windows json: {e}"))
    }

    pub fn revoke_all(&self) -> Result<AgentRevokeAllResponse, String> {
        let raw = self.request_line("revoke_all")?;
        let resp: AgentRevokeAllResponse =
            serde_json::from_str(&raw).map_err(|e| format!("invalid revoke_all json: {e}"))?;
        if !resp.ok {
            return Err("agent socket revoke_all returned ok=false".to_owned());
        }
        Ok(resp)
    }

    pub fn send_key(
        &self,
        window_id: u64,
        keycode: u32,
        pressed: bool,
    ) -> Result<AgentInputResponse, AgentError> {
        let state = if pressed { "down" } else { "up" };
        let raw = self.request_line_classified(&format!("key {window_id} {keycode} {state}"))?;
        let resp: AgentInputResponse = serde_json::from_str(&raw)
            .map_err(|e| AgentError::PostSend(format!("invalid key json: {e}")))?;
        if !resp.ok {
            return Err(AgentError::PostSend(
                "agent socket key returned ok=false".to_owned(),
            ));
        }
        Ok(resp)
    }

    pub fn send_pointer_move(
        &self,
        window_id: u64,
        x: f64,
        y: f64,
    ) -> Result<AgentInputResponse, AgentError> {
        if !x.is_finite() || !y.is_finite() {
            return Err(AgentError::PreSend(
                "pointer_move coordinates must be finite numbers".to_owned(),
            ));
        }
        let raw = self.request_line_classified(&format!("pointer_move {window_id} {x} {y}"))?;
        let resp: AgentInputResponse = serde_json::from_str(&raw)
            .map_err(|e| AgentError::PostSend(format!("invalid pointer_move json: {e}")))?;
        if !resp.ok {
            return Err(AgentError::PostSend(
                "agent socket pointer_move returned ok=false".to_owned(),
            ));
        }
        Ok(resp)
    }

    pub fn send_pointer_button(
        &self,
        window_id: u64,
        button: u32,
        pressed: bool,
    ) -> Result<AgentInputResponse, AgentError> {
        let state = if pressed { "down" } else { "up" };
        let raw =
            self.request_line_classified(&format!("pointer_button {window_id} {button} {state}"))?;
        let resp: AgentInputResponse = serde_json::from_str(&raw)
            .map_err(|e| AgentError::PostSend(format!("invalid pointer_button json: {e}")))?;
        if !resp.ok {
            return Err(AgentError::PostSend(
                "agent socket pointer_button returned ok=false".to_owned(),
            ));
        }
        Ok(resp)
    }

    pub fn release_agent(&self) -> Result<AgentReleaseResponse, AgentError> {
        let raw = self.request_line_classified("release_agent")?;
        let resp: AgentReleaseResponse = serde_json::from_str(&raw)
            .map_err(|e| AgentError::PostSend(format!("invalid release_agent json: {e}")))?;
        if !resp.ok {
            return Err(AgentError::PostSend(
                "agent socket release_agent returned ok=false".to_owned(),
            ));
        }
        Ok(resp)
    }

    pub fn detect_tier(&self) -> BackendTier {
        if self.ping().is_ok() {
            BackendTier::Tier1Native
        } else {
            BackendTier::Tier2Stock
        }
    }
}
