//! Versioned wire protocol, composite window identity, leases, and
//! per-stage execution evidence types for `agent-runtime`.

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

pub const PROTOCOL_VERSION: u32 = 1;

/// Serde helper that serializes `u64` identifiers as canonical decimal strings
/// so JS/TS consumers never lose precision above `2^53 - 1`.
///
/// Deserialization accepts either a canonical decimal string (digits only) or
/// a non-negative JSON integer for backward compatibility.
pub mod u64_decimal {
    use super::{de, Deserializer, Serializer};

    pub fn serialize<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u64, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct U64DecimalVisitor;

        impl de::Visitor<'_> for U64DecimalVisitor {
            type Value = u64;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a canonical decimal string or unsigned 64-bit integer")
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(value)
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                u64::try_from(value)
                    .map_err(|_| E::custom(format!("negative integer {value} is not a valid u64")))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.is_empty()
                    || value.len() > 20
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || (value.len() > 1 && value.starts_with('0'))
                {
                    return Err(E::custom(format!(
                        "invalid canonical decimal u64 string '{value}'"
                    )));
                }
                value
                    .parse::<u64>()
                    .map_err(|e| E::custom(format!("invalid decimal u64 string '{value}': {e}")))
            }
        }

        deserializer.deserialize_any(U64DecimalVisitor)
    }
}

/// Composite window identity (ADR 0003).
///
/// A bare `CWindowMetadata::m_stableID` resets on compositor restart and does
/// not distinguish surface incarnations or unmap/remap cycles.
///
/// The 64-bit integer fields serialize as canonical decimal strings on the wire
/// so JS/TS consumers do not truncate values above `2^53 - 1`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowIdentity {
    pub compositor_instance_id: String,
    #[serde(with = "u64_decimal")]
    pub window_id: u64,
    #[serde(with = "u64_decimal")]
    pub surface_id: u64,
    #[serde(with = "u64_decimal")]
    pub mapping_generation: u64,
}

/// Separate, least-privilege capability scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Observe,
    Capture,
    Input,
    Foreground,
}

/// Independent status for each stage of the execution evidence model.
///
/// Never fabricate `Confirmed` for `processed` on raw Wayland input where no
/// protocol-level application acknowledgement exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Confirmed,
    Unknown,
    Failed,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageRecord {
    pub status: StageStatus,
    pub provenance: String,
}

impl StageRecord {
    pub fn confirmed(provenance: impl Into<String>) -> Self {
        Self {
            status: StageStatus::Confirmed,
            provenance: provenance.into(),
        }
    }

    pub fn unknown(provenance: impl Into<String>) -> Self {
        Self {
            status: StageStatus::Unknown,
            provenance: provenance.into(),
        }
    }

    pub fn failed(provenance: impl Into<String>) -> Self {
        Self {
            status: StageStatus::Failed,
            provenance: provenance.into(),
        }
    }

    pub fn unsupported(provenance: impl Into<String>) -> Self {
        Self {
            status: StageStatus::Unsupported,
            provenance: provenance.into(),
        }
    }
}

/// Five-stage execution evidence recorded independently per action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvidence {
    pub accepted: StageRecord,
    pub dispatched: StageRecord,
    pub delivered: StageRecord,
    pub processed: StageRecord,
    pub verified: StageRecord,
}

impl ExecutionEvidence {
    /// Whether retrying this action automatically is forbidden.
    pub fn must_not_auto_retry(&self) -> bool {
        matches!(
            self.dispatched.status,
            StageStatus::Confirmed | StageStatus::Unknown
        ) && matches!(
            self.verified.status,
            StageStatus::Unknown | StageStatus::Failed | StageStatus::Unsupported
        )
    }

    pub fn refused_before_dispatch(reason: impl Into<String>) -> Self {
        let r = reason.into();
        Self {
            accepted: StageRecord::failed(r.clone()),
            dispatched: StageRecord::failed("not_dispatched"),
            delivered: StageRecord::failed("not_dispatched"),
            processed: StageRecord::unsupported("not_dispatched"),
            verified: StageRecord::failed(r),
        }
    }

    /// Evidence for a failure after writing to the compositor socket began,
    /// where the compositor may already have processed the request.
    pub fn uncertain_delivery(reason: impl Into<String>) -> Self {
        let r = reason.into();
        Self {
            accepted: StageRecord::confirmed("agent_runtime_server"),
            dispatched: StageRecord::unknown(r.clone()),
            delivered: StageRecord::unknown(r.clone()),
            processed: StageRecord::unsupported("raw_wayland_input"),
            verified: StageRecord::unknown(r),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSummary {
    pub identity: WindowIdentity,
    pub pid: i64,
    pub class: String,
    pub title: String,
    pub workspace_name: String,
    pub workspace_id: i64,
    pub mapped: bool,
    pub visible: bool,
    pub hidden: bool,
    pub xwayland: bool,
    pub at: [i32; 2],
    pub size: [i32; 2],
    pub focus_history_id: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationReason {
    WindowDestroyed,
    UnmappedOrRemapped,
    CompositorRestart,
    EventOverflow,
    SessionLocked,
    HumanPreemption,
    DaemonDisconnect,
    ExplicitWithdrawal,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    ProtocolMismatch,
    DuplicateRequestId,
    LeaseNotFound,
    LeaseRevoked,
    LeaseExpired,
    IdentityMismatch,
    CompositorRestarted,
    SessionLocked,
    InsufficientCapability,
    PopupInheritanceDenied,
    CrossClientDenied,
    GeometryChanged,
    EventStreamDesynced,
    BackendUnavailable,
    UncertainDelivery,
    #[serde(rename = "unsupported_xwayland")]
    UnsupportedXWayland,
    InvalidRequest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HyprlandPluginState {
    NotInstalled,
    InstalledNotLoaded,
    LoadedDiscoveryOnly,
    LoadedInputCandidate,
    LoadedAbiMismatch,
    LoadedUnsupportedProtocol,
    LoadedTransportStopped,
    LoadedDisabled,
    Unverified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendStatus {
    pub compositor_instance_id: String,
    pub hyprland_socket_available: bool,
    pub plugin_state: HyprlandPluginState,
    pub plugin_version: Option<String>,
    pub abi_match: Option<bool>,
    pub input_lanes: usize,
    pub session_locked: bool,
    pub event_stream_synced: bool,
    pub active_leases: usize,
    pub revocations_total: u64,
    pub window_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub version: u32,
    pub request_id: String,
    #[serde(flatten)]
    pub request: Request,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtspiAppSummary {
    pub bus_name: String,
    pub path: String,
    pub name: String,
    pub role: String,
    pub child_count: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    ListWindows,
    GetActiveWindow,
    RevokeLease { lease_id: String },
    ValidateAction {
        lease_id: String,
        identity: WindowIdentity,
        capability: Capability,
        geometry: Option<[i32; 4]>,
    },
    Key {
        #[serde(with = "u64_decimal")]
        window_id: u64,
        keycode: u32,
        pressed: bool,
    },
    PointerMove {
        #[serde(with = "u64_decimal")]
        window_id: u64,
        x: f64,
        y: f64,
    },
    PointerButton {
        #[serde(with = "u64_decimal")]
        window_id: u64,
        button: u32,
        pressed: bool,
    },
    ReleaseAgent,
    AtspiListApps,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub version: u32,
    pub request_id: String,
    #[serde(flatten)]
    pub outcome: ResponseOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok")]
pub enum ResponseOutcome {
    #[serde(rename = "true")]
    Ok { result: ResponseResult },
    #[serde(rename = "false")]
    Err {
        code: RefusalCode,
        message: String,
        evidence: Option<ExecutionEvidence>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseResult {
    Status { status: BackendStatus },
    Windows { windows: Vec<WindowSummary> },
    ActiveWindow { window: Option<WindowSummary> },
    LeaseRevoked { lease_id: String, reason: RevocationReason },
    ActionValidated { lease_id: String, evidence: ExecutionEvidence },
    InputDelivered {
        delivered_events: u64,
        evidence: ExecutionEvidence,
    },
    AgentReleased {
        release_actions: u64,
        delivered_events: u64,
    },
    AtspiApps {
        status: String,
        reason: Option<String>,
        apps: Vec<AtspiAppSummary>,
    },
}

/// Classify `hyprctl -j cua:status` JSON into a structured plugin state.
pub fn parse_cua_status_json(raw: &str) -> (HyprlandPluginState, Option<String>, Option<bool>, usize) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (HyprlandPluginState::Unverified, None, None, 0);
    };
    let version = val
        .get("plugin_version")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    let abi_match = val
        .get("abi")
        .and_then(|v| v.get("match"))
        .and_then(|v| v.as_bool());
    let state_str = val.get("state").and_then(|v| v.as_str()).unwrap_or("");
    let configured = val
        .get("configured")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let transport_ready = val
        .get("transport")
        .and_then(|v| v.get("ready"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let lanes = val
        .get("input")
        .and_then(|v| v.get("lanes"))
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    let state = if abi_match == Some(false) {
        HyprlandPluginState::LoadedAbiMismatch
    } else if !configured {
        HyprlandPluginState::LoadedDisabled
    } else if !transport_ready {
        HyprlandPluginState::LoadedTransportStopped
    } else if state_str == "input_v3_candidate" || lanes > 0 {
        HyprlandPluginState::LoadedInputCandidate
    } else if state_str.contains("protocol") {
        HyprlandPluginState::LoadedUnsupportedProtocol
    } else if state_str.contains("discovery") {
        HyprlandPluginState::LoadedDiscoveryOnly
    } else {
        HyprlandPluginState::Unverified
    };

    (state, version, abi_match, lanes)
}
