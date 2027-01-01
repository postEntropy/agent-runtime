//! Pure-Rust blocking AT-SPI D-Bus client using `zbus`.
//!
//! Connects persistently to the AT-SPI accessibility bus discovered via
//! `org.a11y.Bus.GetAddress`, enforces bounded per-call timeouts (`<= 250 ms`),
//! and isolates slow or unresponsive peers with per-peer circuit breakers keyed
//! by D-Bus unique name (`:1.x`).

use serde::Serialize;
use std::collections::HashMap;
use std::env;
use std::time::{Duration, Instant};
use zbus::blocking::connection::Builder as ConnBuilder;
use zbus::blocking::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

pub const MAX_CALL_TIMEOUT: Duration = Duration::from_millis(250);
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(15);

const A11Y_BUS_NAME: &str = "org.a11y.Bus";
const A11Y_BUS_PATH: &str = "/org/a11y/bus";
const A11Y_STATUS_IFACE: &str = "org.a11y.Status";
const ATSPI_REGISTRY_NAME: &str = "org.a11y.atspi.Registry";
const ATSPI_ROOT_PATH: &str = "/org/a11y/atspi/accessible/root";
const ATSPI_ACCESSIBLE_IFACE: &str = "org.a11y.atspi.Accessible";
const DBUS_PROPS_IFACE: &str = "org.freedesktop.DBus.Properties";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AtspiBusState {
    Unavailable {
        reason: String,
    },
    Disabled {
        reason: String,
        no_at_bridge: bool,
        bus_enabled: Option<bool>,
    },
    Ready,
    Degraded {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AtspiApp {
    pub bus_name: String,
    pub path: String,
    pub name: String,
    pub role: String,
    pub child_count: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone)]
struct PeerEntry {
    state: CircuitState,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    probe_in_flight: bool,
}

impl Default for PeerEntry {
    fn default() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            opened_at: None,
            probe_in_flight: false,
        }
    }
}

/// Per-peer circuit breaker keyed by D-Bus unique name (`:1.x`).
///
/// State transitions:
/// - `Closed` -> after `failure_threshold` consecutive failures -> `Open`
/// - `Open` -> rejects calls immediately until `cooldown` elapses -> `HalfOpen`
/// - `HalfOpen` -> admits a single probe call; success -> `Closed`, failure -> `Open`
#[derive(Debug, Clone)]
pub struct PeerCircuitBreaker {
    failure_threshold: u32,
    cooldown: Duration,
    peers: HashMap<String, PeerEntry>,
}

impl Default for PeerCircuitBreaker {
    fn default() -> Self {
        Self::new(DEFAULT_FAILURE_THRESHOLD, DEFAULT_COOLDOWN)
    }
}

impl PeerCircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            failure_threshold: failure_threshold.max(1),
            cooldown,
            peers: HashMap::new(),
        }
    }

    pub fn allow_call(&mut self, peer: &str) -> bool {
        self.allow_call_at(peer, Instant::now())
    }

    pub fn allow_call_at(&mut self, peer: &str, now: Instant) -> bool {
        let entry = self.peers.entry(peer.to_owned()).or_default();
        match entry.state {
            CircuitState::Closed => true,
            CircuitState::Open => {
                let elapsed = entry
                    .opened_at
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or_default();
                if elapsed >= self.cooldown {
                    entry.state = CircuitState::HalfOpen;
                    entry.probe_in_flight = true;
                    true
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => {
                if entry.probe_in_flight {
                    false
                } else {
                    entry.probe_in_flight = true;
                    true
                }
            }
        }
    }

    pub fn record_success(&mut self, peer: &str) {
        self.record_success_at(peer, Instant::now());
    }

    pub fn record_success_at(&mut self, peer: &str, _now: Instant) {
        let entry = self.peers.entry(peer.to_owned()).or_default();
        entry.state = CircuitState::Closed;
        entry.consecutive_failures = 0;
        entry.opened_at = None;
        entry.probe_in_flight = false;
    }

    pub fn record_failure(&mut self, peer: &str) {
        self.record_failure_at(peer, Instant::now());
    }

    pub fn record_failure_at(&mut self, peer: &str, now: Instant) {
        let entry = self.peers.entry(peer.to_owned()).or_default();
        match entry.state {
            CircuitState::Closed => {
                entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
                if entry.consecutive_failures >= self.failure_threshold {
                    entry.state = CircuitState::Open;
                    entry.opened_at = Some(now);
                    entry.probe_in_flight = false;
                }
            }
            CircuitState::HalfOpen => {
                entry.state = CircuitState::Open;
                entry.opened_at = Some(now);
                entry.probe_in_flight = false;
            }
            CircuitState::Open => {
                entry.opened_at = Some(now);
                entry.probe_in_flight = false;
            }
        }
    }

    pub fn state_of(&self, peer: &str) -> CircuitState {
        self.peers
            .get(peer)
            .map(|e| e.state)
            .unwrap_or(CircuitState::Closed)
    }

    pub fn consecutive_failures_of(&self, peer: &str) -> u32 {
        self.peers
            .get(peer)
            .map(|e| e.consecutive_failures)
            .unwrap_or(0)
    }
}

pub fn is_no_at_bridge_set(value: Option<&str>) -> bool {
    matches!(
        value.map(str::trim),
        Some("1") | Some("true") | Some("TRUE") | Some("yes") | Some("YES")
    )
}

/// Pure classifier for `AtspiBusState`, suitable for unit testing without a live bus.
pub fn classify_bus_state(
    no_at_bridge: bool,
    bus_address: Option<&str>,
    bus_enabled: Option<bool>,
    bus_error: Option<&str>,
) -> AtspiBusState {
    if bus_address.is_none() {
        if no_at_bridge {
            return AtspiBusState::Disabled {
                reason: bus_error
                    .map(|e| format!("NO_AT_BRIDGE=1 and AT-SPI bus unavailable: {e}"))
                    .unwrap_or_else(|| "NO_AT_BRIDGE=1 and AT-SPI bus address unavailable".to_owned()),
                no_at_bridge: true,
                bus_enabled,
            };
        }
        return AtspiBusState::Unavailable {
            reason: bus_error
                .unwrap_or("AT-SPI bus address unavailable")
                .to_owned(),
        };
    }

    if no_at_bridge || bus_enabled == Some(false) {
        let mut reasons = Vec::new();
        if no_at_bridge {
            reasons.push("NO_AT_BRIDGE=1");
        }
        if bus_enabled == Some(false) {
            reasons.push("org.a11y.Status.IsEnabled=false");
        }
        return AtspiBusState::Disabled {
            reason: reasons.join("; "),
            no_at_bridge,
            bus_enabled,
        };
    }

    AtspiBusState::Ready
}

/// Persistent blocking client for the AT-SPI accessibility D-Bus.
pub struct AtspiClient {
    conn: Option<Connection>,
    bus_address: Option<String>,
    state: AtspiBusState,
    initial_state: AtspiBusState,
    call_timeout: Duration,
    breaker: PeerCircuitBreaker,
    last_skipped_peers: Vec<String>,
}

/// Decode a D-Bus `org.a11y.atspi.Accessible.Name` variant strictly as a string.
pub fn decode_name_property(val: OwnedValue) -> Result<String, String> {
    String::try_from(val).map_err(|e| format!("invalid Name property type: {e}"))
}

/// Decode a D-Bus `org.a11y.atspi.Accessible.ChildCount` variant strictly as an `i32`.
pub fn decode_child_count_property(val: OwnedValue) -> Result<i32, String> {
    i32::try_from(val).map_err(|e| format!("invalid ChildCount property type: {e}"))
}

impl AtspiClient {
    /// Connects to the session D-Bus, queries `org.a11y.Bus.GetAddress` and
    /// `org.a11y.Status.IsEnabled`, inspects `NO_AT_BRIDGE`, and establishes a
    /// persistent blocking connection to the AT-SPI bus when an address is found.
    pub fn connect() -> Self {
        Self::connect_with_timeout(MAX_CALL_TIMEOUT)
    }

    pub fn connect_with_timeout(requested_timeout: Duration) -> Self {
        let call_timeout = requested_timeout.min(MAX_CALL_TIMEOUT);
        let no_at_bridge_raw = env::var("NO_AT_BRIDGE").ok();
        let no_at_bridge = is_no_at_bridge_set(no_at_bridge_raw.as_deref());

        let session = match ConnBuilder::session()
            .and_then(|b| b.method_timeout(call_timeout).build())
        {
            Ok(c) => c,
            Err(e) => {
                let state = classify_bus_state(
                    no_at_bridge,
                    None,
                    None,
                    Some(&format!("session bus connect failed: {e}")),
                );
                return Self {
                    conn: None,
                    bus_address: None,
                    initial_state: state.clone(),
                    state,
                    call_timeout,
                    breaker: PeerCircuitBreaker::default(),
                    last_skipped_peers: Vec::new(),
                };
            }
        };

        let bus_address = match session.call_method(
            Some(A11Y_BUS_NAME),
            A11Y_BUS_PATH,
            Some(A11Y_BUS_NAME),
            "GetAddress",
            &(),
        ) {
            Ok(reply) => match reply.body().deserialize::<String>() {
                Ok(addr) if !addr.trim().is_empty() => addr,
                Ok(_) => {
                    let state = classify_bus_state(
                        no_at_bridge,
                        None,
                        None,
                        Some("org.a11y.Bus.GetAddress returned empty address"),
                    );
                    return Self {
                        conn: None,
                        bus_address: None,
                        initial_state: state.clone(),
                        state,
                        call_timeout,
                        breaker: PeerCircuitBreaker::default(),
                        last_skipped_peers: Vec::new(),
                    };
                }
                Err(e) => {
                    let state = classify_bus_state(
                        no_at_bridge,
                        None,
                        None,
                        Some(&format!("GetAddress decode failed: {e}")),
                    );
                    return Self {
                        conn: None,
                        bus_address: None,
                        initial_state: state.clone(),
                        state,
                        call_timeout,
                        breaker: PeerCircuitBreaker::default(),
                        last_skipped_peers: Vec::new(),
                    };
                }
            },
            Err(e) => {
                let state = classify_bus_state(
                    no_at_bridge,
                    None,
                    None,
                    Some(&format!("org.a11y.Bus.GetAddress failed: {e}")),
                );
                return Self {
                    conn: None,
                    bus_address: None,
                    initial_state: state.clone(),
                    state,
                    call_timeout,
                    breaker: PeerCircuitBreaker::default(),
                    last_skipped_peers: Vec::new(),
                };
            }
        };

        let bus_enabled = session
            .call_method(
                Some(A11Y_BUS_NAME),
                A11Y_BUS_PATH,
                Some(DBUS_PROPS_IFACE),
                "Get",
                &(A11Y_STATUS_IFACE, "IsEnabled"),
            )
            .ok()
            .and_then(|reply| reply.body().deserialize::<OwnedValue>().ok())
            .and_then(|val| bool::try_from(val).ok());

        let conn = match ConnBuilder::address(bus_address.as_str())
            .and_then(|b| b.method_timeout(call_timeout).build())
        {
            Ok(c) => c,
            Err(e) => {
                let state = AtspiBusState::Unavailable {
                    reason: format!("AT-SPI bus connect to {bus_address} failed: {e}"),
                };
                return Self {
                    conn: None,
                    bus_address: Some(bus_address),
                    initial_state: state.clone(),
                    state,
                    call_timeout,
                    breaker: PeerCircuitBreaker::default(),
                    last_skipped_peers: Vec::new(),
                };
            }
        };

        let state = classify_bus_state(no_at_bridge, Some(&bus_address), bus_enabled, None);
        Self {
            conn: Some(conn),
            bus_address: Some(bus_address),
            initial_state: state.clone(),
            state,
            call_timeout,
            breaker: PeerCircuitBreaker::default(),
            last_skipped_peers: Vec::new(),
        }
    }

    pub fn state(&self) -> &AtspiBusState {
        &self.state
    }

    pub fn initial_state(&self) -> &AtspiBusState {
        &self.initial_state
    }

    pub fn bus_address(&self) -> Option<&str> {
        self.bus_address.as_deref()
    }

    pub fn call_timeout(&self) -> Duration {
        self.call_timeout
    }

    pub fn last_skipped_peers(&self) -> &[String] {
        &self.last_skipped_peers
    }

    pub fn breaker(&self) -> &PeerCircuitBreaker {
        &self.breaker
    }

    /// Queries desktop root children from `org.a11y.atspi.Registry` and fetches
    /// `Name`, `GetRoleName`, and `ChildCount` for each peer guarded by the
    /// per-peer circuit breaker and bounded per-call timeout.
    ///
    /// Refuses to query when the bus is `Disabled` or `Unavailable`.
    pub fn list_desktop_apps(&mut self) -> Result<Vec<AtspiApp>, String> {
        self.list_desktop_apps_inner(false)
    }

    /// Like `list_desktop_apps`, but permits querying a live bus connection even
    /// when `initial_state` is `Disabled` (for example in the `bench-atspi` CLI
    /// diagnostic benchmark).
    pub fn list_desktop_apps_unchecked(&mut self) -> Result<Vec<AtspiApp>, String> {
        self.list_desktop_apps_inner(true)
    }

    fn list_desktop_apps_inner(&mut self, allow_disabled: bool) -> Result<Vec<AtspiApp>, String> {
        self.last_skipped_peers.clear();

        if !allow_disabled
            && let AtspiBusState::Disabled { reason, .. } = &self.initial_state
        {
            return Err(format!("AT-SPI disabled: {reason}"));
        }

        let conn = self.conn.as_ref().ok_or_else(|| match &self.state {
            AtspiBusState::Unavailable { reason } => format!("AT-SPI unavailable: {reason}"),
            AtspiBusState::Disabled { reason, .. } => format!("AT-SPI disabled: {reason}"),
            AtspiBusState::Degraded { reason } => format!("AT-SPI degraded: {reason}"),
            AtspiBusState::Ready => "AT-SPI connection not established".to_owned(),
        })?;

        let reply = conn
            .call_method(
                Some(ATSPI_REGISTRY_NAME),
                ATSPI_ROOT_PATH,
                Some(ATSPI_ACCESSIBLE_IFACE),
                "GetChildren",
                &(),
            )
            .map_err(|e| {
                let reason = format!("registry GetChildren failed: {e}");
                self.state = AtspiBusState::Degraded {
                    reason: reason.clone(),
                };
                reason
            })?;

        let children: Vec<(String, OwnedObjectPath)> = reply
            .body()
            .deserialize()
            .map_err(|e| {
                let reason = format!("registry GetChildren decode failed: {e}");
                self.state = AtspiBusState::Degraded {
                    reason: reason.clone(),
                };
                reason
            })?;

        let mut apps = Vec::with_capacity(children.len());
        let mut skipped = Vec::new();
        let mut errors = Vec::new();

        for (bus_name, path) in children {
            if !self.breaker.allow_call(&bus_name) {
                skipped.push(bus_name);
                continue;
            }

            let path_str = path.as_str().to_owned();
            let result = (|| -> Result<AtspiApp, String> {
                let name_reply = conn
                    .call_method(
                        Some(bus_name.as_str()),
                        path.as_str(),
                        Some(DBUS_PROPS_IFACE),
                        "Get",
                        &(ATSPI_ACCESSIBLE_IFACE, "Name"),
                    )
                    .map_err(|e| e.to_string())?;
                let name_val: OwnedValue =
                    name_reply.body().deserialize().map_err(|e| e.to_string())?;
                let name = decode_name_property(name_val)?;

                let role_reply = conn
                    .call_method(
                        Some(bus_name.as_str()),
                        path.as_str(),
                        Some(ATSPI_ACCESSIBLE_IFACE),
                        "GetRoleName",
                        &(),
                    )
                    .map_err(|e| e.to_string())?;
                let role: String =
                    role_reply.body().deserialize().map_err(|e| e.to_string())?;

                let count_reply = conn
                    .call_method(
                        Some(bus_name.as_str()),
                        path.as_str(),
                        Some(DBUS_PROPS_IFACE),
                        "Get",
                        &(ATSPI_ACCESSIBLE_IFACE, "ChildCount"),
                    )
                    .map_err(|e| e.to_string())?;
                let count_val: OwnedValue =
                    count_reply.body().deserialize().map_err(|e| e.to_string())?;
                let child_count = decode_child_count_property(count_val)?;

                Ok(AtspiApp {
                    bus_name: bus_name.clone(),
                    path: path_str,
                    name,
                    role,
                    child_count,
                })
            })();

            match result {
                Ok(app) => {
                    self.breaker.record_success(&bus_name);
                    apps.push(app);
                }
                Err(e) => {
                    self.breaker.record_failure(&bus_name);
                    errors.push(format!("{bus_name}: {e}"));
                }
            }
        }

        self.last_skipped_peers = skipped.clone();

        if !errors.is_empty() || !skipped.is_empty() {
            let mut parts = Vec::new();
            if !errors.is_empty() {
                parts.push(format!("{} peer error(s): {}", errors.len(), errors.join(", ")));
            }
            if !skipped.is_empty() {
                parts.push(format!(
                    "{} peer(s) skipped by circuit breaker: {}",
                    skipped.len(),
                    skipped.join(", ")
                ));
            }
            self.state = AtspiBusState::Degraded {
                reason: parts.join("; "),
            };
        } else {
            self.state = self.initial_state.clone();
        }

        Ok(apps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_circuit_breaker_opens_after_three_failures_and_closes_on_probe_success() {
        let mut cb = PeerCircuitBreaker::new(3, Duration::from_secs(15));
        let peer = ":1.42";
        let t0 = Instant::now();

        assert!(cb.allow_call_at(peer, t0));
        assert_eq!(cb.state_of(peer), CircuitState::Closed);

        cb.record_failure_at(peer, t0);
        assert_eq!(cb.state_of(peer), CircuitState::Closed);
        assert_eq!(cb.consecutive_failures_of(peer), 1);

        cb.record_failure_at(peer, t0 + Duration::from_secs(1));
        assert_eq!(cb.state_of(peer), CircuitState::Closed);
        assert_eq!(cb.consecutive_failures_of(peer), 2);

        cb.record_failure_at(peer, t0 + Duration::from_secs(2));
        assert_eq!(cb.state_of(peer), CircuitState::Open);
        assert_eq!(cb.consecutive_failures_of(peer), 3);

        // Open rejects immediately before cooldown elapses.
        assert!(!cb.allow_call_at(peer, t0 + Duration::from_secs(3)));
        assert!(!cb.allow_call_at(peer, t0 + Duration::from_secs(16)));

        // At cooldown boundary (t0 + 2s + 15s = t0 + 17s), transitions to HalfOpen for a single probe.
        let t_probe = t0 + Duration::from_secs(17);
        assert!(cb.allow_call_at(peer, t_probe));
        assert_eq!(cb.state_of(peer), CircuitState::HalfOpen);

        // Second concurrent call while probe is in flight is rejected.
        assert!(!cb.allow_call_at(peer, t_probe + Duration::from_millis(50)));

        // Probe success closes circuit and resets failure counter.
        cb.record_success_at(peer, t_probe + Duration::from_millis(100));
        assert_eq!(cb.state_of(peer), CircuitState::Closed);
        assert_eq!(cb.consecutive_failures_of(peer), 0);
        assert!(cb.allow_call_at(peer, t_probe + Duration::from_millis(200)));
    }

    #[test]
    fn peer_circuit_breaker_reopens_when_half_open_probe_fails() {
        let mut cb = PeerCircuitBreaker::new(3, Duration::from_secs(15));
        let peer = ":1.99";
        let t0 = Instant::now();

        for i in 0..3 {
            cb.record_failure_at(peer, t0 + Duration::from_secs(i));
        }
        assert_eq!(cb.state_of(peer), CircuitState::Open);

        let t_probe = t0 + Duration::from_secs(2 + 15);
        assert!(cb.allow_call_at(peer, t_probe));
        assert_eq!(cb.state_of(peer), CircuitState::HalfOpen);

        // Probe failure re-opens circuit and restarts cooldown.
        cb.record_failure_at(peer, t_probe + Duration::from_millis(10));
        assert_eq!(cb.state_of(peer), CircuitState::Open);
        assert!(!cb.allow_call_at(peer, t_probe + Duration::from_secs(10)));
        assert!(cb.allow_call_at(peer, t_probe + Duration::from_secs(16)));
    }

    #[test]
    fn peer_circuit_breaker_isolates_peers_independently() {
        let mut cb = PeerCircuitBreaker::new(3, Duration::from_secs(15));
        let t0 = Instant::now();

        for _ in 0..3 {
            cb.record_failure_at(":1.10", t0);
        }

        assert!(!cb.allow_call_at(":1.10", t0));
        assert!(cb.allow_call_at(":1.11", t0));
    }

    #[test]
    fn bus_state_reports_disabled_when_no_at_bridge_is_set() {
        let state = classify_bus_state(true, Some("unix:path=/tmp/at-spi"), Some(true), None);
        assert_eq!(
            state,
            AtspiBusState::Disabled {
                reason: "NO_AT_BRIDGE=1".to_owned(),
                no_at_bridge: true,
                bus_enabled: Some(true),
            }
        );
    }

    #[test]
    fn bus_state_reports_disabled_when_is_enabled_is_false() {
        let state = classify_bus_state(false, Some("unix:path=/tmp/at-spi"), Some(false), None);
        assert_eq!(
            state,
            AtspiBusState::Disabled {
                reason: "org.a11y.Status.IsEnabled=false".to_owned(),
                no_at_bridge: false,
                bus_enabled: Some(false),
            }
        );
    }

    #[test]
    fn bus_state_reports_unavailable_when_bus_missing() {
        let state = classify_bus_state(false, None, None, Some("connection refused"));
        assert_eq!(
            state,
            AtspiBusState::Unavailable {
                reason: "connection refused".to_owned(),
            }
        );
    }

    #[test]
    fn bus_state_reports_ready_when_enabled_and_address_present() {
        let state = classify_bus_state(false, Some("unix:path=/tmp/at-spi"), Some(true), None);
        assert_eq!(state, AtspiBusState::Ready);
    }

    #[test]
    fn property_decoders_reject_malformed_types_instead_of_defaulting() {
        let ok_name = OwnedValue::from(zbus::zvariant::Str::from("Firefox"));
        assert_eq!(decode_name_property(ok_name).unwrap(), "Firefox");

        let bad_name = OwnedValue::from(42i32);
        assert!(decode_name_property(bad_name).is_err());

        let ok_count = OwnedValue::from(7i32);
        assert_eq!(decode_child_count_property(ok_count).unwrap(), 7);

        let bad_count = OwnedValue::from(zbus::zvariant::Str::from("not-a-number"));
        assert!(decode_child_count_property(bad_count).is_err());
    }
}
