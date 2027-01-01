//! Versioned NDJSON Unix-domain socket server for `agent-runtime`.

use crate::atspi::{AtspiBusState, AtspiClient};
use crate::hyprland::HyprlandStockClient;
use crate::hyprland_agent::{AgentError, HyprlandAgentClient};
use crate::lease::LeaseRegistry;
use agent_runtime_protocol::{
    AtspiAppSummary, BackendStatus, ExecutionEvidence, RefusalCode, Request, RequestEnvelope,
    ResponseEnvelope, ResponseOutcome, ResponseResult, RevocationReason, StageRecord,
    PROTOCOL_VERSION,
};
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(1);
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;

pub(crate) enum BoundedLineRead {
    Line,
    Eof,
    WouldBlock,
    TooLong,
    IoError(io::Error),
}

/// Read up to `max_bytes` from `reader` into `buf` until `'\n'`, preserving
/// partial bytes across `WouldBlock`/`TimedOut` timeouts.
pub(crate) fn read_bounded_line(
    reader: &mut impl BufRead,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> BoundedLineRead {
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return BoundedLineRead::WouldBlock;
            }
            Err(e) => return BoundedLineRead::IoError(e),
        };
        if chunk.is_empty() {
            return BoundedLineRead::Eof;
        }
        let newline_pos = chunk.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(chunk.len(), |idx| idx + 1);
        if buf.len().saturating_add(take) > max_bytes {
            reader.consume(take);
            return BoundedLineRead::TooLong;
        }
        buf.extend_from_slice(&chunk[..take]);
        reader.consume(take);
        if newline_pos.is_some() {
            return BoundedLineRead::Line;
        }
    }
}

/// Kernel-supplied peer identity from `SO_PEERCRED` on Linux Unix-domain sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(target_os = "linux")]
pub fn read_peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected SO_PEERCRED length: expected {}, got {len}",
                std::mem::size_of::<libc::ucred>()
            ),
        ));
    }
    if cred.pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected non-positive peer pid: {}", cred.pid),
        ));
    }
    if cred.uid == u32::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected invalid peer uid (u32::MAX)",
        ));
    }
    Ok(PeerCredentials {
        pid: cred.pid as u32,
        uid: cred.uid,
        gid: cred.gid,
    })
}

#[cfg(not(target_os = "linux"))]
pub fn read_peer_credentials(_stream: &UnixStream) -> io::Result<PeerCredentials> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_PEERCRED peer authentication is only supported on Linux",
    ))
}

#[cfg(target_os = "linux")]
pub fn current_effective_uid() -> u32 {
    unsafe { libc::geteuid() }
}

#[cfg(not(target_os = "linux"))]
pub fn current_effective_uid() -> u32 {
    0
}

/// Verify that a connected peer's effective UID matches the daemon's UID and
/// that kernel credentials are not sentinel/invalid values.
pub fn verify_peer_uid(creds: PeerCredentials, expected_uid: u32) -> Result<PeerCredentials, String> {
    if creds.pid == 0 {
        return Err(format!(
            "rejected peer with invalid pid=0 uid={} gid={}",
            creds.uid, creds.gid
        ));
    }
    if creds.uid == u32::MAX {
        return Err(format!(
            "rejected peer pid={} with invalid uid=u32::MAX gid={}",
            creds.pid, creds.gid
        ));
    }
    if creds.uid == expected_uid {
        Ok(creds)
    } else {
        Err(format!(
            "rejected peer pid={} uid={} gid={}: expected uid={expected_uid}",
            creds.pid, creds.uid, creds.gid
        ))
    }
}

/// Removes the bound Unix socket file on drop for clean shutdown.
struct SocketCleanupGuard {
    path: PathBuf,
}

impl SocketCleanupGuard {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            eprintln!("failed removing socket {}: {e}", self.path.display());
        }
    }
}

fn raw_input_evidence(delivered_events: u64) -> ExecutionEvidence {
    let delivered = if delivered_events > 0 {
        StageRecord::confirmed(format!("wayland_agent_seat:{delivered_events}"))
    } else {
        StageRecord::failed("wayland_agent_seat:0")
    };
    ExecutionEvidence {
        accepted: StageRecord::confirmed("agent_runtime_server"),
        dispatched: StageRecord::confirmed("hyprland_agent_sock"),
        delivered,
        processed: StageRecord::unsupported("raw_wayland_input"),
        verified: StageRecord::unknown("awaiting_caller_predicate"),
    }
}

fn classify_agent_error(err: &AgentError) -> (RefusalCode, ExecutionEvidence) {
    match err {
        AgentError::PreSend(msg) => (
            RefusalCode::BackendUnavailable,
            ExecutionEvidence::refused_before_dispatch(msg.clone()),
        ),
        AgentError::CompositorRefusal(msg) => {
            let lower = msg.to_ascii_lowercase();
            let code = if lower.contains("session locked") || lower.contains("session_locked") {
                RefusalCode::SessionLocked
            } else if lower.contains("unsupported_xwayland") || lower.contains("xwayland") {
                RefusalCode::UnsupportedXWayland
            } else {
                RefusalCode::UncertainDelivery
            };
            let evidence = if matches!(
                code,
                RefusalCode::SessionLocked | RefusalCode::UnsupportedXWayland
            ) {
                ExecutionEvidence::refused_before_dispatch(err.to_string())
            } else {
                ExecutionEvidence::uncertain_delivery(err.to_string())
            };
            (code, evidence)
        }
        AgentError::PostSend(_) => (
            RefusalCode::UncertainDelivery,
            ExecutionEvidence::uncertain_delivery(err.to_string()),
        ),
    }
}

pub struct RuntimeState {
    pub hyprland: HyprlandStockClient,
    pub agent: HyprlandAgentClient,
    pub leases: LeaseRegistry,
}

impl RuntimeState {
    pub fn from_env() -> Self {
        let hyprland = HyprlandStockClient::from_env();
        let agent = HyprlandAgentClient::from_env();
        let leases = LeaseRegistry::new(hyprland.compositor_instance_id());
        Self {
            hyprland,
            agent,
            leases,
        }
    }

    pub fn handle_line(&mut self, line: &str) -> ResponseEnvelope {
        let env: RequestEnvelope = match serde_json::from_str(line) {
            Ok(e) => e,
            Err(e) => {
                return ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    request_id: String::new(),
                    outcome: ResponseOutcome::Err {
                        code: RefusalCode::InvalidRequest,
                        message: format!("invalid json request: {e}"),
                        evidence: None,
                    },
                };
            }
        };

        let request_id = env.request_id.clone();
        if env.version != PROTOCOL_VERSION {
            return ResponseEnvelope {
                version: PROTOCOL_VERSION,
                request_id,
                outcome: ResponseOutcome::Err {
                    code: RefusalCode::ProtocolMismatch,
                    message: format!("expected version {PROTOCOL_VERSION}, got {}", env.version),
                    evidence: None,
                },
            };
        }

        let outcome = match env.request {
            Request::Status => {
                let (plugin_state, plugin_version, abi_match, input_lanes) =
                    self.hyprland.probe_cua_plugin();
                let window_count = self.hyprland.list_windows().map(|w| w.len()).unwrap_or(0);
                ResponseOutcome::Ok {
                    result: ResponseResult::Status {
                        status: BackendStatus {
                            compositor_instance_id: self
                                .hyprland
                                .compositor_instance_id()
                                .to_owned(),
                            hyprland_socket_available: self.hyprland.is_available(),
                            plugin_state,
                            plugin_version,
                            abi_match,
                            input_lanes,
                            session_locked: self.leases.session_locked(),
                            event_stream_synced: self.leases.event_stream_synced(),
                            active_leases: self.leases.active_lease_count(Instant::now()),
                            revocations_total: self.leases.revocations_total(),
                            window_count,
                        },
                    },
                }
            }
            Request::ListWindows => match self.hyprland.list_windows() {
                Ok(windows) => ResponseOutcome::Ok {
                    result: ResponseResult::Windows { windows },
                },
                Err(e) => ResponseOutcome::Err {
                    code: RefusalCode::BackendUnavailable,
                    message: e,
                    evidence: None,
                },
            },
            Request::GetActiveWindow => match self.hyprland.active_window() {
                Ok(window) => ResponseOutcome::Ok {
                    result: ResponseResult::ActiveWindow { window },
                },
                Err(e) => ResponseOutcome::Err {
                    code: RefusalCode::BackendUnavailable,
                    message: e,
                    evidence: None,
                },
            },
            Request::RevokeLease { lease_id } => {
                if self
                    .leases
                    .revoke_lease(&lease_id, RevocationReason::ExplicitWithdrawal)
                {
                    ResponseOutcome::Ok {
                        result: ResponseResult::LeaseRevoked {
                            lease_id,
                            reason: RevocationReason::ExplicitWithdrawal,
                        },
                    }
                } else {
                    ResponseOutcome::Err {
                        code: RefusalCode::LeaseNotFound,
                        message: "lease not found or already revoked".to_owned(),
                        evidence: None,
                    }
                }
            }
            Request::ValidateAction {
                lease_id,
                identity,
                capability,
                geometry,
            } => match self.leases.validate_action(
                &lease_id,
                &identity,
                capability,
                geometry,
                &request_id,
                Instant::now(),
            ) {
                Ok(evidence) => ResponseOutcome::Ok {
                    result: ResponseResult::ActionValidated { lease_id, evidence },
                },
                Err(refusal) => ResponseOutcome::Err {
                    code: refusal.code,
                    message: refusal.message,
                    evidence: Some(refusal.evidence),
                },
            },
            Request::Key {
                window_id,
                keycode,
                pressed,
            } => match self.agent.send_key(window_id, keycode, pressed) {
                Ok(resp) => ResponseOutcome::Ok {
                    result: ResponseResult::InputDelivered {
                        delivered_events: resp.delivered_events,
                        evidence: raw_input_evidence(resp.delivered_events),
                    },
                },
                Err(e) => {
                    let (code, evidence) = classify_agent_error(&e);
                    ResponseOutcome::Err {
                        code,
                        message: e.to_string(),
                        evidence: Some(evidence),
                    }
                }
            },
            Request::PointerMove { window_id, x, y } => {
                match self.agent.send_pointer_move(window_id, x, y) {
                    Ok(resp) => ResponseOutcome::Ok {
                        result: ResponseResult::InputDelivered {
                            delivered_events: resp.delivered_events,
                            evidence: raw_input_evidence(resp.delivered_events),
                        },
                    },
                    Err(e) => {
                        let (code, evidence) = classify_agent_error(&e);
                        ResponseOutcome::Err {
                            code,
                            message: e.to_string(),
                            evidence: Some(evidence),
                        }
                    }
                }
            }
            Request::PointerButton {
                window_id,
                button,
                pressed,
            } => match self.agent.send_pointer_button(window_id, button, pressed) {
                Ok(resp) => ResponseOutcome::Ok {
                    result: ResponseResult::InputDelivered {
                        delivered_events: resp.delivered_events,
                        evidence: raw_input_evidence(resp.delivered_events),
                    },
                },
                Err(e) => {
                    let (code, evidence) = classify_agent_error(&e);
                    ResponseOutcome::Err {
                        code,
                        message: e.to_string(),
                        evidence: Some(evidence),
                    }
                }
            },
            Request::ReleaseAgent => match self.agent.release_agent() {
                Ok(resp) => ResponseOutcome::Ok {
                    result: ResponseResult::AgentReleased {
                        release_actions: resp.release_actions,
                        delivered_events: resp.delivered_events,
                    },
                },
                Err(e) => {
                    let (code, evidence) = classify_agent_error(&e);
                    ResponseOutcome::Err {
                        code,
                        message: e.to_string(),
                        evidence: Some(evidence),
                    }
                }
            },
            Request::AtspiListApps => {
                let mut client = AtspiClient::connect();
                let (status, reason, apps) = match client.initial_state().clone() {
                    AtspiBusState::Disabled { reason, .. } => {
                        ("disabled".to_owned(), Some(reason), Vec::new())
                    }
                    AtspiBusState::Unavailable { reason } => {
                        ("unavailable".to_owned(), Some(reason), Vec::new())
                    }
                    AtspiBusState::Degraded { reason } => {
                        ("degraded".to_owned(), Some(reason), Vec::new())
                    }
                    AtspiBusState::Ready => match client.list_desktop_apps() {
                        Ok(list) => {
                            let summaries = list
                                .into_iter()
                                .map(|app| AtspiAppSummary {
                                    bus_name: app.bus_name,
                                    path: app.path,
                                    name: app.name,
                                    role: app.role,
                                    child_count: app.child_count,
                                })
                                .collect();
                            match client.state() {
                                AtspiBusState::Degraded { reason } => {
                                    ("degraded".to_owned(), Some(reason.clone()), summaries)
                                }
                                _ => ("ready".to_owned(), None, summaries),
                            }
                        }
                        Err(e) => ("degraded".to_owned(), Some(e), Vec::new()),
                    },
                };
                ResponseOutcome::Ok {
                    result: ResponseResult::AtspiApps {
                        status,
                        reason,
                        apps,
                    },
                }
            }
        };

        ResponseEnvelope {
            version: PROTOCOL_VERSION,
            request_id,
            outcome,
        }
    }
}

/// Remove a stale socket file at `socket_path`, refusing to unlink non-sockets
/// or sockets with a live listener.
fn cleanup_stale_socket(socket_path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(socket_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing to remove non-socket path {}",
                socket_path.display()
            ),
        ));
    }

    match UnixStream::connect(socket_path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "another agent-runtime instance is already listening on {}",
                socket_path.display()
            ),
        )),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            fs::remove_file(socket_path)
        }
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!(
                "failed probing existing socket {}: {e}",
                socket_path.display()
            ),
        )),
    }
}

/// Clean up any stale socket, bind a Unix listener at `socket_path`, and restrict
/// permissions to `0o600` (owner-only).
pub fn bind_listener(socket_path: &Path) -> io::Result<UnixListener> {
    cleanup_stale_socket(socket_path)?;
    let listener = UnixListener::bind(socket_path)?;
    if let Err(e) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(socket_path);
        return Err(e);
    }
    Ok(listener)
}

/// Serve requests on `socket_path` until `shutdown` is set to `true`, removing
/// the socket file on exit.
pub fn serve_with_shutdown(
    listener: UnixListener,
    socket_path: &Path,
    state: &mut RuntimeState,
    shutdown: &AtomicBool,
) -> io::Result<()> {
    let _guard = SocketCleanupGuard::new(socket_path);
    listener.set_nonblocking(true)?;

    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if let Err(e) = stream.set_nonblocking(false) {
                    eprintln!("failed setting accepted stream blocking: {e}");
                    continue;
                }
                if let Err(e) = handle_connection(stream, state, shutdown) {
                    eprintln!("connection closed with error: {e}");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(e) => {
                eprintln!("accept error: {e}");
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
            }
        }
    }

    Ok(())
}

pub fn serve(socket_path: &Path) -> io::Result<()> {
    let listener = bind_listener(socket_path)?;
    let mut state = RuntimeState::from_env();
    let shutdown = AtomicBool::new(false);
    serve_with_shutdown(listener, socket_path, &mut state, &shutdown)
}

pub fn handle_connection(
    stream: UnixStream,
    state: &mut RuntimeState,
    shutdown: &AtomicBool,
) -> Result<PeerCredentials, String> {
    let creds = read_peer_credentials(&stream)
        .map_err(|e| format!("failed reading SO_PEERCRED: {e}"))?;
    let expected_uid = current_effective_uid();
    if let Err(msg) = verify_peer_uid(creds, expected_uid) {
        let _ = stream.shutdown(Shutdown::Both);
        return Err(msg);
    }

    let _ = stream.set_read_timeout(Some(ACCEPT_POLL_INTERVAL));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let mut writer = stream
        .try_clone()
        .map_err(|e| format!("failed cloning client stream for peer pid={}: {e}", creds.pid))?;
    let mut reader = BufReader::new(stream);
    let mut pending = Vec::new();
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        match read_bounded_line(&mut reader, &mut pending, MAX_REQUEST_BYTES) {
            BoundedLineRead::Eof => break,
            BoundedLineRead::WouldBlock => continue,
            BoundedLineRead::TooLong => {
                pending.clear();
                let resp = ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    request_id: String::new(),
                    outcome: ResponseOutcome::Err {
                        code: RefusalCode::InvalidRequest,
                        message: format!(
                            "request line exceeds maximum allowed size of {MAX_REQUEST_BYTES} bytes"
                        ),
                        evidence: None,
                    },
                };
                if let Ok(mut encoded) = serde_json::to_string(&resp) {
                    encoded.push('\n');
                    let _ = writer.write_all(encoded.as_bytes());
                }
                break;
            }
            BoundedLineRead::IoError(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                break;
            }
            BoundedLineRead::IoError(e) => {
                return Err(format!("read error from peer pid={}: {e}", creds.pid));
            }
            BoundedLineRead::Line => {}
        }
        let line = match std::str::from_utf8(&pending) {
            Ok(s) => s,
            Err(e) => {
                let resp = ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    request_id: String::new(),
                    outcome: ResponseOutcome::Err {
                        code: RefusalCode::InvalidRequest,
                        message: format!("invalid utf-8 request line: {e}"),
                        evidence: None,
                    },
                };
                pending.clear();
                let mut encoded = match serde_json::to_string(&resp) {
                    Ok(s) => s,
                    Err(ser_err) => {
                        return Err(format!(
                            "failed serializing response for peer pid={}: {ser_err}",
                            creds.pid
                        ));
                    }
                };
                encoded.push('\n');
                if let Err(io_err) = writer.write_all(encoded.as_bytes()) {
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    ) {
                        break;
                    }
                    return Err(format!("write error to peer pid={}: {io_err}", creds.pid));
                }
                continue;
            }
        };
        if line.trim().is_empty() {
            pending.clear();
            continue;
        }
        let resp = state.handle_line(line);
        pending.clear();
        let mut encoded = match serde_json::to_string(&resp) {
            Ok(s) => s,
            Err(e) => {
                return Err(format!(
                    "failed serializing response for peer pid={}: {e}",
                    creds.pid
                ));
            }
        };
        encoded.push('\n');
        if let Err(e) = writer.write_all(encoded.as_bytes()) {
            if matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) {
                break;
            }
            return Err(format!("write error to peer pid={}: {e}", creds.pid));
        }
    }

    Ok(creds)
}
