use agent_runtime_daemon::hyprland::HyprlandStockClient;
use agent_runtime_daemon::hyprland_agent::HyprlandAgentClient;
use agent_runtime_daemon::lease::LeaseRegistry;
use agent_runtime_daemon::server::{
    bind_listener, current_effective_uid, read_peer_credentials, serve_with_shutdown,
    verify_peer_uid, PeerCredentials, RuntimeState, MAX_REQUEST_BYTES,
};
use agent_runtime_protocol::{
    Capability, RefusalCode, Request, RequestEnvelope, ResponseEnvelope, ResponseOutcome,
    ResponseResult, WindowIdentity, PROTOCOL_VERSION,
};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agent-runtime-test-{}-{}-{label}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TestServer {
    socket_path: PathBuf,
    dir: PathBuf,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<std::io::Result<()>>>,
}

impl TestServer {
    fn start(label: &str, instance_id: &str) -> Self {
        let dir = unique_temp_dir(label);
        let socket_path = dir.join("runtime.sock");
        let listener = bind_listener(&socket_path).expect("bind listener");
        let mut state = RuntimeState {
            hyprland: HyprlandStockClient::from_env(),
            agent: HyprlandAgentClient::from_env(),
            leases: LeaseRegistry::new(instance_id),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let path_bg = socket_path.clone();

        let handle = thread::spawn(move || {
            serve_with_shutdown(listener, &path_bg, &mut state, &shutdown_bg)
        });

        Self {
            socket_path,
            dir,
            shutdown,
            handle: Some(handle),
        }
    }

    fn connect(&self) -> UnixStream {
        let stream = UnixStream::connect(&self.socket_path).expect("connect to test socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("set write timeout");
        stream
    }

    fn stop(mut self) -> std::io::Result<()> {
        self.shutdown.store(true, Ordering::Release);
        let handle = self.handle.take().expect("server thread handle");
        let res = handle.join().expect("server thread panicked");
        let _ = fs::remove_dir_all(&self.dir);
        res
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn send_raw_line(stream: &mut UnixStream, line: &str) -> ResponseEnvelope {
    stream.write_all(line.as_bytes()).expect("write request");
    stream.write_all(b"\n").expect("write newline");
    stream.flush().expect("flush request");

    let mut reader = BufReader::new(stream);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).expect("read response");
    assert!(n > 0, "expected non-empty response line");
    serde_json::from_str(&resp_line).expect("parse response json")
}

fn send_request(stream: &mut UnixStream, env: &RequestEnvelope) -> ResponseEnvelope {
    let encoded = serde_json::to_string(env).expect("encode request");
    send_raw_line(stream, &encoded)
}

#[test]
fn status_round_trip_and_peer_credentials() {
    let server = TestServer::start("status", "test-inst");
    let mut stream = server.connect();

    #[cfg(target_os = "linux")]
    {
        let creds = read_peer_credentials(&stream).expect("read SO_PEERCRED");
        assert_eq!(creds.uid, current_effective_uid());
        assert_eq!(creds.pid, std::process::id());
        assert!(verify_peer_uid(creds, current_effective_uid()).is_ok());
    }

    let resp = send_request(
        &mut stream,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: "status-1".to_owned(),
            request: Request::Status,
        },
    );
    assert_eq!(resp.version, PROTOCOL_VERSION);
    assert_eq!(resp.request_id, "status-1");
    match resp.outcome {
        ResponseOutcome::Ok {
            result: ResponseResult::Status { status },
        } => {
            assert_eq!(status.active_leases, 0);
            assert!(!status.session_locked);
            assert!(status.event_stream_synced);
        }
        other => panic!("unexpected response outcome: {other:?}"),
    }

    let socket_path = server.socket_path.clone();
    server.stop().expect("clean shutdown");
    assert!(!socket_path.exists(), "socket file should be removed on shutdown");
}

#[test]
fn rejects_protocol_version_mismatch() {
    let server = TestServer::start("proto-mismatch", "test-inst");
    let mut stream = server.connect();

    let resp = send_request(
        &mut stream,
        &RequestEnvelope {
            version: PROTOCOL_VERSION + 99,
            request_id: "bad-ver-1".to_owned(),
            request: Request::Status,
        },
    );
    assert_eq!(resp.version, PROTOCOL_VERSION);
    assert_eq!(resp.request_id, "bad-ver-1");
    match resp.outcome {
        ResponseOutcome::Err { code, .. } => assert_eq!(code, RefusalCode::ProtocolMismatch),
        other => panic!("expected ProtocolMismatch, got {other:?}"),
    }

    server.stop().expect("clean shutdown");
}

#[test]
fn rejects_invalid_json_without_crashing() {
    let server = TestServer::start("invalid-json", "test-inst");
    let mut stream = server.connect();

    let resp = send_raw_line(&mut stream, "{not valid json");
    assert_eq!(resp.version, PROTOCOL_VERSION);
    match resp.outcome {
        ResponseOutcome::Err { code, .. } => assert_eq!(code, RefusalCode::InvalidRequest),
        other => panic!("expected InvalidRequest, got {other:?}"),
    }

    // Connection remains usable after invalid JSON
    let ok = send_request(
        &mut stream,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: "after-invalid-1".to_owned(),
            request: Request::Status,
        },
    );
    assert!(matches!(ok.outcome, ResponseOutcome::Ok { .. }));

    server.stop().expect("clean shutdown");
}

#[test]
fn validate_action_refusal_does_not_poison_replay_cache() {
    let instance_id = "test-inst-validate";
    let server = TestServer::start("validate", instance_id);
    let mut stream = server.connect();

    let req = RequestEnvelope {
        version: PROTOCOL_VERSION,
        request_id: "req-dup-1".to_owned(),
        request: Request::ValidateAction {
            lease_id: "lease-does-not-exist".to_owned(),
            identity: WindowIdentity {
                compositor_instance_id: instance_id.to_owned(),
                window_id: 42,
                surface_id: 7,
                mapping_generation: 1,
            },
            capability: Capability::Input,
            geometry: Some([0, 0, 800, 600]),
        },
    };

    let first = send_request(&mut stream, &req);
    assert_eq!(first.request_id, "req-dup-1");
    match first.outcome {
        ResponseOutcome::Err { code, .. } => assert_eq!(code, RefusalCode::LeaseNotFound),
        other => panic!("expected LeaseNotFound, got {other:?}"),
    }

    let second = send_request(&mut stream, &req);
    assert_eq!(second.request_id, "req-dup-1");
    match second.outcome {
        ResponseOutcome::Err { code, .. } => assert_eq!(code, RefusalCode::LeaseNotFound),
        other => panic!("expected LeaseNotFound (refusal must not poison cache), got {other:?}"),
    }

    server.stop().expect("clean shutdown");
}

#[test]
fn rejects_oversized_request_line_and_preserves_partial_line_across_timeout() {
    let server = TestServer::start("bounded-line", "test-inst");

    // Client 1 sends a partial valid Status JSON request split across > ACCEPT_POLL_INTERVAL.
    let mut s1 = server.connect();
    let full = serde_json::to_string(&RequestEnvelope {
        version: PROTOCOL_VERSION,
        request_id: "partial-ok-1".to_owned(),
        request: Request::Status,
    })
    .unwrap();
    let split = full.len() / 2;
    s1.write_all(&full.as_bytes()[..split]).expect("write first half");
    s1.flush().expect("flush first half");
    thread::sleep(Duration::from_millis(60));
    s1.write_all(&full.as_bytes()[split..]).expect("write second half");
    s1.write_all(b"\n").expect("write newline");
    s1.flush().expect("flush second half");

    let mut reader = BufReader::new(&mut s1);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).expect("read response");
    assert!(n > 0);
    let resp: ResponseEnvelope = serde_json::from_str(&resp_line).expect("parse response");
    assert_eq!(resp.request_id, "partial-ok-1");
    assert!(matches!(resp.outcome, ResponseOutcome::Ok { .. }));
    drop(s1);

    // Client 2 sends an oversized line exceeding MAX_REQUEST_BYTES.
    let mut s2 = server.connect();
    let oversized = "x".repeat(MAX_REQUEST_BYTES + 16);
    let err_resp = send_raw_line(&mut s2, &oversized);
    match err_resp.outcome {
        ResponseOutcome::Err { code, .. } => assert_eq!(code, RefusalCode::InvalidRequest),
        other => panic!("expected InvalidRequest for oversized line, got {other:?}"),
    }

    server.stop().expect("clean shutdown");
}

#[test]
fn survives_abrupt_client_disconnect_and_serves_next_client() {
    let server = TestServer::start("abrupt-eof", "test-inst");

    // Client 1 connects, sends partial garbage without newline, and shuts down abruptly.
    {
        let mut s = server.connect();
        s.write_all(b"{\"partial\":").expect("write partial");
        let _ = s.shutdown(Shutdown::Both);
    }

    // Client 2 connects and disconnects immediately (pure EOF).
    {
        let s = server.connect();
        drop(s);
    }

    // Client 3 completes a normal Status round-trip.
    let mut s3 = server.connect();
    let resp = send_request(
        &mut s3,
        &RequestEnvelope {
            version: PROTOCOL_VERSION,
            request_id: "after-eof-1".to_owned(),
            request: Request::Status,
        },
    );
    assert!(matches!(
        resp.outcome,
        ResponseOutcome::Ok {
            result: ResponseResult::Status { .. }
        }
    ));

    server.stop().expect("clean shutdown");
}

#[test]
fn verify_peer_uid_rejects_mismatched_and_sentinel_credentials() {
    let creds = PeerCredentials {
        pid: 1234,
        uid: 1000,
        gid: 1000,
    };
    let err = verify_peer_uid(creds, 1001).expect_err("mismatched uid must be rejected");
    assert!(err.contains("uid=1000"), "error should include peer uid: {err}");
    assert!(err.contains("pid=1234"), "error should include peer pid: {err}");
    assert!(err.contains("expected uid=1001"), "error should include expected uid: {err}");

    let zero_pid = PeerCredentials {
        pid: 0,
        uid: 1000,
        gid: 1000,
    };
    assert!(verify_peer_uid(zero_pid, 1000).is_err());

    let max_uid = PeerCredentials {
        pid: 1234,
        uid: u32::MAX,
        gid: 1000,
    };
    assert!(verify_peer_uid(max_uid, u32::MAX).is_err());
}

#[test]
fn stale_socket_cleanup_and_live_socket_protection() {
    let dir = unique_temp_dir("stale-cleanup");
    let sock_path = dir.join("stale.sock");

    // Create a stale socket by binding and dropping without deleting the file.
    {
        let _listener = bind_listener(&sock_path).expect("bind initial listener");
    }
    assert!(sock_path.exists());

    // Binding again cleans up the stale socket and succeeds.
    let _live = bind_listener(&sock_path).expect("rebind after stale socket");

    // While live, another bind_listener must fail with AddrInUse.
    let err = bind_listener(&sock_path).expect_err("live socket must not be overwritten");
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

    // Non-socket file must not be removed.
    let regular = dir.join("not-a-socket");
    fs::write(&regular, b"keep me").expect("write regular file");
    let err2 = bind_listener(&regular).expect_err("non-socket file must not be removed");
    assert_eq!(err2.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&regular).expect("regular file intact"), b"keep me");

    let _ = fs::remove_dir_all(&dir);
}
