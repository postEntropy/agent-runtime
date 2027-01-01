use agent_runtime_daemon::hyprland::HyprlandStockClient;
use agent_runtime_daemon::hyprland_agent::HyprlandAgentClient;
use agent_runtime_daemon::lease::LeaseRegistry;
use agent_runtime_daemon::server::RuntimeState;
use agent_runtime_protocol::{
    RefusalCode, Request, RequestEnvelope, ResponseEnvelope, ResponseOutcome, ResponseResult,
    StageStatus, PROTOCOL_VERSION,
};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agent-runtime-input-rpcs-{}-{}-{label}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn spawn_mock_agent_server(
    label: &str,
    responses: Vec<String>,
) -> (PathBuf, PathBuf, thread::JoinHandle<Vec<String>>) {
    let dir = unique_temp_dir(label);
    let socket_path = dir.join(".agent.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind mock .agent.sock");

    let handle = thread::spawn(move || {
        let mut received = Vec::with_capacity(responses.len());
        for resp in responses {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line).expect("read request line");
            received.push(req_line.trim_end_matches(['\r', '\n']).to_owned());
            stream
                .write_all(resp.as_bytes())
                .and_then(|()| stream.write_all(b"\n"))
                .and_then(|()| stream.flush())
                .expect("write response");
        }
        received
    });

    (dir, socket_path, handle)
}

fn make_state(socket_path: PathBuf) -> RuntimeState {
    RuntimeState {
        hyprland: HyprlandStockClient::from_env(),
        agent: HyprlandAgentClient::with_socket_path(socket_path),
        leases: LeaseRegistry::new("test-instance"),
    }
}

fn encode_req(id: &str, request: Request) -> String {
    serde_json::to_string(&RequestEnvelope {
        version: PROTOCOL_VERSION,
        request_id: id.to_owned(),
        request,
    })
    .expect("serialize request envelope")
}

#[test]
fn input_rpcs_round_trip_wire_format_and_honest_evidence() {
    let max_id = u64::MAX;
    let responses = vec![
        format!(r#"{{"ok":true,"window_id":"{max_id}","keycode":30,"pressed":true,"delivered_events":2}}"#),
        format!(r#"{{"ok":true,"window_id":"{max_id}","x":123.5,"y":456.25,"delivered_events":2}}"#),
        format!(r#"{{"ok":true,"window_id":"{max_id}","button":272,"pressed":false,"delivered_events":1}}"#),
        r#"{"ok":true,"release_actions":3,"delivered_events":3}"#.to_owned(),
    ];

    let (dir, socket_path, handle) = spawn_mock_agent_server("round-trip", responses);
    let mut state = make_state(socket_path);

    let key_json = encode_req(
        "req-key-1",
        Request::Key {
            window_id: max_id,
            keycode: 30,
            pressed: true,
        },
    );
    assert!(
        key_json.contains(&format!("\"window_id\":\"{max_id}\"")),
        "u64::MAX must serialize as canonical decimal string, got: {key_json}"
    );
    let key_resp = state.handle_line(&key_json);
    match key_resp.outcome {
        ResponseOutcome::Ok {
            result:
                ResponseResult::InputDelivered {
                    delivered_events,
                    evidence,
                },
        } => {
            assert_eq!(delivered_events, 2);
            assert_eq!(evidence.accepted.status, StageStatus::Confirmed);
            assert_eq!(evidence.accepted.provenance, "agent_runtime_server");
            assert_eq!(evidence.dispatched.status, StageStatus::Confirmed);
            assert_eq!(evidence.dispatched.provenance, "hyprland_agent_sock");
            assert_eq!(evidence.delivered.status, StageStatus::Confirmed);
            assert_eq!(evidence.delivered.provenance, "wayland_agent_seat:2");
            assert_eq!(evidence.processed.status, StageStatus::Unsupported);
            assert_eq!(evidence.processed.provenance, "raw_wayland_input");
            assert_eq!(evidence.verified.status, StageStatus::Unknown);
            assert_eq!(evidence.verified.provenance, "awaiting_caller_predicate");
            assert!(evidence.must_not_auto_retry());
        }
        other => panic!("unexpected key response: {other:?}"),
    }

    let move_resp = state.handle_line(&encode_req(
        "req-move-1",
        Request::PointerMove {
            window_id: max_id,
            x: 123.5,
            y: 456.25,
        },
    ));
    match move_resp.outcome {
        ResponseOutcome::Ok {
            result:
                ResponseResult::InputDelivered {
                    delivered_events,
                    evidence,
                },
        } => {
            assert_eq!(delivered_events, 2);
            assert!(evidence.must_not_auto_retry());
            assert_eq!(evidence.processed.status, StageStatus::Unsupported);
        }
        other => panic!("unexpected pointer_move response: {other:?}"),
    }

    let btn_resp = state.handle_line(&encode_req(
        "req-btn-1",
        Request::PointerButton {
            window_id: max_id,
            button: 272,
            pressed: false,
        },
    ));
    match btn_resp.outcome {
        ResponseOutcome::Ok {
            result:
                ResponseResult::InputDelivered {
                    delivered_events,
                    evidence,
                },
        } => {
            assert_eq!(delivered_events, 1);
            assert_eq!(evidence.delivered.provenance, "wayland_agent_seat:1");
            assert!(evidence.must_not_auto_retry());
        }
        other => panic!("unexpected pointer_button response: {other:?}"),
    }

    let release_resp = state.handle_line(&encode_req("req-rel-1", Request::ReleaseAgent));
    match release_resp.outcome {
        ResponseOutcome::Ok {
            result:
                ResponseResult::AgentReleased {
                    release_actions,
                    delivered_events,
                },
        } => {
            assert_eq!(release_actions, 3);
            assert_eq!(delivered_events, 3);
        }
        other => panic!("unexpected release_agent response: {other:?}"),
    }

    let received = handle.join().expect("mock server joined");
    assert_eq!(
        received,
        vec![
            format!("key {max_id} 30 down"),
            format!("pointer_move {max_id} 123.5 456.25"),
            format!("pointer_button {max_id} 272 up"),
            "release_agent".to_owned(),
        ]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zero_delivered_events_marks_delivered_stage_failed() {
    let (dir, socket_path, handle) = spawn_mock_agent_server(
        "zero-delivered",
        vec![r#"{"ok":true,"window_id":"42","keycode":28,"pressed":true,"delivered_events":0}"#.to_owned()],
    );
    let mut state = make_state(socket_path);

    let resp = state.handle_line(&encode_req(
        "req-zero",
        Request::Key {
            window_id: 42,
            keycode: 28,
            pressed: true,
        },
    ));
    match resp.outcome {
        ResponseOutcome::Ok {
            result:
                ResponseResult::InputDelivered {
                    delivered_events,
                    evidence,
                },
        } => {
            assert_eq!(delivered_events, 0);
            assert_eq!(evidence.dispatched.status, StageStatus::Confirmed);
            assert_eq!(evidence.delivered.status, StageStatus::Failed);
            assert_eq!(evidence.delivered.provenance, "wayland_agent_seat:0");
            assert_eq!(evidence.processed.status, StageStatus::Unsupported);
            assert!(evidence.must_not_auto_retry());
        }
        other => panic!("unexpected response: {other:?}"),
    }

    let _ = handle.join().expect("mock server joined");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn propagates_xwayland_and_session_locked_errors_as_err_outcomes() {
    let (dir, socket_path, handle) = spawn_mock_agent_server(
        "errors",
        vec![
            r#"{"ok":false,"error":"unsupported_xwayland"}"#.to_owned(),
            r#"{"ok":false,"error":"session locked"}"#.to_owned(),
        ],
    );
    let mut state = make_state(socket_path);

    let xw_resp = state.handle_line(&encode_req(
        "req-xw",
        Request::Key {
            window_id: 99,
            keycode: 30,
            pressed: true,
        },
    ));
    match xw_resp.outcome {
        ResponseOutcome::Err {
            code,
            message,
            evidence,
        } => {
            assert_eq!(code, RefusalCode::UnsupportedXWayland);
            assert!(message.contains("unsupported_xwayland"), "got: {message}");
            let ev = evidence.expect("evidence included");
            assert_eq!(ev.dispatched.status, StageStatus::Failed);
            assert!(!ev.must_not_auto_retry());
        }
        other => panic!("expected Err outcome, got: {other:?}"),
    }

    let lock_resp = state.handle_line(&encode_req(
        "req-lock",
        Request::PointerButton {
            window_id: 99,
            button: 272,
            pressed: true,
        },
    ));
    match lock_resp.outcome {
        ResponseOutcome::Err {
            code,
            message,
            evidence,
        } => {
            assert_eq!(code, RefusalCode::SessionLocked);
            assert!(message.contains("session locked"), "got: {message}");
            assert!(evidence.is_some());
        }
        other => panic!("expected Err outcome, got: {other:?}"),
    }

    let _ = handle.join().expect("mock server joined");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_non_finite_pointer_coordinates() {
    let dir = unique_temp_dir("non-finite");
    let client = HyprlandAgentClient::with_socket_path(dir.join(".agent.sock"));
    assert!(client.send_pointer_move(1, f64::NAN, 10.0).is_err());
    assert!(client.send_pointer_move(1, 10.0, f64::INFINITY).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_agent_socket_returns_backend_unavailable_pre_dispatch() {
    let dir = unique_temp_dir("missing-sock");
    let mut state = make_state(dir.join(".agent.sock"));

    let resp = state.handle_line(&encode_req(
        "req-missing",
        Request::Key {
            window_id: 7,
            keycode: 30,
            pressed: true,
        },
    ));
    match resp.outcome {
        ResponseOutcome::Err {
            code,
            message,
            evidence,
        } => {
            assert_eq!(code, RefusalCode::BackendUnavailable);
            assert!(message.contains("failed connecting"), "got: {message}");
            let ev = evidence.expect("evidence included");
            assert_eq!(ev.dispatched.status, StageStatus::Failed);
            assert_eq!(ev.delivered.status, StageStatus::Failed);
            assert!(!ev.must_not_auto_retry());
        }
        other => panic!("expected Err(BackendUnavailable), got: {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn post_send_eof_or_malformed_reply_returns_uncertain_delivery() {
    let dir = unique_temp_dir("post-send-eof");
    let socket_path = dir.join(".agent.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind mock .agent.sock");

    let handle = thread::spawn(move || {
        // First connection: read request, close without replying (EOF).
        let (stream, _) = listener.accept().expect("accept eof client");
        let mut reader = BufReader::new(stream);
        let mut req_line = String::new();
        let _ = reader.read_line(&mut req_line).expect("read eof request");
        drop(reader);

        // Second connection: read request, reply with malformed JSON.
        let (mut stream, _) = listener.accept().expect("accept malformed client");
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        let mut req_line = String::new();
        let _ = reader
            .read_line(&mut req_line)
            .expect("read malformed request");
        stream
            .write_all(b"{not valid json\n")
            .and_then(|()| stream.flush())
            .expect("write malformed reply");
    });

    let mut state = make_state(socket_path);

    let eof_resp = state.handle_line(&encode_req(
        "req-eof",
        Request::Key {
            window_id: 7,
            keycode: 30,
            pressed: true,
        },
    ));
    match eof_resp.outcome {
        ResponseOutcome::Err {
            code,
            message,
            evidence,
        } => {
            assert_ne!(code, RefusalCode::BackendUnavailable);
            assert_eq!(code, RefusalCode::UncertainDelivery);
            assert!(message.contains("closed without response"), "got: {message}");
            let ev = evidence.expect("evidence included");
            assert_eq!(ev.accepted.status, StageStatus::Confirmed);
            assert_eq!(ev.dispatched.status, StageStatus::Unknown);
            assert_eq!(ev.delivered.status, StageStatus::Unknown);
            assert_eq!(ev.verified.status, StageStatus::Unknown);
            assert!(ev.must_not_auto_retry());
        }
        other => panic!("expected Err(UncertainDelivery), got: {other:?}"),
    }

    let malformed_resp = state.handle_line(&encode_req(
        "req-malformed",
        Request::PointerButton {
            window_id: 7,
            button: 272,
            pressed: true,
        },
    ));
    match malformed_resp.outcome {
        ResponseOutcome::Err {
            code,
            message,
            evidence,
        } => {
            assert_ne!(code, RefusalCode::BackendUnavailable);
            assert_eq!(code, RefusalCode::UncertainDelivery);
            assert!(message.contains("invalid pointer_button json"), "got: {message}");
            let ev = evidence.expect("evidence included");
            assert_eq!(ev.dispatched.status, StageStatus::Unknown);
            assert_eq!(ev.delivered.status, StageStatus::Unknown);
            assert!(ev.must_not_auto_retry());
        }
        other => panic!("expected Err(UncertainDelivery), got: {other:?}"),
    }

    handle.join().expect("mock server joined");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn atspi_list_apps_returns_structured_status_without_crashing() {
    let dir = unique_temp_dir("atspi");
    let mut state = make_state(dir.join(".agent.sock"));
    let resp: ResponseEnvelope = state.handle_line(&encode_req("req-atspi", Request::AtspiListApps));
    assert_eq!(resp.version, PROTOCOL_VERSION);
    assert_eq!(resp.request_id, "req-atspi");
    match resp.outcome {
        ResponseOutcome::Ok {
            result:
                ResponseResult::AtspiApps {
                    status,
                    reason: _,
                    apps: _,
                },
        } => {
            assert!(
                matches!(status.as_str(), "disabled" | "unavailable" | "ready" | "degraded"),
                "unexpected AT-SPI status '{status}'"
            );
        }
        other => panic!("expected Ok(AtspiApps), got: {other:?}"),
    }
    let _ = fs::remove_dir_all(&dir);
}
