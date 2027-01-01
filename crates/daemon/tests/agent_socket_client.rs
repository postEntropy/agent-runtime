use agent_runtime_daemon::hyprland_agent::{
    AgentCaptureStats, AgentPingResponse, AgentRevokeAllResponse, AgentStatusResponse,
    AgentWindowEntry, BackendTier, HyprlandAgentClient, MAX_AGENT_RESP_BYTES,
};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

const VM_PING_JSON: &str =
    r#"{"ok":true,"compositor_instance_id":"37082e2d-9665-4469-a0a5-ec835b62678c"}"#;

const VM_STATUS_JSON: &str = r#"{"compositor_instance_id":"37082e2d-9665-4469-a0a5-ec835b62678c","socket_enabled":true,"frame_pump_enabled":false,"offscreen_capture_enabled":false,"seat_enabled":true,"session_locked":false,"seat_name":"agent-0","seat_resources":0,"pointer_resources":0,"keyboard_resources":0,"popup_grabs_withheld":0,"drags_withheld":0,"selections_withheld":0,"cursor_requests_ignored":0,"held_buttons":0,"held_keys":0,"dispatched_count":0,"refused_xwayland":0,"release_all_count":0,"active_leases":0,"revocations_total":0,"active_pumps":0,"pump_ticks_emitted":0,"capture_stats":{"allowed":0,"denied_disabled":0,"denied_excluded":0,"denied_unmapped":0,"denied_lease":0,"aborted_pre_export":0}}"#;

const VM_WINDOWS_JSON: &str = r#"[{"compositor_instance_id":"37082e2d-9665-4469-a0a5-ec835b62678c","window_id":"402653184","surface_id":"3","mapping_generation":"1","mapped":true,"xwayland":false,"at":[21,21],"size":[1238,758],"class":"foot","title":"foot"}]"#;

const VM_REVOKE_ALL_JSON: &str =
    r#"{"ok":true,"revoked_leases":0,"stopped_pumps":0,"release_actions":0,"delivered_events":0}"#;

const VM_ERROR_JSON: &str = r#"{"ok":false,"error":"unknown command"}"#;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agent-runtime-agent-sock-{}-{}-{label}",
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
) -> (PathBuf, PathBuf, thread::JoinHandle<()>) {
    let dir = unique_temp_dir(label);
    let socket_path = dir.join(".agent.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind mock .agent.sock");

    let handle = thread::spawn(move || {
        for resp in responses {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line).expect("read request line");
            stream
                .write_all(resp.as_bytes())
                .and_then(|()| stream.write_all(b"\n"))
                .and_then(|()| stream.flush())
                .expect("write response");
        }
    });

    (dir, socket_path, handle)
}

#[test]
fn parses_verbatim_vm_fixtures_and_detects_tier1() {
    let (dir, socket_path, handle) = spawn_mock_agent_server(
        "vm-fixtures",
        vec![
            VM_PING_JSON.to_owned(),
            VM_PING_JSON.to_owned(),
            VM_STATUS_JSON.to_owned(),
            VM_WINDOWS_JSON.to_owned(),
            VM_REVOKE_ALL_JSON.to_owned(),
            VM_ERROR_JSON.to_owned(),
        ],
    );

    let client = HyprlandAgentClient::with_socket_path(&socket_path);
    assert!(client.is_available());
    assert_eq!(client.detect_tier(), BackendTier::Tier1Native);

    let ping = client.ping().expect("ping succeeds");
    assert_eq!(
        ping,
        AgentPingResponse {
            ok: true,
            compositor_instance_id: "37082e2d-9665-4469-a0a5-ec835b62678c".to_owned(),
        }
    );

    let status = client.status().expect("status succeeds");
    assert_eq!(
        status,
        AgentStatusResponse {
            compositor_instance_id: "37082e2d-9665-4469-a0a5-ec835b62678c".to_owned(),
            socket_enabled: true,
            frame_pump_enabled: false,
            offscreen_capture_enabled: false,
            seat_enabled: true,
            session_locked: false,
            seat_name: "agent-0".to_owned(),
            seat_resources: 0,
            pointer_resources: 0,
            keyboard_resources: 0,
            popup_grabs_withheld: 0,
            drags_withheld: 0,
            selections_withheld: 0,
            cursor_requests_ignored: 0,
            held_buttons: 0,
            held_keys: 0,
            dispatched_count: 0,
            refused_xwayland: 0,
            release_all_count: 0,
            active_leases: 0,
            revocations_total: 0,
            active_pumps: 0,
            pump_ticks_emitted: 0,
            capture_stats: AgentCaptureStats {
                allowed: 0,
                denied_disabled: 0,
                denied_excluded: 0,
                denied_unmapped: 0,
                denied_lease: 0,
                aborted_pre_export: 0,
            },
        }
    );

    let windows = client.list_windows().expect("windows succeeds");
    assert_eq!(windows.len(), 1);
    assert_eq!(windows[0].window_id, 402_653_184);
    assert_eq!(windows[0].surface_id, 3);
    assert_eq!(windows[0].mapping_generation, 1);
    assert!(windows[0].mapped);
    assert!(!windows[0].xwayland);
    assert_eq!(windows[0].at, [21, 21]);
    assert_eq!(windows[0].size, [1238, 758]);
    assert_eq!(windows[0].class, "foot");
    assert_eq!(windows[0].title, "foot");

    let revoke = client.revoke_all().expect("revoke_all succeeds");
    assert_eq!(
        revoke,
        AgentRevokeAllResponse {
            ok: true,
            revoked_leases: 0,
            stopped_pumps: 0,
            release_actions: 0,
            delivered_events: 0,
        }
    );

    let err = client
        .status()
        .expect_err("error envelope must return Err");
    assert!(
        err.contains("unknown command"),
        "expected server error message in '{err}'"
    );

    handle.join().expect("mock server exited cleanly");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn preserves_high_precision_u64_window_ids_across_round_trip() {
    let entries = vec![
        AgentWindowEntry {
            compositor_instance_id: "inst-precision".to_owned(),
            window_id: (1u64 << 53) + 1,
            surface_id: u64::MAX,
            mapping_generation: u64::MAX - 7,
            mapped: true,
            xwayland: false,
            at: [0, 0],
            size: [800, 600],
            class: "foot".to_owned(),
            title: "precision".to_owned(),
        },
        AgentWindowEntry {
            compositor_instance_id: "inst-precision".to_owned(),
            window_id: u64::MAX,
            surface_id: (1u64 << 53) + 1,
            mapping_generation: 42,
            mapped: true,
            xwayland: false,
            at: [10, 20],
            size: [640, 480],
            class: "kitty".to_owned(),
            title: "max".to_owned(),
        },
    ];

    let json = serde_json::to_string(&entries).expect("serialize window entries");
    assert!(json.contains(&format!("\"{}\"", (1u64 << 53) + 1)));
    assert!(json.contains(&format!("\"{}\"", u64::MAX)));

    let (dir, socket_path, handle) = spawn_mock_agent_server("u64-roundtrip", vec![json]);
    let client = HyprlandAgentClient::with_socket_path(&socket_path);
    let parsed = client.list_windows().expect("parse high-precision windows");
    assert_eq!(parsed, entries);
    assert_eq!(parsed[0].to_window_identity().window_id, (1u64 << 53) + 1);
    assert_eq!(parsed[0].to_window_identity().surface_id, u64::MAX);
    assert_eq!(parsed[1].to_window_identity().window_id, u64::MAX);

    handle.join().expect("mock server exited cleanly");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_socket_reports_tier2_stock_cleanly() {
    let dir = unique_temp_dir("missing-sock");
    let missing = dir.join("does-not-exist.agent.sock");
    let client = HyprlandAgentClient::with_socket_path(&missing);

    assert!(!client.is_available());
    assert_eq!(client.detect_tier(), BackendTier::Tier2Stock);
    let err = client.ping().expect_err("ping must fail on missing socket");
    assert!(
        err.contains("failed connecting"),
        "expected connection error message in '{err}'"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_oversized_response_over_256_kib() {
    let oversized = "a".repeat(MAX_AGENT_RESP_BYTES + 128);
    let (dir, socket_path, handle) = spawn_mock_agent_server("oversized-resp", vec![oversized]);
    let client = HyprlandAgentClient::with_socket_path(&socket_path);

    let err = client
        .status()
        .expect_err("oversized response must be rejected");
    assert!(
        err.contains("exceeded"),
        "expected size-limit error in '{err}'"
    );

    handle.join().expect("mock server exited cleanly");
    let _ = fs::remove_dir_all(&dir);
}
