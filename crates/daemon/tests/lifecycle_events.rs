use agent_runtime_daemon::events::{
    apply_lifecycle_event, parse_window_lifecycle_line, LifecycleOutcome, LifecycleParseError,
    LifecyclePhase, Socket2Client, Socket2Step,
};
use agent_runtime_daemon::lease::LeaseRegistry;
use agent_runtime_protocol::{Capability, RefusalCode, WindowIdentity};
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agent-runtime-lifecycle-test-{}-{}-{label}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn make_identity(inst: &str, win: u64, surf: u64, generation: u64) -> WindowIdentity {
    WindowIdentity {
        compositor_instance_id: inst.to_owned(),
        window_id: win,
        surface_id: surf,
        mapping_generation: generation,
    }
}

#[test]
fn u64_max_and_js_unsafe_integers_round_trip_as_json_strings() {
    let js_unsafe = (1u64 << 53) + 1; // 9007199254740993
    let ident = make_identity("inst-json", u64::MAX, js_unsafe, u64::MAX - 1);

    let json = serde_json::to_string(&ident).expect("serialize WindowIdentity");
    let value: serde_json::Value = serde_json::from_str(&json).expect("parse as Value");

    assert_eq!(value["window_id"], serde_json::json!(u64::MAX.to_string()));
    assert_eq!(value["surface_id"], serde_json::json!(js_unsafe.to_string()));
    assert_eq!(
        value["mapping_generation"],
        serde_json::json!((u64::MAX - 1).to_string())
    );
    assert!(value["window_id"].is_string());
    assert!(value["surface_id"].is_string());
    assert!(value["mapping_generation"].is_string());

    let decoded: WindowIdentity = serde_json::from_str(&json).expect("deserialize WindowIdentity");
    assert_eq!(decoded, ident);
}

#[test]
fn u64_decimal_accepts_integers_for_compat_and_rejects_malformed_strings() {
    let compat_json = r#"{
        "compositor_instance_id": "inst-compat",
        "window_id": 42,
        "surface_id": "9007199254740993",
        "mapping_generation": 7
    }"#;
    let decoded: WindowIdentity = serde_json::from_str(compat_json).expect("compat deserialize");
    assert_eq!(decoded.window_id, 42);
    assert_eq!(decoded.surface_id, (1u64 << 53) + 1);
    assert_eq!(decoded.mapping_generation, 7);

    for valid_str in ["0", "1", "42", "18446744073709551615"] {
        let raw = format!(
            r#"{{"compositor_instance_id":"i","window_id":"{valid_str}","surface_id":"0","mapping_generation":"0"}}"#
        );
        let decoded: WindowIdentity =
            serde_json::from_str(&raw).expect("valid canonical decimal string must deserialize");
        assert_eq!(decoded.window_id.to_string(), valid_str);
    }

    for bad in [
        r#""""#,
        r#""00""#,
        r#""01""#,
        r#""00042""#,
        r#""000000000000000000001""#,
        r#""123456789012345678901""#,
        r#""-1""#,
        r#""+1""#,
        r#""abc""#,
        r#""18446744073709551616""#,
    ] {
        let raw = format!(
            r#"{{"compositor_instance_id":"i","window_id":{bad},"surface_id":"1","mapping_generation":"1"}}"#
        );
        assert!(
            serde_json::from_str::<WindowIdentity>(&raw).is_err(),
            "expected invalid window_id {bad} to fail deserialization"
        );
    }

    let neg = r#"{"compositor_instance_id":"i","window_id":-1,"surface_id":"1","mapping_generation":"1"}"#;
    assert!(serde_json::from_str::<WindowIdentity>(neg).is_err());
}

#[test]
fn parses_all_four_window_lifecycle_phases() {
    let cases = [
        (
            "windowlifecycle>>inst-1,1,created,0x18000001,100,1",
            LifecyclePhase::Created,
            0x1800_0001u64,
            100u64,
            1u64,
        ),
        (
            "windowlifecycle>>inst-1,2,mapped,18000002,200,2\n",
            LifecyclePhase::Mapped,
            0x1800_0002u64,
            200u64,
            2u64,
        ),
        (
            "windowlifecycle>>inst-1,3,unmapped,0X18000003,300,3\r\n",
            LifecyclePhase::Unmapped,
            0x1800_0003u64,
            300u64,
            3u64,
        ),
        (
            "windowlifecycle>>inst-1,4,destroyed,0xffffffffffffffff,18446744073709551615,9",
            LifecyclePhase::Destroyed,
            u64::MAX,
            u64::MAX,
            9u64,
        ),
    ];

    for (line, expected_phase, expected_win, expected_surf, expected_gen) in cases {
        let ev = parse_window_lifecycle_line(line).expect("valid line must parse");
        assert_eq!(ev.compositor_instance_id, "inst-1");
        assert_eq!(ev.phase, expected_phase);
        assert_eq!(ev.window_id, expected_win);
        assert_eq!(ev.surface_id, expected_surf);
        assert_eq!(ev.mapping_generation, expected_gen);
    }
}

#[test]
fn rejects_malformed_window_lifecycle_lines_without_panicking() {
    let cases = [
        (
            "workspace>>1",
            LifecycleParseError::MissingPrefix,
        ),
        (
            "windowlifecycle>>inst-1,1,created,0x1,2",
            LifecycleParseError::WrongFieldCount { expected: 6, got: 5 },
        ),
        (
            "windowlifecycle>>inst-1,1,created,0x1,2,3,extra",
            LifecycleParseError::WrongFieldCount { expected: 6, got: 7 },
        ),
        (
            "windowlifecycle>>,1,created,0x1,2,3",
            LifecycleParseError::EmptyInstanceId,
        ),
        (
            "windowlifecycle>>inst-1,abc,created,0x1,2,3",
            LifecycleParseError::InvalidSeq("abc".to_owned()),
        ),
        (
            "windowlifecycle>>inst-1,1,focused,0x1,2,3",
            LifecycleParseError::InvalidPhase("focused".to_owned()),
        ),
        (
            "windowlifecycle>>inst-1,1,created,0xZZZZ,2,3",
            LifecycleParseError::InvalidWindowIdHex("0xZZZZ".to_owned()),
        ),
        (
            "windowlifecycle>>inst-1,1,created,0x1,-5,3",
            LifecycleParseError::InvalidSurfaceId("-5".to_owned()),
        ),
        (
            "windowlifecycle>>inst-1,1,created,0x1,2,+3",
            LifecycleParseError::InvalidMappingGeneration("+3".to_owned()),
        ),
    ];

    for (line, expected_err) in cases {
        let err = parse_window_lifecycle_line(line).expect_err("malformed line must fail");
        assert_eq!(err, expected_err, "unexpected error for line: {line}");
    }
}

#[test]
fn unmapped_and_destroyed_revoke_leases_while_created_and_mapped_do_not_mint() {
    let mut reg = LeaseRegistry::new("inst-1");
    let now = Instant::now();

    let created = parse_window_lifecycle_line("windowlifecycle>>inst-1,1,created,0x10,1,1").unwrap();
    let mapped = parse_window_lifecycle_line("windowlifecycle>>inst-1,2,mapped,0x10,1,1").unwrap();
    assert_eq!(apply_lifecycle_event(&mut reg, &created), LifecycleOutcome::Observed);
    assert_eq!(apply_lifecycle_event(&mut reg, &mapped), LifecycleOutcome::Observed);
    assert_eq!(reg.active_lease_count(now), 0);

    let id1 = make_identity("inst-1", 0x10, 1, 1);
    let lease1 = reg
        .mint_lease("milo", id1.clone(), [Capability::Input], None, Duration::from_secs(60), now)
        .unwrap();
    let id2 = make_identity("inst-1", 0x20, 2, 1);
    let lease2 = reg
        .mint_lease("milo", id2.clone(), [Capability::Capture], None, Duration::from_secs(60), now)
        .unwrap();

    let unmapped = parse_window_lifecycle_line("windowlifecycle>>inst-1,3,unmapped,0x10,1,1").unwrap();
    assert_eq!(
        apply_lifecycle_event(&mut reg, &unmapped),
        LifecycleOutcome::WindowRevoked {
            window_id: 0x10,
            revoked: 1,
        }
    );

    let err1 = reg
        .validate_action(&lease1.lease_id, &id1, Capability::Input, None, "r1", now)
        .unwrap_err();
    assert_eq!(err1.code, RefusalCode::LeaseRevoked);
    assert_eq!(reg.active_lease_count(now), 1);

    let destroyed = parse_window_lifecycle_line("windowlifecycle>>inst-1,4,destroyed,0x20,2,1").unwrap();
    assert_eq!(
        apply_lifecycle_event(&mut reg, &destroyed),
        LifecycleOutcome::WindowRevoked {
            window_id: 0x20,
            revoked: 1,
        }
    );

    let err2 = reg
        .validate_action(&lease2.lease_id, &id2, Capability::Capture, None, "r2", now)
        .unwrap_err();
    assert_eq!(err2.code, RefusalCode::LeaseRevoked);
    assert_eq!(reg.active_lease_count(now), 0);
}

#[test]
fn seq_gap_triggers_fail_closed_overflow_revocation() {
    let mut reg = LeaseRegistry::new("inst-1");
    let now = Instant::now();
    let ident = make_identity("inst-1", 0x42, 7, 1);
    let lease = reg
        .mint_lease("milo", ident.clone(), [Capability::Observe], None, Duration::from_secs(60), now)
        .unwrap();

    let ev1 = parse_window_lifecycle_line("windowlifecycle>>inst-1,1,created,0x99,1,1").unwrap();
    assert_eq!(apply_lifecycle_event(&mut reg, &ev1), LifecycleOutcome::Observed);

    // Gap: 1 -> 3
    let ev3 = parse_window_lifecycle_line("windowlifecycle>>inst-1,3,mapped,0x99,1,1").unwrap();
    assert_eq!(
        apply_lifecycle_event(&mut reg, &ev3),
        LifecycleOutcome::EventOverflow { revoked: 1 }
    );
    assert!(!reg.event_stream_synced());
    assert_eq!(reg.active_lease_count(now), 0);

    let err = reg
        .validate_action(&lease.lease_id, &ident, Capability::Observe, None, "r1", now)
        .unwrap_err();
    assert_eq!(err.code, RefusalCode::EventStreamDesynced);
}

#[test]
fn compositor_restart_instance_id_change_revokes_all_leases() {
    let mut reg = LeaseRegistry::new("inst-old");
    let now = Instant::now();
    let id1 = make_identity("inst-old", 0x1, 1, 1);
    let id2 = make_identity("inst-old", 0x2, 2, 1);
    let lease1 = reg
        .mint_lease("milo", id1.clone(), [Capability::Observe], None, Duration::from_secs(60), now)
        .unwrap();
    let _lease2 = reg
        .mint_lease("milo", id2, [Capability::Capture], None, Duration::from_secs(60), now)
        .unwrap();

    let restart_ev =
        parse_window_lifecycle_line("windowlifecycle>>inst-new,1,created,0x1,1,1").unwrap();
    assert_eq!(
        apply_lifecycle_event(&mut reg, &restart_ev),
        LifecycleOutcome::CompositorRestarted { revoked: 2 }
    );
    assert_eq!(reg.compositor_instance_id(), "inst-new");
    assert!(!reg.event_stream_synced());
    assert_eq!(reg.active_lease_count(now), 0);

    reg.on_snapshot_reconciled(1);
    let err = reg
        .validate_action(&lease1.lease_id, &id1, Capability::Observe, None, "r1", now)
        .unwrap_err();
    assert_eq!(err.code, RefusalCode::CompositorRestarted);
}

#[test]
fn socket2_mock_emits_events_and_abrupt_disconnect_triggers_fail_closed_revocation() {
    let dir = unique_temp_dir("socket2-mock");
    let sock_path = dir.join(".socket2.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket2");

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        stream
            .write_all(b"workspace>>1\n")
            .expect("write non-lifecycle event");
        stream
            .write_all(b"windowlifecycle>>inst-mock,1,created,0x100,10,1\n")
            .expect("write created event");
        stream
            .write_all(b"windowlifecycle>>inst-mock,2,destroyed,0x100,10,1\n")
            .expect("write destroyed event");
        stream.flush().expect("flush");
        // Drop stream abruptly to simulate compositor crash / disconnect.
    });

    let mut reg = LeaseRegistry::new("inst-mock");
    let now = Instant::now();
    let destroyed_id = make_identity("inst-mock", 0x100, 10, 1);
    let survivor_id = make_identity("inst-mock", 0x200, 20, 1);
    let _destroyed_lease = reg
        .mint_lease(
            "milo",
            destroyed_id,
            [Capability::Input],
            None,
            Duration::from_secs(60),
            now,
        )
        .unwrap();
    let survivor_lease = reg
        .mint_lease(
            "milo",
            survivor_id.clone(),
            [Capability::Observe],
            None,
            Duration::from_secs(60),
            now,
        )
        .unwrap();

    let mut client = Socket2Client::connect(&sock_path).expect("connect Socket2Client");
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set read timeout");

    assert_eq!(client.next_step(&mut reg), Socket2Step::Ignored);
    assert_eq!(
        client.next_step(&mut reg),
        Socket2Step::Lifecycle(LifecycleOutcome::Observed)
    );
    assert_eq!(
        client.next_step(&mut reg),
        Socket2Step::Lifecycle(LifecycleOutcome::WindowRevoked {
            window_id: 0x100,
            revoked: 1,
        })
    );
    assert_eq!(reg.active_lease_count(now), 1);

    // Abrupt EOF triggers fail-closed overflow revocation for remaining survivor lease.
    assert_eq!(
        client.next_step(&mut reg),
        Socket2Step::Disconnected { revoked: 1 }
    );
    assert!(!reg.event_stream_synced());
    assert_eq!(reg.active_lease_count(now), 0);

    let err = reg
        .validate_action(
            &survivor_lease.lease_id,
            &survivor_id,
            Capability::Observe,
            None,
            "r-after-eof",
            now,
        )
        .unwrap_err();
    assert_eq!(err.code, RefusalCode::EventStreamDesynced);

    server.join().expect("mock server thread finished");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn socket2_malformed_lifecycle_line_triggers_fail_closed_revocation() {
    let dir = unique_temp_dir("socket2-malformed");
    let sock_path = dir.join(".socket2.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket2");

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        stream
            .write_all(b"windowlifecycle>>inst-mock,badseq,created,0x100,10,1\n")
            .expect("write malformed line");
        stream.flush().expect("flush");
    });

    let mut reg = LeaseRegistry::new("inst-mock");
    let now = Instant::now();
    let ident = make_identity("inst-mock", 0x100, 10, 1);
    let _lease = reg
        .mint_lease("milo", ident, [Capability::Observe], None, Duration::from_secs(60), now)
        .unwrap();

    let mut client = Socket2Client::connect(&sock_path).expect("connect Socket2Client");
    match client.next_step(&mut reg) {
        Socket2Step::Malformed { revoked, .. } => assert_eq!(revoked, 1),
        other => panic!("expected Malformed step, got {other:?}"),
    }
    assert!(!reg.event_stream_synced());
    assert_eq!(reg.active_lease_count(now), 0);

    server.join().expect("mock server thread finished");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn socket2_preserves_partial_line_across_timeout_and_completes_on_newline() {
    let dir = unique_temp_dir("socket2-partial-timeout");
    let sock_path = dir.join(".socket2.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket2");

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        stream
            .write_all(b"windowlifecycle>>inst-p,1,created,")
            .expect("write first half");
        stream.flush().expect("flush");
        thread::sleep(Duration::from_millis(120));
        stream
            .write_all(b"0x55,10,1\n")
            .expect("write second half");
        stream.flush().expect("flush");
    });

    let mut reg = LeaseRegistry::new("inst-p");
    let mut client = Socket2Client::connect(&sock_path).expect("connect Socket2Client");
    client
        .set_read_timeout(Some(Duration::from_millis(30)))
        .expect("set read timeout");

    assert_eq!(client.next_step(&mut reg), Socket2Step::Timeout);
    assert!(reg.event_stream_synced());

    // Wait for the remainder and confirm the reassembled line parses cleanly.
    let mut got_observed = false;
    for _ in 0..20 {
        match client.next_step(&mut reg) {
            Socket2Step::Timeout => continue,
            Socket2Step::Lifecycle(LifecycleOutcome::Observed) => {
                got_observed = true;
                break;
            }
            other => panic!("unexpected step after partial line: {other:?}"),
        }
    }
    assert!(got_observed, "expected reassembled Lifecycle(Observed)");
    assert!(reg.event_stream_synced());

    server.join().expect("mock server thread finished");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn socket2_unterminated_partial_line_at_eof_triggers_overflow_revocation() {
    let dir = unique_temp_dir("socket2-unterminated-eof");
    let sock_path = dir.join(".socket2.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock socket2");

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept client");
        stream
            .write_all(b"windowlifecycle>>inst-eof,1,created,0x100,10,1")
            .expect("write unterminated line");
        stream.flush().expect("flush");
        // Drop without trailing newline
    });

    let mut reg = LeaseRegistry::new("inst-eof");
    let now = Instant::now();
    let ident = make_identity("inst-eof", 0x100, 10, 1);
    let _lease = reg
        .mint_lease("milo", ident, [Capability::Observe], None, Duration::from_secs(60), now)
        .unwrap();

    let mut client = Socket2Client::connect(&sock_path).expect("connect Socket2Client");
    assert_eq!(
        client.next_step(&mut reg),
        Socket2Step::Disconnected { revoked: 1 }
    );
    assert!(!reg.event_stream_synced());
    assert_eq!(reg.active_lease_count(now), 0);

    server.join().expect("mock server thread finished");
    let _ = fs::remove_dir_all(&dir);
}
