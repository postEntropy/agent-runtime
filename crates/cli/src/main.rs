use agent_runtime_daemon::atspi::AtspiClient;
use agent_runtime_daemon::hyprland::HyprlandStockClient;
use agent_runtime_daemon::hyprland_agent::{BackendTier, HyprlandAgentClient};
use agent_runtime_daemon::server::RuntimeState;
use agent_runtime_protocol::{Request, RequestEnvelope, PROTOCOL_VERSION};
use std::env;
use std::process::Command;
use std::time::Instant;

fn stats_ms(samples: &mut [f64]) -> (f64, f64, f64) {
    samples.sort_by(|a, b| a.total_cmp(b));
    let min = samples[0];
    let max = samples[samples.len() - 1];
    let mid = samples.len() / 2;
    let median = if samples.len().is_multiple_of(2) {
        (samples[mid - 1] + samples[mid]) / 2.0
    } else {
        samples[mid]
    };
    (min, median, max)
}

fn main() {
    let cmd = env::args().nth(1).unwrap_or_else(|| "status".to_owned());
    let mut state = RuntimeState::from_env();

    match cmd.as_str() {
        "status" => {
            let req = serde_json::to_string(&RequestEnvelope {
                version: PROTOCOL_VERSION,
                request_id: "cli-status-1".to_owned(),
                request: Request::Status,
            })
            .unwrap();
            println!("{}", serde_json::to_string_pretty(&state.handle_line(&req)).unwrap());
        }
        "agent-status" => {
            let client = HyprlandAgentClient::from_env();
            let socket_path = client.socket_path().map(|p| p.display().to_string());
            let out = match client.ping() {
                Ok(ping) => match client.status() {
                    Ok(status) => serde_json::json!({
                        "tier": BackendTier::Tier1Native,
                        "socket_path": socket_path,
                        "compositor_instance_id": ping.compositor_instance_id,
                        "status": status,
                    }),
                    Err(err) => serde_json::json!({
                        "tier": BackendTier::Tier1Native,
                        "socket_path": socket_path,
                        "compositor_instance_id": ping.compositor_instance_id,
                        "status": serde_json::Value::Null,
                        "error": err,
                    }),
                },
                Err(reason) => serde_json::json!({
                    "tier": BackendTier::Tier2Stock,
                    "socket_path": socket_path,
                    "status": serde_json::Value::Null,
                    "reason": reason,
                }),
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
        }
        "list-windows" => {
            let req = serde_json::to_string(&RequestEnvelope {
                version: PROTOCOL_VERSION,
                request_id: "cli-list-1".to_owned(),
                request: Request::ListWindows,
            })
            .unwrap();
            println!("{}", serde_json::to_string_pretty(&state.handle_line(&req)).unwrap());
        }
        "bench-ipc" => {
            let client = HyprlandStockClient::from_env();
            let mut shell_samples = Vec::with_capacity(20);
            for _ in 0..20 {
                let t0 = Instant::now();
                let out = Command::new("hyprctl")
                    .args(["clients", "-j"])
                    .output()
                    .expect("hyprctl failed");
                assert!(out.status.success());
                shell_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            }

            let mut direct_samples = Vec::with_capacity(50);
            for _ in 0..50 {
                let t0 = Instant::now();
                let wins = client.list_windows().expect("direct socket failed");
                std::hint::black_box(wins);
                direct_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
            }

            let (_, shell_med, _) = stats_ms(&mut shell_samples);
            let (_, direct_med, _) = stats_ms(&mut direct_samples);
            let speedup = shell_med / direct_med.max(0.0001);
            println!("hyprctl clients -j (subprocess, 20 runs): median={shell_med:.3} ms");
            println!("agent-runtime direct .socket.sock (50 runs): median={direct_med:.3} ms");
            println!("speedup: {speedup:.1}x");
        }
        "bench-atspi" => {
            let py_script = concat!(
                "import json, gi\n",
                "gi.require_version('Atspi', '2.0')\n",
                "from gi.repository import Atspi\n",
                "desktop = Atspi.get_desktop(0)\n",
                "apps = []\n",
                "for i in range(desktop.get_child_count()):\n",
                "    c = desktop.get_child_at_index(i)\n",
                "    if c is not None:\n",
                "        apps.append({'name': c.get_name(), 'role': c.get_role_name(), 'child_count': c.get_child_count()})\n",
                "print(json.dumps(apps))\n",
            );

            let mut py_samples = Vec::with_capacity(10);
            let mut py_last_output = String::new();
            for _ in 0..10 {
                let t0 = Instant::now();
                let out = Command::new("python3")
                    .args(["-c", py_script])
                    .output()
                    .expect("python3 AT-SPI subprocess failed");
                assert!(
                    out.status.success(),
                    "python3 failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                py_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
                py_last_output = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            }

            let mut client = AtspiClient::connect();
            println!(
                "status: {}",
                serde_json::to_string(client.state()).unwrap()
            );
            if let Some(addr) = client.bus_address() {
                println!("bus_address: {addr}");
            }

            let mut rust_samples = Vec::with_capacity(20);
            let mut rust_apps = Vec::new();
            for _ in 0..20 {
                let t0 = Instant::now();
                let apps = client
                    .list_desktop_apps_unchecked()
                    .expect("AtspiClient::list_desktop_apps_unchecked failed");
                rust_samples.push(t0.elapsed().as_secs_f64() * 1000.0);
                rust_apps = apps;
            }

            println!(
                "apps (rust, {}): {}",
                rust_apps.len(),
                serde_json::to_string(&rust_apps).unwrap()
            );
            println!("apps (python): {py_last_output}");

            let (py_min, py_med, py_max) = stats_ms(&mut py_samples);
            let (rs_min, rs_med, rs_max) = stats_ms(&mut rust_samples);
            let speedup = py_med / rs_med.max(0.0001);
            println!(
                "BEFORE python3 gi.repository.Atspi (10 runs): min={py_min:.3} ms median={py_med:.3} ms max={py_max:.3} ms"
            );
            println!(
                "AFTER  rust zbus persistent D-Bus  (20 runs): min={rs_min:.3} ms median={rs_med:.3} ms max={rs_max:.3} ms"
            );
            println!("speedup: {speedup:.1}x");
        }
        other => {
            eprintln!("unknown subcommand '{other}'. valid: status, agent-status, list-windows, bench-ipc, bench-atspi");
            std::process::exit(1);
        }
    }
}
