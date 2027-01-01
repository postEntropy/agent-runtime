use agent_runtime_daemon::hyprland::HyprlandStockClient;
use agent_runtime_daemon::server::RuntimeState;
use agent_runtime_protocol::{Request, RequestEnvelope, PROTOCOL_VERSION};
use std::env;
use std::process::Command;
use std::time::Instant;

fn median_ms(samples: &mut [f64]) -> f64 {
    samples.sort_by(|a, b| a.total_cmp(b));
    let mid = samples.len() / 2;
    if samples.len().is_multiple_of(2) {
        (samples[mid - 1] + samples[mid]) / 2.0
    } else {
        samples[mid]
    }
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

            let shell_med = median_ms(&mut shell_samples);
            let direct_med = median_ms(&mut direct_samples);
            let speedup = shell_med / direct_med.max(0.0001);
            println!("hyprctl clients -j (subprocess, 20 runs): median={shell_med:.3} ms");
            println!("agent-runtime direct .socket.sock (50 runs): median={direct_med:.3} ms");
            println!("speedup: {speedup:.1}x");
        }
        other => {
            eprintln!("unknown subcommand '{other}'. valid: status, list-windows, bench-ipc");
            std::process::exit(1);
        }
    }
}
