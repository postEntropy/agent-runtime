use agent_runtime_daemon::server::serve;
use std::env;
use std::path::PathBuf;

fn main() {
    let path = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let dir = env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_owned());
            PathBuf::from(dir).join("agent-runtime.sock")
        });
    if let Err(e) = serve(&path) {
        eprintln!("agent-runtime failed on {}: {e}", path.display());
        std::process::exit(1);
    }
}
