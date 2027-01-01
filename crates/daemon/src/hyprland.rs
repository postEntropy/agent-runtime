//! Direct Unix-socket client for stock Hyprland (`IPC::Socket1`), avoiding
//! `hyprctl` subprocess spawn overhead.

use agent_runtime_protocol::{
    parse_cua_status_json, HyprlandPluginState, WindowIdentity, WindowSummary,
};
use std::env;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct HyprlandStockClient {
    socket_path: Option<PathBuf>,
    compositor_instance_id: String,
}

impl HyprlandStockClient {
    pub fn from_env() -> Self {
        let sig = env::var("HYPRLAND_INSTANCE_SIGNATURE").ok();
        let xrd = env::var("XDG_RUNTIME_DIR").ok();
        let socket_path = match (&xrd, &sig) {
            (Some(dir), Some(s)) => Some(PathBuf::from(dir).join("hypr").join(s).join(".socket.sock")),
            _ => None,
        };
        let compositor_instance_id = sig.unwrap_or_else(|| "unknown-instance".to_owned());
        Self {
            socket_path,
            compositor_instance_id,
        }
    }

    pub fn compositor_instance_id(&self) -> &str {
        &self.compositor_instance_id
    }

    pub fn is_available(&self) -> bool {
        self.socket_path
            .as_ref()
            .is_some_and(|p| p.exists())
    }

    pub fn query(&self, command: &str) -> Result<String, String> {
        let path = self
            .socket_path
            .as_ref()
            .ok_or_else(|| "HYPRLAND_INSTANCE_SIGNATURE or XDG_RUNTIME_DIR not set".to_owned())?;
        let mut stream = UnixStream::connect(path)
            .map_err(|e| format!("failed connecting to {}: {e}", path.display()))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        stream
            .write_all(command.as_bytes())
            .map_err(|e| format!("socket write failed: {e}"))?;
        let mut buf = String::new();
        stream
            .read_to_string(&mut buf)
            .map_err(|e| format!("socket read failed: {e}"))?;
        Ok(buf)
    }

    pub fn list_windows(&self) -> Result<Vec<WindowSummary>, String> {
        let raw = self.query("j/clients")?;
        let arr: Vec<serde_json::Value> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid j/clients json: {e}"))?;
        Ok(arr
            .into_iter()
            .filter_map(|v| self.parse_window(&v))
            .collect())
    }

    pub fn active_window(&self) -> Result<Option<WindowSummary>, String> {
        let raw = self.query("j/activewindow")?;
        let val: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| format!("invalid j/activewindow json: {e}"))?;
        if val.get("address").is_none() && val.get("stableId").is_none() {
            return Ok(None);
        }
        Ok(self.parse_window(&val))
    }

    pub fn probe_cua_plugin(&self) -> (HyprlandPluginState, Option<String>, Option<bool>, usize) {
        match self.query("j/cua:status") {
            Ok(raw) if raw.trim_start().starts_with('{') => parse_cua_status_json(&raw),
            _ => (HyprlandPluginState::NotInstalled, None, None, 0),
        }
    }

    fn parse_window(&self, v: &serde_json::Value) -> Option<WindowSummary> {
        let stable_hex = v.get("stableId").and_then(|x| x.as_str()).unwrap_or("");
        let window_id = u64::from_str_radix(stable_hex.trim_start_matches("0x"), 16)
            .or_else(|_| {
                let addr = v.get("address").and_then(|x| x.as_str()).unwrap_or("0");
                u64::from_str_radix(addr.trim_start_matches("0x"), 16)
            })
            .unwrap_or(0);

        let at_arr = v.get("at").and_then(|x| x.as_array());
        let size_arr = v.get("size").and_then(|x| x.as_array());
        let at = [
            at_arr.and_then(|a| a.first()).and_then(|n| n.as_i64()).unwrap_or(0) as i32,
            at_arr.and_then(|a| a.get(1)).and_then(|n| n.as_i64()).unwrap_or(0) as i32,
        ];
        let size = [
            size_arr.and_then(|a| a.first()).and_then(|n| n.as_i64()).unwrap_or(0) as i32,
            size_arr.and_then(|a| a.get(1)).and_then(|n| n.as_i64()).unwrap_or(0) as i32,
        ];

        Some(WindowSummary {
            identity: WindowIdentity {
                compositor_instance_id: self.compositor_instance_id.clone(),
                window_id,
                // Stock Hyprland 0.57.x does not expose wl_surface incarnation or mapping_generation yet.
                surface_id: 0,
                mapping_generation: 0,
            },
            pid: v.get("pid").and_then(|x| x.as_i64()).unwrap_or(0),
            class: v.get("class").and_then(|x| x.as_str()).unwrap_or("").to_owned(),
            title: v.get("title").and_then(|x| x.as_str()).unwrap_or("").to_owned(),
            workspace_name: v
                .get("workspace")
                .and_then(|w| w.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .to_owned(),
            workspace_id: v
                .get("workspace")
                .and_then(|w| w.get("id"))
                .and_then(|n| n.as_i64())
                .unwrap_or(0),
            mapped: v.get("mapped").and_then(|x| x.as_bool()).unwrap_or(false),
            visible: v.get("visible").and_then(|x| x.as_bool()).unwrap_or(false),
            hidden: v.get("hidden").and_then(|x| x.as_bool()).unwrap_or(false),
            xwayland: v.get("xwayland").and_then(|x| x.as_bool()).unwrap_or(false),
            at,
            size,
            focus_history_id: v.get("focusHistoryID").and_then(|x| x.as_i64()).unwrap_or(-1),
        })
    }
}
