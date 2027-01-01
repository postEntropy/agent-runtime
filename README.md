# agent-runtime

Model-agnostic OS-level runtime daemon for AI agents on Linux (targeting Arch Linux / Omarchy + Hyprland).

## Status

Active development — **57/57 tests passing**, `0` clippy warnings (`cargo test --offline && cargo clippy --offline --all-targets -- -D warnings`).

### Implemented Components
- **Versioned local API (`crates/protocol`):** NDJSON over Unix domain socket (`0600` + `SO_PEERCRED`), canonical decimal string `u64` IDs, `RefusalCode` (including explicit `unsupported_xwayland` and `session_locked`), and independent 5-stage `ExecutionEvidence` (`accepted`, `dispatched`, `delivered`, `processed`, `verified`).
- **Revocable lease & replay protection (`crates/daemon/src/lease.rs`):** composite `WindowIdentity`, monotonic expiry, fail-closed revocation on restart / overflow / session lock / destroy, bounded FIFO replay cache.
- **Compositor bridges:**
  - `hyprland.rs` — direct `.socket.sock` stock Hyprland client (**~77× faster** than `hyprctl` subprocesses).
  - `hyprland_agent.rs` — Tier 1 native `.agent.sock` client (`ping`, `status`, `windows`, `revoke_all`, `key`, `pointer_move`, `pointer_button`, `release_agent`), verified live against `postEntropy/Hyprland` (`agent-infrastructure`).
- **Event stream reconciler (`crates/daemon/src/events.rs`):** Socket2 `windowlifecycle>>` parser, sequence-gap overflow detection, disconnect fail-closed revocation.
- **AT-SPI accessibility client (`crates/daemon/src/atspi.rs`):** pure-Rust blocking `zbus` client (no `tokio`) with per-peer circuit breakers and `NO_AT_BRIDGE` / `IsEnabled` diagnostics (**~457× faster** than Python `gi.repository.Atspi` subprocesses).
- **Post-action verification & audit (`crates/daemon/src/verify.rs`, `audit.rs`):** stable-sample predicates (never leaking sensitive values) and `0600` append-only JSONL audit log with recursive secret redaction.
- **CLI (`crates/cli`):** `status`, `agent-status`, `list-windows`, `bench-ipc`, `bench-atspi`.
- **Arch/Omarchy packaging (`packaging/`):** `PKGBUILD`, `agent-runtime.service` (systemd `--user`), and [docs/install.md](docs/install.md).

## Quick Commands

```bash
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings
cargo build --offline --release
agent-runtime-cli agent-status
```
