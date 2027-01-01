# agent-runtime

Model-agnostic OS-level runtime daemon for AI agents on Linux (initially targeting Omarchy / Arch Linux + Hyprland).

## Status

**Phase 0 — Repository initialized.** Architecture, language choice (proposed: Rust), and Phase 1 roadmap live in the coordinating workspace at `agent-platform`:

- Global architecture & evidence model: `ARCHITECTURE.md`
- Roadmap & acceptance criteria: `ROADMAP.md`
- Language ADR: `docs/decisions/0001-agent-runtime-language.md`

No runtime implementation has been committed yet.

## Planned Responsibilities

- Versioned local IPC API (Unix socket)
- Agent identities, sessions, and granular permissions
- Revocable window leases bound to stable monotonic window/surface IDs
- Compositor bridge (`hyprland-native` fork + `hyprland-stock` fallback)
- Async AT-SPI accessibility client & `/proc/<pid>/environ` diagnostics
- Offscreen capture caching with temporal consistency checks
- 5-level execution evidence & post-action verification predicates
- Concurrency arbitration, audit logging, cancellation, and revocation
