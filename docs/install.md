# Installing `agent-runtime` on Arch / Omarchy

This guide installs `agent-runtime` and `agent-runtime-cli` as a single `systemd --user` service.

## Build and install the package

From the `packaging/` directory of a checkout:

```bash
cd packaging
makepkg -si
```

This installs:

- `/usr/bin/agent-runtime`
- `/usr/bin/agent-runtime-cli`
- `/usr/lib/systemd/user/agent-runtime.service`
- `/usr/share/doc/agent-runtime-git/README.md` (and `LICENSE` when present in the repository)

## Tier 2 — Stock Hyprland (default)

No compositor patches or config changes are required. Enable and start the user service:

```bash
systemctl --user enable --now agent-runtime.service
```

The daemon listens on `$XDG_RUNTIME_DIR/agent-runtime.sock` (`%t/agent-runtime.sock`) and falls back to stock Hyprland IPC (`.socket.sock`) plus AT-SPI over the session D-Bus.

## Tier 1 — `Hyprland` fork (`agent-infrastructure`)

If you are running the `postEntropy/Hyprland` fork on the `agent-infrastructure` branch, all four agent compositor primitives default to `false` to preserve stock behavior. Opt in explicitly in your `hypr.lua`:

```lua
hl.config({
    misc = {
        enable_agent_socket = true,
        enable_agent_frame_pump = true,
        enable_agent_offscreen_capture = true,
        enable_agent_seat = true,
    },
})
```

Reload or restart Hyprland, then ensure the user service is running:

```bash
systemctl --user enable --now agent-runtime.service
```

## Verify

Check which backend tier `agent-runtime-cli` detects:

```bash
agent-runtime-cli agent-status
```

- **Tier 1 (`tier1_native`)**: `.agent.sock` is reachable and returns `compositor_instance_id` and compositor status.
- **Tier 2 (`tier2_stock`)**: `.agent.sock` is not enabled/reachable; `agent-runtime` uses the stock Hyprland fallback.

You can also inspect the service state and logs:

```bash
systemctl --user status agent-runtime.service
journalctl --user -u agent-runtime.service -n 50
```

## Uninstall and rollback

Stop and disable the user service, then remove the package:

```bash
systemctl --user disable --now agent-runtime.service
sudo pacman -Rns agent-runtime-git
```

If you enabled Tier 1, remove the four `enable_agent_*` flags (or set them back to `false`) in `hypr.lua` and reload/restart Hyprland to return to stock behavior.
