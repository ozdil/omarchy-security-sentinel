# Security Sentinel Hub - Unified Cyber Defense and Privacy Sentinel for Omarchy Linux

[![Version](https://img.shields.io/github/v/release/ozdil/omarchy-security-sentinel?style=for-the-badge)](https://github.com/ozdil/omarchy-security-sentinel/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/ozdil/omarchy-security-sentinel/rust.yml?branch=master&style=for-the-badge&label=CI)](https://github.com/ozdil/omarchy-security-sentinel/actions/workflows/rust.yml)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy_Me_A_Coffee-Support_Development-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/ozdil)

![Security Sentinel Preview](preview.png)

All-in-one native cyber defense, hardware integrity, and privacy sentinel plugin for Omarchy Linux.

Author: Ozan Özdil (ozdil)  
License: MIT  
Plugin ID: ozdil.security-sentinel  
Version: 2.0.0 ([changelog](CHANGELOG.md))

---

## Overview

Security Sentinel Hub unifies 11 Linux defense and privacy subsystems into a single high-performance native Rust daemon (`sentinel-engine`) with an integrated, theme-harmonized 4-tab Omarchy Quickshell dashboard.
Fully hardened with HANCORE Military-Grade Security Standards, providing kernel-level zero-trust policies, bounded IPC processes, real-time `inotify` FIM, and hardware integrity validation.

---

## What's New in 2.0.0

Major v2.0 upgrade (full list in [CHANGELOG.md](CHANGELOG.md)):

- **Real-Time `inotify` FIM**: zero-dependency Linux `inotify` wrapper multiplexed alongside kernel USB uevents via `poll(2)` for instant reaction on canary decoys, SSH configs, shell startup scripts, user unit files, Hyprland configs, autostart entries, Omarchy plugins, and the OmaBlock runtime bridge.
- **Persistence & Plugin Supply-Chain FIM**: SHA-256 baseline (`persistence_baseline.json`) monitoring SSH `authorized_keys`/`config` (`ProxyCommand`/`LocalCommand`/`PermitLocalCommand` anomalies), user units, Hyprland `exec`/`exec-once` directives, autostart entries, shell startup scripts, `/etc/ld.so.preload`, and Omarchy plugin manifests/QML entry points.
- **Kernel & Boot Hardening Studio**: deterministic 0–100 Host Hardening Score covering UEFI Secure Boot, TPM 2.0, LUKS/`dm-crypt`, 12 desktop-safe `/proc/sys` controls, kernel taint decoding, and firewall exposure, with reversible Polkit apply/rollback.
- **Process Lineage, `/memfd:`, C2 Correlation & Brute-Force Quarantine**: 6-hop parent lineage walking with cycle guard, fileless `/memfd:` detection, redacted `LD_PRELOAD` checks, suspicious browser/viewer child spawns, outbound C2 process owner correlation (including port 443/80), and `>= 5` failed-login remote IP quarantine.
- **SHA-256 Hash-Chained Incident Timeline & OmaBlock v2.0 Threat Bridge**: append-only deduplicated `incidents.jsonl` ledger with chain verification, Markdown/JSON forensic export, and safe read-only ingestion from OmaBlock v2.0 (`threat_events.jsonl` and `posture.json`).
- **OpSec Studio v2**: lossless WebP, SVG (blocks `<script`/`javascript:`), PDF (exact byte-length `xref`-safe scrubbing), and Wayland clipboard image scrubbing.
- **4-Tab Omarchy 4.6 UI**: Overview (11 modules), Timeline, Hardening & FIM, and OpSec Studio in both `Panel.qml` and standalone `qml/MainWindow.qml`.

### 1.6.0

Omarchy 4.6 / Qt 6.12 compatibility, vertical bar polish, and additional Rust security hardening (full list in [CHANGELOG.md](CHANGELOG.md)):

- Qualified all `Color.*` references via `qs.Commons as Commons`, standardized Omarchy 4.6 theme tokens, and added vertical bar support with a compact status dot and `barForeground`-tinted icon.
- Fixed `Theme.qml` color parsing (`Qt.color(...)` before channel access), added luminance-based light-theme detection, unified the Nerd Font family, and honored `XDG_STATE_HOME`.
- Updated `sentinel-dashboard` to preserve Omarchy/XDG/Wayland/locale variables across `env -i`, try `omarchy-shell ozdil.security-sentinel toggle` first, and support `--standalone` and `--cli`.
- Hardened USB hub interface rejection, dangling-symlink checks, private runtime canary storage, absolute tool paths with `--` separators, control-character sanitization, non-blocking bounded stdin writes, and `serde_json` output handling.

### 1.5.0

Fixes from a second full-stack analysis. Highlights (full list in [CHANGELOG.md](CHANGELOG.md)):

- CVE severities from `arch-audit` are read correctly, so a fixable critical advisory raises an alert again.
- A deleted tripwire canary is an alert, not silently re-created.
- USB Armor blocks without a password prompt a keystroke injector could dismiss; a failed block is retried and reported.
- The panel fails closed: a missing or broken engine shows "ENGINE OFFLINE", never "ALL SYSTEMS SECURE".
- Failed actions show the engine's reason; Freeze/Kill are pinned to the process the report showed.
- The OpSec scrubber also cleans progressive JPEGs and drops data after the image (phone MPF images, trailers).
- The package installs a plugin Omarchy actually finds (see Installation).

### 1.4.0

- Event-driven background monitor: USB hot-plug is checked within a second, not on the next 20 s poll.
- BadUSB fingerprints pin serial number and interface classes, so a cloned VID:PID with an added keyboard is caught.
- Real CVE data from the Arch Security Tracker via `arch-audit`.
- Every socket names its process and PID; the socket anomaly analyzer now runs.
- Privileged actions go through the shipped polkit policy; PIDs are signalled via pidfd.
- USB Armor no longer locks out your own keyboard and mouse after "Trust Devices".
- Failed toggles roll back instead of reporting success; destructive actions need a confirming click.
- Simpler, flat Omarchy-style panel and dashboard.

---

## Subsystems and Features

Each subsystem features an interactive inspection menu:

1. Network and Sockets Radar: Real-time socket monitoring (`/proc/net/tcp*`, `/proc/net/udp*`) reporting Listening versus Established sockets and detecting suspicious ports. Expands to display individual listening ports (`LISTEN :53`, `LISTEN :631`) and active sockets.
2. BadUSB Defense & Hardware Armor: Hardware HID device monitoring (`/sys/bus/usb/devices`), maintaining a local device-fingerprint baseline (`trusted_usb.json`, mode 0600: VID:PID, serial number and interface classes) so a device that clones a trusted ID but adds a keyboard interface is flagged the moment it is plugged in (kernel uevent, no 20 s polling gap) to alert against unauthorized Rubber Ducky and BadUSB keystroke injectors. Features an instant UI killswitch to toggle USB Armor lockdown.
3. CVE Vulnerability Radar: Matches installed packages against the Arch Security Tracker via `arch-audit` (CVE IDs, severity, fixed version; cached for 6 h) and lists pending updates via `checkupdates` (pacman-contrib). A critical advisory that already has a fix raises an alert.
4. Authentication Watch: Systemd journald and PAM audit monitoring unauthorized login and SSH authentication failures over a rolling 24-hour window.
5. Tripwire Canaries & Self-Defense: Honey-token canary files with SHA-256 baseline verification for ransomware and tampering early warning. Includes active self-integrity verification (Self-Exe SHA-256 hash checks) and Panic Blackout triggers.
6. DNS Leak Guard (DoT): Native integration with `/usr/bin/omarchy-dns`, featuring an interactive toggle to enable Cloudflare DNS-over-TLS (1.1.1.1, opportunistic mode in systemd-resolved). A custom resolver set with `omarchy dns Custom` is reported as such and never overwritten.
7. Ghost MAC (Wi-Fi Randomizer): NetworkManager integration (`nmcli`) featuring an interactive toggle enforcing per-connection randomized MAC addressing and triggering live interface re-association to cloak hardware vendor fingerprints.
8. Process Behavior Heuristics ("AI Behavioral Threat Shield"): rule-based scoring of every process: execution from writable paths such as `/tmp`, reverse-shell and miner command-line signatures, high-entropy arguments, and padded (over 64 KiB) command lines. There is no machine-learning model; the score and its reasons are shown per process, with Freeze/Kill actions.
9. Persistence & Plugin Supply-Chain FIM: SHA-256 baseline (`persistence_baseline.json`, mode 0600) monitoring SSH `authorized_keys`/`config`, user unit files, Hyprland `exec`/`exec-once` directives, autostart entries, shell startup scripts, `/etc/ld.so.preload`, and Omarchy plugin manifests/QML entry points.
10. Kernel & Boot Hardening Studio: deterministic 0–100 Host Hardening Score covering UEFI Secure Boot, TPM 2.0, LUKS/`dm-crypt`, 12 `/proc/sys` controls, kernel taint decoding, and firewall vs wildcard TCP listener exposure, with reversible Polkit apply/rollback (`--apply-hardening`, `--rollback-hardening`).
11. OpSec Metadata Studio v2: lossless in-memory JPEG, PNG, WebP, SVG (blocks active `<script`/`javascript:`), and PDF (`xref`-preserving `/Info` & XMP scrub) metadata stripper, plus Wayland clipboard image scrubbing (`--scrub-clipboard`).

---

## Requirements

- cargo and rustc (Rust toolchain, for building from source)
- polkit (privileged actions)
- libnotify (for desktop notifications via notify-send)
- networkmanager (nmcli, for MAC address management)
- systemd (journalctl, for authentication log monitoring; the user needs the `systemd-journal`, `wheel` or `adm` group to see system logs)
- nftables and iproute2 (network quarantine, blackout and socket sever)
- Optional: arch-audit (CVE data), pacman-contrib (`checkupdates`), zenity (file picker), wl-clipboard (clipboard scrubbing)

---

## Installation and Setup

### Why Building from Source is Required
Under the Omarchy Linux Security Standards (AGENTS.md Rule 5.3), precompiled binaries are strictly forbidden from Git repositories to guarantee user system integrity. Therefore, the native engine must be compiled from source on your local machine after adding the plugin.

### Step 1: Add the Plugin to Omarchy
```bash
omarchy plugin add https://github.com/ozdil/omarchy-security-sentinel.git
```

### Step 2: Build the Native Engine
Navigate to the plugin directory and compile the engine:
```bash
cd ~/.config/omarchy/plugins/ozdil.security-sentinel
cargo build --release --locked
install -m 755 target/release/sentinel-engine ./sentinel-engine
```

Actions on processes you do not own, USB blocking, sysctl hardening and the network killswitch need the root-owned engine and polkit policy (the package installs both). For a source install:
```bash
sudo install -Dm755 target/release/sentinel-engine /usr/bin/sentinel-engine
sudo install -Dm644 assets/io.omarchy.sentinel.policy /usr/share/polkit-1/actions/io.omarchy.sentinel.policy
```
Without them, monitoring works, but those actions fail with an explanation instead of falling back to a generic `pkexec kill`.

### Alternative: Arch package
`makepkg -si` with the shipped PKGBUILD installs the engine, the polkit policy and the plugin in `/usr/share/omarchy-security-sentinel`. Omarchy only loads plugins from your config, so link it in once:
```bash
ln -s /usr/share/omarchy-security-sentinel ~/.config/omarchy/plugins/ozdil.security-sentinel
omarchy plugin enable ozdil.security-sentinel
```

### Step 3: Add to Omarchy Shell Configuration
Add `ozdil.security-sentinel` to `bar.layout.right` in `~/.config/omarchy/shell.json`:
```json
{
  "id": "ozdil.security-sentinel"
}
```

### Step 4: Restart Shell
```bash
omarchy-restart-shell
```

---

## CLI Usage

The sentinel engine can be run directly from the command line:

```bash
# Output formatted status summary
sentinel-engine

# Run status check for bar widget
sentinel-engine --status

# Output machine-readable JSON telemetry (also syncs timeline & OmaBlock bridge)
sentinel-engine --json

# Background monitor (started by the panel): reacts to USB hot-plug and inotify FIM
sentinel-engine --daemon

# Incident timeline & forensic export
sentinel-engine --timeline
sentinel-engine --verify-timeline
sentinel-engine --export-report ~/Documents/sentinel-report.md

# Persistence baseline approval & kernel hardening
sentinel-engine --approve-persistence
sentinel-engine --apply-hardening
sentinel-engine --rollback-hardening

# Quarantine brute-force remote IP
sentinel-engine --quarantine-ip 203.0.113.42

# OpSec Studio v2 scrubbing
sentinel-engine --scrub-file ~/Downloads/photo.webp
sentinel-engine --scrub-clipboard
```

---

## Security and Architecture Standards

Security Sentinel Hub complies strictly with the Omarchy Linux Security Standards (AGENTS.md):
- Subprocess Isolation: Process executions run in isolated process groups (`cmd.process_group(0)`) with non-blocking I/O and strict monotonic deadlines.
- Least Privilege: Monitoring runs unprivileged in user space. Interventions that need root go through `pkexec` and the shipped polkit policy (`io.omarchy.sentinel.policy`), and the root-side helper re-validates every argument. Every action asks for the password each time (`auth_admin`, no 5-minute grace), except blocking a USB device: that only removes access, so the active session may do it without a prompt a BadUSB device could dismiss. Hubs are never blocked.
- State File Hardening: Baseline hashes and state files are written with POSIX mode 0600 permissions. Symlinks are rejected.
- Plain Text UI: All dynamic text rendered in QML components utilizes `textFormat: Text.PlainText` to prevent script and markup injection.

---

## Support & Sponsorship

If you find Security Sentinel Hub valuable and want to support independent Linux cyber defense:

<a href="https://buymeacoffee.com/ozdil" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" style="height: 50px !important;width: 180px !important;" ></a>

---

## License

MIT License. See [LICENSE](LICENSE) for details.
