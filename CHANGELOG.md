# Changelog

All notable changes to Security Sentinel are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-29

Major v2.0 release delivering real-time `inotify` FIM, Persistence & Plugin
supply-chain integrity monitoring, the Kernel & Boot Hardening Studio with
reversible Polkit sysctl profiles, process lineage & fileless `/memfd:`
heuristics, outbound C2 owner correlation, auth brute-force IP quarantine,
SHA-256 hash-chained incident timeline, read-only OmaBlock v2.0 threat bridge,
OpSec Studio v2 (WebP/SVG/PDF & Wayland clipboard scrubbing), and a 4-tab
Omarchy 4.6 UI.

### Added

- **Real-time `inotify` FIM (`src/inotify_watch.rs`)**: zero-dependency Linux
  `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` wrapper multiplexed alongside
  `UEventSocket` via `poll(2)` in `--daemon` for immediate response on canary
  decoys, SSH config, shell startup scripts, user unit files, Hyprland configs,
  autostart entries, Omarchy plugins, and the OmaBlock runtime bridge.
- **Persistence & Plugin Supply-Chain FIM (`persistence`)**: SHA-256 baseline
  (`persistence_baseline.json`, mode `0600`, `O_NOFOLLOW`) covering SSH
  `authorized_keys`/`config` (`ProxyCommand`/`LocalCommand`/`PermitLocalCommand`
  anomalies), user unit files, Hyprland configs (`exec`/`exec-once` highlights),
  desktop autostart files, shell startup files, `/etc/ld.so.preload`, and
  Omarchy plugin manifests/QML entry points, with `--approve-persistence`.
- **Kernel & Boot Hardening Studio (`hardening`)**: deterministic 0–100 Host
  Hardening Score evaluating UEFI Secure Boot, TPM 2.0, LUKS/`dm-crypt`, 12
  desktop-safe `/proc/sys` controls, `/proc/sys/kernel/tainted` decoding, and
  firewall vs wildcard TCP listener exposure. Adds reversible
  `apply-sysctl-hardening` / `rollback-sysctl-hardening` under the existing
  `--privileged-intervention` (`auth_admin`) Polkit helper, with user CLI flags
  `--apply-hardening` and `--rollback-hardening`.
- **Process Lineage, `/memfd:`, C2 Correlation & Brute-Force Quarantine**:
  walks `/proc/<pid>/stat` parent lineage up to 6 hops with cycle detection,
  flags `/memfd:` fileless execution, flags redacted `LD_PRELOAD` outside dev
  build tools, detects suspicious browser/viewer child spawns, correlates
  non-loopback `ESTABLISHED` sockets (any port including 443/80) with volatile
  or shell owners, and exposes `quarantinable_ips` (`>= 5` failures from a
  single remote IP) with `--quarantine-ip`.
- **SHA-256 Hash-Chained Incident Timeline & OmaBlock v2.0 Threat Bridge**:
  append-only, deduplicated, anchor-protected `incidents.jsonl` ledger with
  `--timeline`, `--verify-timeline`, and `--export-report <path>` (`.md` or
  `.json`). Safely consumes OmaBlock v2.0 `threat_events.jsonl` and
  `posture.json` (`O_NOFOLLOW | O_NONBLOCK`, `st_uid == geteuid()`, bounded
  reads) and annotates `dns` when `doh_dot_safe` is active.
- **OpSec Studio v2**: lossless WebP (`EXIF`/`XMP ` removal + `VP8X` flag
  clearing), SVG (blocks `<script`/`javascript:`, strips `<metadata>`, comments,
  and `inkscape:*`/`sodipodi:*` attributes), PDF (exact byte-length `/Info` and
  XMP scrubbing preserving `xref` offsets), `--scrub-file`, and Wayland
  clipboard image scrubbing via `--scrub-clipboard`.
- **4-Tab UI v2.0 (`Panel.qml`, `qml/MainWindow.qml`)**: Overview (11
  modules), Timeline (`CHAIN VERIFIED`/`CHAIN TAMPERED` + filters + export),
  Hardening & FIM (12 sysctl controls, Apply/Rollback, Approve Baseline,
  Quarantine IP), and OpSec Studio (drop zone + file/Downloads/clipboard).

## [1.6.0] - Unreleased

Omarchy 4.6 / Qt 6.12 compatibility, vertical bar support, standalone theme
and launcher improvements, and additional Rust hardening.

### Fixed

- **Omarchy 4.6 / Qt 6.12 (`Panel.qml`)**: qualified all `Color.*` lookups via
  `import qs.Commons as Commons`, standardized theme tokens (`vertical`,
  `barSize`, `foreground`, `accent`, `urgent`, `warning`, `textSecondary`,
  `textTertiary`, `subtleFill`, `hoverFill`, `selectedFill`, `fontFamily`),
  removed hardcoded modal backdrop colors, switched the fallback manifest path
  to `XDG_CONFIG_HOME` / `HOME`, and stopped `toggleUsbArmorProc` on teardown.
- **Vertical bar & panel polish**: added vertical bar sizing (`root.vertical` /
  `root.barSize`), hid horizontal text badges on vertical bars in favor of a
  compact status dot and `root.barForeground`-tinted shield icon, wrapped the
  subsystem list and About modal in scrollable `Flickable` views, added empty
  and retry states, enforced `https://`-only URL opening, and updated About
  copy and metadata fallback to English / `1.6.0`.
- **Standalone UI (`qml/*`)**: fixed the `Theme.qml` `Qt.rgba` string-channel
  bug via `Qt.color(...)` with `try/catch`, added luminance-based light-theme
  detection when `mode` is absent, unified the font family to
  `"JetBrainsMono Nerd Font"`, respected `XDG_STATE_HOME`, added process
  cleanup, `stderr` error display, hover/empty states, and overflow clipping in
  `MainWindow.qml`, and refreshed telemetry when `shell.qml` becomes visible.
- **Launcher (`sentinel-dashboard`)**: preserved `OMARCHY_PATH`, XDG paths,
  Wayland/Display/D-Bus/Hyprland, `QT_QPA_PLATFORM`, and locale variables
  across `env -i`; tried `omarchy-shell ozdil.security-sentinel toggle` first
  before `quickshell ipc call`; and added explicit `--standalone` support.

### Security

- Rejected USB interface nodes (`:` in bus IDs) in `kernel_deauth_usb` /
  `kernel_reauth_usb` so hub interfaces cannot bypass hub protection, and
  detected hubs by interface class `09` as well as `bDeviceClass`.
- Moved the default tripwire decoy canary out of shared `/tmp` into
  `$XDG_RUNTIME_DIR/omarchy-security-sentinel/` (falling back to the state
  directory), used `symlink_metadata` instead of `exists()` to catch dangling
  symlinks across state, tripwire, USB Armor, and forensic paths, tightened
  ownership/mode checks on atomic writes and `armor_lock`, and eliminated
  remaining TOCTOU checks on the blackout marker.
- Used absolute binary paths (`omarchy-dns`, `nmcli`,
  `omarchy-notification-send`, `notify-send`), added `--` argument separators
  for connection names and notification text, fixed `\\` unescaping in
  `nmcli -t` connection parsing, required absolute `HOME` for
  `scrub_downloads`, sanitized control characters in process anomalies,
  `checkupdates` lines, and journal entries, required trailing slashes on
  `/tmp/`, `/dev/shm/`, and `/var/tmp/` execution checks, made
  `run_cmd_write_stdin_bounded` non-blocking with deadline polling, avoided
  signalling reaped PGIDs, captured truncated cmdline prefixes in forensics,
  and replaced manual JSON formatting and serialization `.unwrap()` calls in
  `main.rs` with safe `serde_json` handling.

### Changed

- Updated `manifest.json` (`1.6.0`, `activation: "on-demand"`, complete
  `barWidget` metadata, removed self-declared `verified` flag), `Cargo.toml`,
  `PKGBUILD`, `README.md`, and `README.tr.md`, and tightened `shellcheck` in
  CI.

## [1.5.0] - Unreleased

Fixes from a second full-stack analysis (engine, panel, dashboard,
packaging), plus the follow-ups to the review of the 1.4.0 hardening work.

### Security

- **CVE radar**: `arch-audit` prints severities as "High risk", which were
  all parsed as Unknown, so a fixable critical or high advisory never raised
  the module. Severities are read correctly; the cache file is versioned.
- **Tripwire**: a deleted `canary.token` or `canary.sha256` was re-created
  and reported intact, so rename-then-delete ransomware passed. Once armed,
  a missing canary is an ALERT; only "Reset canaries" re-creates it. The
  `/tmp` decoy is per user and created with `O_EXCL`.
- **USB Armor**: blocking needed a polkit prompt the BadUSB device itself
  could dismiss with Esc, and the cancel was remembered until replug. Blocks
  now use their own polkit action (`io.omarchy.sentinel.usb-block`) that the
  active session may run without a password; it refuses hubs. A failed
  block is retried after 60 s and shown as an ALERT.
- **Polkit**: `auth_admin_keep` became `auth_admin` on every action, so one
  approval no longer allows five minutes of prompt-free root actions.
  Re-enabling a blocked USB device has its own action.
- **No generic `pkexec kill`**: without the packaged helper, signalling
  another user's process fails with an explanation instead of a prompt that
  names no process and could hit a reused PID.
- **PID reuse**: reports carry each flagged process's start time and the
  panel and dashboard pass `<pid>:<start_time>`, so Freeze/Kill from a
  report up to a minute old refuse a different process.
- **Dashboard**: process names (settable by any local process) were shown
  as StyledText; every dashboard text is plain text now.
- **Hiding from the analyzer**: a command line padded past 64 KiB was
  blanked and scored 0; it is now analysed and the padding itself scored.
- **OpSec scrubber**: metadata between the scans of a progressive JPEG and
  everything after the end of the image (phone MPF images with their own
  EXIF/GPS, vendor trailers) survived cleaning; both are removed now.

### Fixed

- The panel and dashboard fail closed: they start as "ENGINE OFFLINE /
  UNKNOWN", show why a report is missing or invalid, and mark a report older
  than 90 s as stale. They used to show "ALL SYSTEMS SECURE" in all of
  these cases.
- Reports over 128 KiB were cut before `JSON.parse`, always failed, and the
  rewrite of the cache started back-to-back full scans. The engine now
  caps the report (16 flagged processes, 512-char command lines) and the UI
  no longer rescans on an invalid cache.
- Failed actions exit non-zero and the UI shows the engine's message.
- USB Armor's summary and notification count the devices the kernel
  reports blocked, not the ones a block was attempted on. An untrusted
  non-HID device (for example a USB DAC) is a WARNING, not CRITICAL.
- A scan can no longer overwrite the baseline that "Trust Devices" just
  saved; `--trust-all-usb` reports a save error.
- An unreadable `/proc/net` table or an invisible system journal is a
  warning, not "verified clean".
- Lost uevents (socket buffer overflow) trigger a USB rescan, and a burst
  of events delays it by at most 3 s.
- Ghost MAC handles SSIDs with a colon and treats `stable` MACs as
  randomized; DNS reports an `omarchy dns Custom` resolver and the toggle
  no longer replaces it with Cloudflare.
- An empty or relative `XDG_STATE_HOME` no longer puts state files in the
  working directory.
- `kernel_capabilities` is probed instead of a fixed list; `timestamp` is a
  real RFC 3339 time.
- Toggles show progress and are no longer flipped back by a report built
  before they finished.
- `sentinel-dashboard` brings the open window forward instead of starting a
  new instance on every click, and keeps the D-Bus session address.

### Packaging

- The PKGBUILD builds from the release tag in `$srcdir` (it built the
  caller's checkout via `$startdir`), installs the LICENSE and the missing
  dependencies, and puts the plugin in `/usr/share/omarchy-security-sentinel`
  with instructions to link it into `~/.config/omarchy/plugins`. The old
  location was never scanned by Omarchy.
- CI: CodeQL analyses Rust, and a new job lints the QML, the shell scripts
  and the PKGBUILD.

### Fixed

- **Immune processes**: a protected name such as `sshd` now only counts when
  the process runs the executable that daemon ships as. Before, any program
  under `/usr/` qualified, so a script run by `/usr/bin/python3` that renamed
  itself to `sshd` could not be frozen or terminated. Daemons still running
  from a binary replaced by a package upgrade keep their immunity.
- **Signals after a password prompt**: freeze, terminate and resume pass the
  process start time to the root-side helper along with the PID. If the
  process exits and its PID is reused while polkit asks for the password,
  the helper refuses instead of signalling the unrelated new process.
- **Blackout status**: the dashboard no longer presents the panic blackout as
  engaged when that is only inferred from Sentinel's own marker file (for
  example after root cleared the table). It shows "blackout unconfirmed".
  The report and `--blackout-status` gained a `confirmed` field.
- **Authentication Watch**: a journal query that fails or times out now
  reports a warning ("Auth logs unavailable") instead of SECURE, and the
  query no longer shares its deadline with the version probe.

### Changed

- CI actions are pinned to commit SHAs, with the Rust toolchains passed as
  explicit inputs.
- The USB Armor decisions (corrupt baseline, hubs, already-blocked devices,
  keeping unplugged devices when trusting) are covered by unit tests.

## [1.4.0] - 2026-10-16

This release comes out of a full-stack security audit of the engine, the
panel and the packaging. It fixes several cases where the plugin reported
"secure" while it was not, moves every privileged action behind the shipped
polkit policy, and replaces polling with an event-driven background monitor.

### Added

- **Background monitor** (`sentinel-engine --daemon`): reacts to USB
  hot-plug through kernel uevents within about a second instead of the next
  20 s poll, and publishes a cached report to
  `$XDG_RUNTIME_DIR/omarchy-security-sentinel/report.json` (0600). The panel
  starts it; it stays in the graphical session so polkit `allow_active` works.
- **Real CVE data**: the CVE radar matches installed packages against the
  Arch Security Tracker via `arch-audit` (CVE IDs, severity, fixed version,
  cached for 6 h). A critical advisory with a released fix raises an alert.
- **Socket attribution**: every listening and connected socket names its
  process and PID. Real IPv6 addresses are shown, and the socket analyzer
  (rogue sshd, nc/socat listeners, plaintext services) now actually runs.
- **BadUSB fingerprints**: the trust baseline (`trusted_usb.json` v2) pins
  serial number and interface classes, not just VID:PID, so a device that
  clones a trusted ID but adds a keyboard interface is caught. Old baselines
  are upgraded in place.
- **Confirmations**: Freeze, Kill and Panic Blackout need a second click,
  and the armed button names its target.
- CI workflow: `cargo fmt`, `clippy -D warnings`, tests and an MSRV 1.88
  build on every push.

### Fixed

- Privilege escalation goes through a root-side helper mode, so `pkexec`
  runs `/usr/bin/sentinel-engine` and the shipped polkit actions and messages
  apply. No more `sh -c` in privileged paths; every argument is re-validated
  as root.
- Freeze, terminate and thaw signal through a pidfd, so a recycled PID is
  never hit. A process renamed to `sshd` or `Hyprland` is no longer immune.
- CLI arguments are dispatched on the first argument only, so a file name
  passed to `--clean-files` cannot trigger another command.
- Network quarantine is one idempotent nftables transaction covering both
  directions; socket sever only targets connected sockets and checks the
  result.
- Toggles (Ghost MAC, DNS, USB Armor) report failure and the panel rolls
  the switch back, instead of always announcing success.
- The CVE radar reports a warning when `checkupdates` or `arch-audit` fails,
  instead of "up to date".
- Auth watch filters in journald, so the 24 h window is really covered.
- The JPEG metadata scrubber keeps colour profiles and refuses malformed
  files instead of overwriting the original with a truncated copy.
- Perl and Ruby reverse-shell signatures could never match; they do now.
- Forensic evidence JSON is built with serde instead of string splicing.
- USB Armor no longer strands trusted devices:
  - a corrupt baseline does not de-authorize every device;
  - hubs are never auto-blocked (that cut off the keyboard behind them);
  - "Trust Devices" re-enables blocked devices, waits for them, then trusts
    the full set;
  - identical units (two hubs, two receivers) both stay trusted;
  - root hub interfaces are read under their real sysfs names;
  - entries recorded with an empty interface set are re-learned;
  - a declined block prompt is remembered until the device is replugged,
    so pkexec is not raised on every scan.
- USB product strings are sanitized and all dynamic panel text is plain
  text.

### Changed

- Panel and dashboard follow the Omarchy look: flat rows, square corners,
  theme colours, plain-text verdicts, no duplicate buttons, shorter labels.
  Notifications use short plain sentences.
- The engine is split into one module per subsystem; statuses are typed
  enums. The JSON read by the panel is unchanged.

## [1.3.2]

- Sanitized USB product strings, private state storage for the network
  blackout, SECURITY.md and CodeQL workflow.

## [1.3.1]

- Fixed the USB Armor toggle and the sysfs write permissions for BadUSB
  de-authorization.

## [1.3.0]

- Kernel defense actions, keyboard navigation and documentation.

[1.4.0]: https://github.com/ozdil/omarchy-security-sentinel/releases/tag/v1.4.0
