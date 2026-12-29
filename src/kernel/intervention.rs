use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::subproc::{run_cmd_bounded, run_cmd_bounded_status, run_cmd_write_stdin_bounded};

const O_NOFOLLOW: i32 = 0o400000;

const SIGKILL: i32 = 9;
const SIGTERM: i32 = 15;
const SIGCONT: i32 = 18;
const SIGSTOP: i32 = 19;

const ESRCH: i32 = 3;
const ENOSYS: i32 = 38;

// Generic syscall table numbers (identical on x86_64 and aarch64)
const SYS_PIDFD_SEND_SIGNAL: i64 = 424;
const SYS_PIDFD_OPEN: i64 = 434;

const PKEXEC: &str = "/usr/bin/pkexec";
const NFT: &str = "/usr/bin/nft";

/// The packaged, root-owned engine that the shipped polkit policy
/// (`io.omarchy.sentinel.*`) authorizes. Privileged operations are routed through it.
pub const PRIVILEGED_ENGINE: &str = "/usr/bin/sentinel-engine";
/// CLI flag for the `io.omarchy.sentinel.intervention` polkit action.
pub const PRIVILEGED_INTERVENTION_FLAG: &str = "--privileged-intervention";
/// CLI flag for the `io.omarchy.sentinel.network` polkit action.
pub const PRIVILEGED_NETWORK_FLAG: &str = "--privileged-network";
/// CLI flag for `io.omarchy.sentinel.usb-block`: de-authorizing a device only ever
/// removes access, so the active session may do it without a password prompt that
/// a keystroke injector could simply dismiss.
pub const PRIVILEGED_USB_BLOCK_FLAG: &str = "--privileged-usb-block";
/// CLI flag for `io.omarchy.sentinel.usb-trust` (re-authorizing a blocked device).
pub const PRIVILEGED_USB_TRUST_FLAG: &str = "--privileged-usb-trust";

/// Generous deadline for anything that may wait on a polkit password prompt.
const PKEXEC_TIMEOUT: Duration = Duration::from_secs(120);

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn getuid() -> u32;
    fn close(fd: i32) -> i32;
    fn syscall(num: i64, ...) -> i64;
}

static PRIVILEGED_MODE: AtomicBool = AtomicBool::new(false);

/// Marks this process as the root-side polkit helper. In this mode no further
/// escalation is attempted and nothing is written to (root's) state directory.
pub fn enter_privileged_mode() {
    PRIVILEGED_MODE.store(true, Ordering::SeqCst);
}

fn in_privileged_mode() -> bool {
    PRIVILEGED_MODE.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterventionResult {
    pub success: bool,
    pub action: String,
    pub target: String,
    pub message: String,
    pub timestamp: u64,
}

impl InterventionResult {
    pub fn ok(action: &str, target: &str, msg: &str) -> Self {
        Self {
            success: true,
            action: action.to_string(),
            target: target.to_string(),
            message: msg.to_string(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }

    pub fn err(action: &str, target: &str, msg: &str) -> Self {
        Self {
            success: false,
            action: action.to_string(),
            target: target.to_string(),
            message: msg.to_string(),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        }
    }
}

/// Reads a procfs attribute file with strict take(MAX + 1) buffer ceiling
fn read_proc_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut file =
        File::open(path).map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let mut buf = Vec::new();
    let mut handle = (&mut file).take((max_bytes + 1) as u64);
    handle
        .read_to_end(&mut buf)
        .map_err(|e| format!("Read failed on {}: {}", path.display(), e))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "File {} exceeded limit of {} bytes",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Privilege escalation
// ---------------------------------------------------------------------------

/// True when the packaged engine exists as a root-owned regular file that only root
/// can modify, so handing it to pkexec cannot run user-controlled code as root.
fn trusted_privileged_engine() -> bool {
    match std::fs::symlink_metadata(PRIVILEGED_ENGINE) {
        Ok(meta) => meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
        Err(_) => false,
    }
}

/// Whether root actions can go through the packaged, policy-gated helper.
pub fn privileged_helper_available() -> bool {
    Path::new(PKEXEC).exists() && trusted_privileged_engine()
}

/// Re-runs one operation as root through `pkexec /usr/bin/sentinel-engine <flag> <args>`,
/// which matches the shipped polkit actions (custom message, `auth_admin`; USB blocks need no prompt).
/// Returns `None` when the helper is unavailable so callers can use the legacy path.
fn escalate_via_helper(flag: &str, args: &[&str]) -> Option<InterventionResult> {
    if in_privileged_mode() || !Path::new(PKEXEC).exists() || !trusted_privileged_engine() {
        return None;
    }
    let mut argv = vec![PRIVILEGED_ENGINE, flag];
    argv.extend_from_slice(args);
    let deadline = Instant::now() + PKEXEC_TIMEOUT;
    let action = format!(
        "{} {}",
        flag.trim_start_matches('-'),
        args.first().unwrap_or(&"")
    );
    // Report the PID alone, not the `<pid>:<starttime>` identity passed to the helper
    let target = args
        .get(1)
        .map(|a| a.split(':').next().unwrap_or(a))
        .unwrap_or("");
    match run_cmd_bounded_status(PKEXEC, &argv, &[], deadline, 16384) {
        Some((_, out)) => Some(
            serde_json::from_slice::<InterventionResult>(&out).unwrap_or_else(|_| {
                InterventionResult::err(
                    &action,
                    target,
                    "Privileged helper failed or authentication was cancelled",
                )
            }),
        ),
        None => Some(InterventionResult::err(
            &action,
            target,
            "Privileged helper timed out waiting for authentication",
        )),
    }
}

/// Legacy escalation for source installs without a root-owned `/usr/bin/sentinel-engine`:
/// pkexec runs the system tool directly (generic polkit prompt).
fn legacy_pkexec(argv: &[&str], stdin: Option<&[u8]>) -> bool {
    if in_privileged_mode() || !Path::new(PKEXEC).exists() {
        return false;
    }
    let deadline = Instant::now() + PKEXEC_TIMEOUT;
    match stdin {
        Some(data) => run_cmd_write_stdin_bounded(PKEXEC, argv, &[], data, deadline),
        None => run_cmd_bounded(PKEXEC, argv, &[], deadline, 16384).is_some(),
    }
}

// ---------------------------------------------------------------------------
// Process signalling (pidfd)
// ---------------------------------------------------------------------------

/// A pidfd pins the exact process that was validated: if it exits and the PID is
/// reused before the signal is sent, the kernel returns ESRCH instead of signalling
/// the unrelated new process.
struct ProcessHandle {
    pid: i32,
    pidfd: Option<i32>,
}

impl ProcessHandle {
    /// Must be called *before* inspecting /proc/<pid>, so the checks and the signal
    /// are guaranteed to refer to the same process.
    fn open(pid: i32) -> Self {
        // SAFETY: pidfd_open(pid, flags=0) takes two integer arguments and returns a new fd or -1.
        let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as i64, 0i64) };
        Self {
            pid,
            pidfd: if fd >= 0 { Some(fd as i32) } else { None },
        }
    }

    /// Sends `sig`; returns the errno on failure.
    fn signal(&self, sig: i32) -> Result<(), i32> {
        let ret = match self.pidfd {
            // SAFETY: valid pidfd owned by self; info=NULL and flags=0 are permitted.
            Some(fd) => unsafe {
                syscall(SYS_PIDFD_SEND_SIGNAL, fd as i64, sig as i64, 0i64, 0i64)
            },
            // SAFETY: plain kill(2) fallback for kernels without pidfd (< 5.3)
            None => unsafe { kill(self.pid, sig) as i64 },
        };
        if ret == 0 {
            return Ok(());
        }
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if errno == ENOSYS && self.pidfd.is_some() {
            // SAFETY: as above
            if unsafe { kill(self.pid, sig) } == 0 {
                return Ok(());
            }
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        Err(errno)
    }

    fn is_alive(&self) -> bool {
        self.signal(0).is_ok()
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if let Some(fd) = self.pidfd {
            // SAFETY: fd was returned by pidfd_open and is closed exactly once.
            unsafe {
                close(fd);
            }
        }
    }
}

/// Immune critical system processes: each `comm` name with the executables that may
/// legitimately carry it. Paths are as /proc/<pid>/exe resolves them on Arch (where
/// /bin, /sbin and /usr/sbin are symlinks into /usr/bin); the other spellings cover
/// distributions that keep separate directories.
const IMMUNE_PROCESSES: &[(&str, &[&str])] = &[
    (
        "systemd",
        &["/usr/lib/systemd/systemd", "/lib/systemd/systemd"],
    ),
    (
        "systemd-journal",
        &[
            "/usr/lib/systemd/systemd-journald",
            "/lib/systemd/systemd-journald",
        ],
    ),
    (
        "systemd-logind",
        &[
            "/usr/lib/systemd/systemd-logind",
            "/lib/systemd/systemd-logind",
        ],
    ),
    (
        "systemd-udevd",
        &[
            "/usr/lib/systemd/systemd-udevd",
            "/lib/systemd/systemd-udevd",
            // systemd-udevd is a symlink to udevadm, which /proc/<pid>/exe resolves
            "/usr/bin/udevadm",
            "/bin/udevadm",
        ],
    ),
    (
        "polkitd",
        &["/usr/lib/polkit-1/polkitd", "/usr/libexec/polkitd"],
    ),
    ("dbus-daemon", &["/usr/bin/dbus-daemon", "/bin/dbus-daemon"]),
    ("dbus-broker", &["/usr/bin/dbus-broker"]),
    ("Hyprland", &["/usr/bin/Hyprland", "/usr/bin/hyprland"]),
    ("waybar", &["/usr/bin/waybar"]),
    ("quickshell", &["/usr/bin/quickshell", "/usr/bin/qs"]),
    ("sshd", &["/usr/bin/sshd", "/usr/sbin/sshd"]),
    ("sentinel-engine", &[PRIVILEGED_ENGINE]),
];

/// Executables allowed to carry an immune `comm` name, or `None` if it is not immune.
fn immune_executables(comm: &str) -> Option<&'static [&'static str]> {
    IMMUNE_PROCESSES
        .iter()
        .find(|(name, _)| *name == comm)
        .map(|(_, exes)| *exes)
}

/// Returns the process name if the target is an immune critical system process.
///
/// `comm` alone is attacker-controlled (any process can rename itself to "sshd" via
/// prctl(PR_SET_NAME) or argv[0]), and so is the interpreter it runs under
/// (/usr/bin/python3 is a trusted system file too). A name match therefore only
/// grants immunity when the executable is the one that daemon ships as. If the exe
/// link is unreadable (foreign-owned or root process), the name match is honoured
/// conservatively.
fn immune_process_name(proc_dir: &Path) -> Option<String> {
    let comm_bytes = read_proc_bounded(&proc_dir.join("comm"), 256).ok()?;
    let comm = String::from_utf8_lossy(&comm_bytes).trim().to_string();
    let expected = immune_executables(&comm)?;
    match std::fs::read_link(proc_dir.join("exe")) {
        Ok(exe) => {
            if is_expected_executable(&exe.to_string_lossy(), expected) {
                Some(comm)
            } else {
                None
            }
        }
        Err(_) => Some(comm),
    }
}

/// True when `exe` (as read from /proc/<pid>/exe) is one of `expected`.
///
/// A daemon still running from a binary that a package upgrade replaced reads as
/// "<path> (deleted)". It keeps its immunity: only root can create or replace files
/// at these system paths, so the original path still identifies the program.
fn is_expected_executable(exe: &str, expected: &[&str]) -> bool {
    let path = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    expected.contains(&path)
}

/// Shared safety gate for freeze/terminate: refuses init, kernel threads and immune
/// system daemons. Returns the error message on refusal.
fn validate_signal_target(pid: i32, verb: &str) -> Result<(), String> {
    if pid <= 2 {
        return Err(format!(
            "Refusing to {} system init or kernel thread manager (PID <= 2)",
            verb
        ));
    }
    let proc_path = format!("/proc/{}", pid);
    let proc_dir = Path::new(&proc_path);
    if !proc_dir.exists() {
        return Err("Target PID does not exist".to_string());
    }
    if let Ok(cmd) = read_proc_bounded(&proc_dir.join("cmdline"), 65536) {
        if cmd.is_empty() {
            return Err(format!(
                "Refusing to {} core kernel thread (empty cmdline)",
                verb
            ));
        }
    }
    if let Some(comm) = immune_process_name(proc_dir) {
        return Err(format!(
            "Refusing to {} immune critical system process '{}'",
            verb, comm
        ));
    }
    Ok(())
}

/// Kernel start time of a process (field 22 of /proc/<pid>/stat, in clock ticks since
/// boot). A PID and its start time together identify one process: a recycled PID
/// always has a later start time.
fn proc_start_time(pid: i32) -> Option<u64> {
    let stat = read_proc_bounded(Path::new(&format!("/proc/{}/stat", pid)), 4096).ok()?;
    parse_start_time(&String::from_utf8_lossy(&stat))
}

/// Parses the start time out of a /proc/<pid>/stat line. `comm` (field 2) may contain
/// spaces and parentheses, so fields are counted from its last closing parenthesis.
fn parse_start_time(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // Fields after comm start at field 3 (state); starttime is field 22
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Encodes a process identity for the root-side helper as `<pid>:<starttime>`.
fn identity_arg(pid: i32, start: u64) -> String {
    format!("{}:{}", pid, start)
}

/// Parses a `<pid>:<starttime>` identity passed to the root-side helper.
fn parse_identity_arg(arg: &str) -> Option<(i32, u64)> {
    let (pid, start) = arg.trim().split_once(':')?;
    Some((pid.parse().ok()?, start.parse().ok()?))
}

/// Opens the target, runs the safety gate and pins its identity. When `expected_start`
/// is set (root-side helper), the PID must still belong to the process the user
/// approved; a PID recycled during the password prompt is refused.
fn pin_signal_target(
    pid: i32,
    verb: &str,
    expected_start: Option<u64>,
) -> Result<(ProcessHandle, u64), String> {
    let handle = ProcessHandle::open(pid);
    validate_signal_target(pid, verb)?;
    let start = proc_start_time(pid).ok_or_else(|| "Target PID does not exist".to_string())?;
    if let Some(expected) = expected_start {
        if expected != start {
            return Err(
                "Target process changed while waiting for authentication; refusing to signal its replacement"
                    .to_string(),
            );
        }
    }
    Ok((handle, start))
}

/// Freezes a suspect process at kernel level (SIGSTOP / 19).
/// Unlike SIGKILL, freezing suspends execution immediately without destroying
/// the memory state or socket descriptors, enabling forensic acquisition.
pub fn kernel_freeze_process(pid: i32) -> InterventionResult {
    freeze_process(pid, None)
}

/// Like [`kernel_freeze_process`], but refuses when the PID no longer has the start
/// time the UI saw in its report (the process exited and the PID was reused).
pub fn kernel_freeze_pinned(pid: i32, start: Option<u64>) -> InterventionResult {
    freeze_process(pid, start)
}

/// Like [`kernel_terminate_process`], pinned to a start time when one is given.
pub fn kernel_terminate_pinned(pid: i32, start: Option<u64>) -> InterventionResult {
    terminate_process(pid, start)
}

/// Like [`kernel_thaw_process`], pinned to a start time when one is given.
pub fn kernel_thaw_pinned(pid: i32, start: Option<u64>) -> InterventionResult {
    thaw_process(pid, start)
}

/// Parses a CLI process target: `<pid>` or `<pid>:<starttime>`.
pub fn parse_process_target(arg: &str) -> Option<(i32, Option<u64>)> {
    match parse_identity_arg(arg) {
        Some((pid, start)) => Some((pid, Some(start))),
        None => arg.trim().parse().ok().map(|pid| (pid, None)),
    }
}

/// Signals are never sent through a generic `pkexec /usr/bin/kill <pid>`: that
/// prompt does not show which process it is for, and the bare PID could be reused
/// while it is open. Without the packaged helper, only own processes can be signalled.
const NO_HELPER_FOR_SIGNALS: &str = "Permission denied. Signalling processes of other users needs the packaged root-owned /usr/bin/sentinel-engine and its polkit policy";

/// Kernel start time of a process, for the report (see `proc_start_time`).
pub fn process_start_time(pid: i32) -> Option<u64> {
    proc_start_time(pid)
}

fn freeze_process(pid: i32, expected_start: Option<u64>) -> InterventionResult {
    let pid_str = pid.to_string();
    if pid <= 2 {
        return InterventionResult::err(
            "kernel_freeze",
            &pid_str,
            "Refusing to freeze system init or kernel thread manager (PID <= 2)",
        );
    }
    let (handle, start) = match pin_signal_target(pid, "freeze", expected_start) {
        Ok(pinned) => pinned,
        Err(msg) => return InterventionResult::err("kernel_freeze", &pid_str, &msg),
    };

    match handle.signal(SIGSTOP) {
        Ok(()) => {
            capture_forensic_evidence(pid);
            return InterventionResult::ok(
                "kernel_freeze",
                &pid_str,
                &format!(
                    "Process {} successfully frozen at kernel level (SIGSTOP) with forensic hash capture",
                    pid
                ),
            );
        }
        Err(ESRCH) => {
            return InterventionResult::err(
                "kernel_freeze",
                &pid_str,
                "Target process exited before it could be frozen",
            );
        }
        Err(_) => {}
    }

    // Permission denied: escalate
    if let Some(res) = escalate_via_helper(
        PRIVILEGED_INTERVENTION_FLAG,
        &["stop", &identity_arg(pid, start)],
    ) {
        if res.success {
            capture_forensic_evidence(pid);
        }
        return res;
    }
    InterventionResult::err("kernel_freeze", &pid_str, NO_HELPER_FOR_SIGNALS)
}

/// Terminates a malicious or uncooperative process at kernel level.
/// Sends SIGTERM (15) first, followed by SIGKILL (9) to ensure full eradication.
pub fn kernel_terminate_process(pid: i32) -> InterventionResult {
    terminate_process(pid, None)
}

fn terminate_process(pid: i32, expected_start: Option<u64>) -> InterventionResult {
    let pid_str = pid.to_string();
    if pid <= 2 {
        return InterventionResult::err(
            "kernel_terminate",
            &pid_str,
            "Refusing to terminate system init or kernel thread manager (PID <= 2)",
        );
    }
    let (handle, start) = match pin_signal_target(pid, "terminate", expected_start) {
        Ok(pinned) => pinned,
        Err(msg) => return InterventionResult::err("kernel_terminate", &pid_str, &msg),
    };

    match handle.signal(SIGTERM) {
        Ok(()) => {
            // Give the process a brief chance to exit cleanly, then make sure it is gone.
            // The pidfd guarantees the SIGKILL cannot hit a recycled PID.
            for _ in 0..10 {
                if !handle.is_alive() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if handle.is_alive() {
                let _ = handle.signal(SIGKILL);
            }
            return InterventionResult::ok(
                "kernel_terminate",
                &pid_str,
                &format!(
                    "Process {} terminated via kernel signal (SIGTERM/SIGKILL)",
                    pid
                ),
            );
        }
        Err(ESRCH) => {
            return InterventionResult::err(
                "kernel_terminate",
                &pid_str,
                "Target process exited before it could be terminated",
            );
        }
        Err(_) => {}
    }

    if let Some(res) = escalate_via_helper(
        PRIVILEGED_INTERVENTION_FLAG,
        &["terminate", &identity_arg(pid, start)],
    ) {
        return res;
    }
    InterventionResult::err("kernel_terminate", &pid_str, NO_HELPER_FOR_SIGNALS)
}

/// Thaws (resumes) a previously frozen process (SIGCONT / 18).
pub fn kernel_thaw_process(pid: i32) -> InterventionResult {
    thaw_process(pid, None)
}

fn thaw_process(pid: i32, expected_start: Option<u64>) -> InterventionResult {
    let pid_str = pid.to_string();
    if pid <= 2 {
        return InterventionResult::err("kernel_thaw", &pid_str, "Invalid PID (<= 2)");
    }

    let handle = ProcessHandle::open(pid);
    // The root helper must not resume an immune process someone else stopped
    if let Err(msg) = validate_signal_target(pid, "resume") {
        return InterventionResult::err("kernel_thaw", &pid_str, &msg);
    }
    let start = match proc_start_time(pid) {
        Some(start) => start,
        None => {
            return InterventionResult::err("kernel_thaw", &pid_str, "Target PID does not exist")
        }
    };
    if expected_start.is_some_and(|expected| expected != start) {
        return InterventionResult::err(
            "kernel_thaw",
            &pid_str,
            "Target process changed while waiting for authentication; refusing to signal its replacement",
        );
    }

    match handle.signal(SIGCONT) {
        Ok(()) => {
            return InterventionResult::ok(
                "kernel_thaw",
                &pid_str,
                &format!("Process {} resumed (SIGCONT)", pid),
            );
        }
        Err(ESRCH) => {
            return InterventionResult::err("kernel_thaw", &pid_str, "Target PID does not exist")
        }
        Err(_) => {}
    }

    // A process frozen through pkexec is root-owned or foreign; resuming needs the same rights
    if let Some(res) = escalate_via_helper(
        PRIVILEGED_INTERVENTION_FLAG,
        &["continue", &identity_arg(pid, start)],
    ) {
        return res;
    }
    InterventionResult::err("kernel_thaw", &pid_str, NO_HELPER_FOR_SIGNALS)
}

// ---------------------------------------------------------------------------
// Sockets
// ---------------------------------------------------------------------------

/// Counts connected (non-listening) TCP sockets matching an `ss` filter expression.
fn count_connected_tcp(filter: &str) -> Option<usize> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let out = run_cmd_bounded(
        "/usr/bin/ss",
        &["-H", "-t", "-n", "state", "connected", filter],
        &[],
        deadline,
        1024 * 1024,
    )?;
    Some(
        String::from_utf8_lossy(&out)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count(),
    )
}

fn ss_kill(filter: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    // Only connected sockets: severing must never tear down a service's listener
    run_cmd_bounded(
        "/usr/bin/ss",
        &["-K", "-t", "state", "connected", filter],
        &[],
        deadline,
        65536,
    )
    .is_some()
}

/// Severs active TCP connections using kernel sock_diag (ss -K).
///
/// `ss -K` exits 0 even when it lacks CAP_NET_ADMIN or the kernel was built without
/// CONFIG_INET_DIAG_DESTROY, so success is decided by re-counting the connections.
pub fn kernel_sever_socket(target: &str) -> InterventionResult {
    let target = target.trim();
    if target.is_empty() {
        return InterventionResult::err(
            "kernel_sever_socket",
            target,
            "Target endpoint cannot be empty",
        );
    }

    let filter = if let Ok(port) = target.parse::<u16>() {
        if port == 0 {
            return InterventionResult::err("kernel_sever_socket", target, "Port 0 is invalid");
        }
        format!("sport = :{} or dport = :{}", port, port)
    } else if let Ok(ip) = target.parse::<IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return InterventionResult::err(
                "kernel_sever_socket",
                target,
                "Refusing to sever internal loopback or unspecified address",
            );
        }
        match ip {
            IpAddr::V4(v4) => format!("dst {}", v4),
            // ss needs brackets to tell an IPv6 address from a host:port pair
            IpAddr::V6(v6) => format!("dst [{}]", v6),
        }
    } else {
        return InterventionResult::err(
            "kernel_sever_socket",
            target,
            "Target must be a valid numeric port or IPv4/IPv6 address",
        );
    };

    let before = match count_connected_tcp(&filter) {
        Some(n) => n,
        None => {
            return InterventionResult::err(
                "kernel_sever_socket",
                target,
                "Failed to query sockets via /usr/bin/ss",
            );
        }
    };
    if before == 0 {
        return InterventionResult::err(
            "kernel_sever_socket",
            target,
            "No active TCP connections match the target",
        );
    }

    let _ = ss_kill(&filter);
    let mut remaining = count_connected_tcp(&filter).unwrap_or(before);
    if remaining > 0 {
        if let Some(res) =
            escalate_via_helper(PRIVILEGED_INTERVENTION_FLAG, &["sever-socket", target])
        {
            return res;
        }
        if legacy_pkexec(
            &["/usr/bin/ss", "-K", "-t", "state", "connected", &filter],
            None,
        ) {
            remaining = count_connected_tcp(&filter).unwrap_or(remaining);
        }
    }

    if remaining == 0 {
        InterventionResult::ok(
            "kernel_sever_socket",
            target,
            &format!(
                "Kernel sock_diag reset {} TCP connection(s) for {}",
                before, target
            ),
        )
    } else {
        InterventionResult::err(
            "kernel_sever_socket",
            target,
            &format!(
                "{} of {} connection(s) still active (requires root/CAP_NET_ADMIN and CONFIG_INET_DIAG_DESTROY)",
                remaining, before
            ),
        )
    }
}

// ---------------------------------------------------------------------------
// USB
// ---------------------------------------------------------------------------

/// De-authorizes a USB device at the kernel sysfs level, instantly severing hardware communication.
/// Writes '0' to /sys/bus/usb/devices/{bus_id}/authorized.
pub fn kernel_deauth_usb(bus_id: &str) -> InterventionResult {
    kernel_set_usb_authorized(bus_id, false)
}

/// Re-authorizes a USB device that USB Armor blocked, once the user trusts it.
/// Writes '1' to /sys/bus/usb/devices/{bus_id}/authorized.
pub fn kernel_reauth_usb(bus_id: &str) -> InterventionResult {
    kernel_set_usb_authorized(bus_id, true)
}

/// Root hub (`usbN`), device class hub (09), or a device exposing only hub interfaces
fn is_usb_hub(bus_id: &str) -> bool {
    let dev_dir = Path::new("/sys/bus/usb/devices").join(bus_id);
    bus_id.starts_with("usb")
        || read_proc_bounded(&dev_dir.join("bDeviceClass"), 16)
            .is_ok_and(|c| String::from_utf8_lossy(&c).trim() == "09")
        || crate::usb::read_fingerprint(&dev_dir).is_some_and(|fp| fp.is_hub())
}

fn kernel_set_usb_authorized(bus_id: &str, authorize: bool) -> InterventionResult {
    let (action, flag, op, value, verb) = if authorize {
        (
            "kernel_reauth_usb",
            PRIVILEGED_USB_TRUST_FLAG,
            "reauth-usb",
            b"1\n",
            "re-authorized",
        )
    } else {
        (
            "kernel_deauth_usb",
            PRIVILEGED_USB_BLOCK_FLAG,
            "deauth-usb",
            b"0\n",
            "de-authorized",
        )
    };
    let clean_id = bus_id.trim();

    // Strict validation: device bus_id must only consist of ASCII alphanumeric chars,
    // hyphens, and dots. ':' is rejected so interface nodes (e.g. "1-1:1.0" of a hub)
    // cannot bypass the hub protection check.
    if clean_id.is_empty()
        || clean_id.len() > 32
        || clean_id.contains("..")
        || clean_id.starts_with('.')
        || !clean_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return InterventionResult::err(action, clean_id, "Invalid USB Bus ID format");
    }

    // Root hubs and hubs are never blocked: the prompt-free block action would
    // otherwise let any session process cut off every keyboard and mouse at once
    if !authorize && is_usb_hub(clean_id) {
        return InterventionResult::err(action, clean_id, "Refusing to de-authorize a USB hub");
    }

    let auth_path = format!("/sys/bus/usb/devices/{}/authorized", clean_id);
    let path = Path::new(&auth_path);

    let open_err = match OpenOptions::new()
        .write(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(mut file) => {
            return match file.write_all(value) {
                Ok(_) => InterventionResult::ok(
                    action,
                    clean_id,
                    &format!(
                        "USB device {} {} at kernel hardware interface",
                        clean_id, verb
                    ),
                ),
                Err(e) => InterventionResult::err(
                    action,
                    clean_id,
                    &format!("Failed to write USB authorized node: {}", e),
                ),
            };
        }
        Err(e) => e,
    };

    if !path.exists() {
        return InterventionResult::err(action, clean_id, "USB device not found in sysfs");
    }
    if let Some(res) = escalate_via_helper(flag, &[op, clean_id]) {
        return res;
    }
    // tee writes stdin to the validated path without a shell in between
    if legacy_pkexec(&["/usr/bin/tee", &auth_path], Some(value)) {
        return InterventionResult::ok(
            action,
            clean_id,
            &format!(
                "USB device {} {} at kernel hardware interface via pkexec",
                clean_id, verb
            ),
        );
    }

    InterventionResult::err(
        action,
        clean_id,
        &format!("Failed to open USB authorized sysfs node: {}", open_err),
    )
}

// ---------------------------------------------------------------------------
// nftables
// ---------------------------------------------------------------------------

fn nft_apply(script: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(4);
    run_cmd_write_stdin_bounded(NFT, &["-f", "-"], &[], script.as_bytes(), deadline)
}

/// Places an IP address into the kernel nftables quarantine table (`inet sentinel_quarantine`).
pub fn kernel_quarantine_ip(ip_str: &str) -> InterventionResult {
    let clean_ip = ip_str.trim();
    let ip: IpAddr = match clean_ip.parse() {
        Ok(addr) => addr,
        Err(_) => {
            return InterventionResult::err(
                "kernel_quarantine_ip",
                clean_ip,
                "Invalid IP address format",
            );
        }
    };

    if ip.is_loopback() || ip.is_unspecified() || clean_ip == "255.255.255.255" {
        return InterventionResult::err(
            "kernel_quarantine_ip",
            clean_ip,
            "Refusing to quarantine loopback, unspecified, or broadcast address",
        );
    }

    if !Path::new(NFT).exists() {
        return InterventionResult::err(
            "kernel_quarantine_ip",
            clean_ip,
            "nft binary not found in /usr/bin/nft",
        );
    }

    // One atomic, idempotent nft transaction fed through stdin: the table, sets and
    // set-based chains are (re)declared, the chains are flushed and refilled with a
    // single rule per family, and the address is added as a set element. Repeated
    // quarantines therefore never stack duplicate rules, and both directions are dropped.
    let script = quarantine_script(ip);
    if nft_apply(&script) {
        return InterventionResult::ok(
            "kernel_quarantine_ip",
            clean_ip,
            &format!(
                "IP {} successfully quarantined in kernel nftables drop set",
                clean_ip
            ),
        );
    }

    if let Some(res) = escalate_via_helper(PRIVILEGED_NETWORK_FLAG, &["quarantine", clean_ip]) {
        return res;
    }
    if legacy_pkexec(&[NFT, "-f", "-"], Some(script.as_bytes())) {
        return InterventionResult::ok(
            "kernel_quarantine_ip",
            clean_ip,
            &format!(
                "IP {} quarantined in kernel nftables drop set via pkexec",
                clean_ip
            ),
        );
    }

    InterventionResult::err(
        "kernel_quarantine_ip",
        clean_ip,
        "Failed to inject drop rule into nftables (requires root/CAP_NET_ADMIN)",
    )
}

/// Builds the nftables transaction used by [`kernel_quarantine_ip`].
pub fn quarantine_script(ip: IpAddr) -> String {
    let set = if ip.is_ipv6() { "blocked6" } else { "blocked4" };
    format!(
        "table inet sentinel_quarantine {{\n\
         \x20   set blocked4 {{ type ipv4_addr; }}\n\
         \x20   set blocked6 {{ type ipv6_addr; }}\n\
         \x20   chain quarantine_set_out {{ type filter hook output priority 0; policy accept; }}\n\
         \x20   chain quarantine_set_in {{ type filter hook input priority 0; policy accept; }}\n\
         }}\n\
         flush chain inet sentinel_quarantine quarantine_set_out\n\
         flush chain inet sentinel_quarantine quarantine_set_in\n\
         add rule inet sentinel_quarantine quarantine_set_out ip daddr @blocked4 drop\n\
         add rule inet sentinel_quarantine quarantine_set_out ip6 daddr @blocked6 drop\n\
         add rule inet sentinel_quarantine quarantine_set_in ip saddr @blocked4 drop\n\
         add rule inet sentinel_quarantine quarantine_set_in ip6 saddr @blocked6 drop\n\
         add element inet sentinel_quarantine {} {{ {} }}\n",
        set, ip
    )
}

/// Ruleset for the emergency blackout: drops everything except loopback.
pub const BLACKOUT_SCRIPT: &str = "table inet sentinel_blackout {\n    chain output {\n        type filter hook output priority -100; policy drop;\n        oif \"lo\" accept\n        counter reject with icmpx type admin-prohibited\n    }\n    chain input {\n        type filter hook input priority -100; policy drop;\n        iif \"lo\" accept\n        counter drop\n    }\n}\n";

/// Enforces an immediate emergency military network blackout (Panic Mode / Killswitch).
/// Completely drops all inbound and outbound IP traffic on all interfaces except loopback ('lo').
///
/// The ruleset is piped to `nft -f -`, so no rule file is ever written to disk where
/// it could be swapped between being written and being read by a root `nft`.
pub fn kernel_apply_network_blackout() -> InterventionResult {
    if !Path::new(NFT).exists() {
        return InterventionResult::err(
            "network_blackout",
            "all_interfaces",
            "nft binary not found in /usr/bin/nft",
        );
    }

    let res = if nft_apply(BLACKOUT_SCRIPT) {
        InterventionResult::ok(
            "network_blackout",
            "all_interfaces",
            "Emergency military network blackout engaged: All non-loopback egress and ingress severed",
        )
    } else if let Some(res) = escalate_via_helper(PRIVILEGED_NETWORK_FLAG, &["blackout-apply"]) {
        res
    } else if legacy_pkexec(&[NFT, "-f", "-"], Some(BLACKOUT_SCRIPT.as_bytes())) {
        InterventionResult::ok(
            "network_blackout",
            "all_interfaces",
            "Emergency military network blackout engaged via privileged nftables killswitch",
        )
    } else {
        InterventionResult::err(
            "network_blackout",
            "all_interfaces",
            "Failed to enforce network blackout (insufficient privileges or nftables error)",
        )
    };

    if res.success {
        record_blackout_marker();
    }
    res
}

/// Clears the emergency network blackout, restoring normal networking.
pub fn kernel_clear_network_blackout() -> InterventionResult {
    let deadline = Instant::now() + Duration::from_secs(3);
    let args = ["delete", "table", "inet", "sentinel_blackout"];

    let res = if run_cmd_bounded(NFT, &args, &[], deadline, 4096).is_some() {
        InterventionResult::ok(
            "network_blackout",
            "all_interfaces",
            "Emergency network blackout cleared: Normal network connectivity restored",
        )
    } else if let Some(res) = escalate_via_helper(PRIVILEGED_NETWORK_FLAG, &["blackout-clear"]) {
        res
    } else if legacy_pkexec(&[NFT, "delete", "table", "inet", "sentinel_blackout"], None) {
        InterventionResult::ok(
            "network_blackout",
            "all_interfaces",
            "Emergency network blackout cleared via privileged nftables command",
        )
    } else {
        InterventionResult::err(
            "network_blackout",
            "all_interfaces",
            "Failed to delete blackout table (table may not exist or permission denied)",
        )
    };

    if res.success {
        clear_blackout_marker();
    }
    res
}

/// What is known about the emergency network blackout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlackoutState {
    /// The blackout is (or may be) engaged
    pub active: bool,
    /// `active` was read from the kernel ruleset rather than inferred from our marker
    pub confirmed: bool,
}

/// Reads the blackout state. Root can list the ruleset and gets a confirmed answer.
/// Unprivileged callers cannot, and fall back to the per-boot marker written when the
/// blackout was engaged. That marker is not proof: root may have cleared the table
/// since (`--resume-network`, a firewall reload), so such an answer is unconfirmed.
pub fn kernel_network_blackout_state() -> BlackoutState {
    let deadline = Instant::now() + Duration::from_secs(2);
    let listed = run_cmd_bounded_status(
        NFT,
        &["list", "table", "inet", "sentinel_blackout"],
        &[],
        deadline,
        4096,
    );
    match listed {
        Some((0, _)) => BlackoutState {
            active: true,
            confirmed: true,
        },
        // nft could read the ruleset and the table is absent
        Some((_, _)) if can_read_ruleset() => BlackoutState {
            active: false,
            confirmed: true,
        },
        _ => BlackoutState {
            active: blackout_marker_matches_boot(),
            confirmed: false,
        },
    }
}

/// True when this process may read the nftables ruleset (root, or CAP_NET_ADMIN).
fn can_read_ruleset() -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    matches!(
        run_cmd_bounded_status(NFT, &["list", "tables"], &[], deadline, 65536),
        Some((0, _))
    )
}

/// Checks if the emergency network blackout table is (or may be) active.
pub fn kernel_is_network_blackout_active() -> bool {
    kernel_network_blackout_state().active
}

// ---------------------------------------------------------------------------
// Private state (forensics, blackout marker)
// ---------------------------------------------------------------------------

/// Retrieves and verifies the private state directory shared with the rest of the
/// engine (`$XDG_STATE_HOME/omarchy/security-sentinel`), rejecting symlinks and
/// foreign ownership. Never used by the root-side helper.
fn get_private_state_dir() -> Result<PathBuf, String> {
    if in_privileged_mode() {
        return Err("State storage is disabled in privileged helper mode".to_string());
    }
    let base = match std::env::var("XDG_STATE_HOME") {
        // Same rule as the engine's get_state_dir: relative XDG values are ignored
        Ok(state) if state.starts_with('/') => PathBuf::from(state),
        _ => {
            let home = std::env::var("HOME")
                .ok()
                .filter(|h| h.starts_with('/'))
                .ok_or_else(|| "HOME is not set to an absolute path".to_string())?;
            PathBuf::from(home).join(".local/state")
        }
    };
    let state_dir = base.join("omarchy/security-sentinel");

    match std::fs::symlink_metadata(&state_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "State directory {} is a symlink or not a directory",
                    state_dir.display()
                ));
            }
            // SAFETY: getuid has no preconditions
            if meta.uid() != unsafe { getuid() } {
                return Err(format!(
                    "State directory {} is not owned by current user",
                    state_dir.display()
                ));
            }
            let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(&state_dir)
                .map_err(|err| format!("Failed to create private state directory: {}", err))?;
            let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(e) => return Err(format!("Failed to read state dir metadata: {}", e)),
    }

    Ok(state_dir)
}

fn write_private_file(path: &Path, content: &[u8]) {
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .custom_flags(O_NOFOLLOW)
        .mode(0o600);
    if let Ok(mut file) = opts.open(path) {
        let Ok(meta) = file.metadata() else {
            return;
        };
        // SAFETY: getuid has no preconditions
        if !meta.is_file() || meta.uid() != unsafe { getuid() } {
            return;
        }
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        let _ = file.write_all(content);
    }
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed to read metadata on {}: {}", path.display(), e))?;
    // SAFETY: getuid has no preconditions
    if !meta.is_file() || meta.uid() != unsafe { getuid() } {
        return Err(format!(
            "{} is not a user-owned regular file",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Read failed on {}: {}", path.display(), e))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "File {} exceeded limit of {} bytes",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

fn read_proc_prefix(path: &Path, max_bytes: usize) -> Option<(Vec<u8>, bool)> {
    let mut file = File::open(path).ok()?;
    let mut buf = Vec::new();
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    let truncated = buf.len() > max_bytes;
    buf.truncate(max_bytes);
    Some((buf, truncated))
}

/// Captures cryptographic forensic evidence (executable hash, cmdline, comm)
/// of a frozen process to disk with 0600 file permissions in private state storage.
fn capture_forensic_evidence(pid: i32) {
    let Ok(base) = get_private_state_dir() else {
        return;
    };
    let proc_path = format!("/proc/{}", pid);
    let proc_dir = Path::new(&proc_path);
    let exe_hash = if let Ok(bytes) = read_proc_bounded(&proc_dir.join("exe"), 16 * 1024 * 1024) {
        crate::kernel::self_defense::sha256_hex(&bytes)
    } else {
        "UNREADABLE".to_string()
    };
    let (cmdline, cmdline_truncated) = match read_proc_prefix(&proc_dir.join("cmdline"), 65536) {
        Some((bytes, truncated)) => (
            String::from_utf8_lossy(&bytes).replace('\0', " "),
            truncated,
        ),
        None => ("UNKNOWN".to_string(), false),
    };
    let comm = read_proc_bounded(&proc_dir.join("comm"), 256)
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_else(|_| "UNKNOWN".to_string());

    let state_dir = base.join("forensics");
    match std::fs::symlink_metadata(&state_dir) {
        Ok(meta) => {
            // SAFETY: getuid has no preconditions
            if meta.file_type().is_symlink()
                || !meta.file_type().is_dir()
                || meta.uid() != unsafe { getuid() }
            {
                return;
            }
            let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if std::fs::create_dir_all(&state_dir).is_err() {
                return;
            }
            let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(_) => return,
    }
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let evidence_file = state_dir.join(format!("forensics_{}_{}.json", pid, timestamp));
    // serde_json escapes backslashes and control characters too; cmdline/comm are
    // attacker-controlled and must never be spliced into JSON by hand.
    let json = match serde_json::to_string_pretty(&serde_json::json!({
        "pid": pid,
        "comm": comm,
        "cmdline": cmdline,
        "cmdline_truncated": cmdline_truncated,
        "exe_sha256": exe_hash,
        "timestamp": timestamp,
    })) {
        Ok(j) => j + "\n",
        Err(_) => return,
    };
    write_private_file(&evidence_file, json.as_bytes());
}

const BLACKOUT_MARKER: &str = "network_blackout.active";

/// Current kernel boot id, used to invalidate the blackout marker after a reboot
/// (nftables rulesets are not persistent across boots).
fn current_boot_id() -> Option<String> {
    read_proc_bounded(Path::new("/proc/sys/kernel/random/boot_id"), 128)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Records that a blackout was engaged during this boot. Unprivileged users cannot
/// `nft list` the ruleset, so without this marker the UI would always report the
/// killswitch as inactive after a pkexec-elevated blackout.
fn record_blackout_marker() {
    let (Ok(dir), Some(boot_id)) = (get_private_state_dir(), current_boot_id()) else {
        return;
    };
    write_private_file(&dir.join(BLACKOUT_MARKER), boot_id.as_bytes());
}

fn clear_blackout_marker() {
    if let Ok(dir) = get_private_state_dir() {
        let _ = std::fs::remove_file(dir.join(BLACKOUT_MARKER));
    }
}

fn blackout_marker_matches_boot() -> bool {
    let Ok(dir) = get_private_state_dir() else {
        return false;
    };
    let marker = dir.join(BLACKOUT_MARKER);
    match (read_regular_file_bounded(&marker, 128), current_boot_id()) {
        (Ok(bytes), Some(boot_id)) => String::from_utf8_lossy(&bytes).trim() == boot_id,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Kernel sysctl hardening (apply / rollback)
// ---------------------------------------------------------------------------

pub const SYSCTL_HARDENING_CONF: &str = "/etc/sysctl.d/90-omarchy-sentinel-hardening.conf";
pub const SYSCTL_ROLLBACK_DIR: &str = "/var/lib/omarchy-sentinel";
pub const SYSCTL_ROLLBACK_PATH: &str = "/var/lib/omarchy-sentinel/sysctl.rollback.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysctlCmp {
    Min,
    Exact,
}

#[derive(Debug, Clone, Copy)]
pub struct SysctlControl {
    pub key: &'static str,
    pub proc_rel: &'static str,
    pub target: &'static str,
    pub target_num: i64,
    pub cmp: SysctlCmp,
    pub label: &'static str,
}

impl SysctlControl {
    pub fn matches(&self, val: i64) -> bool {
        match self.cmp {
            SysctlCmp::Min => val >= self.target_num,
            SysctlCmp::Exact => val == self.target_num,
        }
    }
}

/// 12 desktop-safe kernel/network sysctl hardening controls shared by both
/// the unprivileged scorer and the root-side privileged helper.
pub const SYSCTL_HARDENING_CONTROLS: &[SysctlControl] = &[
    SysctlControl {
        key: "kernel.kptr_restrict",
        proc_rel: "kernel/kptr_restrict",
        target: "2",
        target_num: 1,
        cmp: SysctlCmp::Min,
        label: "Restrict kernel pointer exposure",
    },
    SysctlControl {
        key: "kernel.dmesg_restrict",
        proc_rel: "kernel/dmesg_restrict",
        target: "1",
        target_num: 1,
        cmp: SysctlCmp::Exact,
        label: "Restrict dmesg ring buffer",
    },
    SysctlControl {
        key: "kernel.yama.ptrace_scope",
        proc_rel: "kernel/yama/ptrace_scope",
        target: "1",
        target_num: 1,
        cmp: SysctlCmp::Min,
        label: "Restrict ptrace via Yama LSM",
    },
    SysctlControl {
        key: "kernel.unprivileged_bpf_disabled",
        proc_rel: "kernel/unprivileged_bpf_disabled",
        target: "1",
        target_num: 1,
        cmp: SysctlCmp::Min,
        label: "Disable unprivileged eBPF",
    },
    SysctlControl {
        key: "kernel.perf_event_paranoid",
        proc_rel: "kernel/perf_event_paranoid",
        target: "2",
        target_num: 2,
        cmp: SysctlCmp::Min,
        label: "Restrict perf_event access",
    },
    SysctlControl {
        key: "fs.protected_symlinks",
        proc_rel: "fs/protected_symlinks",
        target: "1",
        target_num: 1,
        cmp: SysctlCmp::Exact,
        label: "Protect sticky-dir symlinks",
    },
    SysctlControl {
        key: "fs.protected_hardlinks",
        proc_rel: "fs/protected_hardlinks",
        target: "1",
        target_num: 1,
        cmp: SysctlCmp::Exact,
        label: "Protect hardlink creation",
    },
    SysctlControl {
        key: "fs.protected_fifos",
        proc_rel: "fs/protected_fifos",
        target: "2",
        target_num: 1,
        cmp: SysctlCmp::Min,
        label: "Protect world-writable FIFOs",
    },
    SysctlControl {
        key: "fs.protected_regular",
        proc_rel: "fs/protected_regular",
        target: "2",
        target_num: 1,
        cmp: SysctlCmp::Min,
        label: "Protect world-writable regular files",
    },
    SysctlControl {
        key: "net.ipv4.conf.all.rp_filter",
        proc_rel: "net/ipv4/conf/all/rp_filter",
        target: "1",
        target_num: 1,
        cmp: SysctlCmp::Min,
        label: "Enable reverse-path filtering",
    },
    SysctlControl {
        key: "net.ipv4.tcp_syncookies",
        proc_rel: "net/ipv4/tcp_syncookies",
        target: "1",
        target_num: 1,
        cmp: SysctlCmp::Exact,
        label: "Enable TCP SYN cookies",
    },
    SysctlControl {
        key: "net.ipv4.conf.all.accept_redirects",
        proc_rel: "net/ipv4/conf/all/accept_redirects",
        target: "0",
        target_num: 0,
        cmp: SysctlCmp::Exact,
        label: "Reject ICMP redirects",
    },
];

fn write_file_atomic_nofollow(
    path: &Path,
    content: &[u8],
    mode: u32,
    expected_uid: u32,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Invalid parent directory for {}", path.display()))?;
    match std::fs::symlink_metadata(parent) {
        Ok(m) => {
            if m.file_type().is_symlink() || !m.file_type().is_dir() || m.uid() != expected_uid {
                return Err(format!(
                    "Parent directory {} is unsafe or has unexpected owner",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("Failed to create {}: {}", parent.display(), err))?;
            let dir_mode = if mode == 0o600 { 0o700 } else { 0o755 };
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(dir_mode));
        }
        Err(e) => return Err(format!("Cannot inspect {}: {}", parent.display(), e)),
    }

    match std::fs::symlink_metadata(path) {
        Ok(dest) => {
            if dest.file_type().is_symlink() || !dest.is_file() || dest.uid() != expected_uid {
                return Err(format!(
                    "Refusing to overwrite unsafe or foreign file {}",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot inspect {}: {}", path.display(), e)),
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp_path = parent.join(format!(".tmp_sysctl_{}_{}", std::process::id(), nanos));

    struct Cleanup<'a>(&'a Path, bool);
    impl<'a> Drop for Cleanup<'a> {
        fn drop(&mut self) {
            if self.1 {
                let _ = std::fs::remove_file(self.0);
            }
        }
    }
    let mut guard = Cleanup(&tmp_path, true);

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temp file {}: {}", tmp_path.display(), e))?;
    let _ = f.set_permissions(std::fs::Permissions::from_mode(mode));
    f.write_all(content)
        .map_err(|e| format!("Failed to write {}: {}", tmp_path.display(), e))?;
    f.sync_all()
        .map_err(|e| format!("Failed to sync {}: {}", tmp_path.display(), e))?;
    drop(f);

    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("Failed to rename into {}: {}", path.display(), e))?;
    guard.1 = false;
    Ok(())
}

fn write_sysctl_value(proc_sys_root: &Path, proc_rel: &str, value: i64) -> Result<(), String> {
    let target = proc_sys_root.join(proc_rel);
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(O_NOFOLLOW)
        .open(&target)
        .map_err(|e| format!("Cannot open {}: {}", target.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {}", target.display(), e))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", target.display()));
    }
    let payload = format!("{}\n", value);
    file.write_all(payload.as_bytes())
        .map_err(|e| format!("Failed to write {}: {}", target.display(), e))
}

fn read_sysctl_int(proc_sys_root: &Path, proc_rel: &str) -> Option<i64> {
    let path = proc_sys_root.join(proc_rel);
    let raw = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut buf = Vec::new();
    raw.take(64).read_to_end(&mut buf).ok()?;
    String::from_utf8_lossy(&buf).trim().parse::<i64>().ok()
}

/// Applies the 12 validated sysctl hardening controls, snapshotting prior values first.
pub fn apply_sysctl_hardening_in(
    proc_sys_root: &Path,
    conf_path: &Path,
    rollback_path: &Path,
    expected_uid: u32,
) -> InterventionResult {
    const ACTION: &str = "apply_sysctl_hardening";
    let target = conf_path.to_string_lossy().into_owned();

    // Preserve the original pre-hardening snapshot if one already exists and is valid.
    let has_rollback = match std::fs::symlink_metadata(rollback_path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() || m.uid() != expected_uid => {
            return InterventionResult::err(
                ACTION,
                &target,
                "Existing rollback snapshot is unsafe or not owned by expected user",
            );
        }
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return InterventionResult::err(
                ACTION,
                &target,
                &format!("Cannot inspect rollback snapshot: {}", e),
            );
        }
    };

    if !has_rollback {
        let mut snapshot = std::collections::BTreeMap::new();
        for ctrl in SYSCTL_HARDENING_CONTROLS {
            if let Some(val) = read_sysctl_int(proc_sys_root, ctrl.proc_rel) {
                snapshot.insert(ctrl.key.to_string(), val);
            }
        }
        let json = match serde_json::to_vec_pretty(&snapshot) {
            Ok(j) => j,
            Err(e) => {
                return InterventionResult::err(
                    ACTION,
                    &target,
                    &format!("Failed to serialize rollback snapshot: {}", e),
                );
            }
        };
        if let Err(e) = write_file_atomic_nofollow(rollback_path, &json, 0o600, expected_uid) {
            return InterventionResult::err(ACTION, &target, &e);
        }
    }

    let mut conf = String::from("# Managed by Omarchy Security Sentinel v2.0\n");
    for ctrl in SYSCTL_HARDENING_CONTROLS {
        conf.push_str(&format!("{} = {}\n", ctrl.key, ctrl.target));
    }
    if let Err(e) = write_file_atomic_nofollow(conf_path, conf.as_bytes(), 0o644, expected_uid) {
        return InterventionResult::err(ACTION, &target, &e);
    }

    let mut applied = 0usize;
    let mut skipped = 0usize;
    let mut errors = Vec::new();
    for ctrl in SYSCTL_HARDENING_CONTROLS {
        let val: i64 = match ctrl.target.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if !proc_sys_root.join(ctrl.proc_rel).exists() {
            skipped += 1;
            continue;
        }
        match write_sysctl_value(proc_sys_root, ctrl.proc_rel, val) {
            Ok(()) => applied += 1,
            Err(e) => errors.push(format!("{}: {}", ctrl.key, e)),
        }
    }

    if !errors.is_empty() && applied == 0 {
        return InterventionResult::err(
            ACTION,
            &target,
            &format!(
                "Failed to apply live sysctl controls: {}",
                errors.join("; ")
            ),
        );
    }

    let msg = if errors.is_empty() {
        format!(
            "Applied {} sysctl hardening controls ({} unavailable on this kernel); rollback saved",
            applied, skipped
        )
    } else {
        format!(
            "Applied {} sysctl hardening controls ({} failed, {} unavailable)",
            applied,
            errors.len(),
            skipped
        )
    };
    InterventionResult::ok(ACTION, &target, &msg)
}

/// Restores the snapshotted sysctl values and removes the Sentinel hardening drop-in.
pub fn rollback_sysctl_hardening_in(
    proc_sys_root: &Path,
    conf_path: &Path,
    rollback_path: &Path,
    expected_uid: u32,
) -> InterventionResult {
    const ACTION: &str = "rollback_sysctl_hardening";
    let target = conf_path.to_string_lossy().into_owned();

    let raw = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(rollback_path)
    {
        Ok(mut f) => {
            let meta = match f.metadata() {
                Ok(m) => m,
                Err(e) => {
                    return InterventionResult::err(
                        ACTION,
                        &target,
                        &format!("Cannot stat rollback snapshot: {}", e),
                    );
                }
            };
            if !meta.is_file() || meta.uid() != expected_uid {
                return InterventionResult::err(
                    ACTION,
                    &target,
                    "Rollback snapshot is not a safely owned regular file",
                );
            }
            let mut buf = Vec::new();
            if let Err(e) = (&mut f).take(16 * 1024 + 1).read_to_end(&mut buf) {
                return InterventionResult::err(
                    ACTION,
                    &target,
                    &format!("Cannot read rollback snapshot: {}", e),
                );
            }
            if buf.len() > 16 * 1024 {
                return InterventionResult::err(
                    ACTION,
                    &target,
                    "Rollback snapshot exceeds maximum size (16 KiB)",
                );
            }
            buf
        }
        Err(e) => {
            return InterventionResult::err(
                ACTION,
                &target,
                &format!("No sysctl rollback snapshot found: {}", e),
            );
        }
    };

    let snapshot: std::collections::BTreeMap<String, i64> = match serde_json::from_slice(&raw) {
        Ok(s) => s,
        Err(e) => {
            return InterventionResult::err(
                ACTION,
                &target,
                &format!("Invalid rollback snapshot JSON: {}", e),
            );
        }
    };

    // Refuse symlinked drop-in before removing.
    match std::fs::symlink_metadata(conf_path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() || m.uid() != expected_uid => {
            return InterventionResult::err(
                ACTION,
                &target,
                "Hardening drop-in path is unsafe; refusing to remove",
            );
        }
        Ok(_) => {
            if let Err(e) = std::fs::remove_file(conf_path) {
                return InterventionResult::err(
                    ACTION,
                    &target,
                    &format!("Failed to remove hardening drop-in: {}", e),
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return InterventionResult::err(
                ACTION,
                &target,
                &format!("Cannot inspect hardening drop-in: {}", e),
            );
        }
    }

    let mut restored = 0usize;
    let mut errors = Vec::new();
    for (key, value) in &snapshot {
        let Some(ctrl) = SYSCTL_HARDENING_CONTROLS.iter().find(|c| c.key == key) else {
            errors.push(format!("Rejected unknown key '{}'", key));
            continue;
        };
        if !proc_sys_root.join(ctrl.proc_rel).exists() {
            continue;
        }
        match write_sysctl_value(proc_sys_root, ctrl.proc_rel, *value) {
            Ok(()) => restored += 1,
            Err(e) => errors.push(format!("{}: {}", key, e)),
        }
    }

    if errors.is_empty() {
        let _ = std::fs::remove_file(rollback_path);
        InterventionResult::ok(
            ACTION,
            &target,
            &format!(
                "Rolled back {} sysctl controls and removed {}",
                restored,
                conf_path.display()
            ),
        )
    } else {
        InterventionResult::err(
            ACTION,
            &target,
            &format!(
                "Restored {} control(s) with errors: {}",
                restored,
                errors.join("; ")
            ),
        )
    }
}

/// Applies the 12 validated sysctl hardening controls via root-side polkit helper.
pub fn kernel_apply_sysctl_hardening() -> InterventionResult {
    // SAFETY: getuid has no preconditions.
    if unsafe { getuid() } == 0 {
        return apply_sysctl_hardening_in(
            Path::new("/proc/sys"),
            Path::new(SYSCTL_HARDENING_CONF),
            Path::new(SYSCTL_ROLLBACK_PATH),
            0,
        );
    }
    if let Some(res) =
        escalate_via_helper(PRIVILEGED_INTERVENTION_FLAG, &["apply-sysctl-hardening"])
    {
        return res;
    }
    InterventionResult::err(
        "apply_sysctl_hardening",
        SYSCTL_HARDENING_CONF,
        "Applying sysctl hardening requires the root-owned /usr/bin/sentinel-engine and polkit policy",
    )
}

/// Rolls back the Sentinel sysctl hardening drop-in and restores prior kernel values.
pub fn kernel_rollback_sysctl_hardening() -> InterventionResult {
    // SAFETY: getuid has no preconditions.
    if unsafe { getuid() } == 0 {
        return rollback_sysctl_hardening_in(
            Path::new("/proc/sys"),
            Path::new(SYSCTL_HARDENING_CONF),
            Path::new(SYSCTL_ROLLBACK_PATH),
            0,
        );
    }
    if let Some(res) =
        escalate_via_helper(PRIVILEGED_INTERVENTION_FLAG, &["rollback-sysctl-hardening"])
    {
        return res;
    }
    InterventionResult::err(
        "rollback_sysctl_hardening",
        SYSCTL_HARDENING_CONF,
        "Rolling back sysctl hardening requires the root-owned /usr/bin/sentinel-engine and polkit policy",
    )
}

// ---------------------------------------------------------------------------
// Root-side helper entry point
// ---------------------------------------------------------------------------

/// Executes one operation requested through pkexec. Every argument is re-validated
/// by the same functions the unprivileged path uses (PID gates, immune list, bus-id
/// and IP parsing), so the helper never trusts its caller.
pub fn run_privileged_operation(flag: &str, op: &str, arg: Option<&str>) -> InterventionResult {
    let action = format!("{} {}", flag.trim_start_matches('-'), op);
    // SAFETY: getuid has no preconditions
    if unsafe { getuid() } != 0 {
        return InterventionResult::err(
            &action,
            arg.unwrap_or(""),
            "Privileged helper must be started via pkexec",
        );
    }
    enter_privileged_mode();

    // Signals carry `<pid>:<starttime>` so the helper acts on the process the user
    // approved, not on whatever reused its PID while the password prompt was open.
    let identity = |a: Option<&str>| a.and_then(parse_identity_arg);
    const IDENTITY_REQUIRED: &str = "Process identity (<pid>:<starttime>) required";
    match (flag, op) {
        (PRIVILEGED_INTERVENTION_FLAG, "stop") => match identity(arg) {
            Some((pid, start)) => freeze_process(pid, Some(start)),
            None => InterventionResult::err(&action, arg.unwrap_or(""), IDENTITY_REQUIRED),
        },
        (PRIVILEGED_INTERVENTION_FLAG, "terminate") => match identity(arg) {
            Some((pid, start)) => terminate_process(pid, Some(start)),
            None => InterventionResult::err(&action, arg.unwrap_or(""), IDENTITY_REQUIRED),
        },
        (PRIVILEGED_INTERVENTION_FLAG, "continue") => match identity(arg) {
            Some((pid, start)) => thaw_process(pid, Some(start)),
            None => InterventionResult::err(&action, arg.unwrap_or(""), IDENTITY_REQUIRED),
        },
        (PRIVILEGED_USB_BLOCK_FLAG, "deauth-usb") => kernel_deauth_usb(arg.unwrap_or("")),
        (PRIVILEGED_USB_TRUST_FLAG, "reauth-usb") => kernel_reauth_usb(arg.unwrap_or("")),
        (PRIVILEGED_INTERVENTION_FLAG, "sever-socket") => kernel_sever_socket(arg.unwrap_or("")),
        (PRIVILEGED_INTERVENTION_FLAG, "apply-sysctl-hardening") => kernel_apply_sysctl_hardening(),
        (PRIVILEGED_INTERVENTION_FLAG, "rollback-sysctl-hardening") => {
            kernel_rollback_sysctl_hardening()
        }
        (PRIVILEGED_NETWORK_FLAG, "quarantine") => kernel_quarantine_ip(arg.unwrap_or("")),
        (PRIVILEGED_NETWORK_FLAG, "blackout-apply") => kernel_apply_network_blackout(),
        (PRIVILEGED_NETWORK_FLAG, "blackout-clear") => kernel_clear_network_blackout(),
        _ => InterventionResult::err(&action, arg.unwrap_or(""), "Unknown privileged operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_polkit_policy_matches_helper_flags() {
        let policy = include_str!("../../assets/io.omarchy.sentinel.policy");
        // One approval must not unlock prompt-free root actions for minutes
        assert!(!policy.contains("auth_admin_keep"));
        for flag in [
            PRIVILEGED_INTERVENTION_FLAG,
            PRIVILEGED_NETWORK_FLAG,
            PRIVILEGED_USB_BLOCK_FLAG,
            PRIVILEGED_USB_TRUST_FLAG,
        ] {
            let needle = format!("exec.argv1\">{}</annotate>", flag);
            assert_eq!(policy.matches(&needle).count(), 1, "{}", flag);
        }
        // Only the USB block action may skip the password prompt
        assert_eq!(
            policy.matches("<allow_active>yes</allow_active>").count(),
            1
        );
        let block = policy
            .split("io.omarchy.sentinel.usb-block")
            .nth(1)
            .unwrap();
        assert!(block
            .split("</action>")
            .next()
            .unwrap()
            .contains("<allow_active>yes"));
    }

    #[test]
    fn test_helper_routes_usb_ops_only_through_their_own_action() {
        // Non-root: rejected before dispatch, but the unknown combinations must not
        // be accepted under the prompt-free flag either
        let r = run_privileged_operation(PRIVILEGED_USB_BLOCK_FLAG, "reauth-usb", Some("1-2"));
        assert!(!r.success);
        assert!(is_usb_hub("usb1"));
    }

    #[test]
    fn test_pidfd_refuses_to_signal_a_reaped_process() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let handle = ProcessHandle::open(child.id() as i32);
        assert!(handle.is_alive());
        let _ = child.kill();
        let _ = child.wait();
        // Once reaped the PID may be recycled; the pidfd must not follow it
        if handle.pidfd.is_some() {
            assert_eq!(handle.signal(0), Err(ESRCH));
        }
    }

    #[test]
    fn test_immune_names_require_their_own_executable() {
        let sshd = immune_executables("sshd").unwrap();
        assert!(is_expected_executable("/usr/bin/sshd", sshd));
        // A daemon whose binary a package upgrade replaced stays immune
        assert!(is_expected_executable("/usr/bin/sshd (deleted)", sshd));
        // Renaming an interpreter or a binary in a writable path does not help
        assert!(!is_expected_executable("/usr/bin/python3", sshd));
        assert!(!is_expected_executable("/home/u/.local/bin/sshd", sshd));
        assert!(!is_expected_executable("/tmp/usr/bin/sshd", sshd));
        assert!(immune_executables("bash").is_none());
    }

    #[test]
    fn test_start_time_parsing_and_identity_args() {
        // comm may contain spaces and parentheses; fields are counted after the last ')'
        let stat =
            "4242 (evil) (x) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";
        assert_eq!(parse_start_time(stat), Some(987654));
        assert_eq!(parse_start_time("garbage"), None);

        let me = std::process::id() as i32;
        let start = proc_start_time(me).unwrap();
        assert_eq!(
            parse_identity_arg(&identity_arg(me, start)),
            Some((me, start))
        );
        assert_eq!(parse_identity_arg("1234"), None);
        assert_eq!(parse_identity_arg("x:1"), None);
    }

    #[test]
    fn test_pinning_refuses_a_different_start_time() {
        // Pinning only inspects the target, so the test process itself is a stable one
        let pid = std::process::id() as i32;
        let start = proc_start_time(pid).unwrap();
        let pinned = pin_signal_target(pid, "freeze", Some(start));
        assert!(pinned.is_ok(), "{:?}", pinned.err());
        let err = pin_signal_target(pid, "freeze", Some(start + 1))
            .err()
            .unwrap();
        assert!(err.contains("changed while waiting"));
    }

    #[test]
    fn test_privileged_operation_requires_root() {
        // SAFETY: getuid has no preconditions
        if unsafe { getuid() } == 0 {
            return;
        }
        let res = run_privileged_operation(PRIVILEGED_NETWORK_FLAG, "blackout-apply", None);
        assert!(!res.success);
        assert!(res.message.contains("pkexec"));
        assert!(!in_privileged_mode());
    }

    #[test]
    fn test_privileged_operation_rejects_unknown_ops() {
        // SAFETY: getuid has no preconditions
        if unsafe { getuid() } != 0 {
            return;
        }
        let res = run_privileged_operation(PRIVILEGED_INTERVENTION_FLAG, "rm-rf", Some("/"));
        assert!(!res.success);
        let res = run_privileged_operation(PRIVILEGED_INTERVENTION_FLAG, "stop", Some("1:0"));
        assert!(!res.success && res.message.contains("PID <= 2"));
        let res = run_privileged_operation(PRIVILEGED_INTERVENTION_FLAG, "stop", Some("1234"));
        assert!(!res.success && res.message.contains("identity"));
    }
}
