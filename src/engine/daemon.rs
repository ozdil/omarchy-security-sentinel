//! `--daemon`: session-scoped monitor with USB uevents and the cached report.

use super::*;

pub(crate) const DAEMON_REPORT_INTERVAL: Duration = Duration::from_secs(20);
/// Hot-plug produces a burst of uevents (device, then each interface); wait for quiet
pub(crate) const DAEMON_USB_SETTLE: Duration = Duration::from_millis(750);
/// Upper bound on how long a stream of USB events can postpone the Armor check
pub(crate) const DAEMON_USB_MAX_DELAY: Duration = Duration::from_secs(3);
pub(crate) const DAEMON_ENUMERATION_RECHECK: Duration = Duration::from_secs(1);
pub(crate) const DAEMON_MAX_ENUMERATION_RECHECKS: u32 = 15;
pub(crate) const DAEMON_INTEGRITY_REFRESH: Duration = Duration::from_secs(300);
/// Without a uevent socket, poll the USB device list this often instead
pub(crate) const DAEMON_USB_POLL_FALLBACK: Duration = Duration::from_secs(2);

pub(crate) const LOCK_EX: i32 = 2;
pub(crate) const LOCK_NB: i32 = 4;
pub(crate) const PR_SET_PDEATHSIG: i32 = 1;
pub(crate) const SIGTERM: u64 = 15;

extern "C" {
    pub(crate) fn flock(fd: i32, operation: i32) -> i32;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    fn getppid() -> i32;
}

const DAEMON_FIM_SETTLE: Duration = Duration::from_millis(500);
const DAEMON_FIM_MAX_DELAY: Duration = Duration::from_secs(2);

fn register_fim_watches(watch: &mut sentinel_engine::inotify_watch::InotifyWatch) {
    let state_dir = get_state_dir();
    let decoy = get_runtime_dir()
        .unwrap_or_else(|| state_dir.clone())
        .join("canary.decoy.token");
    for file in [
        decoy,
        state_dir.join("canary.token"),
        state_dir.join("canary.sha256"),
        PathBuf::from("/etc/ld.so.preload"),
    ] {
        if file.exists() && !watch.has_path(&file) {
            let _ = watch.add_default_watch(&file);
        }
    }

    if let Some(omablock_rt) = omablock_runtime_dir() {
        if omablock_rt.is_dir() && !watch.has_path(&omablock_rt) {
            let _ = watch.add_default_watch(&omablock_rt);
        }
    }

    if let Some(home) = env::var("HOME")
        .ok()
        .filter(|h| h.starts_with('/'))
        .map(PathBuf::from)
    {
        for rc in [".bashrc", ".zshrc", ".profile", ".bash_profile"] {
            let p = home.join(rc);
            if p.exists() && !watch.has_path(&p) {
                let _ = watch.add_default_watch(&p);
            }
        }
        for dir in [
            home.join(".ssh"),
            home.join(".config/systemd/user"),
            home.join(".config/hypr"),
            home.join(".config/autostart"),
            home.join(".config/omarchy/plugins"),
        ] {
            if dir.is_dir() && !watch.has_path(&dir) {
                let _ = watch.add_default_watch(&dir);
            }
        }
        if let Ok(rd) = fs::read_dir(home.join(".config/omarchy/plugins")) {
            for entry in rd.flatten().take(64) {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.file_type().is_dir()
                        && !meta.file_type().is_symlink()
                        && !watch.has_path(&p)
                    {
                        let _ = watch.add_default_watch(&p);
                    }
                }
            }
        }
    }
}

fn is_relevant_fim_event(
    watch: &sentinel_engine::inotify_watch::InotifyWatch,
    ev: &sentinel_engine::inotify_watch::InotifyEvent,
) -> bool {
    if ev.is_overflow() || ev.is_self_removed() {
        return true;
    }
    let Some(path) = watch.path_for_wd(ev.wd) else {
        return true;
    };
    let name = ev.name.as_deref().unwrap_or("");
    if name.starts_with(".tmp_") {
        return false;
    }
    let path_str = path.to_string_lossy();
    if path_str.ends_with("/.ssh") {
        return name.is_empty() || name == "authorized_keys" || name == "config";
    }
    if path_str.ends_with("/.config/systemd/user") {
        return name.is_empty()
            || name.ends_with(".service")
            || name.ends_with(".timer")
            || name.ends_with(".socket");
    }
    if path_str.ends_with("/.config/hypr") {
        return name.is_empty() || name.ends_with(".conf");
    }
    if path_str.ends_with("/.config/autostart") {
        return name.is_empty() || name.ends_with(".desktop");
    }
    if path_str.contains("/.config/omarchy/plugins") {
        return name.is_empty()
            || name == "manifest.json"
            || name.ends_with(".qml")
            || ev.mask
                & (sentinel_engine::inotify_watch::IN_CREATE
                    | sentinel_engine::inotify_watch::IN_DELETE
                    | sentinel_engine::inotify_watch::IN_MOVED_TO)
                != 0;
    }
    if path_str.ends_with("/omablock") || path_str.ends_with("/omablock/runtime") {
        return name.is_empty() || name == "threat_events.jsonl" || name == "posture.json";
    }
    true
}

/// Long-running monitor started by the panel: reacts to USB hot-plug and FIM/bridge
/// changes within a second and keeps `report.json` fresh so the UI does not spawn a
/// full scan every 20 s. Runs inside the graphical session (not as a systemd service)
/// so polkit's `allow_active` still applies to the pkexec prompts armor needs.
pub(crate) fn run_daemon() -> i32 {
    let Some(runtime_dir) = get_runtime_dir() else {
        eprintln!("sentinel daemon: XDG_RUNTIME_DIR is unavailable");
        return 1;
    };
    let lock_path = runtime_dir.join("daemon.lock");
    let lock_file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("sentinel daemon: cannot open lock: {}", e);
            return 1;
        }
    };
    // SAFETY: valid fd owned by lock_file, which lives until the function returns
    if unsafe { flock(lock_file.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
        // Another panel or dashboard already runs the daemon; its cache serves us too
        return 0;
    }
    // Exit with the panel that started us instead of lingering after a shell restart.
    // SAFETY: PR_SET_PDEATHSIG with a valid signal number has no memory effects
    unsafe { prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) };
    // SAFETY: getppid has no preconditions
    if unsafe { getppid() } == 1 {
        return 0; // parent already gone before PDEATHSIG was armed
    }

    let uevents = match sentinel_engine::uevent::UEventSocket::open() {
        Ok(sock) => Some(sock),
        Err(e) => {
            eprintln!(
                "sentinel daemon: uevent socket unavailable ({}), polling USB every {:?}",
                e, DAEMON_USB_POLL_FALLBACK
            );
            None
        }
    };

    let mut inotify = match sentinel_engine::inotify_watch::InotifyWatch::open() {
        Ok(mut w) => {
            register_fim_watches(&mut w);
            Some(w)
        }
        Err(e) => {
            eprintln!(
                "sentinel daemon: inotify unavailable ({}), relying on periodic scans",
                e
            );
            None
        }
    };

    // Report building runs on its own thread: checkupdates and arch-audit can take
    // many seconds, and USB / inotify events must keep being handled meanwhile.
    let (report_tx, report_rx) = std::sync::mpsc::channel::<ModuleStatus>();
    std::thread::spawn(move || {
        let mut integrity_hash = String::new();
        let mut integrity_at: Option<Instant> = None;
        while let Ok(mut badusb) = report_rx.recv() {
            while let Ok(newer) = report_rx.try_recv() {
                badusb = newer;
            }
            let now = Instant::now();
            if integrity_at.is_none_or(|t| now.duration_since(t) >= DAEMON_INTEGRITY_REFRESH) {
                integrity_hash = kernel::calculate_self_exe_sha256()
                    .unwrap_or_else(|_| "UNVERIFIED".to_string());
                integrity_at = Some(now);
            }
            let _ = ingest_omablock_events();
            let report = assemble_report(badusb, integrity_hash.clone());
            sync_from_report(&report);
            write_report_cache(&report);
        }
    });

    let mut next_report = Instant::now();
    let mut usb_check_at: Option<Instant> = None;
    let mut fim_check_at: Option<Instant> = None;
    let mut burst_start: Option<Instant> = None;
    let mut fim_burst_start: Option<Instant> = None;
    let mut enumeration_rechecks = 0u32;
    let mut notified: HashSet<String> = HashSet::new();
    let mut usb_signature = usb_device_signature();

    loop {
        let now = Instant::now();
        let usb_due = usb_check_at.is_some_and(|t| t <= now);
        let fim_due = fim_check_at.is_some_and(|t| t <= now);
        if usb_due || fim_due || next_report <= now {
            burst_start = None;
            fim_burst_start = None;
            fim_check_at = None;
            if let Some(w) = inotify.as_mut() {
                register_fim_watches(w);
            }
            let scan = scan_badusb();
            notify_new_untrusted_usb(&scan.untrusted, &scan.blocked, &mut notified);
            usb_check_at = if scan.pending_enumeration
                && enumeration_rechecks < DAEMON_MAX_ENUMERATION_RECHECKS
            {
                enumeration_rechecks += 1;
                Some(Instant::now() + DAEMON_ENUMERATION_RECHECK)
            } else {
                enumeration_rechecks = 0;
                None
            };
            if report_tx.send(scan.module).is_err() {
                eprintln!("sentinel daemon: report worker stopped");
                return 1;
            }
            next_report = Instant::now() + DAEMON_REPORT_INTERVAL;
            continue;
        }

        let mut deadline = next_report;
        if let Some(t) = usb_check_at {
            deadline = deadline.min(t);
        }
        if let Some(t) = fim_check_at {
            deadline = deadline.min(t);
        }
        let wait = deadline.saturating_duration_since(now);
        let mut usb_changed = false;
        let mut fim_changed = false;

        let uevent_fd = uevents.as_ref().map(|s| s.fd());
        let inotify_fd = inotify.as_ref().map(|w| w.fd());
        if uevent_fd.is_some() || inotify_fd.is_some() {
            let poll_wait = if uevent_fd.is_none() {
                wait.min(DAEMON_USB_POLL_FALLBACK)
            } else {
                wait
            };
            let (uev_ready, ino_ready) =
                sentinel_engine::uevent::poll_two(uevent_fd, inotify_fd, poll_wait);
            if uev_ready {
                if let Some(sock) = &uevents {
                    let (events, lost) = sock.drain_lossy();
                    usb_changed = lost
                        || events
                            .iter()
                            .any(|ev| ev.is_usb_arrival() || ev.is_usb_removal());
                }
            } else if uevent_fd.is_none() {
                let sig = usb_device_signature();
                usb_changed = sig != usb_signature;
                usb_signature = sig;
            }
            if ino_ready {
                if let Some(w) = inotify.as_mut() {
                    let (events, lost) = w.read_events();
                    if lost || events.iter().any(|ev| is_relevant_fim_event(w, ev)) {
                        fim_changed = true;
                    }
                    if events.iter().any(|ev| ev.is_self_removed()) {
                        register_fim_watches(w);
                    }
                }
            }
        } else {
            std::thread::sleep(wait.min(DAEMON_USB_POLL_FALLBACK));
            let sig = usb_device_signature();
            usb_changed = sig != usb_signature;
            usb_signature = sig;
        }

        if usb_changed {
            let now = Instant::now();
            let first = *burst_start.get_or_insert(now);
            usb_check_at = Some((now + DAEMON_USB_SETTLE).min(first + DAEMON_USB_MAX_DELAY));
            enumeration_rechecks = 0;
        }
        if fim_changed {
            let now = Instant::now();
            let first = *fim_burst_start.get_or_insert(now);
            fim_check_at = Some((now + DAEMON_FIM_SETTLE).min(first + DAEMON_FIM_MAX_DELAY));
        }
    }
}

/// Cheap change detector for the polling fallback: the sorted list of USB bus ids
pub(crate) fn usb_device_signature() -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir("/sys/bus/usb/devices")
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

/// Raises one critical notification per untrusted device while it stays connected
pub(crate) fn notify_new_untrusted_usb(
    untrusted: &[String],
    blocked: &[String],
    notified: &mut HashSet<String>,
) {
    notified.retain(|id| untrusted.contains(id));
    let fresh: Vec<&String> = untrusted
        .iter()
        .filter(|id| !notified.contains(*id))
        .collect();
    if fresh.is_empty() {
        return;
    }
    // Say "blocked" only for devices the kernel reports de-authorized
    let blocked_now = fresh.iter().filter(|id| blocked.contains(id)).count();
    let body = format!(
        "{} untrusted USB device(s) connected{}: {}",
        fresh.len(),
        match blocked_now {
            0 => String::new(),
            n if n == fresh.len() => " and de-authorized".to_string(),
            n => format!(", {} de-authorized", n),
        },
        fresh
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    notify_desktop("BadUSB Defense", &body, true);
    for id in fresh {
        notified.insert(id.clone());
    }
}
