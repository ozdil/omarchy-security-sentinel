//! Module 7: Persistence & Plugin Supply-Chain File Integrity Monitoring (FIM).

use super::*;
use std::collections::BTreeMap;
use std::path::Component;

const BASELINE_FILE: &str = "persistence_baseline.json";
const MAX_MONITORED_FILES: usize = 256;
const MAX_MONITORED_FILE_BYTES: usize = 512 * 1024;
const MAX_PLUGIN_DIRS: usize = 64;
const MAX_MANIFEST_ENTRYPOINTS: usize = 16;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
struct PersistenceBaseline {
    version: u32,
    created_at: u64,
    files: BTreeMap<String, String>,
}

struct ScanSnapshot {
    hashes: BTreeMap<String, String>,
    warnings: Vec<String>,
    highlights: Vec<String>,
    ssh_anomalies: Vec<String>,
    symlink_critical: bool,
    symlink_warning: bool,
}

fn sanitize_line(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn read_regular_nofollow_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("stat failed: {}", e))?;
    if meta.file_type().is_symlink() {
        return Err("symlink".to_string());
    }
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!("exceeds {} byte limit", max_bytes));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open failed: {}", e))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("fd stat failed: {}", e))?;
    if !fd_meta.is_file() {
        return Err("not a regular file".to_string());
    }
    let mut buf = Vec::new();
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {}", e))?;
    if buf.len() > max_bytes {
        return Err(format!("exceeds {} byte limit", max_bytes));
    }
    Ok(buf)
}

fn parse_ssh_anomalies(content: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parts
            .next()
            .unwrap_or("")
            .trim_start_matches(['=', ' ', '\t'])
            .trim();
        match key.as_str() {
            "proxycommand" | "localcommand" => {
                found.push(format!(
                    "SSH directive {}: {}",
                    key,
                    sanitize_line(val, 100)
                ));
            }
            "permitlocalcommand" if !val.eq_ignore_ascii_case("no") => {
                found.push(format!(
                    "SSH directive permitlocalcommand={}",
                    sanitize_line(val, 32)
                ));
            }
            _ => {}
        }
    }
    found
}

fn parse_hypr_exec_lines(content: &str, label: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("exec-once") && lower[9..].trim_start().starts_with('=')
            || lower.starts_with("exec") && lower[4..].trim_start().starts_with('=')
        {
            out.push(format!(
                "Hypr exec in {}: {}",
                label,
                sanitize_line(trimmed, 120)
            ));
            if out.len() >= 12 {
                break;
            }
        }
    }
    out
}

fn is_safe_relative_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 160 || raw.contains('\0') || raw.contains('\\') {
        return false;
    }
    let p = Path::new(raw);
    if p.is_absolute() {
        return false;
    }
    let mut saw_normal = false;
    for comp in p.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir => {}
            _ => return false,
        }
    }
    saw_normal
}

fn extract_manifest_entrypoints(raw_json: &[u8]) -> Vec<String> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(obj) = val.get("entryPoints").and_then(|v| v.as_object()) {
        for v in obj.values() {
            if let Some(s) = v.as_str() {
                if is_safe_relative_path(s) && s.to_ascii_lowercase().ends_with(".qml") {
                    out.push(s.to_string());
                    if out.len() >= MAX_MANIFEST_ENTRYPOINTS {
                        break;
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn record_file(
    snap: &mut ScanSnapshot,
    key: String,
    path: &Path,
    critical: bool,
    inspect_kind: Option<&str>,
) -> Option<Vec<u8>> {
    if snap.hashes.len() >= MAX_MONITORED_FILES {
        return None;
    }
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            snap.warnings
                .push(format!("[WARNING] Cannot stat {}: {}", key, e));
            return None;
        }
        Ok(m) if m.file_type().is_symlink() => {
            if critical {
                snap.symlink_critical = true;
                snap.warnings.push(format!(
                    "[ALERT] Sensitive target {} is a symlink (skipped safely)",
                    key
                ));
            } else {
                snap.symlink_warning = true;
                snap.warnings.push(format!(
                    "[WARNING] Monitored file {} is a symlink (skipped safely)",
                    key
                ));
            }
            return None;
        }
        Ok(_) => {}
    }

    match read_regular_nofollow_bounded(path, MAX_MONITORED_FILE_BYTES) {
        Ok(bytes) => {
            let hash = sha256_hex(&bytes);
            snap.hashes.insert(key.clone(), hash);
            if let Some(kind) = inspect_kind {
                let text = String::from_utf8_lossy(&bytes);
                match kind {
                    "ssh_config" => {
                        let anomalies = parse_ssh_anomalies(&text);
                        snap.ssh_anomalies.extend(anomalies);
                    }
                    "hypr_conf" => {
                        snap.highlights.extend(parse_hypr_exec_lines(&text, &key));
                    }
                    _ => {}
                }
            }
            Some(bytes)
        }
        Err(e) => {
            snap.warnings
                .push(format!("[WARNING] Could not read {}: {}", key, e));
            None
        }
    }
}

fn scan_dir_with_extensions(
    snap: &mut ScanSnapshot,
    dir: &Path,
    key_prefix: &str,
    exts: &[&str],
    inspect_kind: Option<&str>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<(String, PathBuf)> = rd
        .flatten()
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        if snap.hashes.len() >= MAX_MONITORED_FILES {
            snap.warnings.push(format!(
                "[WARNING] FIM file cap ({}) reached; remaining files skipped",
                MAX_MONITORED_FILES
            ));
            break;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if exts.contains(&ext.as_str()) {
            let key = format!("{}/{}", key_prefix, name);
            let _ = record_file(snap, key, &path, false, inspect_kind);
        }
    }
}

fn collect_persistence_snapshot(home: &Path, ld_preload_path: &Path) -> ScanSnapshot {
    let mut snap = ScanSnapshot {
        hashes: BTreeMap::new(),
        warnings: Vec::new(),
        highlights: Vec::new(),
        ssh_anomalies: Vec::new(),
        symlink_critical: false,
        symlink_warning: false,
    };

    // 1. SSH authorized_keys and config
    let _ = record_file(
        &mut snap,
        ".ssh/authorized_keys".to_string(),
        &home.join(".ssh/authorized_keys"),
        true,
        None,
    );
    let _ = record_file(
        &mut snap,
        ".ssh/config".to_string(),
        &home.join(".ssh/config"),
        false,
        Some("ssh_config"),
    );

    // 2. User systemd units
    scan_dir_with_extensions(
        &mut snap,
        &home.join(".config/systemd/user"),
        ".config/systemd/user",
        &["service", "timer", "socket"],
        None,
    );

    // 3. Hyprland configs
    scan_dir_with_extensions(
        &mut snap,
        &home.join(".config/hypr"),
        ".config/hypr",
        &["conf"],
        Some("hypr_conf"),
    );

    // 4. Desktop autostart entries
    scan_dir_with_extensions(
        &mut snap,
        &home.join(".config/autostart"),
        ".config/autostart",
        &["desktop"],
        None,
    );

    // 5. Shell startup scripts & /etc/ld.so.preload
    for rc in [".bashrc", ".zshrc", ".profile", ".bash_profile"] {
        let _ = record_file(&mut snap, rc.to_string(), &home.join(rc), false, None);
    }
    let _ = record_file(
        &mut snap,
        "/etc/ld.so.preload".to_string(),
        ld_preload_path,
        true,
        None,
    );

    // 6. Omarchy plugin manifests and declared QML entry points
    let plugins_dir = home.join(".config/omarchy/plugins");
    if let Ok(rd) = fs::read_dir(&plugins_dir) {
        let mut plugin_entries: Vec<(String, PathBuf)> = rd
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        plugin_entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (plugin_name, pdir) in plugin_entries.into_iter().take(MAX_PLUGIN_DIRS) {
            if snap.hashes.len() >= MAX_MONITORED_FILES {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&pdir) else {
                continue;
            };
            // Packaged Arch plugins link ~/.config/omarchy/plugins/<id> -> /usr/share/<pkg>;
            // skip symlinked plugin roots without false-alarming.
            if meta.file_type().is_symlink() {
                snap.highlights.push(format!(
                    "Plugin {} is symlinked (skipped from FIM hashing)",
                    sanitize_line(&plugin_name, 64)
                ));
                continue;
            }
            if !meta.file_type().is_dir() {
                continue;
            }
            let manifest_path = pdir.join("manifest.json");
            let manifest_key = format!(".config/omarchy/plugins/{}/manifest.json", plugin_name);
            if let Some(manifest_bytes) =
                record_file(&mut snap, manifest_key, &manifest_path, false, None)
            {
                for rel in extract_manifest_entrypoints(&manifest_bytes) {
                    let qml_key = format!(".config/omarchy/plugins/{}/{}", plugin_name, rel);
                    let _ = record_file(&mut snap, qml_key, &pdir.join(&rel), false, None);
                }
            }
        }
    }

    snap
}

fn is_critical_key(key: &str, ssh_anomalies: &[String]) -> bool {
    key == ".ssh/authorized_keys"
        || key == "/etc/ld.so.preload"
        || (key == ".ssh/config" && !ssh_anomalies.is_empty())
}

fn save_baseline(state_dir: &Path, hashes: &BTreeMap<String, String>) -> Result<(), String> {
    let baseline = PersistenceBaseline {
        version: 1,
        created_at: unix_now(),
        files: hashes.clone(),
    };
    let json = serde_json::to_vec_pretty(&baseline)
        .map_err(|e| format!("Failed to serialize persistence baseline: {}", e))?;
    write_secure_state_file(&state_dir.join(BASELINE_FILE), &json)
}

pub(crate) fn check_persistence() -> ModuleStatus {
    let state_dir = get_state_dir();
    let Some(home) = env::var("HOME")
        .ok()
        .filter(|h| h.starts_with('/'))
        .map(PathBuf::from)
    else {
        return ModuleStatus {
            id: "persistence".to_string(),
            name: "Persistence & Plugin FIM".to_string(),
            status: Status::Warning,
            summary: "HOME unavailable".to_string(),
            detail: "Cannot determine HOME directory for persistence integrity monitoring"
                .to_string(),
            is_toggleable: false,
            toggle_state: false,
            items: vec!["HOME environment variable must be an absolute path".to_string()],
        };
    };
    check_persistence_in(&home, &state_dir, Path::new("/etc/ld.so.preload"))
}

pub(crate) fn check_persistence_in(
    home: &Path,
    state_dir: &Path,
    ld_preload_path: &Path,
) -> ModuleStatus {
    let baseline_path = state_dir.join(BASELINE_FILE);
    let snap = collect_persistence_snapshot(home, ld_preload_path);

    let baseline_exists = fs::symlink_metadata(&baseline_path).is_ok();
    if !baseline_exists {
        let mut items = Vec::new();
        items.push(format!(
            "Baseline seeded with {} monitored files",
            snap.hashes.len()
        ));
        items.extend(snap.warnings.iter().cloned());
        items.extend(snap.ssh_anomalies.iter().map(|s| format!("Note: {}", s)));
        items.extend(snap.highlights.iter().take(6).cloned());

        let save_res = save_baseline(state_dir, &snap.hashes);
        if let Err(e) = save_res {
            items.push(format!("[WARNING] Could not persist baseline: {}", e));
            return ModuleStatus {
                id: "persistence".to_string(),
                name: "Persistence & Plugin FIM".to_string(),
                status: Status::Warning,
                summary: "Baseline save failed".to_string(),
                detail: "Initial persistence baseline could not be written to state storage"
                    .to_string(),
                is_toggleable: false,
                toggle_state: false,
                items,
            };
        }
        return ModuleStatus {
            id: "persistence".to_string(),
            name: "Persistence & Plugin FIM".to_string(),
            status: Status::Secure,
            summary: format!("{} files baselined (initial)", snap.hashes.len()),
            detail: "Persistence & plugin SHA-256 baseline seeded cleanly on first run".to_string(),
            is_toggleable: false,
            toggle_state: false,
            items,
        };
    }

    let baseline = match read_secure_state_file(&baseline_path, 512 * 1024)
        .ok()
        .and_then(|b| serde_json::from_slice::<PersistenceBaseline>(&b).ok())
    {
        Some(b) => b,
        None => {
            return ModuleStatus {
                id: "persistence".to_string(),
                name: "Persistence & Plugin FIM".to_string(),
                status: Status::Warning,
                summary: "Baseline unreadable".to_string(),
                detail: "Persistence baseline is corrupt or unsafe; run --approve-persistence to rebuild"
                    .to_string(),
                is_toggleable: false,
                toggle_state: false,
                items: vec![format!(
                    "[WARNING] Could not verify {}",
                    baseline_path.display()
                )],
            };
        }
    };

    let mut critical_changes = Vec::new();
    let mut normal_changes = Vec::new();

    for (key, cur_hash) in &snap.hashes {
        match baseline.files.get(key) {
            None => {
                let msg = format!("ADDED: {}", key);
                if is_critical_key(key, &snap.ssh_anomalies) {
                    critical_changes.push(msg);
                } else {
                    normal_changes.push(msg);
                }
            }
            Some(old_hash) if old_hash != cur_hash => {
                let msg = format!("MODIFIED: {}", key);
                if is_critical_key(key, &snap.ssh_anomalies) {
                    critical_changes.push(msg);
                } else {
                    normal_changes.push(msg);
                }
            }
            Some(_) => {}
        }
    }

    for key in baseline.files.keys() {
        if !snap.hashes.contains_key(key) {
            let msg = format!("REMOVED: {}", key);
            if is_critical_key(key, &snap.ssh_anomalies) {
                critical_changes.push(msg);
            } else {
                normal_changes.push(msg);
            }
        }
    }

    let has_critical = !critical_changes.is_empty() || snap.symlink_critical;
    let has_warning = !normal_changes.is_empty() || snap.symlink_warning;

    let status = if has_critical {
        Status::Alert
    } else if has_warning {
        Status::Warning
    } else {
        Status::Secure
    };

    let mut items = Vec::new();
    for c in &critical_changes {
        items.push(format!("[ALERT] {}", c));
    }
    for n in &normal_changes {
        items.push(format!("[WARNING] {}", n));
    }
    for s in &snap.ssh_anomalies {
        let prefix = if has_critical { "[ALERT]" } else { "[WARNING]" };
        items.push(format!("{} {}", prefix, s));
    }
    items.extend(snap.warnings.iter().cloned());
    items.extend(snap.highlights.iter().take(6).cloned());
    if items.is_empty() {
        items.push(format!(
            "All {} persistence & plugin files match SHA-256 baseline",
            snap.hashes.len()
        ));
    }

    let total_changes = critical_changes.len() + normal_changes.len();
    let summary = if has_critical {
        format!("{} critical drift event(s)", critical_changes.len().max(1))
    } else if total_changes > 0 {
        format!("{} file change(s) pending approval", total_changes)
    } else if snap.symlink_warning {
        "Symlink target skipped".to_string()
    } else {
        format!("{} files verified intact", snap.hashes.len())
    };

    let detail = if has_critical {
        "Critical persistence file modified/added/removed! Inspect immediately or run --approve-persistence."
            .to_string()
    } else if total_changes > 0 {
        "User startup, unit, Hyprland, or plugin files changed since baseline approval.".to_string()
    } else {
        "SSH config, startup files, user units, Hyprland configs & plugins match SHA-256 baseline"
            .to_string()
    };

    ModuleStatus {
        id: "persistence".to_string(),
        name: "Persistence & Plugin FIM".to_string(),
        status,
        summary,
        detail,
        is_toggleable: false,
        toggle_state: false,
        items,
    }
}

pub(crate) fn approve_persistence() -> Result<usize, String> {
    let state_dir = get_state_dir();
    let home = env::var("HOME")
        .ok()
        .filter(|h| h.starts_with('/'))
        .map(PathBuf::from)
        .ok_or_else(|| "HOME must be set to an absolute path".to_string())?;
    approve_persistence_in(&home, &state_dir, Path::new("/etc/ld.so.preload"))
}

pub(crate) fn approve_persistence_in(
    home: &Path,
    state_dir: &Path,
    ld_preload_path: &Path,
) -> Result<usize, String> {
    let snap = collect_persistence_snapshot(home, ld_preload_path);
    save_baseline(state_dir, &snap.hashes)?;
    Ok(snap.hashes.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "sentinel_persistence_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        dir
    }

    #[test]
    fn test_persistence_baseline_seed_detect_and_approve() {
        let root = fresh_dir("flow");
        let home = root.join("home");
        let state = root.join("state");
        let ld = root.join("ld.so.preload");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(home.join(".config/hypr")).unwrap();
        fs::create_dir_all(home.join(".config/omarchy/plugins/demo")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let _ = fs::set_permissions(&state, fs::Permissions::from_mode(0o700));

        fs::write(home.join(".ssh/authorized_keys"), "ssh-ed25519 AAAA user\n").unwrap();
        fs::write(home.join(".ssh/config"), "Host github.com\n  User git\n").unwrap();
        fs::write(
            home.join(".config/hypr/hyprland.conf"),
            "exec-once = waybar\n",
        )
        .unwrap();
        fs::write(
            home.join(".config/omarchy/plugins/demo/manifest.json"),
            r#"{"id":"demo","entryPoints":{"barWidget":"Panel.qml","escape":"../evil.qml"}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".config/omarchy/plugins/demo/Panel.qml"),
            "Item {}\n",
        )
        .unwrap();

        // First run seeds cleanly
        let first = check_persistence_in(&home, &state, &ld);
        assert_eq!(first.status, Status::Secure);
        assert!(first.items.iter().any(|i| i.contains("exec-once = waybar")));

        // Modifying plugin QML raises Warning
        fs::write(
            home.join(".config/omarchy/plugins/demo/Panel.qml"),
            "Item { property int x: 1 }\n",
        )
        .unwrap();
        let warn = check_persistence_in(&home, &state, &ld);
        assert_eq!(warn.status, Status::Warning);
        assert!(warn
            .items
            .iter()
            .any(|i| i.contains("MODIFIED:") && i.contains("Panel.qml")));

        // Approve resets to Secure
        let count = approve_persistence_in(&home, &state, &ld).unwrap();
        assert!(count >= 4);
        assert_eq!(
            check_persistence_in(&home, &state, &ld).status,
            Status::Secure
        );

        // Adding ProxyCommand in ssh/config raises Alert
        fs::write(
            home.join(".ssh/config"),
            "Host evil\n  ProxyCommand sh -c id\n  PermitLocalCommand yes\n",
        )
        .unwrap();
        let ssh_alert = check_persistence_in(&home, &state, &ld);
        assert_eq!(ssh_alert.status, Status::Alert);
        assert!(ssh_alert.items.iter().any(|i| i.contains("proxycommand")));

        // Creating /etc/ld.so.preload raises Alert
        approve_persistence_in(&home, &state, &ld).unwrap();
        fs::write(&ld, "/tmp/evil.so\n").unwrap();
        let ld_alert = check_persistence_in(&home, &state, &ld);
        assert_eq!(ld_alert.status, Status::Alert);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_persistence_skips_symlink_safely() {
        let root = fresh_dir("sym");
        let home = root.join("home");
        let state = root.join("state");
        let ld = root.join("ld.so.preload");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let _ = fs::set_permissions(&state, fs::Permissions::from_mode(0o700));
        let real = root.join("real_keys");
        fs::write(&real, "ssh-ed25519 AAAA\n").unwrap();
        std::os::unix::fs::symlink(&real, home.join(".ssh/authorized_keys")).unwrap();

        let _ = check_persistence_in(&home, &state, &ld);
        let second = check_persistence_in(&home, &state, &ld);
        assert_eq!(second.status, Status::Alert);
        assert!(second.items.iter().any(|i| i.contains("symlink")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_relative_path_validation() {
        assert!(is_safe_relative_path("Panel.qml"));
        assert!(is_safe_relative_path("qml/Main.qml"));
        assert!(!is_safe_relative_path("../secret.qml"));
        assert!(!is_safe_relative_path("/etc/passwd"));
        assert!(!is_safe_relative_path("a\\b.qml"));
    }
}
