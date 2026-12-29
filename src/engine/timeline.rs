//! SHA-256 hash-chained incident timeline, OmaBlock v2.0 threat bridge & forensic exporter.

use super::*;
use std::collections::HashMap;
use std::net::IpAddr;

const O_NONBLOCK: i32 = 0o4000;
const TIMELINE_FILE: &str = "incidents.jsonl";
const ANCHOR_FILE: &str = "timeline_anchor.json";
const BRIDGE_CURSOR_FILE: &str = "bridge_cursor.json";

const MAX_TIMELINE_ENTRIES: usize = 1000;
const MAX_TIMELINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_BRIDGE_EVENTS_BYTES: usize = 256 * 1024;
const MAX_BRIDGE_POSTURE_BYTES: usize = 16 * 1024;
const MAX_CURSOR_IDS: usize = 1000;
const DEDUP_WINDOW_SECS: u64 = 600;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

extern "C" {
    fn geteuid() -> u32;
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct IncidentRecord {
    pub seq: u64,
    pub unix_ts: u64,
    pub timestamp: String,
    pub module: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct TimelineAnchor {
    seq: u64,
    hash: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
struct BridgeCursor {
    seen_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub(crate) struct OmaBlockThreatEvent {
    pub event_id: String,
    #[serde(default)]
    pub unix_ts: u64,
    #[serde(default)]
    pub timestamp: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub score: u32,
    #[serde(default)]
    pub reason: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub(crate) struct OmaBlockPosture {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub blocking_level: String,
    #[serde(default)]
    pub live_dns_active: bool,
    #[serde(default)]
    pub ai_protection: bool,
    #[serde(default)]
    pub doh_dot_safe: bool,
    #[serde(default)]
    pub active_rules: u64,
    #[serde(default)]
    pub updated_at: u64,
}

fn sanitize_field(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn compute_record_hash(rec: &IncidentRecord) -> String {
    let payload = serde_json::to_vec(&(
        rec.seq,
        rec.unix_ts,
        &rec.timestamp,
        &rec.module,
        &rec.severity,
        &rec.title,
        &rec.detail,
        &rec.prev_hash,
    ))
    .unwrap_or_default();
    sha256_hex(&payload)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verifies every hash link and strictly monotonic sequence number in `records`.
pub(crate) fn verify_chain(records: &[IncidentRecord]) -> bool {
    for (idx, rec) in records.iter().enumerate() {
        if idx == 0 {
            if rec.seq < 1 || !is_hex64(&rec.prev_hash) {
                return false;
            }
        } else {
            let prev = &records[idx - 1];
            if rec.seq != prev.seq.saturating_add(1) {
                return false;
            }
            if !kernel::constant_time_eq(rec.prev_hash.as_bytes(), prev.hash.as_bytes()) {
                return false;
            }
        }
        let expected = compute_record_hash(rec);
        if !kernel::constant_time_eq(rec.hash.as_bytes(), expected.as_bytes()) {
            return false;
        }
    }
    true
}

pub(crate) fn load_timeline_in(state_dir: &Path) -> (Vec<IncidentRecord>, bool, bool) {
    let path = state_dir.join(TIMELINE_FILE);
    let raw = match read_secure_state_file(&path, MAX_TIMELINE_BYTES) {
        Ok(b) => b,
        Err(e) if e == "File does not exist" => return (Vec::new(), true, true),
        Err(_) => return (Vec::new(), false, false),
    };
    let text = String::from_utf8_lossy(&raw);
    let mut records = Vec::new();
    let mut parse_ok = true;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<IncidentRecord>(trimmed) {
            Ok(rec) => records.push(rec),
            Err(_) => {
                parse_ok = false;
                break;
            }
        }
    }
    let anchor_ok = match read_secure_state_file(&state_dir.join(ANCHOR_FILE), 4096) {
        Ok(b) => match serde_json::from_slice::<TimelineAnchor>(&b) {
            Ok(anchor) => match records.first() {
                Some(first) => {
                    first.seq == anchor.seq.saturating_add(1)
                        && kernel::constant_time_eq(
                            first.prev_hash.as_bytes(),
                            anchor.hash.as_bytes(),
                        )
                }
                None => false,
            },
            Err(_) => false,
        },
        Err(e) if e == "File does not exist" => records
            .first()
            .is_none_or(|f| f.seq == 1 && f.prev_hash == GENESIS_HASH),
        Err(_) => false,
    };
    let chain_ok = parse_ok && verify_chain(&records);
    (records, chain_ok && anchor_ok, anchor_ok)
}

fn save_timeline_in(
    state_dir: &Path,
    records: &[IncidentRecord],
    new_anchor: Option<&TimelineAnchor>,
) -> Result<(), String> {
    if let Some(anchor) = new_anchor {
        let anchor_bytes = serde_json::to_vec(anchor)
            .map_err(|e| format!("Failed to serialize timeline anchor: {}", e))?;
        write_secure_state_file(&state_dir.join(ANCHOR_FILE), &anchor_bytes)?;
    }
    let mut out = String::with_capacity(records.len() * 192);
    for rec in records {
        let line = serde_json::to_string(rec)
            .map_err(|e| format!("Failed to serialize timeline record: {}", e))?;
        out.push_str(&line);
        out.push('\n');
    }
    write_secure_state_file(&state_dir.join(TIMELINE_FILE), out.as_bytes())
}

pub(crate) struct NewIncident<'a> {
    pub unix_ts: u64,
    pub timestamp: Option<&'a str>,
    pub module: &'a str,
    pub severity: &'a str,
    pub title: &'a str,
    pub detail: &'a str,
    pub dedup: bool,
}

fn append_records_in(state_dir: &Path, items: &[NewIncident<'_>]) -> Result<usize, String> {
    if items.is_empty() {
        return Ok(0);
    }
    let (mut records, _, _) = load_timeline_in(state_dir);
    let mut added = 0usize;

    for item in items {
        let module = sanitize_field(item.module, 48);
        let severity = sanitize_field(&item.severity.to_ascii_uppercase(), 24);
        let title = sanitize_field(item.title, 160);
        let detail = sanitize_field(item.detail, 360);
        let unix_ts = if item.unix_ts > 0 {
            item.unix_ts
        } else {
            unix_now()
        };
        let timestamp = item
            .timestamp
            .map(|s| sanitize_field(s, 40))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| utc_timestamp(unix_ts));

        if item.dedup
            && records.iter().rev().any(|r| {
                unix_ts.saturating_sub(r.unix_ts) < DEDUP_WINDOW_SECS
                    && r.module == module
                    && r.severity == severity
                    && r.title == title
            })
        {
            continue;
        }

        let (seq, prev_hash) = match records.last() {
            Some(last) => (last.seq.saturating_add(1), last.hash.clone()),
            None => (1, GENESIS_HASH.to_string()),
        };

        let mut rec = IncidentRecord {
            seq,
            unix_ts,
            timestamp,
            module,
            severity,
            title,
            detail,
            prev_hash,
            hash: String::new(),
        };
        rec.hash = compute_record_hash(&rec);
        records.push(rec);
        added += 1;
    }

    if added == 0 {
        return Ok(0);
    }

    let mut new_anchor = None;
    if records.len() > MAX_TIMELINE_ENTRIES {
        let drop_count = records.len() - MAX_TIMELINE_ENTRIES;
        let evicted_last = &records[drop_count - 1];
        new_anchor = Some(TimelineAnchor {
            seq: evicted_last.seq,
            hash: evicted_last.hash.clone(),
        });
        records.drain(0..drop_count);
    }

    save_timeline_in(state_dir, &records, new_anchor.as_ref())?;
    Ok(added)
}

#[cfg(test)]
pub(crate) fn append_incident_in(state_dir: &Path, item: NewIncident<'_>) -> Result<bool, String> {
    Ok(append_records_in(state_dir, &[item])? > 0)
}

pub(crate) fn sync_from_report(report: &SentinelReport) {
    let state_dir = get_state_dir();
    sync_from_report_in(&state_dir, report);
}

pub(crate) fn sync_from_report_in(state_dir: &Path, report: &SentinelReport) {
    let ts = if report.generated_at > 0 {
        report.generated_at
    } else {
        unix_now()
    };
    let mut batch = Vec::new();
    for m in &report.modules {
        if matches!(m.status, Status::Alert | Status::Warning) {
            batch.push(NewIncident {
                unix_ts: ts,
                timestamp: Some(&report.timestamp),
                module: &m.id,
                severity: match m.status {
                    Status::Alert => "ALERT",
                    _ => "WARNING",
                },
                title: &m.summary,
                detail: &m.detail,
                dedup: true,
            });
        }
    }
    let _ = append_records_in(state_dir, &batch);
}

/// Resolves OmaBlock v2.0 read-only runtime bridge directory.
pub(crate) fn omablock_runtime_dir() -> Option<PathBuf> {
    if let Ok(xdg_rt) = env::var("XDG_RUNTIME_DIR") {
        if xdg_rt.starts_with('/') {
            return Some(Path::new(&xdg_rt).join("omablock"));
        }
    }
    if let Ok(xdg_st) = env::var("XDG_STATE_HOME") {
        if xdg_st.starts_with('/') {
            return Some(Path::new(&xdg_st).join("omarchy/omablock/runtime"));
        }
    }
    let home = env::var("HOME").ok()?;
    if home.starts_with('/') {
        return Some(Path::new(&home).join(".local/state/omarchy/omablock/runtime"));
    }
    None
}

/// Opens a cross-plugin bridge file strictly with `O_NOFOLLOW | O_NONBLOCK`,
/// verifies regular file type and `st_uid == geteuid()`, and reads at most `max_bytes`.
fn read_bridge_file(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let sym_meta = fs::symlink_metadata(path).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return None;
    }
    if sym_meta.len() > max_bytes as u64 {
        return None;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .ok()?;
    let fd_meta = file.metadata().ok()?;
    // SAFETY: geteuid has no preconditions.
    if !fd_meta.is_file() || fd_meta.uid() != unsafe { geteuid() } {
        return None;
    }
    let mut buf = Vec::with_capacity(fd_meta.len() as usize);
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

pub(crate) fn read_omablock_posture() -> Option<OmaBlockPosture> {
    let rt = omablock_runtime_dir()?;
    read_omablock_posture_in(&rt)
}

pub(crate) fn read_omablock_posture_in(runtime_dir: &Path) -> Option<OmaBlockPosture> {
    let bytes = read_bridge_file(&runtime_dir.join("posture.json"), MAX_BRIDGE_POSTURE_BYTES)?;
    serde_json::from_slice::<OmaBlockPosture>(&bytes).ok()
}

fn live_remote_ip_owners() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let owners = net::socket_owners();
    for (path, proto) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")] {
        if let Ok(text) = read_file_bounded(Path::new(path), 8 * 1024 * 1024) {
            for entry in text
                .lines()
                .skip(1)
                .filter_map(|l| net::parse_proc_net_line(l, proto))
            {
                if entry.is_established() {
                    if let Some(o) = owners.get(&entry.inode) {
                        map.entry(entry.remote_ip)
                            .or_insert_with(|| format!("{} pid {}", o.name, o.pid));
                    }
                }
            }
        }
    }
    map
}

pub(crate) fn ingest_omablock_events() -> usize {
    let Some(rt) = omablock_runtime_dir() else {
        return 0;
    };
    let state_dir = get_state_dir();
    let live_map = live_remote_ip_owners();
    ingest_omablock_events_in_with_sockets(&rt, &state_dir, Some(&live_map))
}

#[cfg(test)]
pub(crate) fn ingest_omablock_events_in(runtime_dir: &Path, state_dir: &Path) -> usize {
    ingest_omablock_events_in_with_sockets(runtime_dir, state_dir, None)
}

pub(crate) fn ingest_omablock_events_in_with_sockets(
    runtime_dir: &Path,
    state_dir: &Path,
    live_sockets: Option<&HashMap<String, String>>,
) -> usize {
    let Some(bytes) = read_bridge_file(
        &runtime_dir.join("threat_events.jsonl"),
        MAX_BRIDGE_EVENTS_BYTES,
    ) else {
        return 0;
    };
    let cursor_path = state_dir.join(BRIDGE_CURSOR_FILE);
    let mut cursor: BridgeCursor = read_secure_state_file(&cursor_path, 256 * 1024)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut seen: HashSet<String> = cursor.seen_ids.iter().cloned().collect();

    let text = String::from_utf8_lossy(&bytes);
    let mut pending_titles = Vec::new();
    let mut pending_details = Vec::new();
    let mut pending_events = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(ev) = serde_json::from_str::<OmaBlockThreatEvent>(trimmed) else {
            continue;
        };
        let event_id = sanitize_field(&ev.event_id, 96);
        if event_id.is_empty() || seen.contains(&event_id) {
            continue;
        }
        let kind = sanitize_field(&ev.kind, 48);
        let subject = if !ev.domain.trim().is_empty() {
            sanitize_field(&ev.domain, 100)
        } else if !ev.target.trim().is_empty() {
            sanitize_field(&ev.target, 64)
        } else {
            "threat".to_string()
        };
        let title = format!(
            "[{}] {}",
            if kind.is_empty() { "event" } else { &kind },
            subject
        );
        let mut detail = format!(
            "{} (score {})",
            sanitize_field(&ev.reason, 220),
            ev.score.min(100)
        );
        let target_trim = ev.target.trim();
        if !target_trim.is_empty() {
            if let (Ok(ip), Some(sockets)) = (target_trim.parse::<IpAddr>(), live_sockets) {
                if let Some(owner) = sockets.get(&ip.to_string()) {
                    detail.push_str(&format!(" | Live socket owner: {}", owner));
                }
            }
        }
        seen.insert(event_id.clone());
        cursor.seen_ids.push(event_id);
        pending_titles.push(title);
        pending_details.push(detail);
        pending_events.push(ev);
    }

    if pending_events.is_empty() {
        return 0;
    }

    let incidents: Vec<NewIncident<'_>> = pending_events
        .iter()
        .zip(pending_titles.iter().zip(pending_details.iter()))
        .map(|(ev, (title, detail))| NewIncident {
            unix_ts: ev.unix_ts,
            timestamp: Some(&ev.timestamp),
            module: "omablock-bridge",
            severity: if ev.severity.trim().is_empty() {
                "WARNING"
            } else {
                &ev.severity
            },
            title,
            detail,
            dedup: false,
        })
        .collect();

    let added = append_records_in(state_dir, &incidents).unwrap_or(0);
    if cursor.seen_ids.len() > MAX_CURSOR_IDS {
        let drop_n = cursor.seen_ids.len() - MAX_CURSOR_IDS;
        cursor.seen_ids.drain(0..drop_n);
    }
    if let Ok(cbytes) = serde_json::to_vec(&cursor) {
        let _ = write_secure_state_file(&cursor_path, &cbytes);
    }
    added
}

/// Renders a Markdown or JSON forensic report and writes it atomically (`0600`, `O_NOFOLLOW`).
pub(crate) fn export_report(
    path: &Path,
    report: &SentinelReport,
    records: &[IncidentRecord],
    verified: bool,
) -> Result<&'static str, String> {
    if path.as_os_str().is_empty() {
        return Err("Export path cannot be empty".to_string());
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let (format_name, content) = if ext == "md" {
        (
            "markdown",
            format_markdown_report(report, records, verified).into_bytes(),
        )
    } else {
        let payload = serde_json::json!({
            "timeline_verified": verified,
            "report": report,
            "timeline": records,
        });
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("Failed to serialize export JSON: {}", e))?;
        ("json", bytes)
    };

    write_secure_state_file(path, &content)?;
    Ok(format_name)
}

fn format_markdown_report(
    report: &SentinelReport,
    records: &[IncidentRecord],
    verified: bool,
) -> String {
    let mut md = String::new();
    md.push_str("# Security Sentinel Forensic Report\n\n");
    md.push_str(&format!("- **Generated:** {}\n", report.timestamp));
    md.push_str(&format!(
        "- **Overall Status:** {}\n",
        report.overall_status
    ));
    md.push_str(&format!("- **Threat Level:** {}\n", report.threat_level));
    md.push_str(&format!(
        "- **Host Hardening Score:** {}/100\n",
        report.hardening_score
    ));
    md.push_str(&format!(
        "- **OmaBlock Threat Bridge:** {}\n",
        if report.omablock_bridge_active {
            "ACTIVE"
        } else {
            "OFFLINE"
        }
    ));
    md.push_str(&format!(
        "- **Timeline Chain Integrity:** {}\n",
        if verified {
            "CHAIN VERIFIED"
        } else {
            "CHAIN TAMPERED"
        }
    ));
    md.push_str(&format!(
        "- **Self-Integrity SHA-256:** `{}`\n\n",
        report.self_integrity_hash
    ));

    md.push_str("## Subsystems\n\n");
    md.push_str("| Module | Status | Summary |\n| --- | --- | --- |\n");
    for m in &report.modules {
        md.push_str(&format!(
            "| {} | {} | {} |\n",
            m.name.replace('|', "/"),
            m.status,
            m.summary.replace('|', "/")
        ));
    }

    if !report.ai_anomalies.is_empty() {
        md.push_str("\n## Process Anomalies\n\n");
        for a in &report.ai_anomalies {
            md.push_str(&format!(
                "- **PID {} ({})** — Score {} ({:?})\n  - Reasons: {}\n",
                a.pid,
                a.name,
                a.score,
                a.severity,
                a.reasons.join("; ")
            ));
            if !a.lineage.is_empty() {
                md.push_str(&format!("  - Lineage: `{}`\n", a.lineage.join(" <- ")));
            }
        }
    }

    if !report.hardening_checks.is_empty() {
        md.push_str("\n## Hardening Controls\n\n");
        md.push_str("| Key | Current | Target | Status |\n| --- | --- | --- | --- |\n");
        for c in &report.hardening_checks {
            md.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} |\n",
                c.key,
                c.current.replace('|', "/"),
                c.target.replace('|', "/"),
                if c.passed { "PASS" } else { "FAIL" }
            ));
        }
    }

    md.push_str("\n## Incident Timeline\n\n");
    if records.is_empty() {
        md.push_str("_No incidents recorded._\n");
    } else {
        for r in records.iter().rev().take(100) {
            md.push_str(&format!(
                "- `#{} [{}] [{}]` **{}** — {} ({})\n",
                r.seq, r.timestamp, r.severity, r.module, r.title, r.detail
            ));
        }
    }
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_dir(name: &str) -> PathBuf {
        let dir =
            env::temp_dir().join(format!("sentinel_timeline_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        dir
    }

    #[test]
    fn test_hash_chain_dedup_and_tamper_detection() {
        let state = fresh_dir("chain");
        let a = append_incident_in(
            &state,
            NewIncident {
                unix_ts: 1000,
                timestamp: Some("2026-12-29T19:00:00Z"),
                module: "network",
                severity: "ALERT",
                title: "Reverse shell",
                detail: "outbound 4444",
                dedup: true,
            },
        )
        .unwrap();
        assert!(a);

        // Duplicate within 10 minutes is suppressed
        let dup = append_incident_in(
            &state,
            NewIncident {
                unix_ts: 1100,
                timestamp: None,
                module: "network",
                severity: "ALERT",
                title: "Reverse shell",
                detail: "outbound 4444 again",
                dedup: true,
            },
        )
        .unwrap();
        assert!(!dup);

        // Beyond 10 minutes appends as seq 2
        let b = append_incident_in(
            &state,
            NewIncident {
                unix_ts: 1700,
                timestamp: None,
                module: "network",
                severity: "ALERT",
                title: "Reverse shell",
                detail: "returned",
                dedup: true,
            },
        )
        .unwrap();
        assert!(b);

        let (mut recs, ok, anchor_ok) = load_timeline_in(&state);
        assert!(ok && anchor_ok);
        assert_eq!(recs.len(), 2);
        assert!(verify_chain(&recs));

        // Tamper with a field
        recs[0].title = "Benign".to_string();
        assert!(!verify_chain(&recs));

        let _ = fs::remove_dir_all(&state);
    }

    #[test]
    fn test_omablock_bridge_ingest_posture_and_symlink_rejection() {
        let root = fresh_dir("bridge");
        let rt = root.join("omablock");
        let state = root.join("state");
        fs::create_dir_all(&rt).unwrap();
        fs::create_dir_all(&state).unwrap();
        let _ = fs::set_permissions(&state, fs::Permissions::from_mode(0o700));

        let posture = r#"{"enabled":true,"version":"2.0.0","blocking_level":"aggressive","live_dns_active":true,"ai_protection":true,"doh_dot_safe":true,"active_rules":82450,"updated_at":1798572000}"#;
        fs::write(rt.join("posture.json"), posture).unwrap();
        let p = read_omablock_posture_in(&rt).expect("posture should parse");
        assert!(p.enabled && p.live_dns_active && p.doh_dot_safe);
        assert_eq!(p.active_rules, 82450);

        let ev_line = r#"{"event_id":"ob-1798572000-0001","unix_ts":1798572000,"timestamp":"2026-12-29T19:20:00Z","kind":"dga_blocked","severity":"CRITICAL","domain":"x9k2m8q4p1z7v3n.top","target":"","score":88,"reason":"High entropy DGA signature"}"#;
        fs::write(rt.join("threat_events.jsonl"), format!("{}\n", ev_line)).unwrap();

        assert_eq!(ingest_omablock_events_in(&rt, &state), 1);
        // Second ingest deduplicates via bridge_cursor.json
        assert_eq!(ingest_omablock_events_in(&rt, &state), 0);

        let (recs, ok, _) = load_timeline_in(&state);
        assert!(ok);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].module, "omablock-bridge");
        assert!(recs[0].title.contains("dga_blocked"));

        // Symlinked posture.json is rejected safely
        fs::remove_file(rt.join("posture.json")).unwrap();
        let decoy = root.join("decoy.json");
        fs::write(&decoy, posture).unwrap();
        std::os::unix::fs::symlink(&decoy, rt.join("posture.json")).unwrap();
        assert!(read_omablock_posture_in(&rt).is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_export_report_rejects_symlink_and_writes_0600() {
        let root = fresh_dir("export");
        let report = SentinelReport {
            overall_status: "ALL SYSTEMS SECURE".to_string(),
            threat_level: ThreatLevel::Zero,
            threat_color: "#22c55e".to_string(),
            active_modules: 0,
            ghost_mac_enabled: false,
            dns_dot_enabled: false,
            usb_armor_enabled: false,
            network_blackout_active: false,
            network_blackout_confirmed: false,
            self_integrity_hash: "abc".to_string(),
            ai_threat_score: 0,
            ai_anomalies: Vec::new(),
            kernel_capabilities: Vec::new(),
            modules: Vec::new(),
            timestamp: "2026-12-29T19:20:00Z".to_string(),
            generated_at: 1798572000,
            hardening_score: 90,
            hardening_checks: Vec::new(),
            quarantinable_ips: Vec::new(),
            omablock_bridge_active: true,
            omablock_live_dns: true,
            omablock_blocking_level: "aggressive".to_string(),
            omablock_active_rules: 82450,
        };
        let md_path = root.join("report.md");
        assert_eq!(
            export_report(&md_path, &report, &[], true).unwrap(),
            "markdown"
        );
        let meta = fs::symlink_metadata(&md_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        let md = fs::read_to_string(&md_path).unwrap();
        assert!(md.contains("CHAIN VERIFIED"));
        assert!(md.contains("90/100"));

        let sym = root.join("sym.json");
        std::os::unix::fs::symlink(&md_path, &sym).unwrap();
        assert!(export_report(&sym, &report, &[], true).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
