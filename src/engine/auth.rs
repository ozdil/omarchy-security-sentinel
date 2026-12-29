//! Module 4: Authentication Watch.

use super::*;

/// Whether this user can read the system journal. Without the systemd-journal (or
/// wheel/adm) group, journalctl exits 0 showing only the user's own journal, which
/// never contains sshd or PAM failures, so an empty result proves nothing.
fn system_journal_readable() -> bool {
    let machine_id = match read_file_bounded(Path::new("/etc/machine-id"), 64) {
        Ok(id) => id.trim().to_string(),
        Err(_) => return false,
    };
    if machine_id.is_empty() || !machine_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    ["/var/log/journal", "/run/log/journal"].iter().any(|base| {
        let file = Path::new(base).join(&machine_id).join("system.journal");
        fs::File::open(file).is_ok()
    })
}

use std::collections::BTreeMap;
use std::net::IpAddr;

const BRUTE_FORCE_THRESHOLD: usize = 5;
const MAX_QUARANTINABLE_IPS: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthEvent {
    source_ip: Option<IpAddr>,
    target_user: Option<String>,
    service: &'static str,
}

fn sanitize_token(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .trim_matches(|c: char| matches!(c, ',' | ';' | ':' | '[' | ']' | '"' | '\''))
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

fn valid_remote_ip(raw: &str) -> Option<IpAddr> {
    let cleaned = raw
        .trim()
        .trim_matches(|c: char| matches!(c, ',' | ';' | '[' | ']' | '"' | '\'' | '(' | ')'));
    let ip = cleaned.parse::<IpAddr>().ok()?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    if let IpAddr::V4(v4) = ip {
        if v4.is_broadcast() {
            return None;
        }
    }
    Some(ip)
}

fn parse_auth_failure_line(line: &str) -> AuthEvent {
    let lower = line.to_ascii_lowercase();
    let service = if lower.contains("sshd") {
        "sshd"
    } else if lower.contains("sudo") {
        "sudo"
    } else if lower.contains("polkit") || lower.contains("pkexec") {
        "polkit"
    } else if lower.contains("omarchy-lock") || lower.contains("hyprlock") {
        "omarchy-lock"
    } else {
        "auth"
    };

    let mut source_ip = None;
    if let Some(pos) = lower.find("rhost=") {
        let rest = &line[pos + 6..];
        let tok = rest.split_whitespace().next().unwrap_or("");
        source_ip = valid_remote_ip(tok);
    }
    if source_ip.is_none() {
        if let Some(pos) = lower.find(" from ") {
            let rest = &line[pos + 6..];
            let tok = rest.split_whitespace().next().unwrap_or("");
            source_ip = valid_remote_ip(tok);
        }
    }

    let mut target_user = None;
    if let Some(pos) = lower.find("for invalid user ") {
        let tok = line[pos + 17..].split_whitespace().next().unwrap_or("");
        let u = sanitize_token(tok, 32);
        if !u.is_empty() {
            target_user = Some(u);
        }
    } else if let Some(pos) = lower.find("user=") {
        let tok = line[pos + 5..].split_whitespace().next().unwrap_or("");
        let u = sanitize_token(tok, 32);
        if !u.is_empty() {
            target_user = Some(u);
        }
    } else if let Some(pos) = lower.find("failed password for ") {
        let tok = line[pos + 20..].split_whitespace().next().unwrap_or("");
        let u = sanitize_token(tok, 32);
        if !u.is_empty() && u != "invalid" {
            target_user = Some(u);
        }
    }

    AuthEvent {
        source_ip,
        target_user,
        service,
    }
}

pub(crate) fn analyze_auth_lines(
    lines: &[&str],
) -> (usize, Vec<String>, BTreeMap<IpAddr, usize>, Vec<String>) {
    let mut failed_count = 0usize;
    let mut fail_entries = Vec::new();
    let mut ip_counts: BTreeMap<IpAddr, usize> = BTreeMap::new();
    let mut meta_notes: BTreeMap<IpAddr, (String, &'static str)> = BTreeMap::new();

    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.contains("authentication failure")
            || lower.contains("failed password")
            || lower.contains("incorrect password attempt")
        {
            failed_count += 1;
            let ev = parse_auth_failure_line(line);
            if let Some(ip) = ev.source_ip {
                *ip_counts.entry(ip).or_insert(0) += 1;
                meta_notes.entry(ip).or_insert_with(|| {
                    (
                        ev.target_user.unwrap_or_else(|| "unknown".to_string()),
                        ev.service,
                    )
                });
            }
            if fail_entries.len() < 4 {
                let clean: String = line
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(240)
                    .collect();
                fail_entries.push(clean);
            }
        }
    }

    let mut quarantinable_ips: Vec<String> = ip_counts
        .iter()
        .filter(|(_, &count)| count >= BRUTE_FORCE_THRESHOLD)
        .map(|(ip, _)| ip.to_string())
        .collect();
    quarantinable_ips.sort();
    quarantinable_ips.dedup();
    quarantinable_ips.truncate(MAX_QUARANTINABLE_IPS);

    // Annotate summary items with top offenders
    for (ip, count) in &ip_counts {
        if *count >= BRUTE_FORCE_THRESHOLD {
            let (user, svc) = meta_notes
                .get(ip)
                .map(|(u, s)| (u.as_str(), *s))
                .unwrap_or(("unknown", "auth"));
            fail_entries.insert(
                0,
                format!(
                    "[ALERT] Brute force from {} ({} failures, svc={}, user={})",
                    ip, count, svc, user
                ),
            );
        }
    }
    fail_entries.truncate(12);

    (failed_count, fail_entries, ip_counts, quarantinable_ips)
}

pub(crate) fn check_auth_watch() -> (ModuleStatus, Vec<String>) {
    let journal_bin = if Path::new("/usr/bin/journalctl").exists() {
        "/usr/bin/journalctl"
    } else {
        "/bin/journalctl"
    };

    const AUTH_PATTERN: &str = "authentication failure|failed password|incorrect password attempt";
    let base_args = ["-n", "200", "--since", "24 hours ago", "-q", "-o", "cat"];
    let probe_deadline = Instant::now() + Duration::from_millis(1000);
    let has_pcre2 = run_cmd_bounded(journal_bin, &["--version"], &[], probe_deadline, 4096)
        .map(|v| String::from_utf8_lossy(&v).contains("+PCRE2"))
        .unwrap_or(false);
    let deadline = Instant::now() + Duration::from_millis(4000);
    let journal_out = if has_pcre2 {
        let mut grep_args = base_args.to_vec();
        grep_args.extend_from_slice(&["--case-sensitive=false", "--grep", AUTH_PATTERN]);
        match run_cmd_bounded_status(journal_bin, &grep_args, &[], deadline, 65536) {
            Some((0, out)) => Some(out),
            Some((1, out)) if out.is_empty() => Some(out),
            _ => None,
        }
    } else {
        run_cmd_bounded(journal_bin, &base_args, &[], deadline, 65536)
    };
    let journal_read = journal_out.is_some();
    let text = journal_out
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let line_refs: Vec<&str> = text.lines().collect();
    let (failed_count, fail_entries, _ip_counts, quarantinable_ips) =
        analyze_auth_lines(&line_refs);

    let mut items = Vec::new();
    items
        .push("Log Target: systemd-journald & Linux PAM (24h scope, last 200 matches)".to_string());

    // A query that failed or timed out has not shown the logs are clean
    let system_visible = system_journal_readable();
    if !journal_read || (failed_count == 0 && !system_visible) {
        items.push(if journal_read {
            "The system journal is not readable by this user (add it to the systemd-journal group); only the user journal was checked".to_string()
        } else {
            "Journal query failed or timed out; authentication logs were not checked".to_string()
        });
        return (
            ModuleStatus {
                id: "auth".to_string(),
                name: "Authentication Watch".to_string(),
                status: Status::Warning,
                summary: "Auth logs unavailable".to_string(),
                detail: "The system journal could not be read, so failed logins were not checked"
                    .to_string(),
                is_toggleable: false,
                toggle_state: false,
                items,
            },
            Vec::new(),
        );
    }

    items.push(format!(
        "Failed Authentication Events: {} recorded",
        failed_count
    ));
    if !quarantinable_ips.is_empty() {
        items.push(format!(
            "Quarantinable IPs (>= {} failures): {}",
            BRUTE_FORCE_THRESHOLD,
            quarantinable_ips.join(", ")
        ));
    }
    if failed_count == 0 {
        items.push("Integrity: No brute-force or unauthorized auth/ssh attempts".to_string());
    } else {
        for fe in fail_entries {
            if fe.starts_with("[ALERT]") {
                items.push(fe);
            } else {
                items.push(format!("Alert -> {}", fe));
            }
        }
    }

    let status = if !quarantinable_ips.is_empty() {
        Status::Alert
    } else if failed_count > 0 {
        Status::Warning
    } else {
        Status::Secure
    };
    let module = ModuleStatus {
        id: "auth".to_string(),
        name: "Authentication Watch".to_string(),
        status,
        summary: if !quarantinable_ips.is_empty() {
            format!(
                "[ALERT] Brute-force: {} IP(s), {} fails",
                quarantinable_ips.len(),
                failed_count
            )
        } else if failed_count > 0 {
            format!("{} Failed Logins (24h)", failed_count)
        } else {
            "0 Failed Logins (24h)".to_string()
        },
        detail: if !quarantinable_ips.is_empty() {
            format!(
                "{} remote IP(s) hit >= {} failed logins; quarantine available in Hardening & FIM",
                quarantinable_ips.len(),
                BRUTE_FORCE_THRESHOLD
            )
        } else if failed_count > 0 {
            format!(
                "PAM & systemd journal recorded {} failed auth attempts!",
                failed_count
            )
        } else {
            "Journald & PAM authentication logs verified clean".to_string()
        },
        is_toggleable: false,
        toggle_state: false,
        items,
    };
    (module, quarantinable_ips)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_bruteforce_parses_ips_and_escalates() {
        let lines = vec![
            "sshd[10]: Failed password for invalid user admin from 203.0.113.42 port 50001 ssh2",
            "sshd[11]: Failed password for root from 203.0.113.42 port 50002 ssh2",
            "sshd[12]: Failed password for root from 203.0.113.42 port 50003 ssh2",
            "sshd[13]: Failed password for root from 203.0.113.42 port 50004 ssh2",
            "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.42 user=root",
            // Loopback must be ignored for quarantine
            "sshd[14]: Failed password for root from 127.0.0.1 port 50005 ssh2",
        ];
        let (count, entries, ip_map, q_ips) = analyze_auth_lines(&lines);
        assert_eq!(count, 6);
        assert_eq!(
            ip_map.get(&"203.0.113.42".parse::<IpAddr>().unwrap()),
            Some(&5)
        );
        assert_eq!(q_ips, vec!["203.0.113.42".to_string()]);
        assert!(entries
            .iter()
            .any(|e| e.contains("Brute force from 203.0.113.42")));
    }

    #[test]
    fn test_auth_ipv6_parsing() {
        let ev = parse_auth_failure_line(
            "sshd[99]: Failed password for invalid user deploy from 2001:db8::42 port 44123 ssh2",
        );
        assert_eq!(ev.service, "sshd");
        assert_eq!(ev.target_user.as_deref(), Some("deploy"));
        assert_eq!(ev.source_ip, Some("2001:db8::42".parse().unwrap()));
    }
}
