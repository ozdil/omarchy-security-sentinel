//! Module 1: Network & Sockets Radar.

use super::*;

fn is_loopback_or_unspecified(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>()
        .is_ok_and(|addr| addr.is_loopback() || addr.is_unspecified())
}

fn classify_outbound_owner(comm: &str, exe_path: Option<&str>) -> Option<&'static str> {
    let lower_comm = comm.trim().to_ascii_lowercase();
    let lower_exe = exe_path.map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    if lower_exe.starts_with("/memfd:") {
        return Some("fileless /memfd: binary");
    }
    if lower_exe.starts_with("/tmp/")
        || lower_exe.starts_with("/dev/shm/")
        || lower_exe.starts_with("/var/tmp/")
    {
        return Some("volatile path binary (/tmp, /dev/shm, or /var/tmp)");
    }
    if matches!(
        lower_comm.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "nc" | "netcat" | "ncat" | "socat"
    ) {
        return Some("interactive shell or raw socket tool");
    }
    None
}

pub(crate) fn check_network_sockets() -> ModuleStatus {
    let mut total = 0;
    let mut listen = 0;
    let mut estab = 0;
    let mut flagged = 0;
    let mut warned = 0;
    let mut alert_items = Vec::new();
    let mut listen_items = Vec::new();
    let mut estab_items = Vec::new();

    let mut sockets = Vec::new();
    let mut unreadable = Vec::new();
    for (path, proto) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp6"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp6"),
    ] {
        // ~150 bytes per socket: 16 MiB covers about 100k sockets per table
        match read_file_bounded(Path::new(path), 16 * 1024 * 1024) {
            Ok(content) => sockets.extend(
                content
                    .lines()
                    .skip(1)
                    .filter_map(|l| net::parse_proc_net_line(l, proto)),
            ),
            // A missing tcp6/udp6 just means IPv6 is disabled
            Err(_) if !Path::new(path).exists() => {}
            Err(_) => unreadable.push(path),
        }
    }
    let owners = net::socket_owners();
    let owner_label = |inode: u64| match owners.get(&inode) {
        Some(o) => format!("{} pid {}", o.name, o.pid),
        None => "other user".to_string(),
    };

    // Listeners go through the behavior analyzer, which needs the owning process
    // name to tell e.g. sshd on :22 from an impostor.
    let listeners: Vec<&net::SocketEntry> = sockets.iter().filter(|s| s.is_listener()).collect();
    let analyzer_input: Vec<(&str, &str, u16, Option<i32>, &str)> = listeners
        .iter()
        .map(|s| {
            let owner = owners.get(&s.inode);
            (
                s.proto,
                s.local_ip.as_str(),
                s.local_port,
                owner.map(|o| o.pid),
                owner.map_or("", |o| o.name.as_str()),
            )
        })
        .collect();
    for anomaly in ai::analyze_socket_anomalies(&analyzer_input) {
        let severe = anomaly.severity >= ai::AnomalySeverity::High;
        if severe {
            flagged += 1;
        } else {
            warned += 1;
        }
        let who = match anomaly.pid {
            Some(pid) => format!("{} pid {}", anomaly.process_name, pid),
            None => "other user".to_string(),
        };
        alert_items.push(format!(
            "[{}] {} :{} ({}) [{}] by {}: {}",
            if severe { "ALERT" } else { "WARNING" },
            anomaly.protocol.to_uppercase(),
            anomaly.port,
            net::port_service_name(anomaly.port),
            anomaly.local_address,
            who,
            anomaly.reasons.join("; ")
        ));
    }

    for s in &sockets {
        total += 1;
        if s.is_listener() {
            // UDP "listeners" include every unconnected client socket; only TCP LISTEN
            // is counted and listed, UDP still went through the analyzer above.
            if !s.proto.starts_with("tcp") {
                continue;
            }
            listen += 1;
            if listen_items.len() < 5 {
                listen_items.push(format!(
                    "LISTEN :{} ({}) [{}] {}",
                    s.local_port,
                    net::port_service_name(s.local_port),
                    s.local_ip,
                    owner_label(s.inode)
                ));
            }
        } else if s.is_established() {
            estab += 1;
            let suspicious_port = net::is_suspicious_port(s.remote_port);
            let owner_reason = if !is_loopback_or_unspecified(&s.remote_ip) {
                owners.get(&s.inode).and_then(|o| {
                    let exe = fs::read_link(format!("/proc/{}/exe", o.pid)).ok();
                    let exe_str = exe.as_ref().and_then(|p| p.to_str());
                    classify_outbound_owner(&o.name, exe_str).map(|why| {
                        (
                            o,
                            why,
                            exe_str.map(|e| {
                                e.chars()
                                    .filter(|c| !c.is_control())
                                    .take(80)
                                    .collect::<String>()
                            }),
                        )
                    })
                })
            } else {
                None
            };

            if suspicious_port {
                flagged += 1;
                alert_items.push(format!(
                    "[ALERT] Outbound C2/Reverse Shell to {}:{} ({}) from {}",
                    s.remote_ip,
                    s.remote_port,
                    net::port_service_name(s.remote_port),
                    owner_label(s.inode)
                ));
            } else if let Some((owner, why, exe_opt)) = owner_reason {
                flagged += 1;
                let exe_hint = exe_opt.map(|e| format!(" [{}]", e)).unwrap_or_default();
                alert_items.push(format!(
                    "[ALERT] Suspicious outbound {}:{} ({}) from {} pid {}{}: {}",
                    s.remote_ip,
                    s.remote_port,
                    net::port_service_name(s.remote_port),
                    owner.name,
                    owner.pid,
                    exe_hint,
                    why
                ));
            }
            if estab_items.len() < 5 {
                estab_items.push(format!(
                    "ESTAB -> {}:{} ({}) {}",
                    s.remote_ip,
                    s.remote_port,
                    net::port_service_name(s.remote_port),
                    owner_label(s.inode)
                ));
            }
        }
    }

    let mut items = Vec::new();
    items.extend(alert_items);
    items.extend(listen_items);
    items.extend(estab_items);
    // A table that could not be read has not been checked
    for path in &unreadable {
        items.insert(
            0,
            format!(
                "[WARNING] {} could not be read; its sockets were not checked",
                path
            ),
        );
    }
    if items.is_empty() {
        items.push("No active listening sockets found".to_string());
    }

    let status = if flagged > 0 {
        Status::Alert
    } else if warned > 0 || !unreadable.is_empty() {
        Status::Warning
    } else {
        Status::Secure
    };
    ModuleStatus {
        id: "network".to_string(),
        name: "Network & Sockets Radar".to_string(),
        status,
        summary: format!("{} Active ({} Listen, {} Estab)", total, listen, estab),
        detail: if flagged > 0 {
            format!("[ALERT] {} Suspicious connections detected!", flagged)
        } else if warned > 0 {
            format!("{} listener(s) worth a look; see the list", warned)
        } else if !unreadable.is_empty() {
            "Some socket tables could not be read; see the list".to_string()
        } else {
            "All outbound connections verified".to_string()
        },
        is_toggleable: false,
        toggle_state: false,
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_outbound_owner_flags_c2_and_volatile() {
        assert!(classify_outbound_owner("curl", Some("/memfd:stage2 (deleted)")).is_some());
        assert!(classify_outbound_owner("agent", Some("/tmp/beacon")).is_some());
        assert!(classify_outbound_owner("agent", Some("/dev/shm/drop")).is_some());
        assert!(classify_outbound_owner("bash", Some("/usr/bin/bash")).is_some());
        assert!(classify_outbound_owner("ncat", Some("/usr/bin/ncat")).is_some());
        assert!(classify_outbound_owner("firefox", Some("/usr/lib/firefox/firefox")).is_none());
        assert!(is_loopback_or_unspecified("127.0.0.1"));
        assert!(is_loopback_or_unspecified("::1"));
        assert!(!is_loopback_or_unspecified("198.51.100.10"));
    }
}
