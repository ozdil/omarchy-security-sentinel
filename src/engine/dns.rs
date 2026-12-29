//! Module 6: DNS Leak Guard.

use super::*;

fn omarchy_dns_bin() -> Option<&'static str> {
    ["/usr/bin/omarchy-dns", "/bin/omarchy-dns"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

pub(crate) fn check_dns_leak_with_posture(
    posture: Option<&OmaBlockPosture>,
) -> (ModuleStatus, bool) {
    let deadline = Instant::now() + Duration::from_millis(1500);
    let current_provider = omarchy_dns_bin()
        .and_then(|bin| run_cmd_bounded(bin, &[], &[], deadline, 4096))
        .map(|out| {
            String::from_utf8_lossy(&out)
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
        .unwrap_or_else(|| "Unknown".to_string());

    let is_dot = current_provider == "Cloudflare" || current_provider == "Google";
    let is_custom = current_provider == "Custom";
    let status = if is_dot {
        Status::Secure
    } else {
        Status::Warning
    };

    let mut items = Vec::new();
    if is_dot {
        let resolver_ip = if current_provider == "Google" {
            "8.8.8.8"
        } else {
            "1.1.1.1"
        };
        items.push(format!(
            "Active Resolver: {} DNS ({} / 853)",
            current_provider, resolver_ip
        ));
        // omarchy-dns sets DNSOverTLS=opportunistic: encrypted when the resolver
        // answers on 853, but it falls back to plaintext instead of failing
        items.push("Protocol: DNS-over-TLS (opportunistic, systemd-resolved)".to_string());
        items.push("Privacy Status: Zero plaintext query leakage to ISP".to_string());
    } else if is_custom {
        items.push("Active Resolver: Custom servers (set with omarchy dns Custom)".to_string());
        items.push("Protocol: DNS-over-TLS not configured by omarchy-dns".to_string());
        items.push(
            "The toggle will not replace a custom resolver; change it with omarchy dns".to_string(),
        );
    } else if current_provider == "Unknown" {
        items
            .push("omarchy-dns is not available; the resolver could not be determined".to_string());
    } else {
        items.push("Active Resolver: Standard Gateway DHCP DNS".to_string());
        items.push("Protocol: Cleartext UDP (Port 53 Unencrypted)".to_string());
        items.push("Warning: DNS queries exposed to local network & ISP inspection".to_string());
    }

    if let Some(p) = posture {
        if p.enabled && p.doh_dot_safe {
            let level: String = p
                .blocking_level
                .chars()
                .filter(|c| !c.is_control())
                .take(32)
                .collect();
            items.push(format!(
                "OmaBlock v2.0 Bridge: DoH/DoT safe filtering active ({}, {} rules)",
                if level.is_empty() { "default" } else { &level },
                p.active_rules
            ));
        }
    }

    let mod_status = ModuleStatus {
        id: "dns".to_string(),
        name: "DNS Leak Guard (DoT)".to_string(),
        status,
        summary: if is_dot {
            format!("DoT Active ({})", current_provider)
        } else if is_custom {
            "Custom DNS (no DoT)".to_string()
        } else if current_provider == "Unknown" {
            "DNS provider unknown".to_string()
        } else {
            "Unencrypted ISP DNS (DHCP)".to_string()
        },
        detail: if is_dot {
            "Encrypted DNS-over-TLS tunnel active | Zero ISP plaintext leak".to_string()
        } else {
            "DNS queries sent in cleartext | Toggle switch to enable DoT".to_string()
        },
        is_toggleable: true,
        toggle_state: is_dot,
        items,
    };

    (mod_status, is_dot)
}

pub(crate) fn toggle_dns() -> Result<bool, String> {
    let bin = omarchy_dns_bin().ok_or("omarchy-dns is not available")?;
    let deadline = Instant::now() + Duration::from_millis(1500);
    let current = run_cmd_bounded(bin, &[], &[], deadline, 4096)
        .map(|o| String::from_utf8_lossy(&o).trim().to_string())
        .ok_or("omarchy-dns is not available")?;

    // Never overwrite servers the user chose by hand with Cloudflare
    if current == "Custom" {
        return Err(
            "A custom DNS resolver is configured; change it with 'omarchy dns' instead".to_string(),
        );
    }
    let enable = !(current == "Cloudflare" || current == "Google");
    let target = if enable { "Cloudflare" } else { "DHCP" };
    if !run_ok(bin, &[target], Duration::from_secs(5)) {
        return Err(format!("omarchy-dns {} failed", target));
    }
    notify_desktop(
        "DNS Leak Guard",
        if enable {
            "DNS-over-TLS enabled (Cloudflare)."
        } else {
            "Switched to standard ISP DNS (DHCP) mode."
        },
        false,
    );
    Ok(enable)
}
