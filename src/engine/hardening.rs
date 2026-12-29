//! Module 8: Kernel, Secure Boot, TPM 2.0, LUKS & Firewall Hardening Studio.

use super::*;

const SECURE_BOOT_EFIVAR: &str =
    "firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

pub(crate) struct HardeningPaths<'a> {
    pub sys_root: &'a Path,
    pub proc_root: &'a Path,
    pub ufw_conf: &'a Path,
    pub nft_ruleset: Option<&'a str>,
}

/// Decodes Linux `/proc/sys/kernel/tainted` bitmask into human-readable flags.
pub(crate) fn decode_kernel_taint(mask: u64) -> Vec<&'static str> {
    const FLAGS: &[(u64, &str)] = &[
        (1 << 0, "P:proprietary"),
        (1 << 1, "F:forced-load"),
        (1 << 2, "S:unsafe-smp"),
        (1 << 3, "R:forced-unload"),
        (1 << 4, "M:machine-check"),
        (1 << 5, "B:bad-page"),
        (1 << 6, "U:user-taint"),
        (1 << 7, "D:oops-die"),
        (1 << 8, "A:acpi-override"),
        (1 << 9, "W:warning"),
        (1 << 10, "C:staging"),
        (1 << 11, "I:firmware-workaround"),
        (1 << 12, "O:out-of-tree"),
        (1 << 13, "E:unsigned-module"),
        (1 << 14, "L:soft-lockup"),
        (1 << 15, "K:livepatch"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, label)| *label)
        .collect()
}

fn read_bytes_bounded(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut buf = Vec::new();
    (&mut f)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    Some(buf)
}

fn count_wildcard_tcp_listeners(proc_root: &Path) -> usize {
    let mut count = 0usize;
    for (rel, proto) in [("net/tcp", "tcp"), ("net/tcp6", "tcp6")] {
        if let Ok(text) = read_file_bounded(&proc_root.join(rel), 16 * 1024 * 1024) {
            count += text
                .lines()
                .skip(1)
                .filter_map(|l| net::parse_proc_net_line(l, proto))
                .filter(|s| s.is_listener() && net::is_wildcard_address(&s.local_ip))
                .count();
        }
    }
    count
}

fn read_nft_ruleset_if_permitted() -> Option<String> {
    if !Path::new("/usr/bin/nft").exists() {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(1500);
    let (code, out) = run_cmd_bounded_status(
        "/usr/bin/nft",
        &["list", "ruleset"],
        &[],
        deadline,
        256 * 1024,
    )?;
    if code == 0 {
        Some(String::from_utf8_lossy(&out).into_owned())
    } else {
        None
    }
}

pub(crate) fn evaluate_hardening() -> (ModuleStatus, u32, Vec<HardeningCheck>) {
    let nft_out = read_nft_ruleset_if_permitted();
    evaluate_hardening_in(HardeningPaths {
        sys_root: Path::new("/sys"),
        proc_root: Path::new("/proc"),
        ufw_conf: Path::new("/etc/ufw/ufw.conf"),
        nft_ruleset: nft_out.as_deref(),
    })
}

pub(crate) fn evaluate_hardening_in(
    paths: HardeningPaths<'_>,
) -> (ModuleStatus, u32, Vec<HardeningCheck>) {
    let mut checks = Vec::new();
    let mut score = 0u32;

    // 1. UEFI Secure Boot (10 pts)
    let sb_bytes = read_bytes_bounded(&paths.sys_root.join(SECURE_BOOT_EFIVAR), 64);
    let (sb_passed, sb_cur, sb_detail) = match sb_bytes {
        Some(ref b) if b.len() >= 5 && b[b.len() - 1] == 1 => {
            (true, "enabled", "UEFI Secure Boot enforcing signatures")
        }
        Some(ref b) if b.len() >= 5 => (
            false,
            "disabled",
            "UEFI Secure Boot variable reports disabled",
        ),
        _ => (
            false,
            "unavailable",
            "Secure Boot efivar unavailable (legacy boot or restricted)",
        ),
    };
    if sb_passed {
        score += 10;
    }
    checks.push(HardeningCheck {
        id: "secure_boot".to_string(),
        label: "UEFI Secure Boot".to_string(),
        key: "boot.secure_boot".to_string(),
        current: sb_cur.to_string(),
        target: "enabled".to_string(),
        passed: sb_passed,
        category: "boot".to_string(),
        detail: sb_detail.to_string(),
    });

    // 2. TPM 2.0 (8 pts)
    let tpm_ver = read_file_bounded(&paths.sys_root.join("class/tpm/tpm0/tpm_version_major"), 32)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "absent".to_string());
    let tpm_passed = tpm_ver == "2";
    if tpm_passed {
        score += 8;
    }
    checks.push(HardeningCheck {
        id: "tpm2".to_string(),
        label: "TPM 2.0".to_string(),
        key: "boot.tpm2".to_string(),
        current: if tpm_ver == "absent" {
            "absent".to_string()
        } else {
            format!("v{}", tpm_ver)
        },
        target: "v2".to_string(),
        passed: tpm_passed,
        category: "boot".to_string(),
        detail: if tpm_passed {
            "Hardware TPM 2.0 detected".to_string()
        } else {
            "TPM 2.0 not present or not exposed in sysfs".to_string()
        },
    });

    // 3. Active LUKS / dm-crypt volume (10 pts)
    let mut luks_found = false;
    if let Ok(rd) = fs::read_dir(paths.sys_root.join("block")) {
        for entry in rd.flatten().take(128) {
            let uuid_path = entry.path().join("dm/uuid");
            if let Ok(uuid) = read_file_bounded(&uuid_path, 256) {
                if uuid.trim().starts_with("CRYPT-") {
                    luks_found = true;
                    break;
                }
            }
        }
    }
    if luks_found {
        score += 10;
    }
    checks.push(HardeningCheck {
        id: "luks".to_string(),
        label: "LUKS / dm-crypt".to_string(),
        key: "boot.luks".to_string(),
        current: if luks_found { "active" } else { "none" }.to_string(),
        target: "active".to_string(),
        passed: luks_found,
        category: "boot".to_string(),
        detail: if luks_found {
            "At least one dm-crypt encrypted block device active".to_string()
        } else {
            "No active CRYPT- device-mapper volume detected".to_string()
        },
    });

    // 4. 12 live sysctl hardening controls (5 pts each = 60 pts)
    let proc_sys = paths.proc_root.join("sys");
    let mut sysctl_passed = 0usize;
    for ctrl in kernel::SYSCTL_HARDENING_CONTROLS {
        let raw_val = read_file_bounded(&proc_sys.join(ctrl.proc_rel), 64)
            .ok()
            .map(|s| s.trim().to_string());
        let parsed = raw_val.as_deref().and_then(|s| s.parse::<i64>().ok());
        let passed = parsed.is_some_and(|v| ctrl.matches(v));
        if passed {
            score += 5;
            sysctl_passed += 1;
        }
        checks.push(HardeningCheck {
            id: ctrl.key.replace('.', "_"),
            label: ctrl.label.to_string(),
            key: ctrl.key.to_string(),
            current: raw_val.unwrap_or_else(|| "unavailable".to_string()),
            target: ctrl.target.to_string(),
            passed,
            category: "sysctl".to_string(),
            detail: format!(
                "Target {} (current via /proc/sys/{})",
                ctrl.target, ctrl.proc_rel
            ),
        });
    }

    // 5. Kernel taint & modules check (6 pts)
    let taint_raw = read_file_bounded(&proc_sys.join("kernel/tainted"), 64)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let mod_count = read_file_bounded(&paths.proc_root.join("modules"), 512 * 1024)
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);
    let (taint_passed, taint_cur, taint_detail, severe_taint) = match taint_raw {
        Some(0) => (
            true,
            "clean (0)".to_string(),
            format!("Kernel untainted ({} loaded modules)", mod_count),
            false,
        ),
        Some(mask) => {
            let flags = decode_kernel_taint(mask);
            let label = if flags.is_empty() {
                format!("tainted ({})", mask)
            } else {
                flags.join(", ")
            };
            let severe = mask & ((1 << 1) | (1 << 12) | (1 << 13)) != 0;
            (
                !severe && mask == 0,
                label.clone(),
                format!("Taint bitmask {}: {} ({} modules)", mask, label, mod_count),
                severe,
            )
        }
        None => (
            false,
            "unavailable".to_string(),
            "Could not read /proc/sys/kernel/tainted".to_string(),
            false,
        ),
    };
    if taint_passed {
        score += 6;
    }
    checks.push(HardeningCheck {
        id: "kernel_taint".to_string(),
        label: "Kernel Taint & Modules".to_string(),
        key: "kernel.tainted".to_string(),
        current: taint_cur,
        target: "clean (0)".to_string(),
        passed: taint_passed,
        category: "kernel".to_string(),
        detail: taint_detail,
    });

    // 6. Firewall vs wildcard listeners cross-check (6 pts)
    let wildcard_listeners = count_wildcard_tcp_listeners(paths.proc_root);
    let ufw_enabled = read_file_bounded(paths.ufw_conf, 16 * 1024)
        .ok()
        .is_some_and(|text| {
            text.lines().any(|line| {
                let t = line.trim();
                !t.starts_with('#') && t.replace(' ', "").eq_ignore_ascii_case("ENABLED=yes")
            })
        });
    let nft_has_input_hook = paths.nft_ruleset.is_some_and(|rs| {
        let lower = rs.to_ascii_lowercase();
        lower.contains("hook input")
            && (lower.contains("policy drop") || lower.contains("policy reject"))
    });
    let fw_active = ufw_enabled || nft_has_input_hook;
    let fw_unverified = !fw_active && paths.nft_ruleset.is_none();
    let exposed_no_fw = wildcard_listeners > 0 && !fw_active && !fw_unverified;
    let fw_passed = fw_active || wildcard_listeners == 0;
    if fw_passed {
        score += 6;
    }
    let fw_current = if ufw_enabled {
        "ufw active".to_string()
    } else if nft_has_input_hook {
        "nftables active".to_string()
    } else if fw_unverified {
        format!("unverified ({} wildcard)", wildcard_listeners)
    } else {
        format!("inactive ({} wildcard)", wildcard_listeners)
    };
    let fw_detail = if fw_active {
        format!(
            "Firewall active; {} wildcard TCP listener(s) guarded",
            wildcard_listeners
        )
    } else if fw_unverified {
        format!(
            "Firewall ruleset unverified (unprivileged); {} wildcard TCP listener(s)",
            wildcard_listeners
        )
    } else if wildcard_listeners > 0 {
        format!(
            "Firewall inactive with {} non-loopback wildcard TCP listener(s)!",
            wildcard_listeners
        )
    } else {
        "No wildcard TCP listeners exposed".to_string()
    };
    checks.push(HardeningCheck {
        id: "firewall".to_string(),
        label: "Firewall & Wildcard Exposure".to_string(),
        key: "firewall.input".to_string(),
        current: fw_current,
        target: "active".to_string(),
        passed: fw_passed,
        category: "firewall".to_string(),
        detail: fw_detail,
    });

    let score = score.min(100);
    let status = if score >= 80 && !severe_taint && !exposed_no_fw {
        Status::Secure
    } else {
        Status::Warning
    };

    let mut items = vec![
        format!("Host Hardening Score: {}/100", score),
        format!(
            "Sysctl Controls: {}/{} compliant",
            sysctl_passed,
            kernel::SYSCTL_HARDENING_CONTROLS.len()
        ),
        format!(
            "Boot Posture: Secure Boot={}, TPM={}, LUKS={}",
            sb_cur,
            if tpm_passed { "2.0" } else { "no" },
            if luks_found { "active" } else { "none" }
        ),
    ];
    for c in checks.iter().filter(|c| !c.passed) {
        items.push(format!(
            "[WARNING] {} = {} (target {})",
            c.key, c.current, c.target
        ));
    }

    let summary = format!(
        "Score {}/100 ({}/{} sysctl)",
        score,
        sysctl_passed,
        kernel::SYSCTL_HARDENING_CONTROLS.len()
    );
    let detail = if status == Status::Secure {
        "Boot security, kernel sysctls, and firewall posture meet hardened targets".to_string()
    } else {
        "One or more hardening controls differ from targets; open Hardening & FIM tab to apply"
            .to_string()
    };

    let module = ModuleStatus {
        id: "hardening".to_string(),
        name: "Kernel & Boot Hardening".to_string(),
        status,
        summary,
        detail,
        is_toggleable: false,
        toggle_state: false,
        items,
    };

    (module, score, checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_kernel_taint() {
        assert!(decode_kernel_taint(0).is_empty());
        let flags = decode_kernel_taint((1 << 0) | (1 << 12) | (1 << 13));
        assert!(flags.contains(&"P:proprietary"));
        assert!(flags.contains(&"O:out-of-tree"));
        assert!(flags.contains(&"E:unsigned-module"));
    }

    #[test]
    fn test_hardening_score_full_and_apply_rollback() {
        let root = env::temp_dir().join(format!("sentinel_hardening_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sys_root = root.join("sys");
        let proc_root = root.join("proc");
        let proc_sys = proc_root.join("sys");
        let ufw_conf = root.join("ufw.conf");

        // Boot: Secure Boot enabled, TPM2, LUKS
        let sb = sys_root.join(SECURE_BOOT_EFIVAR);
        fs::create_dir_all(sb.parent().unwrap()).unwrap();
        fs::write(&sb, [0x06, 0x00, 0x00, 0x00, 0x01]).unwrap();
        let tpm = sys_root.join("class/tpm/tpm0/tpm_version_major");
        fs::create_dir_all(tpm.parent().unwrap()).unwrap();
        fs::write(&tpm, "2\n").unwrap();
        let luks = sys_root.join("block/dm-0/dm/uuid");
        fs::create_dir_all(luks.parent().unwrap()).unwrap();
        fs::write(&luks, "CRYPT-LUKS2-1234\n").unwrap();

        // Start with non-hardened sysctls
        for ctrl in kernel::SYSCTL_HARDENING_CONTROLS {
            let p = proc_sys.join(ctrl.proc_rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            let weak = if ctrl.key.ends_with("accept_redirects") {
                "1\n"
            } else {
                "0\n"
            };
            fs::write(p, weak).unwrap();
        }
        fs::write(proc_sys.join("kernel/tainted"), "0\n").unwrap();
        fs::write(proc_root.join("modules"), "ext4 100 0 - Live\n").unwrap();
        fs::create_dir_all(proc_root.join("net")).unwrap();
        fs::write(
            proc_root.join("net/tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        )
        .unwrap();
        fs::write(&ufw_conf, "ENABLED=yes\n").unwrap();

        let (m0, s0, _) = evaluate_hardening_in(HardeningPaths {
            sys_root: &sys_root,
            proc_root: &proc_root,
            ufw_conf: &ufw_conf,
            nft_ruleset: None,
        });
        assert_eq!(s0, 40); // 10 + 8 + 10 + 0 + 6 + 6
        assert_eq!(m0.status, Status::Warning);

        // Apply sysctl hardening and verify score hits 100
        let conf_path = root.join("90-omarchy-sentinel-hardening.conf");
        let rollback_path = root.join("state/sysctl.rollback.json");
        // SAFETY: getuid has no preconditions
        let uid = unsafe { getuid() };
        let apply_res =
            kernel::apply_sysctl_hardening_in(&proc_sys, &conf_path, &rollback_path, uid);
        assert!(apply_res.success, "{}", apply_res.message);
        assert!(conf_path.exists());
        assert!(rollback_path.exists());

        let (m1, s1, checks1) = evaluate_hardening_in(HardeningPaths {
            sys_root: &sys_root,
            proc_root: &proc_root,
            ufw_conf: &ufw_conf,
            nft_ruleset: None,
        });
        assert_eq!(s1, 100, "{:?}", checks1);
        assert_eq!(m1.status, Status::Secure);

        // Rollback restores original values and drops config
        let rb_res =
            kernel::rollback_sysctl_hardening_in(&proc_sys, &conf_path, &rollback_path, uid);
        assert!(rb_res.success, "{}", rb_res.message);
        assert!(!conf_path.exists());
        assert!(!rollback_path.exists());
        assert_eq!(
            fs::read_to_string(proc_sys.join("kernel/kptr_restrict"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(proc_sys.join("net/ipv4/conf/all/accept_redirects"))
                .unwrap()
                .trim(),
            "1"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
