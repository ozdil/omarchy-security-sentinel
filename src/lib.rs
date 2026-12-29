pub mod ai;
pub mod cve;
pub mod inotify_watch;
pub mod kernel;
pub mod net;
pub mod subproc;
pub mod uevent;
pub mod usb;

pub use ai::{
    analyze_all_processes, analyze_socket_anomalies, AnomalySeverity, BehaviorAnalyzer,
    ProcessAnomaly, SocketAnomaly,
};
pub use kernel::{
    calculate_self_exe_sha256, constant_time_eq, enforce_anti_tamper,
    kernel_apply_network_blackout, kernel_apply_sysctl_hardening, kernel_clear_network_blackout,
    kernel_deauth_usb, kernel_freeze_pinned, kernel_freeze_process,
    kernel_is_network_blackout_active, kernel_network_blackout_state, kernel_quarantine_ip,
    kernel_reauth_usb, kernel_rollback_sysctl_hardening, kernel_sever_socket,
    kernel_terminate_pinned, kernel_terminate_process, kernel_thaw_pinned, kernel_thaw_process,
    parse_process_target, process_start_time, sha256_hex, BlackoutState, InterventionResult,
    SecureBuffer, SysctlCmp, SysctlControl, SYSCTL_HARDENING_CONTROLS,
};
