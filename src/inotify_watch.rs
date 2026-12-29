//! Zero-dependency Linux `inotify(7)` wrapper for real-time file integrity monitoring.
//!
//! Lets the session daemon react immediately to modifications on canary decoys,
//! SSH configuration, shell startup scripts, user systemd units, Hyprland configs,
//! autostart entries, and Omarchy plugin manifests without tight polling loops.

use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const IN_NONBLOCK: i32 = 0o0004000;
pub const IN_CLOEXEC: i32 = 0o2000000;

pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const IN_IGNORED: u32 = 0x0000_8000;

pub const DEFAULT_WATCH_MASK: u32 =
    IN_MODIFY | IN_ATTRIB | IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF;

const INOTIFY_HEADER_LEN: usize = 16;

extern "C" {
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, pathname: *const u8, mask: u32) -> i32;
    fn inotify_rm_watch(fd: i32, wd: i32) -> i32;
    fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    fn close(fd: i32) -> i32;
}

/// One parsed `inotify_event` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub name: Option<String>,
}

impl InotifyEvent {
    pub fn is_overflow(&self) -> bool {
        self.mask & IN_Q_OVERFLOW != 0
    }

    pub fn is_ignored(&self) -> bool {
        self.mask & IN_IGNORED != 0
    }

    pub fn is_self_removed(&self) -> bool {
        self.mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED) != 0
    }
}

/// Parses one or more `struct inotify_event` entries from a raw `read(2)` buffer.
pub fn parse_inotify_buffer(buf: &[u8]) -> Vec<InotifyEvent> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + INOTIFY_HEADER_LEN <= buf.len() {
        let wd = i32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]);
        let mask = u32::from_ne_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]);
        let name_len = u32::from_ne_bytes([
            buf[offset + 12],
            buf[offset + 13],
            buf[offset + 14],
            buf[offset + 15],
        ]) as usize;
        offset += INOTIFY_HEADER_LEN;
        if offset.saturating_add(name_len) > buf.len() {
            break;
        }
        let name = if name_len > 0 {
            let raw = &buf[offset..offset + name_len];
            let trimmed = match raw.iter().position(|&b| b == 0) {
                Some(pos) => &raw[..pos],
                None => raw,
            };
            if trimmed.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(trimmed).into_owned())
            }
        } else {
            None
        };
        offset += name_len;
        out.push(InotifyEvent { wd, mask, name });
    }
    out
}

/// Owned Linux `inotify` descriptor tracking watched paths by descriptor.
pub struct InotifyWatch {
    fd: i32,
    watches: HashMap<i32, PathBuf>,
    paths: HashMap<PathBuf, i32>,
}

impl InotifyWatch {
    pub fn open() -> std::io::Result<Self> {
        // SAFETY: inotify_init1 takes only constant flag bits and returns an owned fd or -1.
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            watches: HashMap::new(),
            paths: HashMap::new(),
        })
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn watch_count(&self) -> usize {
        self.watches.len()
    }

    pub fn path_for_wd(&self, wd: i32) -> Option<&Path> {
        self.watches.get(&wd).map(PathBuf::as_path)
    }

    pub fn has_path(&self, path: &Path) -> bool {
        self.paths.contains_key(path)
    }

    pub fn add_default_watch(&mut self, path: &Path) -> std::io::Result<i32> {
        self.add_watch(path, DEFAULT_WATCH_MASK)
    }

    pub fn add_watch(&mut self, path: &Path, mask: u32) -> std::io::Result<i32> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
        // SAFETY: self.fd is a valid inotify fd and c_path is NUL-terminated for this call.
        let wd = unsafe { inotify_add_watch(self.fd, c_path.as_ptr().cast::<u8>(), mask) };
        if wd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = path.to_path_buf();
        if let Some(prev_path) = self.watches.insert(wd, owned.clone()) {
            if prev_path != owned {
                self.paths.remove(&prev_path);
            }
        }
        self.paths.insert(owned, wd);
        Ok(wd)
    }

    pub fn remove_watch(&mut self, wd: i32) {
        if let Some(path) = self.watches.remove(&wd) {
            self.paths.remove(&path);
            // SAFETY: self.fd is owned by self and wd is a watch descriptor returned by it.
            unsafe {
                inotify_rm_watch(self.fd, wd);
            }
        }
    }

    /// Drains all currently queued events without blocking.
    /// Returns `(events, overflow_or_error)`.
    pub fn read_events(&mut self) -> (Vec<InotifyEvent>, bool) {
        let mut events = Vec::new();
        let mut lost = false;
        let mut buf = [0u8; 8192];
        loop {
            // SAFETY: buf is valid and writable for buf.len() bytes; self.fd is non-blocking.
            let n = unsafe {
                read(
                    self.fd,
                    buf.as_mut_ptr().cast::<std::ffi::c_void>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() != std::io::ErrorKind::WouldBlock {
                    lost = true;
                }
                break;
            }
            if n == 0 {
                break;
            }
            for ev in parse_inotify_buffer(&buf[..n as usize]) {
                if ev.is_overflow() {
                    lost = true;
                }
                if ev.is_ignored() {
                    if let Some(path) = self.watches.remove(&ev.wd) {
                        self.paths.remove(&path);
                    }
                }
                events.push(ev);
            }
        }
        (events, lost)
    }
}

impl Drop for InotifyWatch {
    fn drop(&mut self) {
        // SAFETY: self.fd is owned by self and closed exactly once.
        unsafe { close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_parse_inotify_buffer() {
        let mut buf = Vec::new();
        // wd = 7, mask = IN_MODIFY, cookie = 0, len = 8 ("foo.txt\0")
        buf.extend_from_slice(&7i32.to_ne_bytes());
        buf.extend_from_slice(&IN_MODIFY.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&8u32.to_ne_bytes());
        buf.extend_from_slice(b"foo.txt\0");
        // Second event with no name (wd = -1, IN_Q_OVERFLOW)
        buf.extend_from_slice(&(-1i32).to_ne_bytes());
        buf.extend_from_slice(&IN_Q_OVERFLOW.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes());

        let events = parse_inotify_buffer(&buf);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].wd, 7);
        assert_eq!(events[0].mask, IN_MODIFY);
        assert_eq!(events[0].name.as_deref(), Some("foo.txt"));
        assert!(!events[0].is_overflow());
        assert!(events[1].is_overflow());
        assert_eq!(events[1].name, None);
    }

    #[test]
    fn test_inotify_watch_detects_file_modify_and_create() {
        let dir =
            std::env::temp_dir().join(format!("sentinel_inotify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut watch = InotifyWatch::open().expect("inotify_init1 should succeed on Linux");
        let wd = watch.add_default_watch(&dir).unwrap();
        assert_eq!(watch.path_for_wd(wd), Some(dir.as_path()));
        assert!(watch.has_path(&dir));

        let file = dir.join("test.conf");
        fs::write(&file, b"exec-once = demo\n").unwrap();

        let (events, lost) = watch.read_events();
        assert!(!lost);
        assert!(events
            .iter()
            .any(|e| e.name.as_deref() == Some("test.conf")));

        watch.remove_watch(wd);
        assert_eq!(watch.watch_count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }
}
