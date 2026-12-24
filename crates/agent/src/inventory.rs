//! Opt-in local system facts only. No shell, external services or remote probes.
use ainguard_common::protocol::SystemProfile;

pub struct Inventory(SystemProfile);

impl Inventory {
    pub fn new() -> Self {
        let mut profile = SystemProfile {
            architecture: std::env::consts::ARCH.into(),
            logical_cpus: std::thread::available_parallelism()
                .ok()
                .and_then(|n| n.get().try_into().ok()),
            ..Default::default()
        };
        platform::identify(&mut profile);
        Self(profile)
    }

    pub fn snapshot(&self) -> SystemProfile {
        let mut profile = self.0.clone();
        platform::measure(&mut profile);
        profile
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn text(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control))
        .then(|| value.to_owned())
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows_sys::Win32::System::Registry::*;
    use windows_sys::Win32::System::SystemInformation::*;
    use windows_sys::core::w;

    fn registry(path: &str, name: &str) -> Option<String> {
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut buf = [0u16; 256];
        let mut size = size_of_val(&buf) as u32;
        // SAFETY: both UTF-16 inputs are NUL-terminated and the byte count is
        // the size of the writable buffer, valid for the duration of this call.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wide(path).as_ptr(),
                wide(name).as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 {
            return None;
        }
        let end = buf.iter().position(|v| *v == 0)?;
        text(&String::from_utf16_lossy(&buf[..end]))
    }

    pub fn identify(p: &mut SystemProfile) {
        p.processor = registry(
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        );
        let path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let mut version = registry(path, "ProductName").unwrap_or_else(|| "Windows".into());
        if let Some(build) = registry(path, "CurrentBuildNumber") {
            // Some Windows 11 installations retain a Windows 10 ProductName.
            if build.parse::<u32>().is_ok_and(|n| n >= 22000) && version.starts_with("Windows 10 ")
            {
                version = version.replacen("Windows 10 ", "Windows 11 ", 1);
            }
            if let Some(release) = registry(path, "DisplayVersion") {
                version.push_str(&format!(" {release}"));
            }
            version.push_str(&format!(" (build {build})"));
        }
        p.os_version = text(&version);
    }

    pub fn measure(p: &mut SystemProfile) {
        // SAFETY: all output buffers are local and initialized. The directory is
        // passed to the disk API only after a successful, non-truncated read.
        unsafe {
            let mut mem = MEMORYSTATUSEX {
                dwLength: size_of::<MEMORYSTATUSEX>() as u32,
                ..Default::default()
            };
            if GlobalMemoryStatusEx(&mut mem) != 0 {
                p.memory_bytes = Some(mem.ullTotalPhys);
                p.available_memory_bytes = Some(mem.ullAvailPhys);
            }
            let mut dir = [0u16; 512];
            let n = GetWindowsDirectoryW(dir.as_mut_ptr(), dir.len() as u32) as usize;
            let (mut free, mut total) = (0, 0);
            if n > 0
                && n < dir.len()
                && GetDiskFreeSpaceExW(dir.as_ptr(), &mut free, &mut total, null_mut()) != 0
            {
                p.storage_bytes = Some(total);
                p.free_storage_bytes = Some(free);
            }
            // A Windows Update marker is a hint, not an assurance of reboot status.
            let mut key = null_mut();
            let rc = RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!(
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
                ),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            );
            p.reboot_hint = match rc {
                0 => {
                    RegCloseKey(key);
                    Some(true)
                }
                windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND => Some(false),
                _ => None,
            };
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::fs;

    pub fn identify(p: &mut SystemProfile) {
        if let Ok(os) = fs::read_to_string("/etc/os-release") {
            p.os_version = os.lines().find_map(|line| {
                text(line.strip_prefix("PRETTY_NAME=")?.trim_matches(['\'', '"']))
            });
        }
        if let Ok(cpu) = fs::read_to_string("/proc/cpuinfo") {
            p.processor = cpu.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                match name.trim() {
                    "model name" | "Hardware" => text(value),
                    _ => None,
                }
            });
        }
    }

    pub fn measure(p: &mut SystemProfile) {
        if let Ok(mem) = fs::read_to_string("/proc/meminfo") {
            let kib = |key: &str| {
                mem.lines().find_map(|line| {
                    line.strip_prefix(key)?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()?
                        .checked_mul(1024)
                })
            };
            p.memory_bytes = kib("MemTotal:");
            p.available_memory_bytes = kib("MemAvailable:");
        }
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: fixed NUL-terminated path; statvfs initializes the struct on success.
        if unsafe { libc::statvfs(c"/".as_ptr(), stats.as_mut_ptr()) } == 0 {
            let stats = unsafe { stats.assume_init() };
            let bytes =
                |n: libc::fsblkcnt_t| (u128::from(n) * u128::from(stats.f_frsize)).try_into().ok();
            p.storage_bytes = bytes(stats.f_blocks);
            p.free_storage_bytes = bytes(stats.f_bavail);
        }
        if std::path::Path::new("/etc/debian_version").is_file() {
            p.reboot_hint = std::path::Path::new("/run/reboot-required")
                .try_exists()
                .ok();
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    pub fn identify(_: &mut super::SystemProfile) {}
    pub fn measure(_: &mut super::SystemProfile) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_has_sane_bounds() {
        let mut snapshot = Inventory::new().snapshot();
        assert!(snapshot.valid());
        snapshot.memory_bytes = Some(50);
        snapshot.available_memory_bytes = Some(51);
        assert!(!snapshot.valid());
        snapshot.available_memory_bytes = None;
        snapshot.os_version = Some("x".repeat(257));
        assert!(!snapshot.valid());
    }
}
