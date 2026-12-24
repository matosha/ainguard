//! Local OS counters. No hardware identifiers, process lists or shell commands.
use serde::Serialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Default, Serialize)]
pub struct Resources {
    cpu_percent: Option<f64>,
    resident_bytes: Option<u64>,
    gpu_percent: Option<f64>,
    dedicated_bytes: Option<u64>,
}

static CURRENT: Mutex<Option<Resources>> = Mutex::new(None);

pub fn current() -> Option<Resources> {
    *CURRENT.lock().unwrap()
}

pub async fn sample() {
    let mut previous = None;
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let Ok((cpu, mut metrics)) = tokio::task::spawn_blocking(platform::read).await else {
            continue;
        };
        let now = Instant::now();
        if let (Some((before, start)), Some(total)) = (previous, cpu) {
            let cores = std::thread::available_parallelism().map_or(1, usize::from);
            let elapsed = now.duration_since(start).as_secs_f64();
            if elapsed > 0.0 && total >= before {
                metrics.cpu_percent =
                    Some(((total - before) * 100.0 / elapsed / cores as f64).min(100.0));
            }
        }
        previous = cpu.map(|total| (total, now));
        *CURRENT.lock().unwrap() = Some(metrics);
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Performance::*;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    use windows_sys::core::w;

    fn seconds(time: FILETIME) -> f64 {
        ((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)) as f64
            / 10_000_000.0
    }

    // PDH arrays contain fixed-size entries followed by strings. Use aligned
    // storage and read only initialized numeric fields, never instance names.
    fn values(counter: PDH_HCOUNTER) -> Option<Vec<f64>> {
        if counter.is_null() {
            return None;
        }
        let (mut bytes, mut count) = (0, 0);
        // SAFETY: handles are live during this query. PDH supplies the required
        // byte count; on an instance-list race we discard the whole sample.
        unsafe {
            if PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut bytes,
                &mut count,
                null_mut(),
            ) != PDH_MORE_DATA
                || bytes == 0
                || bytes > 16 * 1024 * 1024
            {
                return None;
            }
            let len = (bytes as usize).div_ceil(size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>());
            let mut rows = vec![PDH_FMT_COUNTERVALUE_ITEM_W::default(); len];
            if PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut bytes,
                &mut count,
                rows.as_mut_ptr(),
            ) != 0
            {
                return None;
            }
            let samples: Vec<_> = rows
                .get(..count as usize)?
                .iter()
                .filter(|row| row.FmtValue.CStatus <= 1)
                .map(|row| row.FmtValue.Anonymous.doubleValue)
                .filter(|v| v.is_finite() && *v >= 0.0)
                .collect();
            (!samples.is_empty()).then_some(samples)
        }
    }

    pub fn read() -> (Option<f64>, Resources) {
        let mut metrics = Resources::default();
        // SAFETY: process pseudo-handle needs no close. All buffers are typed,
        // writable and valid for each synchronous call. The query owns both
        // counters and is closed on the same blocking thread that created it.
        unsafe {
            let process = GetCurrentProcess();
            let mut mem = PROCESS_MEMORY_COUNTERS::default();
            let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if K32GetProcessMemoryInfo(process, &mut mem, size) != 0 {
                metrics.resident_bytes = Some(mem.WorkingSetSize as u64);
            }
            let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
            let cpu = (GetProcessTimes(process, &mut start, &mut end, &mut kernel, &mut user) != 0)
                .then(|| seconds(kernel) + seconds(user));
            let mut query = null_mut();
            if PdhOpenQueryW(null(), 0, &mut query) == 0 {
                let mut engine = null_mut();
                let mut memory = null_mut();
                let has_engine = PdhAddEnglishCounterW(
                    query,
                    w!(r"\GPU Engine(*)\Utilization Percentage"),
                    0,
                    &mut engine,
                ) == 0;
                let has_memory = PdhAddEnglishCounterW(
                    query,
                    w!(r"\GPU Adapter Memory(*)\Dedicated Usage"),
                    0,
                    &mut memory,
                ) == 0;
                if PdhCollectQueryData(query) == 0 {
                    if has_engine {
                        std::thread::sleep(Duration::from_millis(750));
                    }
                    if PdhCollectQueryData(query) == 0 {
                        if has_engine {
                            metrics.gpu_percent = values(engine)
                                .and_then(|v| v.into_iter().reduce(f64::max))
                                .map(|n| n.min(100.0));
                        }
                        if has_memory {
                            metrics.dedicated_bytes =
                                values(memory).map(|v| v.iter().sum::<f64>() as u64);
                        }
                    }
                }
                PdhCloseQuery(query);
            }
            (cpu, metrics)
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::fs;

    fn process_time() -> Option<f64> {
        let stat = fs::read_to_string("/proc/self/stat").ok()?;
        let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
        let user: u64 = fields.nth(11)?.parse().ok()?;
        let system: u64 = fields.next()?.parse().ok()?;
        // SAFETY: sysconf takes a fixed selector and no pointers.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        (hz > 0).then(|| (user + system) as f64 / hz as f64)
    }

    pub fn read() -> (Option<f64>, Resources) {
        let resident_bytes = fs::read_to_string("/proc/self/status").ok().and_then(|s| {
            s.lines()
                .find(|line| line.starts_with("VmRSS:"))?
                .split_whitespace()
                .nth(1)?
                .parse::<u64>()
                .ok()?
                .checked_mul(1024)
        });
        let mut metrics = Resources {
            resident_bytes,
            ..Default::default()
        };
        if let Ok(cards) = fs::read_dir("/sys/class/drm") {
            for card in cards.flatten() {
                let name = card.file_name();
                if !name
                    .to_string_lossy()
                    .strip_prefix("card")
                    .is_some_and(|s| s.parse::<u32>().is_ok())
                {
                    continue;
                }
                let read = |file: &str| {
                    fs::read_to_string(card.path().join("device").join(file))
                        .ok()?
                        .trim()
                        .parse::<u64>()
                        .ok()
                };
                if let Some(busy) = read("gpu_busy_percent").filter(|p| *p <= 100) {
                    metrics.gpu_percent =
                        Some(metrics.gpu_percent.unwrap_or_default().max(busy as f64));
                }
                if let Some(bytes) = read("mem_info_vram_used") {
                    metrics.dedicated_bytes = Some(
                        metrics
                            .dedicated_bytes
                            .unwrap_or_default()
                            .saturating_add(bytes),
                    );
                }
            }
        }
        (process_time(), metrics)
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    pub fn read() -> (Option<f64>, super::Resources) {
        (None, super::Resources::default())
    }
}
