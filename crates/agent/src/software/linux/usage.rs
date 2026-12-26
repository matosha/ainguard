//! Local associations. Only package-owned bin entries are eligible for optional path reporting.
use super::*;

fn canonical(path: &str) -> &str {
    if path.starts_with("/usr/bin/")
        || path.starts_with("/usr/sbin/")
        || path.starts_with("/usr/lib/")
    {
        &path[4..]
    } else {
        path
    }
}

fn safe_package(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-.+:".contains(&c))
}

fn dependencies() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let Ok(status) = fs::read_to_string("/var/lib/dpkg/status") else {
        return names;
    };
    for stanza in status
        .split("\n\n")
        .filter(|s| s.contains("Status: install ok installed"))
    {
        for line in stanza.lines().filter_map(|s| {
            s.strip_prefix("Depends: ")
                .or_else(|| s.strip_prefix("Pre-Depends: "))
        }) {
            for item in line.split([',', '|']) {
                if let Some(name) = item.split_whitespace().next() {
                    names.insert(name.split(':').next().unwrap_or(name).to_string());
                }
            }
        }
    }
    names
}

fn enabled_units() -> BTreeSet<String> {
    let mut units = BTreeSet::new();
    for root in [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/usr/lib/systemd/system",
    ] {
        for entry in fs::read_dir(root).into_iter().flatten().flatten() {
            if entry
                .path()
                .extension()
                .is_some_and(|s| s == "wants" || s == "requires")
            {
                for link in fs::read_dir(entry.path()).into_iter().flatten().flatten() {
                    units.insert(link.file_name().to_string_lossy().to_string());
                }
            }
        }
    }
    units
}

pub(super) fn observe(data: &mut Inventory) {
    // Use the local package manifests to match executables and loaded libraries.
    // A package without a trustworthy manifest is unknown, never dormant.
    if !Path::new("/var/lib/dpkg/info").is_dir() {
        return;
    }
    let unix = fs::read_to_string("/proc/net/unix").unwrap_or_default();
    let unix: BTreeSet<_> = unix
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().take(7).collect();
            (fields.get(3) == Some(&"00010000")).then(|| format!("socket:[{}]", fields[6]))
        })
        .collect();
    let mut running = BTreeSet::new();
    let mut sockets = BTreeSet::new();
    let mut libs = BTreeSet::new();
    let Ok(procs) = fs::read_dir("/proc") else {
        data.partial = true;
        return;
    };
    for dir in procs
        .flatten()
        .filter(|d| d.file_name().to_string_lossy().parse::<u32>().is_ok())
    {
        let base = dir.path();
        if let Ok(exe) = fs::read_link(base.join("exe")) {
            let path = canonical(&exe.to_string_lossy())
                .trim_end_matches(" (deleted)")
                .to_string();
            if fs::read_dir(base.join("fd"))
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|f| fs::read_link(f.path()).ok())
                .any(|p| unix.contains(p.to_string_lossy().as_ref()))
            {
                sockets.insert(path.clone());
            }
            running.insert(path);
        }
        match fs::read_to_string(base.join("maps")) {
            Ok(text) => {
                for path in text
                    .lines()
                    .filter_map(|s| s.split_whitespace().nth(5))
                    .filter(|s| s.starts_with('/') && s.contains(".so"))
                {
                    libs.insert(canonical(path).to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => data.partial = true,
            _ => (),
        }
    }
    let deps = dependencies();
    let enabled = enabled_units();
    for app in &mut data.programs {
        if app.source != "dpkg" || !safe_package(&app.name) {
            continue;
        }
        let Ok(files) = fs::read_to_string(format!("/var/lib/dpkg/info/{}.list", app.name)) else {
            continue;
        };
        let signals = &mut app.signals;
        if deps.contains(app.name.split(':').next().unwrap_or_default()) {
            signals.insert(Signal::Dependency);
        }
        for f in files.lines() {
            let path = canonical(f);
            if path.starts_with("/bin/") || path.starts_with("/sbin/") {
                signals.insert(Signal::Tracked);
                // Prefer the package's namesake, e.g. /usr/bin/apt, otherwise
                // retain the first direct bin entry listed by dpkg.
                let bin = path.rsplit('/').next().unwrap_or_default();
                if safe_package(bin)
                    && path.matches('/').count() == 2
                    && (app.install_path.is_empty() || app.name.split(':').next() == Some(bin))
                {
                    app.install_path = f.to_owned();
                }
            }
            if running.contains(path) {
                signals.insert(Signal::Running);
            }
            if sockets.contains(path) {
                signals.insert(Signal::UnixSocket);
            }
            if libs.contains(path) {
                signals.insert(Signal::LoadedLibrary);
            }
            if path.starts_with("/etc/cron.") && Path::new(f).is_file() {
                signals.insert(Signal::Scheduled);
            }
            if let Some(unit) = path.strip_prefix("/lib/systemd/system/") {
                if unit.ends_with(".timer") && enabled.contains(unit) {
                    signals.insert(Signal::Scheduled);
                }
                if unit.ends_with(".service") {
                    if enabled.contains(unit) {
                        signals.insert(Signal::ServiceEnabled);
                    } else if fs::read_link(format!("/etc/systemd/system/{unit}"))
                        .is_ok_and(|s| s == Path::new("/dev/null"))
                    {
                        signals.insert(Signal::ServiceDisabled);
                    }
                }
            }
        }
    }
}
