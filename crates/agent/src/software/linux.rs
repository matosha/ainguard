//! Join local TCP LISTEN socket inodes to visible process FDs. Reading only
//! /proc/net would incorrectly attribute host sockets to host-network containers.
use super::*;
use ainguard_common::software::{Origin, Signal};
mod usage;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use tokio::process::Command;

#[derive(Clone, Copy)]
enum Manager {
    Dpkg,
    Rpm,
}

impl Manager {
    fn detect() -> Option<Self> {
        if Path::new("/usr/bin/dpkg-query").is_file() {
            Some(Self::Dpkg)
        } else if Path::new("/usr/bin/rpm").is_file() {
            Some(Self::Rpm)
        } else {
            None
        }
    }
    async fn installed(self, data: &mut Inventory) {
        // Fixed commands, no agent or task input. Skip residual dpkg config entries.
        let (source, query) = match self {
            Self::Dpkg => (
                "dpkg",
                r#"/usr/bin/dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\t${Version}\n'"#,
            ),
            Self::Rpm => (
                "rpm",
                r#"/usr/bin/rpm -qa --qf 'installed\t%{NAME}\t%{VERSION}-%{RELEASE}\n'"#,
            ),
        };
        let Ok(result) = crate::executor::run(query, 30).await else {
            data.partial = true;
            return;
        };
        data.partial |= result.exit_code != Some(0) || result.truncated;
        for row in result.stdout.split_terminator('\n') {
            if let Some((name, version)) = row
                .strip_prefix("installed\t")
                .and_then(|r| r.split_once('\t'))
            {
                data.programs.push(Program {
                    name: name.into(),
                    version: version.into(),
                    publisher: String::new(),
                    install_path: String::new(),
                    signals: Default::default(),
                    source: source.into(),
                });
            }
        }
    }
    async fn owner(self, path: &Path) -> (Origin, Option<String>) {
        let unknown = (Origin::Unknown, None);
        let Some(path) = path.to_str() else {
            return unknown;
        };
        // dpkg-query treats its arguments as patterns. Never expand wildcard paths.
        if !path.starts_with('/')
            || path.contains(['*', '?', '[', '\\'])
            || path.ends_with(" (deleted)")
        {
            return unknown;
        }
        let mut cmd = match self {
            Self::Dpkg => {
                let mut c = Command::new("/usr/bin/dpkg-query");
                c.args(["-S", "--", path]);
                // Account for merged /usr where the package records the old path.
                if path.starts_with("/usr/bin/") || path.starts_with("/usr/sbin/") {
                    c.arg(&path[4..]);
                }
                c
            }
            Self::Rpm => {
                let mut c = Command::new("/usr/bin/rpm");
                c.args(["-qf", "--qf", "%{NAME}", "--", path]);
                c
            }
        };
        let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(3),
            cmd.env("LC_ALL", "C").kill_on_drop(true).output(),
        )
        .await
        else {
            return unknown;
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let package = match self {
            Self::Dpkg => stdout
                .lines()
                .find_map(|s| s.split_once(": ").map(|(name, _)| name)),
            Self::Rpm => out.status.success().then_some(stdout.trim()),
        };
        if let Some(name) = package.filter(|s| !s.is_empty()) {
            return (Origin::SystemPackage, Some(name.into()));
        }
        if out.status.code() == Some(1)
            && (String::from_utf8_lossy(&out.stderr).contains("no path found matching pattern")
                || stdout.contains("is not owned by any package"))
        {
            return (Origin::NonOs, None);
        }
        unknown
    }
}

fn listen_socket(line: &str) -> Option<(u64, u16)> {
    let mut fields = line.split_whitespace();
    let (_, hex) = fields.nth(1)?.rsplit_once(':')?;
    if fields.nth(1)? != "0A" {
        return None;
    }
    let inode = fields.nth(5)?.parse().ok()?;
    Some((inode, u16::from_str_radix(hex, 16).ok()?))
}

type LocalListener = (String, PathBuf, u16);
fn local_listeners() -> std::io::Result<(BTreeSet<LocalListener>, bool)> {
    let mut sockets = BTreeMap::new();
    let mut partial = false;
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match fs::read_to_string(table) {
            Ok(text) => sockets.extend(text.lines().filter_map(listen_socket)),
            Err(e) if table.ends_with('6') && e.kind() == std::io::ErrorKind::NotFound => (),
            Err(_) => partial = true,
        }
    }
    let mut found = BTreeSet::new();
    for dir in fs::read_dir("/proc")?.flatten() {
        if dir.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let base = dir.path();
        let Ok(fds) = fs::read_dir(base.join("fd")) else {
            partial = true;
            continue;
        };
        let mut ports = BTreeSet::new();
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = link
                .to_str()
                .and_then(|s| s.strip_prefix("socket:["))
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if let Some(port) = sockets.get(&inode) {
                ports.insert(*port);
            }
        }
        if ports.is_empty() {
            continue;
        }
        let path = fs::read_link(base.join("exe")).unwrap_or_default();
        let name = fs::read_to_string(base.join("comm")).unwrap_or_default();
        for port in ports {
            found.insert((name.trim().to_owned(), path.clone(), port));
        }
    }
    Ok((found, partial))
}

fn distribution(text: &str) -> Option<ainguard_common::software::Distribution> {
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .map(|v| v.trim().trim_matches(['\'', '"']).to_owned())
    };
    let distro = ainguard_common::software::Distribution {
        id: field("ID=")?,
        release: field("VERSION_ID=")?,
    };
    distro.valid().then_some(distro)
}

#[test]
fn release_is_measured_not_inferred_from_lineage() {
    assert_eq!(
        distribution("ID=ubuntu\nVERSION_ID=\"22.04\"")
            .unwrap()
            .release,
        "22.04"
    );
    assert!(distribution("ID=other\nID_LIKE=debian\nVERSION_ID=12").is_none());
    assert!(distribution("ID=debian\nVERSION_ID=testing").is_none());
}

pub(super) async fn collect() -> Inventory {
    let mut data = Inventory::default();
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        data.distribution = distribution(&text);
    }
    let manager = Manager::detect();
    if let Some(m) = manager {
        m.installed(&mut data).await;
    } else {
        data.partial = true;
    }
    let Ok(Ok((listeners, partial))) = tokio::task::spawn_blocking(local_listeners).await else {
        data.partial = true;
        return data;
    };
    data.partial |= partial || listeners.len() > Inventory::MAX_LISTENERS;
    let mut owners = BTreeMap::new();
    for (process, path, tcp_port) in listeners.into_iter().take(Inventory::MAX_LISTENERS) {
        let (origin, package) = if let Some(m) = manager {
            if !owners.contains_key(&path) {
                owners.insert(path.clone(), m.owner(&path).await);
            }
            owners[&path].clone()
        } else {
            (Origin::Unknown, None)
        };
        data.listeners.push(Listener {
            process,
            tcp_port,
            origin,
            package,
        });
    }
    let mut snapshot = tokio::task::spawn_blocking(move || {
        usage::observe(&mut data);
        data
    })
    .await
    .unwrap_or_else(|_| Inventory {
        partial: true,
        ..Default::default()
    });
    for listener in &snapshot.listeners {
        if let Some(pkg) = &listener.package {
            for app in snapshot.programs.iter_mut().filter(|p| &p.name == pkg) {
                app.signals.insert(Signal::Tcp);
            }
        }
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_listen_sockets() {
        let row = "0: 00000000:1F90 00000000:0000 0A 0:0 00:0 0 1000 0 2345 1";
        assert_eq!(listen_socket(row), Some((2345, 8080)));
        assert_eq!(listen_socket(&row.replace(" 0A ", " 01 ")), None);
    }
    #[test]
    fn finds_own_listener_without_connecting() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let exe = std::env::current_exe().unwrap();
        assert!(
            local_listeners()
                .unwrap()
                .0
                .iter()
                .any(|(_, p, n)| p == &exe && *n == port)
        );
    }
}
