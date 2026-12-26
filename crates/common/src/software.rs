//! Opt-in measured software inventory. Package paths require a separate
//! local opt-in. Process arguments, PIDs and remote peers are not sent.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Report {
    Unchanged,
    Snapshot(Inventory),
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Inventory {
    #[serde(default)]
    pub collected_at: chrono::DateTime<chrono::Utc>,
    /// Measured with the same snapshot, never supplied by the planner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<Distribution>,
    pub programs: Vec<Program>,
    pub listeners: Vec<Listener>,
    pub partial: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Distribution {
    pub id: String,
    pub release: String,
}
impl Distribution {
    pub fn valid(&self) -> bool {
        matches!(self.id.as_str(), "debian" | "ubuntu")
            && !self.release.is_empty()
            && self.release.len() <= 24
            && self
                .release
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Program {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub publisher: String,
    /// Package metadata only, never a command line or running process path.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub install_path: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub signals: std::collections::BTreeSet<Signal>,
}

/// Absence of signals is not evidence that a package is unused. Tracked
/// denotes an application whose executables could be associated locally.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Signal {
    Tracked,
    Running,
    Tcp,
    UnixSocket,
    Scheduled,
    ServiceEnabled,
    ServiceDisabled,
    Dependency,
    LoadedLibrary,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Listener {
    pub process: String,
    pub tcp_port: u16,
    pub origin: Origin,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    SystemPackage,
    NonOs,
    Unknown,
}

fn safe(text: &str) -> bool {
    text.len() <= 256 && !text.chars().any(char::is_control)
}

impl Program {
    pub fn valid(&self) -> bool {
        !self.name.trim().is_empty()
            && safe(&self.install_path)
            && [&self.name, &self.version, &self.publisher, &self.source]
                .iter()
                .all(|s| safe(s))
    }
}
impl Listener {
    pub fn valid(&self) -> bool {
        self.tcp_port != 0
            && !self.process.trim().is_empty()
            && safe(&self.process)
            && self.package.as_deref().is_none_or(safe)
    }
}
impl Inventory {
    pub const MAX_PROGRAMS: usize = 5000;
    pub const MAX_LISTENERS: usize = 256;
    pub const MAX_BYTES: usize = 512 * 1024;
    pub fn valid(&self) -> bool {
        self.distribution.as_ref().is_none_or(Distribution::valid)
            && self.programs.len() <= Self::MAX_PROGRAMS
            && self.listeners.len() <= Self::MAX_LISTENERS
            && self.programs.iter().all(Program::valid)
            && self.listeners.iter().all(Listener::valid)
            && serde_json::to_vec(self).is_ok_and(|v| v.len() <= Self::MAX_BYTES)
    }
}

/// The exact read-only query is shared by the planner and both policy gates.
/// Do not generalize this to arbitrary registry reads.
pub const WINDOWS_PROGRAMS: &str = r#"powershell.exe -NoProfile -Command "Get-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher | Sort-Object DisplayName | ConvertTo-Csv -NoTypeInformation""#;
