//! Explicit local opt-in. The collector has no remote inputs and never connects
//! to a port. A slow package database must not block heartbeats or dispatch.
use ainguard_common::software::{Inventory, Listener, Program, Report};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(target_os = "linux")]
mod linux;

use tokio::sync::watch;
use uuid::Uuid;

#[derive(Default)]
struct Pending {
    data: Option<Inventory>,
    receipt: Option<Uuid>,
}
pub struct Reporter {
    pending: Arc<Mutex<Pending>>,
    trigger: watch::Sender<Option<Uuid>>,
}
impl Reporter {
    pub fn start(include_paths: bool) -> Self {
        let pending = Arc::new(Mutex::new(Pending::default()));
        let slot = Arc::clone(&pending);
        let (trigger, mut requests) = watch::channel(None);
        tokio::spawn(async move {
            loop {
                // Capture before sampling: an in-flight collection cannot
                // acknowledge a request that arrived after it started.
                let receipt = *requests.borrow_and_update();
                let mut data = collect().await;
                data.collected_at = chrono::Utc::now();
                for app in &mut data.programs {
                    if !include_paths
                        || app.install_path.len() > 256
                        || app.install_path.chars().any(char::is_control)
                    {
                        app.install_path.clear();
                    }
                }
                bound(&mut data);
                *slot.lock().unwrap() = Pending {
                    data: Some(data),
                    receipt,
                };
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(600)) => (),
                    changed = requests.changed() => if changed.is_err() { break; },
                }
            }
        });
        Self { pending, trigger }
    }
    pub fn refresh(&self, id: Uuid) {
        self.trigger.send_if_modified(|current| {
            if *current == Some(id) {
                return false;
            }
            *current = Some(id);
            true
        });
    }
    pub fn report(&self) -> (Report, Option<Uuid>) {
        let slot = self.pending.lock().unwrap();
        match &slot.data {
            Some(data) => (Report::Snapshot(data.clone()), slot.receipt),
            None => (Report::Unchanged, None),
        }
    }
    pub fn ack(&self, report: &Report) {
        if let Report::Snapshot(sent) = report {
            let mut slot = self.pending.lock().unwrap();
            if slot
                .data
                .as_ref()
                .is_some_and(|s| s.collected_at == sent.collected_at)
            {
                slot.data = None;
            }
        }
    }
}

fn bound(data: &mut Inventory) {
    data.programs.sort_unstable();
    data.programs.dedup();
    data.listeners.sort_unstable();
    data.listeners.dedup();
    let before = data.listeners.len() + data.programs.len();
    data.programs.retain(Program::valid);
    data.listeners.retain(Listener::valid);
    data.programs.truncate(Inventory::MAX_PROGRAMS);
    data.listeners.truncate(Inventory::MAX_LISTENERS);
    // Prioritize listeners when a very large package database exceeds the wire budget.
    let mut budget = Inventory::MAX_BYTES - 256;
    fn fits(item: &impl serde::Serialize, budget: &mut usize) -> bool {
        let bytes = serde_json::to_vec(item).unwrap().len() + 1;
        if bytes > *budget {
            return false;
        }
        *budget -= bytes;
        true
    }
    data.listeners.retain(|l| fits(l, &mut budget));
    data.programs.retain(|p| fits(p, &mut budget));
    data.partial |= before != data.listeners.len() + data.programs.len();
}

#[cfg(target_os = "linux")]
async fn collect() -> Inventory {
    linux::collect().await
}

#[cfg(windows)]
async fn collect() -> Inventory {
    let script = include_str!("software/windows.ps1");
    let cmd = format!("powershell.exe -NoProfile -Command \"{script}\"");
    // Use the executor's bounded output and timeout. The fixed script contains
    // no double quotes so it goes straight to the noninteractive interpreter.
    if let Ok(result) = crate::executor::run(&cmd, 120).await
        && result.exit_code == Some(0)
        && !result.truncated
        && let Ok(snapshot) = serde_json::from_str(result.stdout.trim_start_matches('\u{feff}'))
    {
        return snapshot;
    }
    tracing::warn!("Windows software inventory incomplete");
    Inventory {
        partial: true,
        ..Default::default()
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
async fn collect() -> Inventory {
    Inventory {
        partial: true,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_and_acknowledged_only_after_delivery() {
        let mut data = Inventory::default();
        for n in 0..6000 {
            data.programs.push(Program {
                name: format!("test{n}"),
                version: "1".into(),
                source: "dpkg".into(),
                publisher: "x".repeat(150),
                install_path: String::new(),
                signals: Default::default(),
            });
        }
        bound(&mut data);
        assert!(data.valid() && data.partial);
        let (trigger, mut rx) = watch::channel(None);
        let id = Uuid::new_v4();
        let reporter = Reporter {
            pending: Arc::new(Mutex::new(Pending {
                data: Some(data),
                receipt: Some(id),
            })),
            trigger,
        };
        reporter.refresh(id);
        assert_eq!(*rx.borrow_and_update(), Some(id));
        reporter.refresh(id);
        assert!(!rx.has_changed().unwrap());
        let (first, receipt) = reporter.report();
        assert_eq!(receipt, Some(id));
        assert!(matches!(reporter.report().0, Report::Snapshot(_)));
        reporter.ack(&first);
        assert!(matches!(reporter.report(), (Report::Unchanged, None)));
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_reads_installed_software() {
        let mut data = collect().await;
        bound(&mut data);
        assert!(data.valid());
        assert!(
            data.programs
                .iter()
                .any(|p| p.source == "registry" || p.source == "Get-Package")
        );
    }
    #[test]
    fn windows_script_uses_direct_interpreter() {
        assert!(!include_str!("software/windows.ps1").contains('"'));
    }
}
