//! `tc`-backed [`WanShaperDataplane`] implementation.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use super::WanShaperDataplane;
use crate::netlink::qdisc::{self, IfaceShaperPlan, Receipt};

type Owners = BTreeMap<String, Receipt>;

// /run survives service restarts but not a reboot. Scope the receipt to the
// network namespace and store interface names as data, never path components.
fn receipt_path(ns: u64) -> std::io::Result<PathBuf> {
    let home = fs::metadata(&*landscape_common::cli::web::LAND_HOME_PATH)?;
    Ok(PathBuf::from(format!("/run/landscape-wan-shaper-{ns}-{}-{}.json", home.dev(), home.ino())))
}

fn try_lease(path: PathBuf) -> std::io::Result<File> {
    let file = File::options().create(true).write(true).truncate(false).mode(0o600).open(path)?;
    file.try_lock()?;
    Ok(file)
}

fn save(path: &std::path::Path, owners: &Owners) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let file = File::options().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    serde_json::to_writer(&file, owners)?;
    file.sync_all()?;
    fs::rename(tmp, path)
}

#[derive(Default)]
pub struct TcShaperDataplane {
    op: tokio::sync::Mutex<Option<(PathBuf, File)>>,
}

impl TcShaperDataplane {
    pub fn new() -> Self {
        Self::default()
    }

    async fn apply(&self, plans: &[IfaceShaperPlan]) -> std::io::Result<Vec<(String, String)>> {
        let mut guard = self.op.lock().await;
        let ns = fs::metadata("/proc/self/ns/net")?.ino();
        let path = receipt_path(ns)?;
        // Keep the lease across calls, including empty plans. A different
        // config directory cannot inherit this instance's receipts.
        if let Some((leased, _)) = guard.as_ref() {
            if leased != &path {
                return Err(std::io::Error::other("shaper namespace or config directory changed"));
            }
        } else {
            let lock = try_lease(path.with_extension("lock"))?;
            *guard = Some((path.clone(), lock));
        }
        let mut owners: Owners = match fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Owners::new(),
            Err(e) => return Err(e),
        };
        let mut work: BTreeMap<_, _> = owners.keys().cloned().map(|name| (name, None)).collect();
        for plan in plans {
            work.insert(plan.iface.clone(), Some(plan));
        }
        let mut errors = Vec::new();
        for (iface, plan) in work {
            let Some(dev) = crate::get_iface_by_name(&iface).await else {
                // A ppp device can appear later. Keep any receipt on lookup errors.
                tracing::debug!(%iface,"wan shaper: iface unavailable, deferring");
                continue;
            };
            // Config directories have independent receipts, but share the
            // device. Hold this lease through verification and the final save.
            let device_lock = format!("/run/landscape-wan-shaper-{ns}-if{}.lock", dev.index);
            let _lease = match try_lease(device_lock.into()) {
                Ok(file) => file,
                Err(err) => {
                    errors.push((iface, format!("shaper device lock: {err}")));
                    continue;
                }
            };
            if crate::get_iface_by_name(&iface).await.map(|d| d.index) != Some(dev.index) {
                errors.push((iface, "interface changed while acquiring shaper lock".into()));
                continue;
            }
            let previous = owners.get(&iface).cloned();
            let journal = |entry: Option<Receipt>| {
                let mut staged = owners.clone();
                match entry {
                    Some(receipt) => {
                        staged.insert(iface.clone(), receipt);
                    }
                    None => {
                        staged.remove(&iface);
                    }
                }
                save(&path, &staged).map_err(|e| format!("write shaper intent: {e}"))?;
                owners = staged;
                Ok(())
            };
            match qdisc::reconcile_iface(&iface, dev.index, previous.as_ref(), journal, plan).await
            {
                Ok(Some(owner)) => {
                    owners.insert(iface, owner);
                }
                Ok(None) => {
                    owners.remove(&iface);
                }
                Err(err) => {
                    errors.push((iface, err));
                    continue;
                }
            }
            save(&path, &owners)?;
        }
        Ok(errors)
    }
}

#[async_trait::async_trait]
impl WanShaperDataplane for TcShaperDataplane {
    async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        self.apply(plans)
            .await
            .unwrap_or_else(|e| vec![("wan-shaper".into(), format!("ownership record: {e}"))])
    }

    async fn teardown_all(&self) -> Vec<(String, String)> {
        self.reconcile(&[]).await
    }
}
