//! `tc`-backed [`WanShaperDataplane`] implementation with isolated per-interface
//! ownership receipts, configurable runtime state directory, `spawn_blocking`
//! disk I/O, and authoritative per-interface outcomes.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::{IfaceReconcileOutcome, ReconcileReport, WanShaperDataplane};
use crate::netlink::link::{probe_iface_by_index, probe_iface_by_name};
use crate::netlink::qdisc::{
    self, IfaceIdentity, IfaceShaperPlan, LinkShaperSpec, Object, RealTcBackend, Receipt,
    ReceiptJournal, ReconcileOutcome,
};

/// Optional environment variable overriding the runtime shaper state directory.
pub const SHAPER_RUN_DIR_ENV: &str = "LANDSCAPE_SHAPER_RUN_DIR";

/// Current per-interface receipt schema version (`buffer_ticks`/`cbuffer_ticks`).
const RECEIPT_SCHEMA_VERSION: u32 = 2;

fn default_legacy_schema_version() -> u32 {
    1
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredIfaceReceipt {
    #[serde(default = "default_legacy_schema_version")]
    schema_version: u32,
    iface: String,
    receipt: Receipt,
}

/// Pre-v2 per-interface receipt schema (recorded userspace `burst`/`cburst`
/// bytes instead of kernel-native `buffer_ticks`/`cbuffer_ticks`).
#[derive(Debug, Deserialize)]
struct LegacyObservedClassParamsV1 {
    #[allow(dead_code)]
    burst: u64,
    #[allow(dead_code)]
    cburst: u64,
    #[serde(default)]
    #[allow(dead_code)]
    quantum: Option<u64>,
}

#[derive(Debug, Deserialize)]
enum LegacyObjectV1 {
    Root {
        default: u16,
        #[serde(default)]
        direct_qlen: Option<u32>,
    },
    Class {
        id: u16,
        rate_kbps: u32,
        #[serde(default)]
        #[allow(dead_code)]
        observed: Option<LegacyObservedClassParamsV1>,
    },
    Cake(LinkShaperSpec),
    Filter(u16),
}

impl From<LegacyObjectV1> for Object {
    fn from(value: LegacyObjectV1) -> Self {
        match value {
            LegacyObjectV1::Root { default, direct_qlen } => Object::Root { default, direct_qlen },
            // Drop userspace-byte observations so the next reconcile re-verifies
            // kernel-native `TCA_HTB_PARMS` ticks against strict discrete bounds
            // and rewrites the receipt in schema v2.
            LegacyObjectV1::Class { id, rate_kbps, .. } => {
                Object::Class { id, rate_kbps, observed: None }
            }
            LegacyObjectV1::Cake(link) => Object::Cake(link),
            LegacyObjectV1::Filter(id) => Object::Filter(id),
        }
    }
}

#[derive(Debug, Deserialize)]
struct LegacyReceiptV1 {
    index: u32,
    tree: Vec<LegacyObjectV1>,
    pending: Option<Vec<LegacyObjectV1>>,
}

#[derive(Debug, Deserialize)]
struct StoredIfaceReceiptV1 {
    #[serde(default = "default_legacy_schema_version")]
    schema_version: u32,
    iface: String,
    receipt: LegacyReceiptV1,
}

fn encode_iface_filename(iface: &str) -> String {
    let mut hex = String::with_capacity(iface.len() * 2 + 11);
    hex.push_str("iface-");
    for b in iface.as_bytes() {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.push_str(".json");
    hex
}

fn decode_iface_from_filename(name: &str) -> Option<String> {
    let hex = name.strip_prefix("iface-")?.strip_suffix(".json")?;
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let b = u8::from_str_radix(&hex[i..i + 2], 16).ok()?;
        bytes.push(b);
    }
    String::from_utf8(bytes).ok()
}

fn ensure_dir_0700(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        fs::create_dir_all(path)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Legacy single-file receipt schema used before per-interface receipt isolation
/// (`/run/landscape-wan-shaper-<ns>-<home_dev>-<home_ino>.json`).
#[derive(Debug, Deserialize)]
enum LegacyObject {
    Root(u16),
    Class(u16, u32),
    Cake(LinkShaperSpec),
    Filter(u16),
}

impl From<LegacyObject> for Object {
    fn from(value: LegacyObject) -> Self {
        match value {
            LegacyObject::Root(default) => Object::root(default),
            LegacyObject::Class(id, rate_kbps) => Object::class(id, rate_kbps),
            LegacyObject::Cake(link) => Object::Cake(link),
            LegacyObject::Filter(id) => Object::Filter(id),
        }
    }
}

#[derive(Debug, Deserialize)]
struct LegacyReceipt {
    index: u32,
    tree: Vec<LegacyObject>,
    pending: Option<Vec<LegacyObject>>,
}

impl From<LegacyReceipt> for Receipt {
    fn from(value: LegacyReceipt) -> Self {
        Receipt {
            index: value.index,
            tree: value.tree.into_iter().map(Object::from).collect(),
            pending: value.pending.map(|list| list.into_iter().map(Object::from).collect()),
        }
    }
}

/// Migrate a legacy single-file receipt (`landscape-wan-shaper-<ns>-<dev>-<ino>.json`)
/// into isolated per-interface receipts inside `instance_dir`. Refuses to drop
/// a corrupted legacy file silently so existing managed trees cannot be orphaned.
fn migrate_legacy_single_file_receipt_sync(
    legacy_path: &Path,
    instance_dir: &Path,
) -> std::io::Result<usize> {
    let raw = match fs::read(legacy_path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!(
                    "failed to read legacy shaper receipt {}: {e}; inspect or remove it manually before continuing",
                    legacy_path.display()
                ),
            ));
        }
    };
    let legacy_map: BTreeMap<String, LegacyReceipt> = serde_json::from_slice(&raw).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "corrupted legacy shaper receipt {} ({e}); refusing to ignore it silently — inspect live tc qdiscs and remove the broken file to recover",
                legacy_path.display()
            ),
        )
    })?;
    let mut migrated = 0usize;
    for (iface, legacy_receipt) in legacy_map {
        let dst = instance_dir.join(encode_iface_filename(&iface));
        if !dst.exists() {
            let converted: Receipt = legacy_receipt.into();
            write_receipt_sync(&dst, &iface, &converted)?;
            migrated += 1;
        }
    }
    let backup = legacy_path.with_extension("json.migrated");
    fs::rename(legacy_path, &backup)?;
    sync_parent_dir(legacy_path);
    tracing::info!(
        from = %legacy_path.display(),
        to = %instance_dir.display(),
        migrated,
        "migrated legacy single-file wan shaper receipt into per-interface receipts"
    );
    Ok(migrated)
}

fn try_lease_sync(path: &Path) -> std::io::Result<File> {
    let file = File::options().create(true).write(true).truncate(false).mode(0o600).open(path)?;
    file.try_lock()?;
    Ok(file)
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

fn write_receipt_sync(path: &Path, iface: &str, receipt: &Receipt) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let file = File::options().create(true).write(true).truncate(true).mode(0o600).open(&tmp)?;
    let record = StoredIfaceReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION,
        iface: iface.to_string(),
        receipt: receipt.clone(),
    };
    serde_json::to_writer(&file, &record)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    sync_parent_dir(path);
    Ok(())
}

fn remove_receipt_sync(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            sync_parent_dir(path);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn resolve_default_run_dir(home_dir: &Path) -> std::io::Result<PathBuf> {
    if let Ok(custom) = std::env::var(SHAPER_RUN_DIR_ENV) {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let primary = PathBuf::from("/run/landscape-wan-shaper");
    if ensure_dir_0700(&primary).is_ok() {
        let probe = primary.join(format!(".probe-{}", std::process::id()));
        if File::options().create(true).write(true).truncate(true).mode(0o600).open(&probe).is_ok()
        {
            let _ = fs::remove_file(&probe);
            return Ok(primary);
        }
    }
    let fallback = home_dir.join("run").join("wan-shaper");
    tracing::warn!(
        fallback = %fallback.display(),
        "wan shaper: /run/landscape-wan-shaper is not writable; falling back to config-local state dir \
         (instances sharing a netns should share LANDSCAPE_SHAPER_RUN_DIR for cross-process device locks)"
    );
    Ok(fallback)
}

struct InstanceState {
    ns: u64,
    home_dir: PathBuf,
    run_dir: PathBuf,
    instance_dir: PathBuf,
    _instance_lock: Arc<File>,
}

struct LoadedReceipts {
    valid: BTreeMap<String, Receipt>,
    corrupted: BTreeMap<String, String>,
}

impl InstanceState {
    fn open_sync(
        configured_dir: Option<PathBuf>,
        configured_home: Option<PathBuf>,
    ) -> std::io::Result<Self> {
        let ns = fs::metadata("/proc/self/ns/net")?.ino();
        let home_dir =
            configured_home.unwrap_or_else(|| landscape_common::cli::web::LAND_HOME_PATH.clone());
        let is_default_dir = configured_dir.is_none();
        let run_dir = match configured_dir {
            Some(dir) => dir,
            None => resolve_default_run_dir(&home_dir)?,
        };
        ensure_dir_0700(&run_dir)?;
        let home = fs::metadata(&home_dir)?;
        let instance_dir = run_dir.join(format!("ns-{ns}-home-{}-{}", home.dev(), home.ino()));
        ensure_dir_0700(&instance_dir)?;
        let lock_path = instance_dir.join("instance.lock");
        let lock = Arc::new(try_lease_sync(&lock_path)?);
        let legacy_name = format!("landscape-wan-shaper-{ns}-{}-{}.json", home.dev(), home.ino());
        let mut checked_legacy_run = false;
        if let Some(parent) = run_dir.parent() {
            let legacy_sibling = parent.join(&legacy_name);
            if parent == Path::new("/run") {
                checked_legacy_run = true;
            }
            migrate_legacy_single_file_receipt_sync(&legacy_sibling, &instance_dir)?;
        }
        // If production fell back away from `/run/landscape-wan-shaper`, still
        // check the historical `/run/landscape-wan-shaper-<ns>-<dev>-<ino>.json`
        // location so a pre-existing legacy receipt is never silently orphaned.
        if is_default_dir && !checked_legacy_run {
            let legacy_in_run = Path::new("/run").join(&legacy_name);
            if legacy_in_run.exists() {
                migrate_legacy_single_file_receipt_sync(&legacy_in_run, &instance_dir)?;
            }
        }
        let state = Self {
            ns,
            home_dir,
            run_dir,
            instance_dir,
            _instance_lock: lock,
        };
        state.verify_same_scope_sync()?;
        Ok(state)
    }

    fn verify_same_scope_sync(&self) -> std::io::Result<()> {
        let ns = fs::metadata("/proc/self/ns/net")?.ino();
        let home = fs::metadata(&self.home_dir)?;
        let expected = self.run_dir.join(format!("ns-{ns}-home-{}-{}", home.dev(), home.ino()));
        if ns != self.ns || expected != self.instance_dir {
            return Err(std::io::Error::other("shaper namespace or config directory changed"));
        }
        Ok(())
    }

    fn receipt_file(&self, iface: &str) -> PathBuf {
        self.instance_dir.join(encode_iface_filename(iface))
    }

    fn device_lock_file(&self, ifindex: u32) -> PathBuf {
        self.run_dir.join(format!("ns-{}-if{ifindex}.lock", self.ns))
    }
}

fn load_receipts_from_dir_sync(instance_dir: &Path) -> std::io::Result<LoadedReceipts> {
    let mut valid = BTreeMap::new();
    let mut corrupted = BTreeMap::new();
    for entry in fs::read_dir(instance_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some(decoded_iface) = decode_iface_from_filename(name) else {
            continue;
        };
        let path = entry.path();
        match fs::read(&path) {
            Ok(data) => match serde_json::from_slice::<StoredIfaceReceipt>(&data) {
                Ok(rec) if rec.schema_version > RECEIPT_SCHEMA_VERSION => {
                    corrupted.insert(
                        decoded_iface,
                        format!(
                            "unsupported shaper receipt schema v{} (max supported v{})",
                            rec.schema_version, RECEIPT_SCHEMA_VERSION
                        ),
                    );
                }
                Ok(rec) if rec.iface == decoded_iface => {
                    valid.insert(rec.iface, rec.receipt);
                }
                Ok(rec) => {
                    corrupted.insert(
                        decoded_iface,
                        format!(
                            "corrupted shaper receipt: filename iface mismatch (got '{}')",
                            rec.iface
                        ),
                    );
                }
                Err(v2_err) => {
                    if let Ok(legacy_v1) = serde_json::from_slice::<StoredIfaceReceiptV1>(&data)
                        && legacy_v1.schema_version == 1
                        && legacy_v1.iface == decoded_iface
                    {
                        tracing::info!(
                            iface = %decoded_iface,
                            "upgrading pre-ticks v1 per-interface shaper receipt; \
                             native TCA_HTB_PARMS ticks will be re-verified on next reconcile"
                        );
                        valid.insert(
                            legacy_v1.iface,
                            Receipt {
                                index: legacy_v1.receipt.index,
                                tree: legacy_v1
                                    .receipt
                                    .tree
                                    .into_iter()
                                    .map(Object::from)
                                    .collect(),
                                pending: legacy_v1
                                    .receipt
                                    .pending
                                    .map(|list| list.into_iter().map(Object::from).collect()),
                            },
                        );
                    } else {
                        corrupted.insert(
                            decoded_iface,
                            format!("corrupted shaper receipt JSON: {v2_err}"),
                        );
                    }
                }
            },
            Err(err) => {
                corrupted.insert(decoded_iface, format!("read shaper receipt failed: {err}"));
            }
        }
    }
    Ok(LoadedReceipts { valid, corrupted })
}

/// Async journal that runs all blocking filesystem writes on `spawn_blocking`
/// while holding a cloned `Arc<File>` device lease so async cancellation cannot
/// release the device lock before an in-flight disk write finishes.
struct BlockingIfaceJournal {
    path: PathBuf,
    iface: String,
    lease: Arc<File>,
}

#[async_trait::async_trait]
impl ReceiptJournal for BlockingIfaceJournal {
    async fn write(&mut self, receipt: Option<Receipt>) -> Result<(), String> {
        let path = self.path.clone();
        let iface = self.iface.clone();
        let lease = self.lease.clone();
        tokio::task::spawn_blocking(move || {
            let _keep_lease = lease;
            match receipt {
                Some(r) => write_receipt_sync(&path, &iface, &r),
                None => remove_receipt_sync(&path),
            }
        })
        .await
        .map_err(|e| format!("shaper receipt task failed: {e}"))?
        .map_err(|e| format!("write shaper intent: {e}"))
    }
}

#[derive(Default)]
pub struct TcShaperDataplane {
    run_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    state: tokio::sync::Mutex<Option<InstanceState>>,
}

impl TcShaperDataplane {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use an explicit runtime state directory (useful for deployments with
    /// custom systemd `RuntimeDirectory` or isolated tests without touching
    /// global CLI argument parsing).
    pub fn with_run_dir(run_dir: PathBuf) -> Self {
        Self {
            home_dir: Some(run_dir.clone()),
            run_dir: Some(run_dir),
            state: tokio::sync::Mutex::new(None),
        }
    }

    /// Startup/preflight check confirming the state directory is writable and
    /// the local `tc` binary supports structured JSON verification.
    pub async fn preflight(&self) -> Result<(), String> {
        let mut guard = self.state.lock().await;
        self.ensure_state(&mut guard).await.map_err(|e| format!("ownership record: {e}"))?;
        let backend = RealTcBackend::new();
        qdisc::preflight_tc_support(&backend).await
    }

    async fn ensure_state<'a>(
        &self,
        guard: &'a mut Option<InstanceState>,
    ) -> std::io::Result<&'a InstanceState> {
        if let Some(existing) = guard.as_ref() {
            let ns = existing.ns;
            let home_dir = existing.home_dir.clone();
            let run_dir = existing.run_dir.clone();
            let instance_dir = existing.instance_dir.clone();
            tokio::task::spawn_blocking(move || {
                let current_ns = fs::metadata("/proc/self/ns/net")?.ino();
                let home = fs::metadata(&home_dir)?;
                let expected =
                    run_dir.join(format!("ns-{current_ns}-home-{}-{}", home.dev(), home.ino()));
                if current_ns != ns || expected != instance_dir {
                    return Err(std::io::Error::other(
                        "shaper namespace or config directory changed",
                    ));
                }
                Ok(())
            })
            .await
            .map_err(|e| std::io::Error::other(format!("state check task failed: {e}")))??;
        } else {
            let configured = self.run_dir.clone();
            let configured_home = self.home_dir.clone();
            let opened = tokio::task::spawn_blocking(move || {
                InstanceState::open_sync(configured, configured_home)
            })
            .await
            .map_err(|e| std::io::Error::other(format!("open state task failed: {e}")))??;
            *guard = Some(opened);
        }
        Ok(guard.as_ref().expect("state initialized"))
    }

    async fn apply_report_with_retirements(
        &self,
        plans: &[IfaceShaperPlan],
        retire_ifaces: &[String],
    ) -> ReconcileReport {
        let mut guard = self.state.lock().await;
        let state = match self.ensure_state(&mut guard).await {
            Ok(s) => s,
            Err(err) => {
                return ReconcileReport::with_global_error(format!("ownership record: {err}"));
            }
        };

        let instance_dir = state.instance_dir.clone();
        let loaded =
            match tokio::task::spawn_blocking(move || load_receipts_from_dir_sync(&instance_dir))
                .await
            {
                Ok(Ok(l)) => l,
                Ok(Err(err)) => {
                    return ReconcileReport::with_global_error(format!(
                        "load shaper receipts: {err}"
                    ));
                }
                Err(err) => {
                    return ReconcileReport::with_global_error(format!(
                        "load shaper receipts task failed: {err}"
                    ));
                }
            };

        let mut report = ReconcileReport::default();

        // Isolate corrupted receipts to their respective interfaces.
        for (iface, err) in loaded.corrupted {
            report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
        }

        let mut work: BTreeMap<String, Option<&IfaceShaperPlan>> =
            loaded.valid.keys().cloned().map(|name| (name, None)).collect();
        for iface in retire_ifaces {
            if !report.outcomes.contains_key(iface) {
                work.entry(iface.clone()).or_insert(None);
            }
        }
        for plan in plans {
            if report.outcomes.contains_key(&plan.iface) {
                continue;
            }
            work.insert(plan.iface.clone(), Some(plan));
        }

        for (iface, plan) in work {
            let mut previous = loaded.valid.get(&iface).cloned();
            let receipt_path = state.receipt_file(&iface);

            let dev = match probe_iface_by_name(&iface).await {
                Ok(Some(dev)) => dev,
                Ok(None) => {
                    // Confirmed ENODEV by name. Distinguish absent desired device vs
                    // teardown of a gone vs renamed device.
                    match (plan, previous.as_ref()) {
                        (None, Some(prev)) => match probe_iface_by_index(prev.index).await {
                            Ok(None) => {
                                let p = receipt_path.clone();
                                if let Err(err) =
                                    tokio::task::spawn_blocking(move || remove_receipt_sync(&p))
                                        .await
                                        .map_err(|e| e.to_string())
                                        .and_then(|r| r.map_err(|e| e.to_string()))
                                {
                                    report.outcomes.insert(
                                        iface,
                                        IfaceReconcileOutcome::Failed {
                                            error: format!("remove stale receipt: {err}"),
                                        },
                                    );
                                } else {
                                    report
                                        .outcomes
                                        .insert(iface, IfaceReconcileOutcome::ConfirmedGone);
                                }
                            }
                            Ok(Some(renamed)) => {
                                report.outcomes.insert(
                                    iface,
                                    IfaceReconcileOutcome::Failed {
                                        error: format!(
                                            "interface (ifindex {}) was renamed to '{}'; \
                                             refusing to assume qdisc removed",
                                            prev.index, renamed.iface_name
                                        ),
                                    },
                                );
                            }
                            Err(err) => {
                                report
                                    .outcomes
                                    .insert(iface, IfaceReconcileOutcome::Failed { error: err });
                            }
                        },
                        (None, None) => {
                            report.outcomes.insert(iface, IfaceReconcileOutcome::ConfirmedGone);
                        }
                        (Some(_), _) => {
                            tracing::debug!(%iface, "wan shaper: iface absent (ENODEV), deferring");
                            report.outcomes.insert(
                                iface,
                                IfaceReconcileOutcome::Deferred {
                                    reason: "interface not present yet".into(),
                                },
                            );
                        }
                    }
                    continue;
                }
                Err(err) => {
                    // Never fold netlink failures into absence!
                    report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
                    continue;
                }
            };

            // P1-315-05: Whenever an existing receipt belongs to a DIFFERENT
            // kernel `ifindex` (whether `plan` is `None` OR `Some`!), we MUST
            // first prove the old `ifindex` is genuinely gone (`ENODEV`). If
            // the original interface was merely renamed and still holds a
            // managed qdisc tree, refuse to overwrite its receipt on the new
            // same-named interface.
            if let Some(prev) = previous.as_ref()
                && prev.index != dev.index
            {
                match probe_iface_by_index(prev.index).await {
                    Ok(None) => {
                        let p = receipt_path.clone();
                        match tokio::task::spawn_blocking(move || remove_receipt_sync(&p))
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r.map_err(|e| e.to_string()))
                        {
                            Ok(()) => {
                                previous = None;
                                if plan.is_none() {
                                    report
                                        .outcomes
                                        .insert(iface, IfaceReconcileOutcome::ConfirmedGone);
                                    continue;
                                }
                            }
                            Err(err) => {
                                report.outcomes.insert(
                                    iface,
                                    IfaceReconcileOutcome::Failed {
                                        error: format!("remove stale receipt: {err}"),
                                    },
                                );
                                continue;
                            }
                        }
                    }
                    Ok(Some(renamed)) => {
                        report.outcomes.insert(
                            iface,
                            IfaceReconcileOutcome::Failed {
                                error: format!(
                                    "previous ifindex {} still exists as '{}'; refusing to overwrite receipt or retire",
                                    prev.index, renamed.iface_name
                                ),
                            },
                        );
                        continue;
                    }
                    Err(err) => {
                        report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
                        continue;
                    }
                }
            }

            // Config directories have independent receipts, but share the device.
            // Hold this lease through verification and any final blocking save.
            let device_lock_path = state.device_lock_file(dev.index);
            let lease = match tokio::task::spawn_blocking(move || try_lease_sync(&device_lock_path))
                .await
            {
                Ok(Ok(file)) => Arc::new(file),
                Ok(Err(err)) => {
                    report.outcomes.insert(
                        iface,
                        IfaceReconcileOutcome::Failed {
                            error: format!("shaper device lock: {err}"),
                        },
                    );
                    continue;
                }
                Err(err) => {
                    report.outcomes.insert(
                        iface,
                        IfaceReconcileOutcome::Failed {
                            error: format!("shaper device lock task failed: {err}"),
                        },
                    );
                    continue;
                }
            };

            match probe_iface_by_name(&iface).await {
                Ok(Some(rechecked)) if rechecked.index == dev.index => {}
                Ok(_) => {
                    report.outcomes.insert(
                        iface,
                        IfaceReconcileOutcome::Failed {
                            error: "interface changed while acquiring shaper lock".into(),
                        },
                    );
                    continue;
                }
                Err(err) => {
                    report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
                    continue;
                }
            }

            let id = IfaceIdentity { name: iface.clone(), index: dev.index };
            let mut journal = BlockingIfaceJournal {
                path: receipt_path.clone(),
                iface: iface.clone(),
                lease: lease.clone(),
            };

            match qdisc::reconcile_iface(&id, previous.as_ref(), &mut journal, plan).await {
                Ok(ReconcileOutcome::Applied { receipt, dirty, chains }) => {
                    if dirty && let Err(err) = journal.write(Some(receipt)).await {
                        report.outcomes.insert(
                            iface,
                            IfaceReconcileOutcome::Failed {
                                error: format!("commit shaper receipt: {err}"),
                            },
                        );
                        continue;
                    }
                    report.outcomes.insert(
                        iface,
                        IfaceReconcileOutcome::Applied { ifindex: dev.index, chains },
                    );
                }
                Ok(ReconcileOutcome::Removed { dirty }) => {
                    if dirty && let Err(err) = journal.write(None).await {
                        report.outcomes.insert(
                            iface,
                            IfaceReconcileOutcome::Failed {
                                error: format!("remove shaper receipt: {err}"),
                            },
                        );
                        continue;
                    }
                    report
                        .outcomes
                        .insert(iface, IfaceReconcileOutcome::Removed { ifindex: dev.index });
                }
                Ok(ReconcileOutcome::ConfirmedGone) => {
                    if let Err(err) = journal.write(None).await {
                        report.outcomes.insert(
                            iface,
                            IfaceReconcileOutcome::Failed {
                                error: format!("remove gone shaper receipt: {err}"),
                            },
                        );
                        continue;
                    }
                    report.outcomes.insert(iface, IfaceReconcileOutcome::ConfirmedGone);
                }
                Err(err) => {
                    report.outcomes.insert(iface, IfaceReconcileOutcome::Failed { error: err });
                }
            }
        }

        report
    }
}

#[async_trait::async_trait]
impl WanShaperDataplane for TcShaperDataplane {
    fn supports_authoritative_report(&self) -> bool {
        true
    }

    async fn reconcile(&self, plans: &[IfaceShaperPlan]) -> Vec<(String, String)> {
        self.apply_report_with_retirements(plans, &[]).await.errors()
    }

    async fn teardown_all(&self) -> Vec<(String, String)> {
        self.apply_report_with_retirements(&[], &[]).await.errors()
    }

    async fn reconcile_report(&self, plans: &[IfaceShaperPlan]) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(plans, &[]).await)
    }

    async fn reconcile_report_with_retirements(
        &self,
        plans: &[IfaceShaperPlan],
        retire_ifaces: &[String],
    ) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(plans, retire_ifaces).await)
    }

    async fn teardown_all_report(&self) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(&[], &[]).await)
    }

    async fn teardown_all_report_with_retirements(
        &self,
        retire_ifaces: &[String],
    ) -> Option<ReconcileReport> {
        Some(self.apply_report_with_retirements(&[], retire_ifaces).await)
    }

    async fn preflight(&self) -> Result<(), String> {
        TcShaperDataplane::preflight(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn iface_filename_hex_roundtrip_avoids_path_injection() {
        for name in ["eth0", "ppp0", "eth0.100", "../evil", "a/b:c"] {
            let encoded = encode_iface_filename(name);
            assert!(!encoded.contains('/'));
            assert!(!encoded.contains(".."));
            assert_eq!(decode_iface_from_filename(&encoded).as_deref(), Some(name));
        }
        assert_eq!(decode_iface_from_filename("instance.lock"), None);
        assert_eq!(decode_iface_from_filename("iface-zz.json"), None);
    }

    #[test]
    fn corrupted_receipt_is_isolated_to_single_interface() {
        let dir = tempfile::tempdir().unwrap();
        let good_path = dir.path().join(encode_iface_filename("eth0"));
        let bad_path = dir.path().join(encode_iface_filename("eth1"));
        write_receipt_sync(
            &good_path,
            "eth0",
            &Receipt { index: 10, tree: Vec::new(), pending: None },
        )
        .unwrap();
        fs::write(&bad_path, b"{not valid json").unwrap();

        let loaded = load_receipts_from_dir_sync(dir.path()).unwrap();
        assert_eq!(loaded.valid.len(), 1);
        assert!(loaded.valid.contains_key("eth0"));
        assert_eq!(loaded.corrupted.len(), 1);
        assert!(loaded.corrupted.contains_key("eth1"));
    }

    #[test]
    fn device_lease_blocks_second_holder_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("ns-1-if42.lock");
        let _first = try_lease_sync(&lock_path).expect("first lease must succeed");
        let err = try_lease_sync(&lock_path).expect_err("second lease must fail fast");
        assert!(
            matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ResourceBusy)
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN),
            "unexpected lock error: {err:?}"
        );
    }

    #[tokio::test]
    async fn unwritable_run_dir_fails_preflight_before_any_writes() {
        let dir = tempfile::tempdir().unwrap();
        let ro_parent = dir.path().join("readonly");
        fs::create_dir(&ro_parent).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o500)).unwrap();
        let target_dir = ro_parent.join("shaper");
        let dp = TcShaperDataplane::with_run_dir(target_dir);
        let report = dp.reconcile_report(&[]).await.unwrap();
        // Restore permissions so TempDir cleanup succeeds even when running non-root.
        let _ = fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700));
        if unsafe { libc::geteuid() } != 0 {
            assert!(
                report.global_error.is_some(),
                "non-root unwritable run_dir must fail with global_error"
            );
        }
    }

    #[test]
    fn legacy_single_file_receipt_migrates_and_rejects_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let instance_dir = dir.path().join("instance");
        fs::create_dir_all(&instance_dir).unwrap();

        let legacy_path = dir.path().join("landscape-wan-shaper-1-2-3.json");
        let legacy_json = serde_json::json!({
            "eth0": {
                "index": 42,
                "tree": [
                    { "Root": 4660 },
                    { "Class": [4660, 100000] },
                    { "Class": [10, 100000] },
                    { "Filter": 10 }
                ],
                "pending": null
            }
        });
        fs::write(&legacy_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();

        let migrated = migrate_legacy_single_file_receipt_sync(&legacy_path, &instance_dir)
            .expect("valid legacy receipt must migrate");
        assert_eq!(migrated, 1);
        assert!(!legacy_path.exists(), "migrated legacy file must be renamed");
        assert!(legacy_path.with_extension("json.migrated").exists());

        let loaded = load_receipts_from_dir_sync(&instance_dir).unwrap();
        assert!(loaded.corrupted.is_empty());
        let rec = loaded.valid.get("eth0").expect("eth0 migrated receipt");
        assert_eq!(rec.index, 42);
        assert_eq!(rec.tree.len(), 4);

        // Corrupted legacy file MUST fail closed instead of being silently ignored.
        let corrupt_path = dir.path().join("landscape-wan-shaper-1-2-4.json");
        fs::write(&corrupt_path, b"{not valid json").unwrap();
        let err = migrate_legacy_single_file_receipt_sync(&corrupt_path, &instance_dir)
            .expect_err("corrupted legacy receipt must fail closed");
        assert!(err.to_string().contains("corrupted legacy shaper receipt"));
    }

    #[test]
    fn per_iface_receipt_v1_upgrades_and_future_version_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        // Pre-ticks v1 per-interface receipt (no schema_version, burst/cburst bytes).
        let v1_path = dir.path().join(encode_iface_filename("eth0"));
        let v1_json = serde_json::json!({
            "iface": "eth0",
            "receipt": {
                "index": 7,
                "tree": [
                    { "Root": { "default": 4660, "direct_qlen": 1000 } },
                    {
                        "Class": {
                            "id": 10,
                            "rate_kbps": 1000000,
                            "observed": { "burst": 1600, "cburst": 1600, "quantum": 200000 }
                        }
                    },
                    { "Filter": 10 }
                ],
                "pending": null
            }
        });
        fs::write(&v1_path, serde_json::to_vec(&v1_json).unwrap()).unwrap();

        // Future schema v99 MUST fail closed with an explicit schema diagnostic.
        let future_path = dir.path().join(encode_iface_filename("eth1"));
        let future_json = serde_json::json!({
            "schema_version": 99,
            "iface": "eth1",
            "receipt": { "index": 8, "tree": [], "pending": null }
        });
        fs::write(&future_path, serde_json::to_vec(&future_json).unwrap()).unwrap();

        let loaded = load_receipts_from_dir_sync(dir.path()).unwrap();
        let eth0 = loaded.valid.get("eth0").expect("v1 per-iface receipt must upgrade cleanly");
        assert_eq!(eth0.index, 7);
        assert!(matches!(&eth0.tree[0], Object::Root { default: 4660, direct_qlen: Some(1000) }));
        assert!(matches!(
            &eth0.tree[1],
            Object::Class { id: 10, rate_kbps: 1_000_000, observed: None }
        ));
        let err = loaded
            .corrupted
            .get("eth1")
            .expect("future schema_version must fail closed into corrupted map");
        assert!(err.contains("schema v99"), "unexpected error: {err}");
    }
}
