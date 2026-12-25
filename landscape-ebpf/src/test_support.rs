//! Test-only helpers shared by the in-crate unit tests (`maps::*`) and the
//! feature-gated integration test tree (`src/tests`). Kept out of
//! `src/tests` so unit tests compile without the `bpf-test` feature.

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

const BPFFS_MOUNT_POINT: &str = "/sys/fs/bpf";

fn is_bpffs_mounted() -> bool {
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    mounts.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let _src = fields.next();
        let target = fields.next();
        let fstype = fields.next();
        target == Some(BPFFS_MOUNT_POINT) && fstype == Some("bpf")
    })
}

/// Assert that the BPF filesystem is mounted at `/sys/fs/bpf`.
///
/// Tests intentionally do not mount bpffs at runtime: mounting from concurrent
/// test threads or processes can shadow already-pinned maps. Prepare the test
/// environment beforehand via `./scripts/setup_test_env.sh` (or `just test-env`).
pub(crate) fn assert_bpffs_mounted() {
    static MOUNTED: OnceLock<bool> = OnceLock::new();
    let mounted = *MOUNTED.get_or_init(is_bpffs_mounted);
    assert!(
        mounted,
        "{BPFFS_MOUNT_POINT} is not mounted as bpffs. \
         Prepare the test environment first with `./scripts/setup_test_env.sh` \
         (or `just test-env`), or run `sudo mount -t bpf bpf {BPFFS_MOUNT_POINT}`."
    );
}

static TEST_PIN_ROOT_COUNTER: AtomicU32 = AtomicU32::new(0);

/// An isolated BPF pin root under `/sys/fs/bpf/landscape-test/`.
///
/// Maps declared with `LIBBPF_PIN_BY_NAME` are auto-pinned by libbpf on load,
/// so tests redirect them into a unique per-test directory. The directory is
/// removed on drop (after all skels referencing it have been dropped), so
/// pinned maps never outlive the test that created them.
pub(crate) struct PinRootGuard(PathBuf);

impl PinRootGuard {
    pub(crate) fn new(prefix: &str) -> Self {
        assert_bpffs_mounted();
        let unique = TEST_PIN_ROOT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!(
            "{BPFFS_MOUNT_POINT}/landscape-test/{prefix}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create isolated bpf pin root");
        Self(path)
    }
}

impl Deref for PinRootGuard {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for PinRootGuard {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for PinRootGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn isolated_pin_root(prefix: &str) -> PinRootGuard {
    PinRootGuard::new(prefix)
}
