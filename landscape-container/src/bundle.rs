//! Assemble an OCI runtime bundle (`rootfs/` + `config.json`) from a pulled
//! image and a [`ContainerConfig`].
//!
//! The container rootfs is a per-container overlayfs whose lower layers are the
//! shared, read-only per-layer directories from [`PulledImage::layers`]. The
//! lowerdir list is reversed so the topmost image layer wins. overlayfs is
//! required: image layers carry `trusted.overlay.*` whiteout metadata, so a
//! plain recursive copy would resolve deletions incorrectly.
//!
//! Networking is not handled here. When `BundleOptions::netns_path` is set the
//! container joins that existing network namespace, otherwise it gets a fresh
//! one.
//!
//! The generated spec targets libcontainer (youki core), which interprets
//! `SCMP_CMP_MASKED_EQ` operands in the opposite order from runc/crun.
//!
//! The libcontainer dependency must enable its `cgroupsv2_devices` feature (or
//! the `systemd` feature, which implies it) for `linux.resources.devices` to be
//! enforced on cgroup v2.
//!
//! The libcontainer backend must enable its `cgroupsv2_devices` feature (or the
//! `systemd` feature, which implies it) for `linux.resources.devices` to be
//! enforced on cgroup v2.

use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
};

use landscape_common::system::container::ContainerConfig;
use oci_spec::runtime::{
    Arch, Capabilities, Capability, LinuxBuilder, LinuxCapabilitiesBuilder, LinuxDevice,
    LinuxDeviceBuilder, LinuxDeviceCgroup, LinuxDeviceCgroupBuilder, LinuxDeviceType,
    LinuxNamespace, LinuxNamespaceBuilder, LinuxNamespaceType, LinuxResourcesBuilder, LinuxSeccomp,
    LinuxSeccompAction, LinuxSeccompArg, LinuxSeccompArgBuilder, LinuxSeccompBuilder,
    LinuxSeccompOperator, LinuxSyscallBuilder, MountBuilder, ProcessBuilder, RootBuilder, Spec,
    SpecBuilder, UserBuilder,
};
use serde::Deserialize;

use crate::{
    error::{ContainerError, ContainerResult},
    image::PulledImage,
    user::{self, UserIdentity},
};

/// OCI runtime spec version written to `config.json`.
const OCI_VERSION: &str = "1.0.2";
/// Linux `HOST_NAME_MAX`, excluding the trailing NUL.
const HOSTNAME_MAX_BYTES: usize = 64;
/// Docker's default seccomp profile, vendored from
/// <https://github.com/moby/profiles/blob/main/seccomp/default.json>
/// (Copyright The Moby Authors, Apache-2.0).
const DEFAULT_SECCOMP_PROFILE: &str = include_str!("seccomp_default.json");
/// Marker written by the image store once a layer directory is complete.
const LAYER_READY: &str = ".ready";

/// A bind mount injected into the container's `/ld_unix_link`.
#[derive(Debug, Clone)]
pub struct UnixLinkMount {
    pub source: PathBuf,
    pub target: String,
}

/// Options that the service layer controls when building a bundle.
#[derive(Debug, Clone, Default)]
pub struct BundleOptions {
    /// Existing network namespace to join (`/run/netns/ld-<id>`).
    pub netns_path: Option<PathBuf>,
    /// Optional bind mount used by the in-container registration helper.
    pub unix_link: Option<UnixLinkMount>,
    /// Capabilities added on top of the default set (e.g. `CAP_NET_ADMIN`).
    pub extra_caps: Vec<String>,
    /// Linux sysctls applied inside the container.
    pub sysctls: BTreeMap<String, String>,
    pub hostname: Option<String>,
    /// Nameserver written to the container's `/etc/resolv.conf`. The service
    /// layer sets this to the host-side peer IP (veth) or bridge gateway.
    pub dns_server: Option<String>,
    /// Explicitly resolved run-as identity; when set it always wins.
    ///
    /// Set this only for an explicit `security.run_as`. Leave it `None` when
    /// the user did not configure one, otherwise the image's own `User` would
    /// never be honoured. With `None` the image `User` is resolved against the
    /// image rootfs, falling back to `landscape-app`. Root still needs
    /// `security.run_as_root`.
    pub run_as: Option<UserIdentity>,
}

/// A materialised bundle on disk.
#[derive(Debug, Clone)]
pub struct Bundle {
    pub dir: PathBuf,
    pub rootfs: PathBuf,
}

impl Bundle {
    /// Unmount the overlay (if any) and remove the bundle directory.
    pub fn destroy(self) -> ContainerResult<()> {
        cleanup_bundle_dir(&self.dir)
    }
}

/// Detach a possibly-mounted overlay rootfs, then remove the bundle directory.
///
/// Safe to call on a stale bundle left behind by a previous process.
pub fn cleanup_bundle_dir(dir: &Path) -> ContainerResult<()> {
    let rootfs = dir.join("rootfs");
    if rootfs.exists() {
        let _ = nix::mount::umount2(rootfs.as_path(), nix::mount::MntFlags::MNT_DETACH);
    }
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Build (or rebuild) the OCI bundle for `container_id` under `bundles_root`.
pub fn build_bundle(
    bundles_root: &Path,
    container_id: &str,
    image: &PulledImage,
    config: &ContainerConfig,
    options: &BundleOptions,
) -> ContainerResult<Bundle> {
    validate_container_id(container_id)?;
    let dir = bundles_root.join(container_id);
    if dir.exists() {
        cleanup_bundle_dir(&dir)?;
    }
    std::fs::create_dir_all(&dir)?;

    let result = (|| {
        let rootfs = materialize_rootfs(&image.layers, &dir)?;

        // The image's `User` is resolved against the mounted rootfs, so the
        // spec must be built after the overlay is in place.
        let run_as = resolve_identity(image, config, options, &rootfs)?;
        let spec = build_spec(image, config, options, run_as)?;
        let hostname = resolve_hostname(config, options)?;
        write_container_files(&rootfs, &hostname, options.dns_server.as_deref())?;
        let spec_json = serde_json::to_vec_pretty(&spec)?;
        std::fs::write(dir.join("config.json"), spec_json)?;
        Ok::<PathBuf, ContainerError>(rootfs)
    })();

    match result {
        Ok(rootfs) => Ok(Bundle { dir, rootfs }),
        Err(error) => {
            let _ = cleanup_bundle_dir(&dir);
            Err(error)
        }
    }
}

/// Reject ids that could escape `bundles_root` or corrupt mount options.
fn validate_container_id(container_id: &str) -> ContainerResult<()> {
    let valid = !container_id.is_empty()
        && container_id.len() <= 128
        && container_id != "."
        && container_id != ".."
        && container_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
    if valid {
        Ok(())
    } else {
        Err(ContainerError::Runtime(format!("invalid container id: {container_id:?}")))
    }
}

/// Compose the overlayfs `lowerdir` option from per-layer directories.
///
/// `layers` is ordered base -> top, while overlayfs expects the leftmost
/// `lowerdir` to be the highest priority, so the list is reversed.
fn overlay_lowerdir(layers: &[PathBuf]) -> ContainerResult<String> {
    if layers.is_empty() {
        return Err(ContainerError::Unsupported("image has no layers".to_string()));
    }

    let mut parts = Vec::with_capacity(layers.len());
    for layer in layers.iter().rev() {
        parts.push(overlay_list_path(layer)?);
    }
    Ok(parts.join(":"))
}

/// Encode one layer path inside the colon-separated `lowerdir` option.
fn overlay_list_path(path: &Path) -> ContainerResult<String> {
    let raw = overlay_single_path(path, "layer")?;
    Ok(escape_overlay_path(&raw))
}

/// Encode a standalone overlayfs option value (e.g. `upperdir=`).
///
/// These are not colon-separated, so `:` and `\` are literal characters here.
fn overlay_single_path(path: &Path, kind: &str) -> ContainerResult<String> {
    let raw = path.to_str().ok_or_else(|| {
        ContainerError::Unsupported(format!("non-UTF-8 {kind} path: {}", path.display()))
    })?;
    if raw.contains(',') {
        return Err(ContainerError::Unsupported(format!(
            "{kind} path contains a comma, which overlayfs mount options cannot express: {raw}"
        )));
    }
    Ok(raw.to_string())
}

/// Escape `:` and `\` so overlayfs treats them as literal path characters.
fn escape_overlay_path(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == ':' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn materialize_rootfs(layers: &[PathBuf], bundle_dir: &Path) -> ContainerResult<PathBuf> {
    let merged = bundle_dir.join("rootfs");
    let upper = bundle_dir.join("upper");
    let work = bundle_dir.join("work");
    std::fs::create_dir_all(&merged)?;
    std::fs::create_dir_all(&upper)?;
    std::fs::create_dir_all(&work)?;

    for layer in layers {
        if !layer.join(LAYER_READY).exists() {
            return Err(ContainerError::Unsupported(format!(
                "image layer is missing or incomplete: {}",
                layer.display()
            )));
        }
    }

    let lowerdir = overlay_lowerdir(layers)?;
    let upper = overlay_single_path(&upper, "upper")?;
    let work = overlay_single_path(&work, "work")?;
    let data = format!("lowerdir={lowerdir},upperdir={upper},workdir={work}");
    nix::mount::mount(
        Some("overlay"),
        merged.as_path(),
        Some("overlay"),
        nix::mount::MsFlags::empty(),
        Some(data.as_str()),
    )
    .map_err(|error| {
        ContainerError::Unsupported(format!(
            "overlayfs mount failed; overlayfs is required for container rootfs: {error}"
        ))
    })?;

    Ok(merged)
}

/// Write a minimal `/etc/resolv.conf` pointing at the host-side nameserver.
///
/// The file is written through the overlay mount, so it lands in the per
/// container upper layer and the shared image layers are never modified.
fn write_resolv_conf(rootfs: &Path, nameserver: &str) -> ContainerResult<()> {
    let nameserver: std::net::IpAddr = nameserver.trim().parse().map_err(|_| {
        ContainerError::Runtime(format!("invalid dns server address: {nameserver:?}"))
    })?;

    // `rootfs` access is symlink-safe: an image-supplied `/etc` symlink must
    // never make this write escape to the host filesystem.
    let content = format!("nameserver {nameserver}\n");
    crate::rootfs::write_file(
        rootfs,
        Path::new("etc/resolv.conf"),
        content.as_bytes(),
        rootfs_file_mode(),
    )
}

/// Resolve who the container runs as.
///
/// An explicit `options.run_as` always wins. Otherwise the image's own `User`
/// is resolved against the mounted rootfs, and finally the dedicated
/// `landscape-app` identity is used. Root still requires an explicit opt-in.
fn resolve_identity(
    image: &PulledImage,
    config: &ContainerConfig,
    options: &BundleOptions,
    rootfs: &Path,
) -> ContainerResult<UserIdentity> {
    let identity = match options.run_as {
        Some(identity) => identity,
        None => match image.user().map(str::trim).filter(|user| !user.is_empty()) {
            Some(user) => user::resolve_in_image(user, rootfs)?,
            None => user::default_identity(),
        },
    };

    user::ensure_identity(identity, config.security.run_as_root)
}

fn build_spec(
    image: &PulledImage,
    config: &ContainerConfig,
    options: &BundleOptions,
    run_as: UserIdentity,
) -> ContainerResult<Spec> {
    let args = resolve_args(image, config);
    if args.is_empty() {
        return Err(ContainerError::Runtime(
            "image has no entrypoint/cmd and no args were provided".to_string(),
        ));
    }

    let (uid, gid) = (run_as.uid, run_as.gid);
    let env = resolve_env(image, config);
    let cwd = match image.working_dir() {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from("/"),
    };

    // Root keeps the broad default set. Non-root starts empty and only gets
    // explicitly requested capabilities, granted through ambient caps.
    let mut caps = if uid == 0 { default_caps() } else { Vec::new() };
    for extra in options.extra_caps.iter().chain(config.security.cap_add.iter()) {
        push_cap(&mut caps, extra);
    }
    for drop in &config.security.cap_drop {
        remove_cap(&mut caps, drop);
    }
    let cap_names = caps;
    let caps = parse_capabilities(&cap_names)?;

    let capabilities = if uid == 0 {
        LinuxCapabilitiesBuilder::default()
            .bounding(caps.clone())
            .effective(caps.clone())
            .permitted(caps.clone())
            .inheritable(Capabilities::new())
            .ambient(Capabilities::new())
            .build()
            .map_err(oci_err)?
    } else {
        LinuxCapabilitiesBuilder::default()
            .bounding(caps.clone())
            .effective(caps.clone())
            .permitted(caps.clone())
            .inheritable(caps.clone())
            .ambient(caps.clone())
            .build()
            .map_err(oci_err)?
    };

    let user = UserBuilder::default().uid(uid).gid(gid).build().map_err(oci_err)?;
    let process = ProcessBuilder::default()
        .terminal(false)
        .user(user)
        .args(args)
        .env(env)
        .cwd(cwd)
        .capabilities(capabilities)
        .no_new_privileges(config.security.no_new_privileges)
        .build()
        .map_err(oci_err)?;

    let root = RootBuilder::default()
        .path("rootfs")
        .readonly(config.security.readonly_rootfs)
        .build()
        .map_err(oci_err)?;

    let mut mounts = vec![
        mount_config("/proc", "proc", "proc", &["nosuid", "noexec", "nodev"])?,
        mount_config(
            "/dev",
            "tmpfs",
            "tmpfs",
            &["nosuid", "strictatime", "mode=755", "size=65536k"],
        )?,
        mount_config(
            "/dev/pts",
            "devpts",
            "devpts",
            &["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"],
        )?,
        mount_config(
            "/dev/shm",
            "tmpfs",
            "shm",
            &["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
        )?,
        mount_config("/sys", "sysfs", "sysfs", &["nosuid", "noexec", "nodev", "ro"])?,
    ];

    for mount in &config.mounts {
        let options = if mount.readonly {
            vec!["rbind".to_string(), "ro".to_string()]
        } else {
            vec!["rbind".to_string(), "rw".to_string()]
        };
        mounts.push(
            MountBuilder::default()
                .destination(mount.target.as_str())
                .typ("bind")
                .source(mount.source.as_str())
                .options(options)
                .build()
                .map_err(oci_err)?,
        );
    }
    if let Some(unix_link) = &options.unix_link {
        mounts.push(
            MountBuilder::default()
                .destination(unix_link.target.as_str())
                .typ("bind")
                .source(unix_link.source.clone())
                .options(vec!["rbind".to_string(), "ro".to_string()])
                .build()
                .map_err(oci_err)?,
        );
    }

    let mut namespaces = Vec::with_capacity(6);
    for namespace_type in [
        LinuxNamespaceType::Pid,
        LinuxNamespaceType::Ipc,
        LinuxNamespaceType::Uts,
        LinuxNamespaceType::Mount,
        LinuxNamespaceType::Cgroup,
    ] {
        namespaces.push(namespace(namespace_type, None)?);
    }
    let network = match &options.netns_path {
        Some(path) => namespace(LinuxNamespaceType::Network, Some(path.clone()))?,
        None => namespace(LinuxNamespaceType::Network, None)?,
    };
    namespaces.push(network);

    let devices = default_devices()?;
    let device_rules = device_cgroup_rules(&devices)?;
    let resources =
        LinuxResourcesBuilder::default().devices(device_rules).build().map_err(oci_err)?;

    let seccomp = default_seccomp(&cap_names)?;
    let mut linux = LinuxBuilder::default()
        .namespaces(namespaces)
        .devices(devices)
        .resources(resources)
        .seccomp(seccomp)
        .masked_paths(default_masked_paths());
    if !options.sysctls.is_empty() {
        let sysctls: HashMap<String, String> =
            options.sysctls.iter().map(|(key, value)| (key.clone(), value.clone())).collect();
        linux = linux.sysctl(sysctls);
    }
    let linux = linux.build().map_err(oci_err)?;

    let mut spec = SpecBuilder::default()
        .version(OCI_VERSION)
        .root(root)
        .process(process)
        .mounts(mounts)
        .linux(linux);

    spec = spec.hostname(resolve_hostname(config, options)?);
    if !config.labels.is_empty() {
        spec = spec.annotations(config.labels.clone());
    }

    spec.build().map_err(oci_err)
}

fn mount_config(
    destination: &str,
    typ: &str,
    source: &str,
    options: &[&str],
) -> ContainerResult<oci_spec::runtime::Mount> {
    MountBuilder::default()
        .destination(destination)
        .typ(typ)
        .source(source)
        .options(options.iter().map(|option| option.to_string()).collect::<Vec<_>>())
        .build()
        .map_err(oci_err)
}

fn namespace(
    namespace_type: LinuxNamespaceType,
    path: Option<PathBuf>,
) -> ContainerResult<LinuxNamespace> {
    let mut builder = LinuxNamespaceBuilder::default().typ(namespace_type);
    if let Some(path) = path {
        builder = builder.path(path);
    }
    builder.build().map_err(oci_err)
}

fn oci_err(error: impl std::fmt::Display) -> ContainerError {
    ContainerError::Runtime(format!("oci spec error: {error}"))
}

fn resolve_args(image: &PulledImage, config: &ContainerConfig) -> Vec<String> {
    let mut args = match &config.entrypoint {
        Some(entrypoint) if !entrypoint.is_empty() => vec![entrypoint.clone()],
        _ => image.entrypoint().to_vec(),
    };
    let cmd = if config.args.is_empty() { image.cmd().to_vec() } else { config.args.clone() };
    args.extend(cmd);
    args
}

fn resolve_env(image: &PulledImage, config: &ContainerConfig) -> Vec<String> {
    let mut merged: Vec<(String, String)> = Vec::new();

    for item in image.env() {
        if let Some((key, value)) = item.split_once('=') {
            merged.retain(|(existing, _)| existing != key);
            merged.push((key.to_string(), value.to_string()));
        }
    }
    for (key, value) in &config.env {
        merged.retain(|(existing, _)| existing != key);
        merged.push((key.clone(), value.clone()));
    }

    if !merged.iter().any(|(key, _)| key == "PATH") {
        merged.push((
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        ));
    }

    merged.into_iter().map(|(key, value)| format!("{key}={value}")).collect()
}

fn resolve_hostname(config: &ContainerConfig, options: &BundleOptions) -> ContainerResult<String> {
    let hostname = options.hostname.clone().unwrap_or_else(|| config.name.clone());
    let invalid = hostname.is_empty()
        || hostname.len() > HOSTNAME_MAX_BYTES
        || hostname.chars().any(|ch| ch.is_whitespace() || ch.is_control());
    if invalid {
        return Err(ContainerError::Runtime(format!("invalid hostname: {hostname:?}")));
    }
    Ok(hostname)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerSeccompProfile {
    default_action: LinuxSeccompAction,
    #[serde(default)]
    default_errno_ret: Option<u32>,
    #[serde(default)]
    arch_map: Vec<DockerArchMap>,
    #[serde(default)]
    syscalls: Vec<DockerSyscall>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerArchMap {
    architecture: Arch,
    #[serde(default)]
    sub_architectures: Option<Vec<Arch>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerSyscall {
    #[serde(default)]
    names: Vec<String>,
    action: LinuxSeccompAction,
    #[serde(default)]
    errno_ret: Option<u32>,
    #[serde(default)]
    args: Option<Vec<LinuxSeccompArg>>,
    #[serde(default)]
    includes: Option<DockerFilter>,
    #[serde(default)]
    excludes: Option<DockerFilter>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerFilter {
    #[serde(default)]
    arches: Option<Vec<String>>,
    #[serde(default)]
    caps: Option<Vec<String>>,
    #[serde(default)]
    min_kernel: Option<String>,
}

fn docker_arch() -> ContainerResult<(&'static str, Arch)> {
    let mapped = match std::env::consts::ARCH {
        "x86_64" => ("amd64", Arch::ScmpArchX86_64),
        "x86" => ("x86", Arch::ScmpArchX86),
        "aarch64" => ("arm64", Arch::ScmpArchAarch64),
        "arm" => ("arm", Arch::ScmpArchArm),
        "loongarch64" => ("loongarch64", Arch::ScmpArchLoongarch64),
        "riscv64" => ("riscv64", Arch::ScmpArchRiscv64),
        "s390x" => ("s390x", Arch::ScmpArchS390x),
        "powerpc64" if cfg!(target_endian = "little") => ("ppc64le", Arch::ScmpArchPpc64le),
        "powerpc64" => ("ppc64", Arch::ScmpArchPpc64),
        other => {
            return Err(ContainerError::Unsupported(format!(
                "unsupported seccomp architecture: {other}"
            )));
        }
    };
    Ok(mapped)
}

/// Build Docker's default seccomp profile filtered for this architecture and
/// the container's bounding capability set. The supported kernel baseline is
/// 6.12+, so every `minKernel` condition is already satisfied.
fn default_seccomp(bounding: &[String]) -> ContainerResult<LinuxSeccomp> {
    let profile: DockerSeccompProfile =
        serde_json::from_str(DEFAULT_SECCOMP_PROFILE).map_err(|error| {
            ContainerError::Runtime(format!("invalid default seccomp profile: {error}"))
        })?;
    let (arch_name, native_arch) = docker_arch()?;

    let arch_entry =
        profile.arch_map.iter().find(|entry| entry.architecture == native_arch).ok_or_else(
            || {
                ContainerError::Unsupported(format!(
                    "default seccomp profile has no entry for {arch_name}"
                ))
            },
        )?;
    let mut architectures = vec![arch_entry.architecture];
    architectures.extend(arch_entry.sub_architectures.iter().flatten().copied());

    let mut syscalls = Vec::new();
    for call in profile.syscalls {
        if let Some(excludes) = &call.excludes {
            let arch_match = excludes
                .arches
                .as_ref()
                .is_some_and(|arches| arches.iter().any(|arch| arch == arch_name));
            let cap_match = excludes.caps.as_ref().is_some_and(|caps| {
                caps.iter().any(|cap| bounding.iter().any(|bound| bound == cap))
            });
            if arch_match || cap_match || excludes.min_kernel.is_some() {
                continue;
            }
        }

        if let Some(includes) = &call.includes {
            if let Some(arches) = &includes.arches
                && !arches.iter().any(|arch| arch == arch_name)
            {
                continue;
            }
            if let Some(caps) = &includes.caps
                && !caps.iter().all(|cap| bounding.iter().any(|bound| bound == cap))
            {
                continue;
            }
        }

        let mut builder = LinuxSyscallBuilder::default().names(call.names).action(call.action);
        if let Some(errno) = call.errno_ret {
            builder = builder.errno_ret(errno);
        }
        if let Some(args) = call.args {
            builder = builder.args(libcontainer_masked_eq_args(args)?);
        }
        syscalls.push(builder.build().map_err(oci_err)?);
    }

    let mut builder = LinuxSeccompBuilder::default()
        .default_action(profile.default_action)
        .architectures(architectures)
        .syscalls(syscalls);
    if let Some(errno) = profile.default_errno_ret {
        builder = builder.default_errno_ret(errno);
    }
    builder.build().map_err(oci_err)
}

/// libcontainer/youki treats `valueTwo` as the mask for `SCMP_CMP_MASKED_EQ`,
/// while runc/Docker treat `value` as the mask. Bundles target libcontainer, so
/// swap the operands to preserve Docker's intended conditions (notably the
/// `clone` namespace-flag filter).
fn libcontainer_masked_eq_args(
    args: Vec<LinuxSeccompArg>,
) -> ContainerResult<Vec<LinuxSeccompArg>> {
    args.into_iter()
        .map(|arg| {
            if arg.op() != LinuxSeccompOperator::ScmpCmpMaskedEq {
                return Ok(arg);
            }
            let value = arg.value();
            let value_two = arg.value_two().unwrap_or(0);
            LinuxSeccompArgBuilder::default()
                .index(arg.index())
                .value(value_two)
                .value_two(value)
                .op(arg.op())
                .build()
                .map_err(oci_err)
        })
        .collect()
}

fn rootfs_file_mode() -> nix::sys::stat::Mode {
    nix::sys::stat::Mode::from_bits_truncate(0o644)
}

/// Write per-container `/etc/hosts`, `/etc/hostname` and `/etc/resolv.conf`
/// into the overlay upper layer.
fn write_container_files(
    rootfs: &Path,
    hostname: &str,
    dns_server: Option<&str>,
) -> ContainerResult<()> {
    let mut hosts = String::from(
        "127.0.0.1\tlocalhost\n\
         ::1\tlocalhost ip6-localhost ip6-loopback\n\
         fe00::0\tip6-localnet\n\
         ff00::0\tip6-mcastprefix\n\
         ff02::1\tip6-allnodes\n\
         ff02::2\tip6-allrouters\n",
    );
    hosts.push_str(&format!("127.0.1.1\t{hostname}\n"));
    crate::rootfs::write_file(
        rootfs,
        Path::new("etc/hosts"),
        hosts.as_bytes(),
        rootfs_file_mode(),
    )?;

    let hostname_file = format!("{hostname}\n");
    crate::rootfs::write_file(
        rootfs,
        Path::new("etc/hostname"),
        hostname_file.as_bytes(),
        rootfs_file_mode(),
    )?;

    if let Some(dns_server) = dns_server {
        write_resolv_conf(rootfs, dns_server)?;
    }
    Ok(())
}

/// Devices created inside the container's `/dev` tmpfs, matching the
/// Docker/containerd defaults.
fn default_devices() -> ContainerResult<Vec<LinuxDevice>> {
    [
        ("/dev/null", 1_i64, 3_i64),
        ("/dev/zero", 1, 5),
        ("/dev/full", 1, 7),
        ("/dev/tty", 5, 0),
        ("/dev/random", 1, 8),
        ("/dev/urandom", 1, 9),
    ]
    .into_iter()
    .map(|(path, major, minor)| {
        LinuxDeviceBuilder::default()
            .path(PathBuf::from(path))
            .typ(LinuxDeviceType::C)
            .major(major)
            .minor(minor)
            .file_mode(0o666_u32)
            .uid(0_u32)
            .gid(0_u32)
            .build()
            .map_err(oci_err)
    })
    .collect()
}

/// Mask kernel side-channel surfaces that containerd/Docker also mask.
fn default_masked_paths() -> Vec<String> {
    let mut paths = oci_spec::runtime::get_default_maskedpaths();
    for extra in ["/proc/interrupts", "/sys/devices/virtual/powercap"] {
        if !paths.iter().any(|path| path == extra) {
            paths.push(extra.to_string());
        }
    }
    paths
}

/// Deny all devices, then allow the default device nodes plus PTYs.
fn device_cgroup_rules(devices: &[LinuxDevice]) -> ContainerResult<Vec<LinuxDeviceCgroup>> {
    let mut rules = Vec::with_capacity(devices.len() + 3);
    rules.push(
        LinuxDeviceCgroupBuilder::default()
            .allow(false)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    rules.extend(devices.iter().map(LinuxDeviceCgroup::from));
    rules.push(
        LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(LinuxDeviceType::C)
            .major(136_i64)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    rules.push(
        // /dev/console
        LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(LinuxDeviceType::C)
            .major(5_i64)
            .minor(1_i64)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    rules.push(
        // /dev/ptmx
        LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(LinuxDeviceType::C)
            .major(5_i64)
            .minor(2_i64)
            .access("rwm".to_string())
            .build()
            .map_err(oci_err)?,
    );
    Ok(rules)
}

fn default_caps() -> Vec<String> {
    [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FSETID",
        "CAP_FOWNER",
        "CAP_MKNOD",
        "CAP_NET_RAW",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETFCAP",
        "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE",
        "CAP_SYS_CHROOT",
        "CAP_KILL",
        "CAP_AUDIT_WRITE",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn normalize_cap(capability: &str) -> String {
    let capability = capability.trim().to_ascii_uppercase();
    if capability.starts_with("CAP_") { capability } else { format!("CAP_{capability}") }
}

fn push_cap(caps: &mut Vec<String>, capability: &str) {
    let capability = normalize_cap(capability);
    if !caps.contains(&capability) {
        caps.push(capability);
    }
}

fn remove_cap(caps: &mut Vec<String>, capability: &str) {
    let capability = normalize_cap(capability);
    caps.retain(|existing| existing != &capability);
}

fn parse_capabilities(caps: &[String]) -> ContainerResult<Capabilities> {
    caps.iter()
        .map(|capability| {
            // `oci-spec`'s `FromStr` only knows the bare names ("CHOWN"), while
            // its JSON form accepts the `CAP_` prefix; normalize both ways.
            let normalized = normalize_cap(capability);
            let bare = normalized.strip_prefix("CAP_").unwrap_or(&normalized);
            bare.parse::<Capability>().map_err(|_| {
                ContainerError::Unsupported(format!("unknown capability {normalized:?}"))
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use landscape_common::system::container::{ContainerConfig, MountSpec};
    use serde_json::json;

    use super::{
        BundleOptions, HOSTNAME_MAX_BYTES, UnixLinkMount, build_spec, overlay_lowerdir,
        overlay_single_path, resolve_identity, validate_container_id, write_resolv_conf,
    };
    use crate::{
        image::{ImageConfig, PulledImage},
        user::UserIdentity,
    };

    fn identity() -> UserIdentity {
        UserIdentity { uid: 1000, gid: 1000 }
    }

    fn fake_image() -> PulledImage {
        PulledImage {
            reference: "docker.io/library/busybox:latest".to_string(),
            manifest_digest: "sha256:deadbeef".to_string(),
            config: ImageConfig::default(),
            layers: vec![PathBuf::from("/nonexistent/layer")],
        }
    }

    fn image_rootfs() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        std::fs::write(
            root.path().join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/sh\nnginx:x:101:102:nginx:/nonexistent:/sbin/nologin\n",
        )
        .unwrap();
        root
    }

    #[test]
    fn explicit_run_as_overrides_image_user() {
        let mut image = fake_image();
        image.config.user = Some("nginx".to_string());
        let rootfs = image_rootfs();
        let config = ContainerConfig::default();

        let options = BundleOptions {
            run_as: Some(UserIdentity { uid: 5000, gid: 5000 }),
            ..Default::default()
        };
        let resolved = resolve_identity(&image, &config, &options, rootfs.path()).unwrap();
        assert_eq!(resolved, UserIdentity { uid: 5000, gid: 5000 });
    }

    #[test]
    fn image_user_name_is_resolved_from_rootfs() {
        let mut image = fake_image();
        image.config.user = Some("nginx".to_string());
        let rootfs = image_rootfs();

        let resolved = resolve_identity(
            &image,
            &ContainerConfig::default(),
            &BundleOptions::default(),
            rootfs.path(),
        )
        .unwrap();
        assert_eq!(resolved, UserIdentity { uid: 101, gid: 102 });
    }

    #[test]
    fn image_root_user_requires_opt_in() {
        let mut image = fake_image();
        image.config.user = Some("root".to_string());
        let rootfs = image_rootfs();

        assert!(
            resolve_identity(
                &image,
                &ContainerConfig::default(),
                &BundleOptions::default(),
                rootfs.path(),
            )
            .is_err()
        );

        let mut config = ContainerConfig::default();
        config.security.run_as_root = true;
        let resolved =
            resolve_identity(&image, &config, &BundleOptions::default(), rootfs.path()).unwrap();
        assert!(resolved.is_root());
    }

    #[test]
    fn config_json_joins_existing_netns_and_uses_args() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "proxy".to_string(),
            image: "busybox".to_string(),
            args: vec!["sleep".to_string(), "10".to_string()],
            ..Default::default()
        };
        let options = BundleOptions {
            netns_path: Some(PathBuf::from("/run/netns/ld-proxy")),
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &options, identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();

        assert_eq!(value["process"]["args"], json!(["sleep", "10"]));
        assert_eq!(value["root"]["path"], json!("rootfs"));
        assert_eq!(value["root"]["readonly"], json!(false));

        let namespaces = value["linux"]["namespaces"].as_array().unwrap();
        assert!(namespaces.iter().any(|namespace| {
            namespace["type"] == json!("network")
                && namespace["path"] == json!("/run/netns/ld-proxy")
        }));
    }

    #[test]
    fn config_json_keeps_image_entrypoint_and_applies_overrides() {
        let mut image = fake_image();
        image.config.entrypoint = vec!["/bin/sh".to_string()];
        let config = ContainerConfig {
            name: "shell".to_string(),
            image: "busybox".to_string(),
            args: vec!["-c".to_string(), "echo hi".to_string()],
            env: [("FOO".to_string(), "bar".to_string())].into_iter().collect(),
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        assert_eq!(value["process"]["args"], json!(["/bin/sh", "-c", "echo hi"]));
        assert!(value["process"]["env"].as_array().unwrap().contains(&json!("FOO=bar")));
    }

    #[test]
    fn config_json_rejects_empty_command() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "empty".to_string(),
            image: "busybox".to_string(),
            ..Default::default()
        };
        assert!(build_spec(&image, &config, &BundleOptions::default(), identity()).is_err());
    }

    #[test]
    fn config_json_adds_bind_mounts_and_unix_link() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "mount".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            mounts: vec![MountSpec {
                source: "/host/data".to_string(),
                target: "/data".to_string(),
                readonly: true,
            }],
            ..Default::default()
        };
        let options = BundleOptions {
            unix_link: Some(UnixLinkMount {
                source: PathBuf::from("/run/landscape.sock"),
                target: "/ld_unix_link".to_string(),
            }),
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &options, identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        let mounts = value["mounts"].as_array().unwrap();
        assert!(
            mounts
                .iter()
                .any(|mount| mount["destination"] == json!("/data")
                    && mount["type"] == json!("bind"))
        );
        assert!(mounts.iter().any(|mount| mount["destination"] == json!("/ld_unix_link")));
    }

    #[test]
    fn config_json_creates_default_devices_and_cgroup_rules() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "devices".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();

        let devices = value["linux"]["devices"].as_array().unwrap();
        assert!(devices.iter().any(|device| {
            device["path"] == json!("/dev/null")
                && device["type"] == json!("c")
                && device["major"] == json!(1)
                && device["minor"] == json!(3)
        }));

        let rules = value["linux"]["resources"]["devices"].as_array().unwrap();
        assert_eq!(rules[0]["allow"], json!(false));
        assert!(rules.iter().any(|rule| {
            rule["allow"] == json!(true) && rule["major"] == json!(1) && rule["minor"] == json!(3)
        }));
        assert!(
            rules.iter().any(|rule| rule["allow"] == json!(true) && rule["major"] == json!(136))
        );

        let masked = value["linux"]["maskedPaths"].as_array().unwrap();
        assert!(masked.contains(&json!("/proc/kcore")));
        assert!(masked.contains(&json!("/proc/interrupts")));
        assert!(masked.contains(&json!("/sys/devices/virtual/powercap")));
        let readonly = value["linux"]["readonlyPaths"].as_array().unwrap();
        assert!(readonly.contains(&json!("/proc/sys")));
    }

    #[test]
    fn config_json_applies_default_seccomp_profile() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "seccomp".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        let seccomp = &value["linux"]["seccomp"];

        assert_eq!(seccomp["defaultAction"], json!("SCMP_ACT_ERRNO"));
        assert_eq!(seccomp["defaultErrnoRet"], json!(1));
        assert!(!seccomp["architectures"].as_array().unwrap().is_empty());

        let syscalls = seccomp["syscalls"].as_array().unwrap();
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ALLOW")
                && call["names"].as_array().unwrap().iter().any(|name| name == "read")
        }));
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ERRNO")
                && call["errnoRet"] == json!(38)
                && call["names"].as_array().unwrap().iter().any(|name| name == "clone3")
        }));
        // `clone` must stay allowed for threads, with namespace flags masked.
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ALLOW")
                && call["names"].as_array().unwrap().iter().any(|name| name == "clone")
                && call["args"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|arg| arg["op"] == json!("SCMP_CMP_MASKED_EQ"))
        }));
        // `mount` is only allowed when CAP_SYS_ADMIN is in the bounding set.
        assert!(
            !syscalls.iter().any(|call| {
                call["names"].as_array().unwrap().iter().any(|name| name == "mount")
            })
        );
    }

    #[test]
    fn config_json_allows_admin_syscalls_with_cap_sys_admin() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "seccomp-admin".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            security: landscape_common::system::container::ContainerSecurity {
                cap_add: vec!["CAP_SYS_ADMIN".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };

        let spec = build_spec(&image, &config, &BundleOptions::default(), identity()).unwrap();
        let value = serde_json::to_value(&spec).unwrap();
        let syscalls = value["linux"]["seccomp"]["syscalls"].as_array().unwrap();
        assert!(syscalls.iter().any(|call| {
            call["action"] == json!("SCMP_ACT_ALLOW")
                && call["names"].as_array().unwrap().iter().any(|name| name == "mount")
        }));
    }

    #[test]
    fn config_json_rejects_invalid_hostnames() {
        let image = fake_image();
        for name in ["", "bad host", "bad\nhost"] {
            let config = ContainerConfig {
                name: name.to_string(),
                image: "busybox".to_string(),
                args: vec!["true".to_string()],
                ..Default::default()
            };
            assert!(build_spec(&image, &config, &BundleOptions::default(), identity()).is_err());
        }
    }

    #[test]
    fn config_json_rejects_oversized_hostname() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "x".repeat(HOSTNAME_MAX_BYTES + 1),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };
        assert!(build_spec(&image, &config, &BundleOptions::default(), identity()).is_err());
    }

    #[test]
    fn config_json_rejects_unknown_capability() {
        let image = fake_image();
        let config = ContainerConfig {
            name: "caps".to_string(),
            image: "busybox".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };
        let options = BundleOptions {
            extra_caps: vec!["NOT_A_REAL_CAP".to_string()],
            ..Default::default()
        };
        assert!(build_spec(&image, &config, &options, identity()).is_err());
    }

    #[test]
    fn overlay_lowerdir_is_top_first() {
        let layers = vec![PathBuf::from("/store/layers/base"), PathBuf::from("/store/layers/top")];
        assert_eq!(overlay_lowerdir(&layers).unwrap(), "/store/layers/top:/store/layers/base");
    }

    #[test]
    fn overlay_single_path_keeps_colons_literal() {
        assert_eq!(overlay_single_path(Path::new("/store/a:b"), "upper").unwrap(), "/store/a:b");
        assert!(overlay_single_path(Path::new("/store/a,b"), "upper").is_err());
    }

    #[test]
    fn overlay_lowerdir_escapes_colons() {
        let layers = vec![PathBuf::from("/store/a:b")];
        assert_eq!(overlay_lowerdir(&layers).unwrap(), "/store/a\\:b");
    }

    #[test]
    fn mounts_multi_layer_overlay_and_honours_whiteouts() {
        use std::ffi::OsStr;

        let root = tempfile::tempdir().unwrap();
        let layers = root.path().join("layers");
        let base = layers.join("base");
        let top = layers.join("top");
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&top).unwrap();

        std::fs::write(base.join("base.txt"), b"base").unwrap();
        std::fs::write(base.join("gone.txt"), b"gone").unwrap();
        std::fs::write(base.join("override.txt"), b"base").unwrap();
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/passwd"), b"app:x:1234:1234::/:/bin/sh\n").unwrap();
        std::fs::write(top.join("top.txt"), b"top").unwrap();
        std::fs::write(top.join("override.txt"), b"top").unwrap();
        std::fs::write(base.join(".ready"), b"").unwrap();
        std::fs::write(top.join(".ready"), b"").unwrap();

        // Encode `rm gone.txt` as an overlayfs xattr whiteout in the top layer.
        let whiteout = top.join("gone.txt");
        std::fs::File::create(&whiteout).unwrap();
        xattr::set(&whiteout, OsStr::new("trusted.overlay.whiteout"), b"y").unwrap();
        xattr::set(&top, OsStr::new("trusted.overlay.opaque"), b"x").unwrap();

        let image_config = ImageConfig {
            user: Some("app".to_string()),
            ..Default::default()
        };
        let image = PulledImage {
            reference: "docker.io/library/test:latest".to_string(),
            manifest_digest: "sha256:deadbeef".to_string(),
            config: image_config,
            layers: vec![base, top],
        };
        let config = ContainerConfig {
            name: "overlay-test".to_string(),
            image: "test".to_string(),
            args: vec!["true".to_string()],
            ..Default::default()
        };

        let bundles = root.path().join("bundles");
        let options = BundleOptions {
            dns_server: Some("10.10.0.1".to_string()),
            ..Default::default()
        };
        let bundle = match super::build_bundle(&bundles, "overlay-test", &image, &config, &options)
        {
            Ok(bundle) => bundle,
            Err(error) => {
                // Overlayfs needs CAP_SYS_ADMIN and a supported backing fs.
                eprintln!("skipping overlay integration assertions: {error}");
                return;
            }
        };

        assert_eq!(std::fs::read_to_string(bundle.rootfs.join("base.txt")).unwrap(), "base");
        assert_eq!(std::fs::read_to_string(bundle.rootfs.join("top.txt")).unwrap(), "top");
        assert_eq!(std::fs::read_to_string(bundle.rootfs.join("override.txt")).unwrap(), "top");
        assert!(
            !bundle.rootfs.join("gone.txt").exists(),
            "whiteout from the top layer should hide the base file"
        );

        // The image `User` is resolved from the mounted rootfs and resolv.conf
        // is written through the overlay, without escaping to the host.
        assert_eq!(
            std::fs::read_to_string(bundle.rootfs.join("etc/resolv.conf")).unwrap(),
            "nameserver 10.10.0.1\n"
        );
        assert_eq!(
            std::fs::read_to_string(bundle.rootfs.join("etc/hostname")).unwrap(),
            "overlay-test\n"
        );
        let hosts = std::fs::read_to_string(bundle.rootfs.join("etc/hosts")).unwrap();
        assert!(hosts.contains("127.0.1.1\toverlay-test"));
        let spec: serde_json::Value =
            serde_json::from_slice(&std::fs::read(bundle.dir.join("config.json")).unwrap())
                .unwrap();
        assert_eq!(spec["process"]["user"]["uid"], json!(1234));
        assert_eq!(spec["process"]["user"]["gid"], json!(1234));

        // Writes land in the per-container upper layer, never in the shared
        // image layers.
        std::fs::write(bundle.rootfs.join("new.txt"), b"new").unwrap();
        assert!(bundles.join("overlay-test/upper/new.txt").exists());
        assert!(!layers.join("top/new.txt").exists());

        bundle.destroy().unwrap();
    }

    #[test]
    fn writes_resolv_conf_nameserver() {
        let root = std::env::temp_dir().join(format!("ld-resolv-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::os::unix::fs::symlink(
            "/run/systemd/resolve/stub-resolv.conf",
            root.join("etc/resolv.conf"),
        )
        .unwrap();

        write_resolv_conf(&root, "10.10.0.1").unwrap();

        let path = root.join("etc/resolv.conf");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "nameserver 10.10.0.1\n");
        assert!(std::fs::symlink_metadata(&path).unwrap().file_type().is_file());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn write_resolv_conf_rejects_injected_lines() {
        let root = std::env::temp_dir().join(format!("ld-resolv-inject-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc")).unwrap();

        assert!(write_resolv_conf(&root, "10.10.0.1\nsearch evil").is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn container_id_rejects_path_and_option_injection() {
        for valid in ["abc", "overlay-test", "a.b_c-1", "0123456789abcdef"] {
            assert!(validate_container_id(valid).is_ok(), "{valid} should be valid");
        }
        for invalid in ["", ".", "..", "../etc", "/etc", "a/b", "a,b", "a:b", "a\\b"] {
            assert!(validate_container_id(invalid).is_err(), "{invalid} should be rejected");
        }
    }
}
