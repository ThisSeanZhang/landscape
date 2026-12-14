//! End-to-end smoke test for the embedded `libcontainer` runtime.
//!
//! Demonstrates the single-binary re-exec pattern: `try_exec_helper_from_env()`
//! runs at the very top of `main()` before Tokio starts.
//!
//! Run as root (requires overlayfs + cgroup v2):
//!   cargo run -p landscape-container --example run_container

use std::time::Duration;

use landscape_common::system::container::{ContainerConfig, ContainerNetworkConfig};
use landscape_container::{
    bundle::BundleOptions,
    image::ImageStore,
    network::{
        NetworkAttachment, attach_container_network, delete_bridge, detach_container_network,
    },
    runtime::{ContainerRuntime, try_exec_helper_from_env},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(code) = try_exec_helper_from_env() {
        std::process::exit(code);
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async_main())
}

async fn async_main() -> Result<(), Box<dyn std::error::Error>> {
    let use_local = std::env::args().any(|a| a == "--local");
    let temp_dir = tempfile::tempdir()?;
    let root = temp_dir.path();
    let runtime = ContainerRuntime::new(root.join("runtime"))?;

    let image = if use_local {
        build_local_busybox_image(&root.join("local-layer"))?
    } else {
        let store = ImageStore::new(root.join("images-store"));
        store.pull("busybox:latest").await?
    };
    let id = "smoke-busybox";

    // Run 1: write a file into the writable layer as default non-root user.
    let mut config = ContainerConfig {
        name: id.to_string(),
        image: "busybox:latest".to_string(),
        entrypoint: Some(vec!["/bin/busybox".to_string(), "sh".to_string(), "-c".to_string()]),
        args: vec![
            "echo hello-from-run1 > /tmp/persisted && /bin/busybox cat /tmp/persisted && /bin/busybox sleep 5"
                .into(),
        ],
        ..Default::default()
    };

    let started = runtime.start(id, &image, &config, &BundleOptions::default()).await?;
    println!("run 1 started: {:?}", started.state);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let logs1 = runtime.logs(id, None).await;
    println!("run 1 logs: {logs1:?}");
    assert!(logs1.contains("hello-from-run1"), "expected run 1 greeting in logs: {logs1:?}");

    // Stop must preserve `upper/`.
    runtime.stop(id, Duration::from_secs(2)).await?;
    println!("stopped (upper preserved, exit_code={:?})", *started.exit_rx.borrow());
    assert!(
        runtime.bundles_dir().join(id).join("upper/tmp/persisted").exists(),
        "stop must preserve upper/ writable layer"
    );

    // Run 2: verify the persisted file from Run 1 is still visible and exit code 0 is reported.
    config.args = vec!["/bin/busybox cat /tmp/persisted".into()];
    let mut started2 = runtime.start(id, &image, &config, &BundleOptions::default()).await?;
    println!("run 2 started: {:?}", started2.state);
    while started2.exit_rx.borrow().is_none() {
        started2.exit_rx.changed().await?;
    }
    let exit_code = started2.exit_rx.borrow().unwrap();
    assert_eq!(exit_code, 0, "expected clean exit code 0");
    let logs2 = runtime.logs(id, None).await;
    println!("run 2 exited cleanly (code={exit_code}), logs: {logs2:?}");
    assert!(logs2.contains("hello-from-run1"), "expected persisted file in run 2 logs: {logs2:?}");

    // Run 3: verify bridge networking (netns + veth + eth0 IP + resolv.conf + ping gateway).
    let bridge_cfg = ContainerNetworkConfig {
        name: "e2e-net".to_string(),
        bridge_name: "br-lde2e0".to_string(),
        gateway: "10.251.99.1".to_string(),
        prefix: 24,
    };
    let attachment = NetworkAttachment::Bridge {
        network: bridge_cfg.clone(),
        container_ipv4: Some("10.251.99.2".parse()?),
        mac: Some([0x02, 0x42, 0x0a, 0xfb, 0x63, 0x02]),
    };
    let attached = attach_container_network(id, &attachment).await?.unwrap();
    let net_opts = BundleOptions {
        netns_path: Some(attached.netns_path.clone()),
        dns_server: attached.dns_server.clone(),
        ..Default::default()
    };
    config.security.cap_add = vec!["NET_RAW".to_string()];
    config.args = vec![
        "/bin/busybox ip addr show eth0 && /bin/busybox cat /etc/resolv.conf && /bin/busybox ping -c 1 -W 2 10.251.99.1"
            .into(),
    ];
    let mut started3 = runtime.start(id, &image, &config, &net_opts).await?;
    while started3.exit_rx.borrow().is_none() {
        started3.exit_rx.changed().await?;
    }
    let net_exit = started3.exit_rx.borrow().unwrap();
    let logs3 = runtime.logs(id, None).await;
    detach_container_network(id).await?;
    delete_bridge(&bridge_cfg.bridge_name).await?;
    println!("run 3 (bridge net) exited code={net_exit}, logs:\n{logs3}");
    assert_eq!(net_exit, 0, "expected bridge ping to succeed");
    assert!(logs3.contains("10.251.99.2/24"), "expected eth0 IP in logs");
    assert!(logs3.contains("nameserver 10.251.99.1"), "expected gateway DNS in resolv.conf");

    // Permanently remove.
    runtime.remove(id, false).await?;
    assert!(!runtime.bundles_dir().join(id).exists(), "remove must delete container dir");
    println!("removed cleanly");
    Ok(())
}

fn build_local_busybox_image(
    layer_root: &std::path::Path,
) -> Result<landscape_container::image::PulledImage, Box<dyn std::error::Error>> {
    let diff = layer_root.join("diff");
    for sub in ["bin", "tmp", "etc", "lib64", "lib/x86_64-linux-gnu"] {
        std::fs::create_dir_all(diff.join(sub))?;
    }
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(diff.join("tmp"), std::fs::Permissions::from_mode(0o1777))?;
    std::fs::copy("/usr/bin/busybox", diff.join("bin/busybox"))?;
    for lib in [
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libresolv.so.2",
    ] {
        let src = std::path::Path::new(lib);
        if src.exists() {
            let rel = src.strip_prefix("/")?;
            std::fs::copy(src, diff.join(rel))?;
        }
    }
    std::fs::write(layer_root.join(".ready"), b"")?;

    Ok(landscape_container::image::PulledImage {
        reference: "local/busybox:test".to_string(),
        manifest_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .to_string(),
        config: landscape_container::image::ImageConfig::default(),
        layers: vec![diff],
    })
}
