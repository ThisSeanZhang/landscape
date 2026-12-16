use tokio_util::sync::CancellationToken;

// cargo run --package landscape-ebpf --bin ip_mac_test
#[tokio::main]
pub async fn main() {
    landscape_common::init_tracing!();

    let paths =
        landscape_ebpf::runtime::init_map_paths("ip_mac_test").expect("init map paths failed");

    let vmac = landscape_ebpf::maps::mac::VmacTable::open(&paths).unwrap();
    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();

    let done = tokio::spawn(async move {
        if let Err(e) = vmac.run(cancel_clone).await {
            tracing::warn!("neigh_update test exited with error: {e}");
        }
    });

    let _ = tokio::signal::ctrl_c().await;

    cancel.cancel();
    let _ = done.await;
}
