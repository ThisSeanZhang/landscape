//! Smoke test for the per-layer image store: pull a small image and show the
//! shared layer directories. The temporary store is removed on exit.
//!
//! Run with:
//!   cargo run -p landscape-container --features image --example pull_busybox

use landscape_container::image::ImageStore;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let store = ImageStore::new(root.path());

    let image = store.pull("busybox:latest").await?;
    println!("pulled {} ({})", image.reference, image.manifest_digest);
    for (index, layer) in image.layers.iter().enumerate() {
        println!("layer[{index}]: {}", layer.display());
    }
    Ok(())
}
