#!/usr/bin/env bash
set -euo pipefail

case_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$case_dir/../../../lib/lab.sh"
case_name=container/flow-egress
case_image_target=container-flow

stage_lab_build() {
    local build_dir=$1 artifacts_dir=$2
    (
        cd "$lab_root/../../.."
        cargo build --locked --profile fast \
            --target-dir "$(dirname "$artifacts_dir")" \
            -p landscape-ebpf --bin redirect_demo_server
    )
    strip -o "$build_dir/redirect_demo_server" "$artifacts_dir/redirect_demo_server"
}

prepare_peers() {
    docker exec "$lan_peer" ip link set eth1 address 02:00:00:00:20:10
    docker exec "$lan_peer" ip addr add 192.0.2.10/24 dev eth1
    docker exec "$lan_peer" ip route add default via 192.0.2.1

    # Preload a tiny local OCI image containing the transparent test server.
    # Lab nodes have no registry access, and image references are resolved
    # against the native container store at /var/lib/landscape/container.
    docker exec "$router" sh -ec '
        set -eu
        root=/var/lib/landscape/container
        mkdir -p "$root"
        mount -t tmpfs tmpfs "$root"
        layer_hex=$(printf %s flow-edge-layer | sha256sum | cut -d" " -f1)
        layer_digest="sha256:$layer_hex"
        diff="$root/layers/sha256-$layer_hex/diff"
        mkdir -p "$diff/bin" "$diff/etc" "$diff/dev" "$diff/proc" "$diff/sys" "$diff/tmp" "$diff/root"
        chmod 1777 "$diff/tmp"
        cp /usr/local/bin/redirect_demo_server "$diff/bin/redirect_demo_server"
        chmod 0755 "$diff/bin/redirect_demo_server"
        ldd /usr/local/bin/redirect_demo_server |
            awk "{for(i=1;i<=NF;i++) if (\$i ~ /^\\//) print \$i}" |
            while IFS= read -r lib; do
                mkdir -p "$diff$(dirname "$lib")"
                cp -L "$lib" "$diff$lib"
            done
        touch "$root/layers/sha256-$layer_hex/.ready"
        python3 - "$root" "$layer_digest" <<"PY"
import hashlib
import json
import pathlib
import platform
import sys

root = pathlib.Path(sys.argv[1])
layer_digest = sys.argv[2]
arch_map = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
arch = arch_map.get(platform.machine(), platform.machine())
config = {
    "architecture": arch,
    "os": "linux",
    "config": {
        "Entrypoint": ["/bin/redirect_demo_server"],
        "Cmd": ["--proto", "tcp", "--port", "12345", "--echo"],
        "WorkingDir": "/",
        "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
    },
    "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
}
config_bytes = json.dumps(config, separators=(",", ":")).encode()
config_digest = "sha256:" + hashlib.sha256(config_bytes).hexdigest()
manifest = {
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {
        "mediaType": "application/vnd.oci.image.config.v1+json",
        "digest": config_digest,
        "size": len(config_bytes),
    },
    "layers": [{
        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
        "digest": layer_digest,
        "size": 0,
    }],
}
manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode()
manifest_digest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
image_dir = root / "images" / ("sha256-" + manifest_digest.split(":", 1)[1])
image_dir.mkdir(parents=True, exist_ok=True)
(image_dir / "image-config.json").write_bytes(config_bytes)
(image_dir / "manifest.json").write_bytes(manifest_bytes)
(image_dir / ".ready").touch()
pathlib.Path("/tmp/flow_edge_image").write_text(manifest_digest)
PY
    '
}

case_diagnostics() {
    docker exec "$router" sh -ec '
        ls -la /run/netns 2>/dev/null || true
        for ns in /run/netns/ld-*; do
            test -e "$ns" || continue
            name=$(basename "$ns")
            tc -n "$name" filter show dev eth0 ingress 2>&1 || true
        done
    '
    cat "$work/flow-edge.log" 2>/dev/null || true
    router_api services/routing/status
}

run_case() {
    local image_ref
    image_ref=$(docker exec "$router" cat /tmp/flow_edge_image)
    python3 -I "$case_dir/check.py" \
        "$router" "$lan_peer" "$lab_root/lib/router-api.sh" "$image_ref" | tee "$work/flow-edge.log"
}

source "$lab_root/topologies/lan/single-wan/config.sh"
run_lab_with_config "$lab_root/topologies/container/flow-egress/topology.clab.yml" client \
    generate_init_config "${single_wan_config_args[@]}"
