#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lab.sh"

run_single_wan_lab() {
    local layout="$lab_root/topologies/lan/single-wan"
    source "$layout/config.sh"
    run_lab_with_config "$layout/topology.clab.yml" client generate_init_config \
        "${single_wan_config_args[@]}" "$@"
}
