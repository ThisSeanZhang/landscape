#!/usr/bin/env bash
# Arguments for the router image's landscape-webserver config command.
single_wan_config_args=(
    --disable firewall,time
    --wan-iface wan0
    --wan-mode static
    --wan-ip 198.51.100.2/24
    --wan-gateway 198.51.100.1
    --lan-name Home
    --lan-vid 10
    --lan-member lan0
    --lan-ip 192.0.2.1/24
    --lan-dhcp-range 192.0.2.100-192.0.2.150
    --lan-dhcp-lease 600
)
