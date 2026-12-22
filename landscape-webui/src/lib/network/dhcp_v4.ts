import { IPv4, IPv4CidrRange } from "ip-num";
import type { DHCPv4ServiceConfig } from "@landscape-router/types/api/schemas";

export function createDhcpV4Config(
  lanNetworkId: string,
  stored?: DHCPv4ServiceConfig,
) {
  const config = stored?.config;
  const serverIp = config?.server_ip_addr ?? "192.168.5.1";
  const mask = config?.network_mask ?? 24;
  const cidr = `${serverIp}/${mask}`;
  const [start, end] = config
    ? [
        config.ip_range_start,
        config.ip_range_end ??
          IPv4CidrRange.fromCidr(cidr).getLast().toString(),
      ]
    : get_dhcp_range(cidr);
  return {
    lan_network_id: stored?.lan_network_id ?? lanNetworkId,
    enable: stored?.enable ?? true,
    update_at: stored?.update_at,
    config: {
      custom_options: config?.custom_options ?? [],
      address_lease_time: config?.address_lease_time ?? null,
      server_ip_addr: serverIp,
      network_mask: mask,
      ip_range_start: start,
      ip_range_end: end,
    },
  } satisfies DHCPv4ServiceConfig;
}

export function get_dhcp_range(cidr: string): [string, string] {
  const range = IPv4CidrRange.fromCidr(cidr);
  const network = range.getFirst().getValue();
  const broadcast = range.getLast().getValue();
  const server = IPv4.fromString(cidr.split("/")[0]).getValue();
  // Use the larger contiguous pool. Its upper bound is exclusive.
  if (server - network >= broadcast - server) {
    return [
      IPv4.fromNumber(network + 1n).toString(),
      IPv4.fromNumber(server).toString(),
    ];
  }
  return [IPv4.fromNumber(server + 1n).toString(), range.getLast().toString()];
}
