import { expand_ipv6, mask_string } from "@/lib/common";
import type { LanClient } from "./lan";

export function formatDeviceName(device: LanClient, privacy: boolean): string {
  const alias = device.fake_name?.trim();
  if (privacy && alias) return alias;
  const name =
    device.display_name?.trim() ||
    device.hostname?.trim() ||
    device.ipv4?.ip ||
    device.ipv6_addrs[0]?.ip ||
    device.mac ||
    "";
  return privacy && name ? mask_string(name) : name;
}

const sourceRank = { static: 0, dhcpv6: 1, slaac: 2, link_local: 3 };

// Keep the existing primary address priority. Compare fixed-width address
// parts so neither decimal octets nor 128-bit IPv6 addresses lose precision.
export function addressRow(device: LanClient) {
  const [primary, ...rest] = [...device.ipv6_addrs].sort(
    (a, b) => sourceRank[a.source] - sourceRank[b.source],
  );
  return {
    device,
    primary,
    rest,
    ipv4: device.ipv4?.ip
      .split(".")
      .map((part) => part.padStart(3, "0"))
      .join("."),
    ipv6: primary && expand_ipv6(primary.ip),
  };
}

export function ipFilter(query: string) {
  const text = query.trim().toLowerCase();
  const expanded = expand_ipv6(text);
  return (ip: string) =>
    ip.toLowerCase().includes(text) ||
    (expanded !== null && expand_ipv6(ip) === expanded);
}

export type IpFamily = "ipv4" | "ipv6";
export type IpSort = { family: IpFamily; order: "ascending" | "descending" };

export function compareAddresses({ family, order }: IpSort) {
  const direction = order === "ascending" ? 1 : -1;
  return (
    a: ReturnType<typeof addressRow>,
    b: ReturnType<typeof addressRow>,
  ) => {
    const left = a[family];
    const right = b[family];
    if (!left || !right) return Number(!left) - Number(!right);
    return left === right ? 0 : left < right ? -direction : direction;
  };
}
