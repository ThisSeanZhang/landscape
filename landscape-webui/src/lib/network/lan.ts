import type {
  LanTopology,
  LanTopologySnapshot,
  ReplaceLanTopology,
  WanLinkVlanConfig,
} from "@landscape-router/types/api/schemas";
import type { NetDev } from "./dev";

export const maxTagged = 8;
export const svi = (vid: number) => `ld_sw.${vid}`;

export function isLanIface(d: NetDev) {
  return (
    d.managed &&
    !d.virtual &&
    d.zone_type === "lan" &&
    d.create_dev_type?.t !== "bridge" &&
    d.dev_kind !== "bridge" &&
    (!d.controller_name || d.controller_name === "ld_sw")
  );
}

export function nativeOnly(d: NetDev) {
  return (
    d.create_dev_type?.t === "vlan" ||
    d.dev_kind === "vlan" ||
    d.wifi_mode === "ap" ||
    d.wifi_info?.wifi_type.t === "Ap"
  );
}

export function wireVids(
  devs: NetDev[],
  links: { attach_iface_name: string; vlan?: WanLinkVlanConfig }[],
) {
  const used = new Map<number, string>();
  for (const d of devs) {
    if (d.managed && d.create_dev_type?.t === "vlan")
      used.set(d.create_dev_type.vlan_id, d.name);
  }
  for (const { vlan, attach_iface_name } of links) {
    if (vlan?.t === "single") used.set(vlan.vid, attach_iface_name);
    if (vlan?.t === "qinq") {
      used.set(vlan.s_vid, attach_iface_name);
      used.set(vlan.c_vid, attach_iface_name);
    }
  }
  return used;
}

export function availableVid(
  topology: LanTopology,
  reserved: Map<number, string>,
) {
  const taken = new Set([
    ...reserved.keys(),
    ...topology.networks.map((n) => n.vid),
  ]);
  for (let vid = 1; vid <= 4094; vid++) if (!taken.has(vid)) return vid;
}

export function replacement(
  base: LanTopologySnapshot,
  topology: LanTopology,
): ReplaceLanTopology {
  const kept = new Set(topology.networks.map((n) => n.id));
  return {
    revision: base.revision,
    topology,
    delete_ids: base.topology.networks.flatMap((n) =>
      n.id && !kept.has(n.id) ? [n.id] : [],
    ),
  };
}

export function checkDraft(
  topology: LanTopology,
  reserved: Map<number, string>,
  devs: NetDev[],
) {
  const issues: { key: string; args: Record<string, string | number> }[] = [];
  const vids = new Map(reserved);
  for (const n of topology.networks) {
    const name = n.name || `VID ${n.vid}`;
    if (!Number.isInteger(n.vid) || n.vid < 1 || n.vid > 4094)
      issues.push({ key: "vid", args: { name } });
    else if (vids.has(n.vid))
      issues.push({
        key: "conflict",
        args: { vid: n.vid, owner: vids.get(n.vid)! },
      });
    vids.set(n.vid, name);
    if (
      n.pcp !== undefined &&
      (!Number.isInteger(n.pcp) || n.pcp < 0 || n.pcp > 7)
    )
      issues.push({ key: "pcp", args: { name } });
    if (
      n.mac &&
      (!/^[a-f\d][02468ace](:[a-f\d]{2}){5}$/i.test(n.mac) ||
        n.mac === "00:00:00:00:00:00")
    )
      issues.push({ key: "mac", args: { name } });
  }
  const byIface = new Map<string, { native: number; tagged: number }>();
  for (const m of topology.members) {
    const iface = m.iface_name;
    const dev = devs.find((d) => d.name === iface);
    if (m.tagged && dev && nativeOnly(dev))
      issues.push({ key: "native_only", args: { iface } });
    const count = byIface.get(iface) ?? { native: 0, tagged: 0 };
    if (m.tagged) count.tagged++;
    else count.native++;
    byIface.set(iface, count);
  }
  for (const [iface, c] of byIface) {
    if (c.native > 1) issues.push({ key: "native_limit", args: { iface } });
    if (c.tagged > maxTagged)
      issues.push({ key: "tag_limit", args: { iface, max: maxTagged } });
  }
  return issues;
}

// Plain HTTP on a LAN may lack randomUUID even when getRandomValues is available.
export function newLanId() {
  if (globalThis.crypto.randomUUID) return globalThis.crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  return Array.from(
    bytes,
    (b, i) =>
      ([4, 6, 8, 10].includes(i) ? "-" : "") + b.toString(16).padStart(2, "0"),
  ).join("");
}
