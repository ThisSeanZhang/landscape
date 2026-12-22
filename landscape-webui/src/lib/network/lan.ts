import type {
  EnrolledDevice,
  LanDeviceView,
  LanTopology,
  LanNetworkConfig,
  WanLinkVlanConfig,
} from "@landscape-router/types/api/schemas";
import { isContainerBridge, isDockerBridge, type NetDev } from "./dev";

export type LanClient = LanDeviceView &
  Partial<
    Pick<EnrolledDevice, "icon" | "show_in_topology" | "tag_ids" | "fake_name">
  >;

export const maxTagged = 8;
export const svi = (vid: number) => `ld_sw.${vid}`;

export function isLanIface(d: NetDev) {
  return (
    d.name !== "docker0" &&
    d.managed &&
    !d.virtual &&
    d.zone_type === "lan" &&
    d.create_dev_type?.t !== "bridge" &&
    d.dev_kind !== "bridge" &&
    (!d.controller_name || d.controller_name === "ld_sw")
  );
}

export function canHostVlan(dev: NetDev, topology: LanTopology) {
  if (dev.dev_kind === "bridge" || dev.dev_kind === "vlan") return false;
  if (dev.zone_type === "wan") return false;
  if (dev.controller_name && dev.controller_name !== "ld_sw") return false;
  const memberships = topology.members.filter((m) => m.iface_name === dev.name);
  if (!memberships.length)
    return dev.controller_id === undefined && !dev.controller_name;
  return memberships.every((m) =>
    topology.networks.some(
      (n) => n.id === m.lan_network_id && n.mode.t === "vlan_filtering",
    ),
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
  const taken = new Set([...reserved.keys(), ...topology.networks.map(lanVid)]);
  for (let vid = 1; vid <= 4094; vid++) if (!taken.has(vid)) return vid;
}

export function lanVid(n: LanNetworkConfig) {
  return n.mode.t === "vlan_filtering" ? n.mode.vid : undefined;
}

export function lanIface(n: LanNetworkConfig) {
  return n.mode.t === "interface" ? n.mode.iface_name : svi(n.mode.vid);
}

function validIfaceName(name: string) {
  return (
    !!name &&
    name.length <= 15 &&
    !/[\s/:]/.test(name) &&
    !["lo", ".", "..", "ld_sw"].includes(name) &&
    !name.startsWith("ld_sw.")
  );
}

function validGatewayMac(mac: string | undefined) {
  return (
    !!mac &&
    /^[a-f\d][02468ace](:[a-f\d]{2}){5}$/i.test(mac) &&
    mac !== "00:00:00:00:00:00"
  );
}

// A direct binding can use an external bridge, including docker0.
export function directIfaceOptions(devs: NetDev[], topology: LanTopology) {
  const byIndex = new Map(devs.map((d) => [d.index, d]));
  function hasInvalidParent(dev: NetDev) {
    if (!dev.present || dev.dev_kind !== "vlan") return false;
    if (dev.peer_link_id === undefined) return true;
    const parent = byIndex.get(dev.peer_link_id);
    return !parent || !canHostVlan(parent, topology);
  }
  const used = new Set([
    ...topology.networks.map(lanIface),
    ...topology.members.map((m) => m.iface_name),
  ]);
  return devs
    .filter(
      (d) => !d.virtual && d.dev_type !== "loopback" && validIfaceName(d.name),
    )
    .map((d) => ({
      value: d.name,
      label: d.name,
      disabled:
        used.has(d.name) ||
        d.zone_type === "wan" ||
        (d.present && (d.dev_type !== "ethernet" || !validGatewayMac(d.mac))) ||
        hasInvalidParent(d) ||
        (d.managed && d.zone_type !== "lan") ||
        d.controller_id !== undefined ||
        !!d.controller_name,
    }))
    .sort(
      (a, b) =>
        Number(a.disabled) - Number(b.disabled) ||
        a.label.localeCompare(b.label, undefined, { numeric: true }),
    );
}

export function checkNetwork(
  network: LanNetworkConfig,
  saved: LanTopology,
  reserved: Map<number, string>,
) {
  const issues: { key: string; args: Record<string, string | number> }[] = [];
  const name = network.name || lanIface(network);
  const mode = network.mode;
  if (mode.t === "vlan_filtering") {
    const { vid, pcp } = mode;
    const occupied = saved.networks.find(
      (n) => n.id !== network.id && lanVid(n) === vid,
    );
    const owner = occupied
      ? occupied.name || lanIface(occupied)
      : reserved.get(vid);
    if (!Number.isInteger(vid) || vid < 1 || vid > 4094)
      issues.push({ key: "vid", args: { name } });
    else if (owner !== undefined)
      issues.push({ key: "conflict", args: { vid, owner } });
    if (pcp !== undefined && (!Number.isInteger(pcp) || pcp < 0 || pcp > 7))
      issues.push({ key: "pcp", args: { name } });
  } else {
    const iface = mode.iface_name;
    if (mode.create_bridge && isDockerBridge(iface))
      issues.push({ key: "docker_bridge", args: {} });
    else if (mode.create_bridge && isContainerBridge(iface))
      issues.push({ key: "container_bridge", args: {} });
    else if (!validIfaceName(iface)) issues.push({ key: "iface", args: {} });
    else if (
      saved.networks.some(
        (n) => n.id !== network.id && lanIface(n) === iface,
      ) ||
      saved.members.some((m) => m.iface_name === iface)
    )
      issues.push({ key: "in_use", args: { iface } });
  }
  const mac = network.mac;
  if (mac && !validGatewayMac(mac)) issues.push({ key: "mac", args: { name } });
  return issues;
}

export function membershipOptions(
  topology: LanTopology,
  id: string,
  name: string,
) {
  const network = topology.networks.find((n) => n.id === id);
  const others = topology.members.filter(
    (m) => m.iface_name === name && m.lan_network_id !== id,
  );
  const exclusive = topology.networks.some(
    (n) =>
      n.mode.t === "interface" &&
      (n.mode.iface_name === name ||
        others.some((m) => m.lan_network_id === n.id)),
  );
  const blocked =
    exclusive ||
    !network ||
    (network.mode.t === "interface" &&
      (!network.mode.create_bridge || others.length > 0));
  return {
    native: !blocked && !others.some((m) => !m.tagged),
    tagged:
      !blocked &&
      network?.mode.t === "vlan_filtering" &&
      others.filter((m) => m.tagged).length < maxTagged,
  };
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

export function ifaceMemberships(topology: LanTopology, name: string) {
  return Object.fromEntries(
    topology.members
      .filter((m) => m.iface_name === name)
      .map((m) => [m.lan_network_id, !!m.tagged]),
  );
}
