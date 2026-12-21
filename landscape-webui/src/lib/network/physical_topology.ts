import type {
  LanNetworkConfig,
  LanTopology,
} from "@landscape-router/types/api/schemas";
import { lanIface } from "./lan";
import { isContainerBridge, type NetDev } from "@/lib/network/dev";
import type { WanLink } from "@/lib/network/wan/wan_link";

export interface PhysicalPppDependent {
  link: WanLink;
  pppIfaceName: string;
  dev?: NetDev;
}

export interface PhysicalVlanDependent {
  dev: NetDev;
  vlanId?: number;
  parentBridge?: NetDev;
  ethernetLinks: WanLink[];
  pppDependents: PhysicalPppDependent[];
}

export interface PhysicalNicEntry {
  dev: NetDev;
  parentBridge?: NetDev;
  ethernetLinks: WanLink[];
  vlanDependents: PhysicalVlanDependent[];
  pppDependents: PhysicalPppDependent[];
}

export interface VirtualBridgeEntry {
  dev: NetDev;
  members: NetDev[];
}

// A managed interface may still have been attached by another program.
export function externalBridgePorts(
  bridge: VirtualBridgeEntry,
  configured?: string[],
) {
  const names = configured && new Set(configured);
  return bridge.members.filter(
    (d) =>
      d.present &&
      d.controller_id === bridge.dev.index &&
      (names ? !names.has(d.name) : d.controller_name !== bridge.dev.name),
  );
}

interface LanInventoryPort {
  name: string;
  dev?: NetDev;
  configured: boolean;
  tagged?: boolean;
  external?: boolean;
}

export interface LanInventoryEntry {
  key: string;
  name: string;
  iface: string;
  lan?: LanNetworkConfig;
  bridge?: VirtualBridgeEntry;
  ports: LanInventoryPort[];
  missing: boolean;
}

// Join before filtering. LAN display names can coincide with unrelated bridges.
export function buildLanInventory(
  topology: LanTopology,
  bridges: VirtualBridgeEntry[],
  devices?: NetDev[],
): LanInventoryEntry[] {
  // An unavailable inventory is different from a successful empty response.
  const present =
    devices &&
    new Set(devices.filter((d) => d.present && !d.virtual).map((d) => d.name));
  const unbound = new Map(bridges.map((bridge) => [bridge.dev.name, bridge]));
  const byName = new Map(devices?.map((dev) => [dev.name, dev]));
  const members = new Map<string, LanTopology["members"]>();
  for (const member of topology.members) {
    const group = members.get(member.lan_network_id) ?? [];
    group.push(member);
    members.set(member.lan_network_id, group);
  }

  function portsFor(lan?: LanNetworkConfig, bridge?: VirtualBridgeEntry) {
    // Keep saved members even when the adapter or the bridge is missing.
    const ports = new Map<string, LanInventoryPort>();
    const configured = lan?.id ? members.get(lan.id) : undefined;
    for (const member of configured ?? []) {
      const name = member.iface_name;
      ports.set(name, {
        name,
        dev: byName.get(name),
        configured: true,
        tagged: lan?.mode.t === "vlan_filtering" ? !!member.tagged : undefined,
      });
    }
    if (bridge) {
      const configuredNames =
        lan?.mode.t === "interface" && lan.mode.create_bridge
          ? [...ports.keys()]
          : undefined;
      const external = new Set(externalBridgePorts(bridge, configuredNames));
      for (const dev of bridge.members) {
        ports.set(dev.name, {
          name: dev.name,
          dev,
          configured: ports.has(dev.name),
          external: external.has(dev),
        });
      }
    }
    return sortByName([...ports.values()]);
  }
  const rows: LanInventoryEntry[] = topology.networks.map((lan) => {
    const iface = lanIface(lan);
    const bridge = lan.mode.t === "interface" ? unbound.get(iface) : undefined;
    if (bridge) unbound.delete(iface);
    return {
      key: "lan:" + (lan.id ?? iface),
      name: lan.name || iface,
      iface,
      lan,
      bridge,
      missing: bridge
        ? !bridge.dev.present
        : lan.mode.t === "interface" &&
          !lan.mode.create_bridge &&
          present?.has(iface) === false,
      ports: portsFor(lan, bridge),
    };
  });
  for (const [iface, bridge] of unbound) {
    rows.push({
      key: "br:" + iface,
      name: iface,
      iface,
      bridge,
      ports: portsFor(undefined, bridge),
      missing: !bridge.dev.present,
    });
  }
  return rows;
}

export interface PhysicalInventory {
  physicalNics: PhysicalNicEntry[];
  bridges: VirtualBridgeEntry[];
  orphanWanLinks: WanLink[];
  otherDevices: NetDev[];
}

export function isBridge(dev: NetDev): boolean {
  return (
    dev.dev_kind === "bridge" ||
    dev.create_dev_type?.t === "bridge" ||
    dev.name === "docker0"
  );
}

export function isVlan(dev: NetDev): boolean {
  return dev.dev_kind === "vlan" || dev.create_dev_type?.t === "vlan";
}

function isPpp(dev: NetDev): boolean {
  return dev.dev_type === "ppp" || dev.virtual;
}

function isPhysicalNic(dev: NetDev): boolean {
  return (
    dev.dev_type === "ethernet" &&
    (dev.dev_kind === undefined || dev.dev_kind === "unknow")
  );
}

// Direct LAN binding and explicit interface management are independent.
export function isAdoptableIface(dev: NetDev): boolean {
  if (
    dev.managed ||
    dev.virtual ||
    !dev.present ||
    isPpp(dev) ||
    isContainerBridge(dev.name)
  ) {
    return false;
  }
  return isBridge(dev) || isVlan(dev) || isPhysicalNic(dev);
}

function sortByName<T extends { name: string }>(list: T[]): T[] {
  return [...list].sort((a, b) =>
    a.name.localeCompare(b.name, undefined, {
      numeric: true,
      sensitivity: "base",
    }),
  );
}

/**
 * Organizes interfaces from a physical-hardware-first perspective:
 * 1. Physical NICs, each listing what depends on it (bridge membership,
 *    VLAN sub-interfaces, attached PPPoE links, Ethernet WAN links).
 * 2. Virtual bridges, each listing which physical/VLAN interfaces it aggregates.
 * 3. Any remaining virtual/orphan devices so nothing is silently dropped.
 */
export function buildPhysicalInventory(
  devs: NetDev[],
  wanLinks: WanLink[],
): PhysicalInventory {
  const nonLoopback = devs.filter(
    (d) => d.dev_type?.toLowerCase() !== "loopback",
  );
  const devByIndex = new Map(nonLoopback.map((d) => [d.index, d]));
  const devByName = new Map(nonLoopback.map((d) => [d.name, d]));

  const bridgeDevs = sortByName(nonLoopback.filter(isBridge)).sort((a, b) => {
    if (a.name === "docker0" && b.name !== "docker0") return 1;
    if (a.name !== "docker0" && b.name === "docker0") return -1;
    return 0;
  });

  const vlanDevs = sortByName(
    nonLoopback.filter((d) => !isBridge(d) && isVlan(d)),
  );

  // Container and VM ports are already visible under their bridge. Keep
  // unattached virtual ports discoverable in the other devices section.
  const guestPort = (d: NetDev) =>
    !d.managed && (d.dev_kind === "veth" || d.dev_kind === "tun");
  const physicalDevs = sortByName(
    nonLoopback.filter(
      (d) => !isBridge(d) && !isVlan(d) && !isPpp(d) && !guestPort(d),
    ),
  );
  const physicalNameSet = new Set(physicalDevs.map((d) => d.name));

  // Map each VLAN to its parent physical NIC name (if present).
  const vlansByParentName = new Map<string, NetDev[]>();
  const coveredVlanNames = new Set<string>();
  for (const vlan of vlanDevs) {
    const parentName =
      vlan.vlan_parent_name ??
      (vlan.peer_link_id !== undefined
        ? devByIndex.get(vlan.peer_link_id)?.name
        : undefined);
    if (parentName && physicalNameSet.has(parentName)) {
      const list = vlansByParentName.get(parentName) ?? [];
      list.push(vlan);
      vlansByParentName.set(parentName, list);
      coveredVlanNames.add(vlan.name);
    }
  }

  const coveredPppNames = new Set<string>();

  function collectPppDependents(
    attachIfaceName: string,
  ): PhysicalPppDependent[] {
    return wanLinks
      .filter(
        (link) =>
          link.attach_iface_name === attachIfaceName &&
          link.session.kind.t === "pppd" &&
          link.ppp_iface_name,
      )
      .map((link) => {
        const pppIfaceName = link.ppp_iface_name!;
        coveredPppNames.add(pppIfaceName);
        return {
          link,
          pppIfaceName,
          dev: devByName.get(pppIfaceName),
        };
      });
  }

  const resolveParentBridge = (dev: NetDev): NetDev | undefined => {
    if (dev.controller_id !== undefined) {
      return devByIndex.get(dev.controller_id);
    }
    if (!dev.present && dev.controller_name) {
      return devByName.get(dev.controller_name);
    }
    return undefined;
  };

  const physicalNics: PhysicalNicEntry[] = physicalDevs.map((dev) => {
    const parentBridge = resolveParentBridge(dev);

    const ethernetLinks = wanLinks.filter(
      (link) =>
        link.attach_iface_name === dev.name && link.session.kind.t !== "pppd",
    );
    const pppDependents = collectPppDependents(dev.name);

    const vlanDependents: PhysicalVlanDependent[] = (
      vlansByParentName.get(dev.name) ?? []
    ).map((vlanDev) => ({
      dev: vlanDev,
      vlanId: vlanDev.vlan_id,
      parentBridge: resolveParentBridge(vlanDev),
      ethernetLinks: wanLinks.filter(
        (link) =>
          link.attach_iface_name === vlanDev.name &&
          link.session.kind.t !== "pppd",
      ),
      pppDependents: collectPppDependents(vlanDev.name),
    }));

    return {
      dev,
      parentBridge,
      ethernetLinks,
      vlanDependents,
      pppDependents,
    };
  });

  const bridges: VirtualBridgeEntry[] = bridgeDevs.map((bridge) => ({
    dev: bridge,
    members: sortByName(
      nonLoopback.filter((d) =>
        d.controller_id !== undefined
          ? d.controller_id === bridge.index
          : !d.present && d.controller_name === bridge.name,
      ),
    ),
  }));

  const existingAttachNames = new Set([
    ...physicalDevs.map((d) => d.name),
    ...vlanDevs.map((d) => d.name),
    ...bridgeDevs.map((d) => d.name),
  ]);

  const orphanWanLinks = [...wanLinks]
    .filter((link) => !existingAttachNames.has(link.attach_iface_name))
    .sort((a, b) => {
      const aKey = a.name || a.ppp_iface_name || a.attach_iface_name;
      const bKey = b.name || b.ppp_iface_name || b.attach_iface_name;
      return aKey.localeCompare(bKey, undefined, {
        numeric: true,
        sensitivity: "base",
      });
    });

  for (const link of orphanWanLinks) {
    if (link.ppp_iface_name) {
      coveredPppNames.add(link.ppp_iface_name);
    }
  }

  const bridgeIndices = new Set(bridgeDevs.map((d) => d.index));
  const isBridgeController = (d: NetDev) =>
    d.controller_id !== undefined && bridgeIndices.has(d.controller_id);
  const otherDevices = sortByName(
    nonLoopback.filter(
      (d) =>
        !isBridge(d) &&
        ((guestPort(d) && !isBridgeController(d)) ||
          (isPpp(d) && !coveredPppNames.has(d.name)) ||
          (isVlan(d) && !coveredVlanNames.has(d.name))),
    ),
  );

  return {
    physicalNics,
    bridges,
    orphanWanLinks,
    otherDevices,
  };
}
