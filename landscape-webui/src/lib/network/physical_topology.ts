import type { NetDev } from "@/lib/network/dev";
import type { WanLink } from "@/lib/wan/wan_link";

export interface PhysicalPppDependent {
  link: WanLink;
  pppIfaceName: string;
  dev?: NetDev;
}

export interface PhysicalNicEntry {
  dev: NetDev;
  parentBridge?: NetDev;
  ethernetLink?: WanLink;
  pppDependents: PhysicalPppDependent[];
}

export interface VirtualBridgeEntry {
  dev: NetDev;
  members: NetDev[];
}

export interface PhysicalInventory {
  physicalNics: PhysicalNicEntry[];
  bridges: VirtualBridgeEntry[];
  orphanWanLinks: WanLink[];
  otherDevices: NetDev[];
}

function isBridge(dev: NetDev): boolean {
  return dev.dev_kind === "bridge" || dev.name === "docker0";
}

function isPpp(dev: NetDev): boolean {
  return dev.dev_type === "ppp" || dev.virtual;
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
 *    attached PPPoE links, Ethernet WAN links).
 * 2. Virtual bridges, each listing which physical NICs it aggregates.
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

  const physicalDevs = sortByName(
    nonLoopback.filter((d) => !isBridge(d) && !isPpp(d)),
  );

  const coveredPppNames = new Set<string>();
  const physicalNics: PhysicalNicEntry[] = physicalDevs.map((dev) => {
    const parentBridge =
      dev.controller_id !== undefined
        ? devByIndex.get(dev.controller_id)
        : undefined;

    const attachedLinks = wanLinks.filter(
      (link) => link.attach_iface_name === dev.name,
    );

    const ethernetLink = attachedLinks.find((link) => link.kind.t !== "pppd");
    const pppDependents: PhysicalPppDependent[] = attachedLinks
      .filter((link) => link.kind.t === "pppd" && link.ppp_iface_name)
      .map((link) => {
        const pppIfaceName = link.ppp_iface_name!;
        coveredPppNames.add(pppIfaceName);
        return {
          link,
          pppIfaceName,
          dev: devByName.get(pppIfaceName),
        };
      });

    return {
      dev,
      parentBridge,
      ethernetLink,
      pppDependents,
    };
  });

  const bridges: VirtualBridgeEntry[] = bridgeDevs.map((bridge) => ({
    dev: bridge,
    members: sortByName(
      nonLoopback.filter((d) => d.controller_id === bridge.index),
    ),
  }));

  const existingAttachNames = new Set([
    ...physicalDevs.map((d) => d.name),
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

  const otherDevices = sortByName(
    nonLoopback.filter(
      (d) => !isBridge(d) && isPpp(d) && !coveredPppNames.has(d.name),
    ),
  );

  return {
    physicalNics,
    bridges,
    orphanWanLinks,
    otherDevices,
  };
}
