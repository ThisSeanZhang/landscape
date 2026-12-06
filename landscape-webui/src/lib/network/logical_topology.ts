import { NetDev } from "@/lib/network/dev";
import type { WanLink } from "@/lib/wan/wan_link";
import {
  IfaceZoneType,
  type IfaceRealtimeStat,
  type IpRealtimeStat,
  type LanDeviceView,
  type RouteStatusView,
  type ServiceStatus,
  type WanLinkHealthState,
  type WanLinkStatus,
} from "@landscape-router/types/api/schemas";

export type LogicalNodeKind =
  | "wan_link"
  | "router"
  | "lan_network"
  | "lan_port"
  | "lan_client"
  | "lan_clients";

export interface LogicalServiceBadge {
  key: string;
  label: string;
  status?: ServiceStatus;
}

export interface LogicalWanLinkData {
  kind: "wan_link";
  title: string;
  devType?: string;
  link?: WanLink;
  ifaceName: string;
  attachIfaceName: string;
  manageIfaceName: string;
  isPppd: boolean;
  unconfigured: boolean;
  online: boolean;
  missing?: boolean;
  canCreateDev?: boolean;
  canDeleteOffline?: boolean;
  carrier: boolean;
  defaultRoute: boolean;
  ipv4?: string;
  gatewayV4?: string;
  ipv6?: string;
  health?: WanLinkHealthState;
  services: LogicalServiceBadge[];
  metric?: IfaceRealtimeStat;
}

export interface LogicalRouterData {
  kind: "router";
  title: string;
  wanCount: number;
  wanOnlineCount: number;
  lanCount: number;
  onlineClientCount: number;
  totalClientCount: number;
  egressBps: number;
  ingressBps: number;
  activeConns: number;
}

export interface LogicalLanNetworkData {
  kind: "lan_network";
  title: string;
  ifaceName: string;
  manageIfaceName: string;
  isBridge: boolean;
  isDocker: boolean;
  online: boolean;
  missing?: boolean;
  canCreateDev?: boolean;
  canDeleteOffline?: boolean;
  carrier: boolean;
  subnetsV4: string[];
  subnetsV6: string[];
  dhcpV4Status?: ServiceStatus;
  lanIpv6Status?: ServiceStatus;
  memberCount: number;
  onlineClientCount: number;
  totalClientCount: number;
  metric?: IfaceRealtimeStat;
}

export interface LogicalLanPortData {
  kind: "lan_port";
  title: string;
  ifaceName: string;
  manageIfaceName: string;
  parentLanName: string;
  online: boolean;
  missing?: boolean;
  canCreateDev?: boolean;
  canDeleteOffline?: boolean;
  carrier: boolean;
  devType: string;
  wifiType?: string;
  mac?: string;
  metric?: IfaceRealtimeStat;
}

export interface ClientSpeed {
  egressBps: number;
  ingressBps: number;
  activeConns: number;
}

export interface LogicalLanClientData {
  kind: "lan_client";
  title: string;
  parentLanName: string;
  online: boolean;
  mac?: string;
  speed?: ClientSpeed;
  device: LanDeviceView;
}

export interface LogicalLanClientsData {
  kind: "lan_clients";
  title: string;
  parentLanName: string;
  onlineCount: number;
  totalCount: number;
  egressBps: number;
  ingressBps: number;
  activeConns: number;
  speedByEntryId: Record<string, ClientSpeed>;
  devices: LanDeviceView[];
}

export type LogicalNodeData =
  | LogicalWanLinkData
  | LogicalRouterData
  | LogicalLanNetworkData
  | LogicalLanPortData
  | LogicalLanClientData
  | LogicalLanClientsData;

export interface LogicalGraphNode {
  id: string;
  column: 0 | 1 | 2 | 3;
  parentId?: string;
  width: number;
  height: number;
  data: LogicalNodeData;
}

export interface LogicalGraphEdge {
  id: string;
  source: string;
  target: string;
  active: boolean;
  animated: boolean;
  tone: "wan" | "lan" | "port" | "client";
}

export interface LogicalGraphInput {
  devs: NetDev[];
  wanLinks: WanLink[];
  wanStatuses: Map<string, WanLinkStatus>;
  wanHealths: Map<string, WanLinkHealthState>;
  routeStatus?: RouteStatusView;
  ifaceStats: IfaceRealtimeStat[];
  srcIpStats?: IpRealtimeStat[];
  lanDevices: LanDeviceView[];
  dhcpV4StatusOf: (ifaceName: string) => ServiceStatus | undefined;
  lanIpv6StatusOf: (ifaceName: string) => ServiceStatus | undefined;
  showMemberPorts?: boolean;
  showClientSummary?: boolean;
  clientAggregateThreshold?: number;
}

export interface LogicalLayoutResult {
  nodes: Array<LogicalGraphNode & { position: { x: number; y: number } }>;
  edges: LogicalGraphEdge[];
  size: { width: number; height: number };
}

/** Max clients per LAN rendered as individual cards before aggregating into a cluster card. */
export const CLIENT_AGGREGATE_THRESHOLD = 6;

export const LOGICAL_NODE_WIDTHS: Record<LogicalNodeKind, number> = {
  wan_link: 268,
  router: 244,
  lan_network: 260,
  lan_port: 210,
  lan_client: 210,
  lan_clients: 256,
};

const DEFAULT_NODE_HEIGHTS: Record<LogicalNodeKind, number> = {
  wan_link: 146,
  router: 152,
  lan_network: 138,
  lan_port: 74,
  lan_client: 62,
  lan_clients: 112,
};

const COLUMN_GAP = 112;
const ROW_GAP = 22;
const GROUP_GAP = 32;

function sectionStatus(
  enabled?: boolean,
  status?: ServiceStatus,
): ServiceStatus | undefined {
  if (enabled === false) return { t: "disabled" };
  return status;
}

function hasTraffic(metric?: IfaceRealtimeStat): boolean {
  if (!metric) return false;
  return (
    (metric.stats.egress_bps || 0) > 0 ||
    (metric.stats.ingress_bps || 0) > 0 ||
    (metric.stats.active_conns || 0) > 0
  );
}

function sortByName<T extends { name: string }>(items: T[]): T[] {
  return [...items].sort((a, b) =>
    a.name.localeCompare(b.name, undefined, {
      numeric: true,
      sensitivity: "base",
    }),
  );
}

function formatDeviceName(device: LanDeviceView): string {
  return device.display_name || device.hostname || "";
}

function computeDeviceSpeed(
  device: LanDeviceView,
  statByIp: Map<string, IpRealtimeStat>,
): ClientSpeed | undefined {
  let egressBps = 0;
  let ingressBps = 0;
  let activeConns = 0;
  let found = false;

  const ips = new Set<string>();
  if (device.ipv4?.ip) ips.add(device.ipv4.ip);
  for (const v6 of device.ipv6_addrs) {
    if (v6.ip) ips.add(v6.ip);
  }

  for (const ip of ips) {
    const stat = statByIp.get(ip);
    if (!stat) continue;
    found = true;
    egressBps += stat.stats.egress_bps || 0;
    ingressBps += stat.stats.ingress_bps || 0;
    activeConns += stat.stats.active_conns || 0;
  }

  if (!found || (egressBps === 0 && ingressBps === 0 && activeConns === 0)) {
    return undefined;
  }
  return { egressBps, ingressBps, activeConns };
}

export function buildLogicalTopology(input: LogicalGraphInput): {
  nodes: LogicalGraphNode[];
  edges: LogicalGraphEdge[];
} {
  const showMemberPorts = input.showMemberPorts ?? true;
  const showClientSummary = input.showClientSummary ?? true;
  const clientAggregateThreshold =
    input.clientAggregateThreshold ?? CLIENT_AGGREGATE_THRESHOLD;

  // Real kernel devices only (exclude loopback and virtual pppd placeholders).
  const realDevs = input.devs.filter(
    (dev) => !dev.virtual && dev.dev_type?.toLowerCase() !== "loopback",
  );
  const devByName = new Map(realDevs.map((dev) => [dev.name, dev]));
  const statByIfindex = new Map(
    input.ifaceStats.map((item) => [item.ifindex, item]),
  );
  const statByIp = new Map(
    (input.srcIpStats ?? []).map((item) => [item.ip, item]),
  );

  const metricForIface = (name: string): IfaceRealtimeStat | undefined => {
    const dev = devByName.get(name);
    return dev ? statByIfindex.get(dev.index) : undefined;
  };

  const nodes: LogicalGraphNode[] = [];
  const edges: LogicalGraphEdge[] = [];

  // ── Column 0: WAN Uplinks ────────────────────────────────────────────────
  const coveredWanIfaces = new Set<string>();
  const sortedLinks = [...input.wanLinks].sort((a, b) => {
    const aName = a.name || a.ppp_iface_name || a.attach_iface_name;
    const bName = b.name || b.ppp_iface_name || b.attach_iface_name;
    return aName.localeCompare(bName, undefined, {
      numeric: true,
      sensitivity: "base",
    });
  });

  const wanNodes: LogicalGraphNode[] = [];

  for (const link of sortedLinks) {
    const isPppd = link.kind.t === "pppd";
    const ifaceName = link.ppp_iface_name ?? link.attach_iface_name;
    coveredWanIfaces.add(link.attach_iface_name);
    if (link.ppp_iface_name) {
      coveredWanIfaces.add(link.ppp_iface_name);
    }

    const liveDev = devByName.get(ifaceName);
    const attachDev = devByName.get(link.attach_iface_name);
    // PPPoE's live device is a virtual ppp iface which the physical view cannot
    // select directly, so point "edit" at the underlying physical NIC instead.
    const manageIfaceName = isPppd
      ? link.attach_iface_name
      : (liveDev?.name ?? link.attach_iface_name);
    const status = input.wanStatuses.get(link.id);
    const health = link.health_check.enable
      ? (input.wanHealths.get(link.id) ?? "unknown")
      : undefined;

    const v4Route = input.routeStatus?.ipv4_wan.find(
      (entry) =>
        ("Link" in entry.owner && entry.owner.Link === link.id) ||
        entry.info.iface_name === ifaceName,
    );
    const v6Route = input.routeStatus?.ipv6_wan.find(
      (entry) =>
        ("Link" in entry.owner && entry.owner.Link === link.id) ||
        entry.info.iface_name === ifaceName,
    );

    const services: LogicalServiceBadge[] = [];
    if (link.nat.enable) {
      services.push({
        key: "nat4",
        label: "NAT4",
        status: sectionStatus(link.nat.enable, status?.nat4),
      });
    }
    if (link.pd.enable) {
      services.push({
        key: "pd",
        label: "PD",
        status: sectionStatus(link.pd.enable, status?.pd),
      });
    }
    if (link.firewall.enable) {
      services.push({
        key: "fw",
        label: "FW",
        status: sectionStatus(link.firewall.enable, status?.firewall),
      });
    }
    if (link.mss.enable) {
      services.push({
        key: "mss",
        label: "MSS",
        status: sectionStatus(link.mss.enable, status?.mss),
      });
    }

    const metric = metricForIface(ifaceName);
    const missing = !liveDev?.present && !attachDev?.present;
    const canCreateDev = Boolean(attachDev?.can_create_dev);
    const canDeleteOffline = Boolean(attachDev?.can_delete_offline);
    const online =
      !missing &&
      (status?.session?.t === "running" ||
        (Boolean(liveDev?.present) && liveDev?.dev_status.t === "up"));
    const carrier = liveDev?.carrier ?? attachDev?.carrier ?? false;

    const title = link.name?.trim() || ifaceName;

    const node: LogicalGraphNode = {
      id: `wan:${link.id}`,
      column: 0,
      width: LOGICAL_NODE_WIDTHS.wan_link,
      height: DEFAULT_NODE_HEIGHTS.wan_link,
      data: {
        kind: "wan_link",
        title,
        link,
        ifaceName,
        attachIfaceName: link.attach_iface_name,
        manageIfaceName,
        isPppd,
        unconfigured: false,
        online,
        missing,
        canCreateDev,
        canDeleteOffline,
        carrier,
        defaultRoute: Boolean(
          v4Route?.info.default_route || v6Route?.info.default_route,
        ),
        ipv4: v4Route?.info.iface_ip,
        gatewayV4: v4Route?.info.gateway_ip,
        ipv6: v6Route?.info.iface_ip,
        health,
        services,
        metric,
      },
    };
    wanNodes.push(node);
  }

  // Also include WAN-zone physical interfaces that do not yet have a WanLink.
  const unconfiguredWanDevs = sortByName(
    realDevs.filter(
      (dev) =>
        dev.zone_type === IfaceZoneType.wan &&
        dev.dev_type !== "ppp" &&
        !coveredWanIfaces.has(dev.name),
    ),
  );
  for (const dev of unconfiguredWanDevs) {
    wanNodes.push({
      id: `wan-iface:${dev.name}`,
      column: 0,
      width: LOGICAL_NODE_WIDTHS.wan_link,
      height: DEFAULT_NODE_HEIGHTS.wan_link,
      data: {
        kind: "wan_link",
        title: dev.name,
        devType: dev.dev_type,
        ifaceName: dev.name,
        attachIfaceName: dev.name,
        manageIfaceName: dev.name,
        isPppd: false,
        unconfigured: true,
        online: dev.present && dev.dev_status.t === "up",
        missing: !dev.present,
        canCreateDev: dev.can_create_dev,
        canDeleteOffline: dev.can_delete_offline,
        carrier: dev.carrier,
        defaultRoute: false,
        services: [],
        metric: statByIfindex.get(dev.index),
      },
    });
  }

  nodes.push(...wanNodes);

  // ── Column 2: LAN Networks (and docker0) ─────────────────────────────────
  const lanDevs = sortByName(
    realDevs.filter(
      (dev) =>
        dev.controller_id === undefined &&
        (dev.present || dev.controller_name === undefined) &&
        (dev.zone_type === IfaceZoneType.lan || dev.name === "docker0"),
    ),
  ).sort((a, b) => {
    // Bridges first, then standalone LAN, then docker0 last.
    const rank = (dev: NetDev) => {
      if (dev.name === "docker0") return 2;
      if (dev.dev_kind === "bridge") return 0;
      return 1;
    };
    const diff = rank(a) - rank(b);
    if (diff !== 0) return diff;
    return a.name.localeCompare(b.name, undefined, {
      numeric: true,
      sensitivity: "base",
    });
  });

  const devicesByIface = new Map<string, LanDeviceView[]>();
  for (const device of input.lanDevices) {
    if (!device.iface_name) continue;
    const list = devicesByIface.get(device.iface_name) ?? [];
    list.push(device);
    devicesByIface.set(device.iface_name, list);
  }

  const lanNodes: LogicalGraphNode[] = [];
  const downstreamNodes: LogicalGraphNode[] = [];

  for (const lanDev of lanDevs) {
    const lanNodeId = `lan:${lanDev.name}`;
    const members = sortByName(
      realDevs.filter((dev) =>
        dev.controller_id !== undefined
          ? dev.controller_id === lanDev.index
          : !dev.present && dev.controller_name === lanDev.name,
      ),
    );
    const lanDevicesForIface = devicesByIface.get(lanDev.name) ?? [];
    const onlineDevices = lanDevicesForIface.filter((d) => d.online);

    const subnetsV4 = (input.routeStatus?.ipv4_lan ?? [])
      .filter((entry) => entry.info.iface_name === lanDev.name)
      .map((entry) => `${entry.info.iface_ip}/${entry.info.prefix}`);
    const subnetsV6 = (input.routeStatus?.ipv6_lan ?? [])
      .filter((entry) => entry.info.iface_name === lanDev.name)
      .map((entry) => `${entry.info.iface_ip}/${entry.info.prefix}`);

    const lanMetric = lanDev.present
      ? statByIfindex.get(lanDev.index)
      : undefined;
    const lanOnline = lanDev.present && lanDev.dev_status.t === "up";

    lanNodes.push({
      id: lanNodeId,
      column: 2,
      parentId: "router-core",
      width: LOGICAL_NODE_WIDTHS.lan_network,
      height: DEFAULT_NODE_HEIGHTS.lan_network,
      data: {
        kind: "lan_network",
        title: lanDev.name,
        ifaceName: lanDev.name,
        manageIfaceName: lanDev.name,
        isBridge: lanDev.dev_kind === "bridge",
        isDocker: lanDev.name === "docker0",
        online: lanOnline,
        missing: !lanDev.present,
        canCreateDev: lanDev.can_create_dev,
        canDeleteOffline: lanDev.can_delete_offline,
        carrier: lanDev.carrier,
        subnetsV4,
        subnetsV6,
        dhcpV4Status: input.dhcpV4StatusOf(lanDev.name),
        lanIpv6Status: input.lanIpv6StatusOf(lanDev.name),
        memberCount: members.length,
        onlineClientCount: onlineDevices.length,
        totalClientCount: lanDevicesForIface.length,
        metric: lanMetric,
      },
    });

    edges.push({
      id: `router-core->${lanNodeId}`,
      source: "router-core",
      target: lanNodeId,
      active: lanOnline,
      animated: lanOnline && hasTraffic(lanMetric),
      tone: "lan",
    });

    // ── Column 3: Bridge Member Ports & Client Summary ───────────────────
    if (showMemberPorts) {
      for (const member of members) {
        const portId = `port:${member.name}`;
        const portMetric = member.present
          ? statByIfindex.get(member.index)
          : undefined;
        const portOnline = member.present && member.dev_status.t === "up";

        downstreamNodes.push({
          id: portId,
          column: 3,
          parentId: lanNodeId,
          width: LOGICAL_NODE_WIDTHS.lan_port,
          height: DEFAULT_NODE_HEIGHTS.lan_port,
          data: {
            kind: "lan_port",
            title: member.name,
            ifaceName: member.name,
            manageIfaceName: member.name,
            parentLanName: lanDev.name,
            online: portOnline,
            missing: !member.present,
            canCreateDev: member.can_create_dev,
            canDeleteOffline: member.can_delete_offline,
            carrier: member.carrier,
            devType: member.dev_type,
            wifiType: member.wifi_info?.wifi_type.t,
            mac: member.mac,
            metric: portMetric,
          },
        });

        edges.push({
          id: `${lanNodeId}->${portId}`,
          source: lanNodeId,
          target: portId,
          active: portOnline && member.carrier,
          animated: portOnline && hasTraffic(portMetric),
          tone: "port",
        });
      }
    }

    if (showClientSummary && lanDevicesForIface.length > 0) {
      const sortedDevices = [...lanDevicesForIface].sort((a, b) => {
        if (a.online !== b.online) return a.online ? -1 : 1;
        return (b.last_active || 0) - (a.last_active || 0);
      });

      if (sortedDevices.length <= clientAggregateThreshold) {
        for (const dev of sortedDevices) {
          const clientId = `client:${lanDev.name}:${dev.entry_id}`;
          const speed = computeDeviceSpeed(dev, statByIp);
          const hasSpeed = Boolean(
            speed && (speed.egressBps > 0 || speed.ingressBps > 0),
          );
          downstreamNodes.push({
            id: clientId,
            column: 3,
            parentId: lanNodeId,
            width: LOGICAL_NODE_WIDTHS.lan_client,
            height: hasSpeed
              ? DEFAULT_NODE_HEIGHTS.lan_client + 28
              : DEFAULT_NODE_HEIGHTS.lan_client,
            data: {
              kind: "lan_client",
              title: formatDeviceName(dev),
              parentLanName: lanDev.name,
              online: dev.online,
              mac: dev.mac,
              speed,
              device: dev,
            },
          });

          edges.push({
            id: `${lanNodeId}->${clientId}`,
            source: lanNodeId,
            target: clientId,
            active: dev.online || hasSpeed,
            animated: hasSpeed,
            tone: "client",
          });
        }
      } else {
        const clientsId = `clients:${lanDev.name}`;
        const speedByEntryId: Record<string, ClientSpeed> = {};
        let clusterEgress = 0;
        let clusterIngress = 0;
        let clusterConns = 0;
        for (const dev of sortedDevices) {
          const speed = computeDeviceSpeed(dev, statByIp);
          if (speed) {
            speedByEntryId[dev.entry_id] = speed;
            clusterEgress += speed.egressBps;
            clusterIngress += speed.ingressBps;
            clusterConns += speed.activeConns;
          }
        }
        const hasClusterTraffic =
          clusterEgress > 0 || clusterIngress > 0 || clusterConns > 0;
        // Estimate cluster height from circle grid (8 circles per row × 28px).
        const rows = Math.ceil(sortedDevices.length / 8);
        const estimatedHeight = Math.max(
          DEFAULT_NODE_HEIGHTS.lan_clients,
          68 + rows * 28 + (hasClusterTraffic ? 28 : 0),
        );

        downstreamNodes.push({
          id: clientsId,
          column: 3,
          parentId: lanNodeId,
          width: LOGICAL_NODE_WIDTHS.lan_clients,
          height: estimatedHeight,
          data: {
            kind: "lan_clients",
            title: lanDev.name,
            parentLanName: lanDev.name,
            onlineCount: onlineDevices.length,
            totalCount: sortedDevices.length,
            egressBps: clusterEgress,
            ingressBps: clusterIngress,
            activeConns: clusterConns,
            speedByEntryId,
            devices: sortedDevices,
          },
        });

        edges.push({
          id: `${lanNodeId}->${clientsId}`,
          source: lanNodeId,
          target: clientsId,
          active: onlineDevices.length > 0 || hasClusterTraffic,
          animated: hasClusterTraffic,
          tone: "client",
        });
      }
    }
  }

  // ── Column 1: Router Core ────────────────────────────────────────────────
  let totalEgress = 0;
  let totalIngress = 0;
  let totalConns = 0;
  let wanOnlineCount = 0;

  for (const wan of wanNodes) {
    const data = wan.data as LogicalWanLinkData;
    if (data.online) wanOnlineCount += 1;
    if (data.metric) {
      totalEgress += data.metric.stats.egress_bps || 0;
      totalIngress += data.metric.stats.ingress_bps || 0;
      totalConns += data.metric.stats.active_conns || 0;
    }

    edges.push({
      id: `${wan.id}->router-core`,
      source: wan.id,
      target: "router-core",
      active: data.online,
      animated: data.online && hasTraffic(data.metric),
      tone: "wan",
    });
  }

  const onlineClientTotal = input.lanDevices.filter((d) => d.online).length;

  const routerNode: LogicalGraphNode = {
    id: "router-core",
    column: 1,
    width: LOGICAL_NODE_WIDTHS.router,
    height: DEFAULT_NODE_HEIGHTS.router,
    data: {
      kind: "router",
      title: "Landscape Router",
      wanCount: wanNodes.length,
      wanOnlineCount,
      lanCount: lanNodes.length,
      onlineClientCount: onlineClientTotal,
      totalClientCount: input.lanDevices.length,
      egressBps: totalEgress,
      ingressBps: totalIngress,
      activeConns: totalConns,
    },
  };

  nodes.push(routerNode, ...lanNodes, ...downstreamNodes);

  return { nodes, edges };
}

/**
 * Deterministic Left → Right layered layout for the logical topology.
 * Column 0: WAN Uplinks
 * Column 1: Landscape Router Core
 * Column 2: LAN Networks / Docker
 * Column 3: Bridge Member Ports & Client Summaries (grouped alongside their parent LAN)
 */
export function computeLogicalLayout(
  nodes: LogicalGraphNode[],
  edges: LogicalGraphEdge[],
  measuredHeights?: Map<string, number>,
): LogicalLayoutResult {
  const heightOf = (node: LogicalGraphNode) =>
    measuredHeights?.get(node.id) ?? node.height;

  const byCol: Record<0 | 1 | 2 | 3, LogicalGraphNode[]> = {
    0: [],
    1: [],
    2: [],
    3: [],
  };
  for (const node of nodes) {
    byCol[node.column].push(node);
  }

  // Compute X offset per non-empty column.
  const colX = new Map<number, number>();
  let cursorX = 0;
  for (const col of [0, 1, 2, 3] as const) {
    const items = byCol[col];
    if (items.length === 0) continue;
    colX.set(col, cursorX);
    const maxW = Math.max(...items.map((n) => n.width));
    cursorX += maxW + COLUMN_GAP;
  }

  const positions = new Map<string, { x: number; y: number }>();

  // Layout Column 2 (LAN) and Column 3 (children) together so each LAN node
  // vertically aligns with its downstream ports/clients group.
  const childrenByLan = new Map<string, LogicalGraphNode[]>();
  for (const child of byCol[3]) {
    if (!child.parentId) continue;
    const list = childrenByLan.get(child.parentId) ?? [];
    list.push(child);
    childrenByLan.set(child.parentId, list);
  }

  let rightCursorY = 0;
  for (const lan of byCol[2]) {
    const lanH = heightOf(lan);
    const children = childrenByLan.get(lan.id) ?? [];
    const childrenTotalH =
      children.length > 0
        ? children.reduce((sum, c) => sum + heightOf(c), 0) +
          ROW_GAP * (children.length - 1)
        : 0;
    const blockH = Math.max(lanH, childrenTotalH);

    positions.set(lan.id, {
      x: colX.get(2) ?? 0,
      y: rightCursorY + Math.round((blockH - lanH) / 2),
    });

    if (children.length > 0) {
      let childY = rightCursorY + Math.round((blockH - childrenTotalH) / 2);
      for (const child of children) {
        const childH = heightOf(child);
        positions.set(child.id, {
          x: colX.get(3) ?? 0,
          y: childY,
        });
        childY += childH + ROW_GAP;
      }
    }

    rightCursorY += blockH + GROUP_GAP;
  }
  const rightTotalH = Math.max(0, rightCursorY - GROUP_GAP);

  // Layout Column 0 (WAN) stacked evenly.
  const wanTotalH =
    byCol[0].length > 0
      ? byCol[0].reduce((sum, n) => sum + heightOf(n), 0) +
        ROW_GAP * (byCol[0].length - 1)
      : 0;

  const routerH = byCol[1][0] ? heightOf(byCol[1][0]) : 0;
  const canvasH = Math.max(wanTotalH, routerH, rightTotalH);

  // Center Column 0 vertically relative to canvasH.
  let wanY = Math.round((canvasH - wanTotalH) / 2);
  for (const wan of byCol[0]) {
    const h = heightOf(wan);
    positions.set(wan.id, { x: colX.get(0) ?? 0, y: wanY });
    wanY += h + ROW_GAP;
  }

  // Center Column 1 (Router Core) vertically relative to canvasH.
  if (byCol[1][0]) {
    positions.set(byCol[1][0].id, {
      x: colX.get(1) ?? 0,
      y: Math.round((canvasH - routerH) / 2),
    });
  }

  // Center Column 2 + 3 block vertically if WAN or Router is taller.
  const rightShift = Math.round((canvasH - rightTotalH) / 2);
  if (rightShift > 0) {
    for (const node of [...byCol[2], ...byCol[3]]) {
      const pos = positions.get(node.id);
      if (pos) {
        pos.y += rightShift;
      }
    }
  }

  let maxX = 0;
  let maxY = 0;
  const placedNodes = nodes.map((node) => {
    const pos = positions.get(node.id) ?? { x: 0, y: 0 };
    maxX = Math.max(maxX, pos.x + node.width);
    maxY = Math.max(maxY, pos.y + heightOf(node));
    return {
      ...node,
      position: pos,
    };
  });

  return {
    nodes: placedNodes,
    edges,
    size: { width: maxX, height: maxY },
  };
}
