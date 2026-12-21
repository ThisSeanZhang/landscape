import type { ServiceEditorKey } from "./services";
import {
  wanConnectionState,
  wanIssues,
  type LogicalWanState,
  type LoadState,
  type WanIssue,
} from "./logical_wan";
import { lanIface, lanVid, type LanClient } from "./lan";
import { isDockerBridge, type NetDev } from "@/lib/network/dev";
import {
  healthFamilies,
  wanLinkName,
  type WanLink,
} from "@/lib/network/wan/wan_link";
import {
  type IfaceRealtimeStat,
  type IpRealtimeStat,
  type LanNetworkMode,
  type LanTopology,
  type LanSviStatus,
  type RouteStatusView,
  type ServiceStatus,
  type WanLinkHealthState,
  type WanLinkStatus,
} from "@landscape-router/types/api/schemas";

export type LogicalNodeKind =
  "wan_link" | "router" | "lan_network" | "lan_client" | "lan_clients";

export interface LogicalServiceBadge {
  editor: ServiceEditorKey;
  key: string;
  label: string;
  status?: ServiceStatus;
}

export interface LogicalWanLinkData {
  kind: "wan_link";
  title: string;
  link: WanLink;
  manageIfaceName: string;
  isPppd: boolean;
  sharedPort?: boolean;
  state: LogicalWanState;
  issues: WanIssue[];
  wr?: ServiceStatus;
  online: boolean;
  missing?: boolean;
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
  networkId: string;
  mode:
    "vlan" | "bridge" | "direct_iface" | "existing_bridge" | "docker_bridge";
  ifaceName?: string;
  vid?: number;
  title: string;
  online: boolean;
  missing?: boolean;
  subnetsV4: string[];
  subnetsV6: string[];
  dhcpV4Status?: ServiceStatus;
  lanIpv6Status?: ServiceStatus;
  onlineClientCount: number;
  totalClientCount: number;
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
  speed?: ClientSpeed;
  device: LanClient;
}

export interface LogicalLanClientsData {
  kind: "lan_clients";
  ifaceName: string;
  title: string;
  parentLanName: string;
  onlineCount: number;
  totalCount: number;
  egressBps: number;
  ingressBps: number;
  activeConns: number;
  speedByEntryId: Record<string, ClientSpeed>;
  devices: LanClient[];
}

export type LogicalNodeData =
  | LogicalWanLinkData
  | LogicalRouterData
  | LogicalLanNetworkData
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
  tone: "wan" | "lan" | "client";
}

export interface LogicalGraphInput {
  topology: LanTopology;
  svis?: LanSviStatus[];
  devs: NetDev[];
  wanLinks: WanLink[];
  deviceLoadState?: LoadState;
  statusLoadState?: LoadState;
  wrLoadState?: LoadState;
  wrStatuses?: Map<string, ServiceStatus>;
  wanStatuses: Map<string, WanLinkStatus>;
  wanHealths: Map<string, WanLinkHealthState>;
  routeStatus?: RouteStatusView;
  ifaceStats: IfaceRealtimeStat[];
  srcIpStats?: IpRealtimeStat[];
  lanDevices: LanClient[];
  dhcpV4StatusOf: (ifaceName: string) => ServiceStatus | undefined;
  lanIpv6StatusOf: (ifaceName: string) => ServiceStatus | undefined;
  showClientSummary?: boolean;
  visibleClientIds?: ReadonlySet<string>;
  hideInactiveNetworks?: boolean;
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
  lan_client: 210,
  lan_clients: 256,
};

const DEFAULT_NODE_HEIGHTS: Record<LogicalNodeKind, number> = {
  wan_link: 146,
  router: 152,
  lan_network: 138,
  lan_client: 62,
  lan_clients: 112,
};

const COLUMN_GAP = 64;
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

export function formatDeviceName(device: LanClient): string {
  return (
    device.display_name?.trim() ||
    device.hostname?.trim() ||
    device.ipv4?.ip ||
    device.ipv6_addrs[0]?.ip ||
    device.mac ||
    ""
  );
}

function computeDeviceSpeed(
  device: LanClient,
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

// A LAN can bind an existing bridge without managing it or its ports.
function logicalLanMode(
  mode: LanNetworkMode,
  dev?: NetDev,
): LogicalLanNetworkData["mode"] {
  if (mode.t === "vlan_filtering") return "vlan";
  if (mode.create_bridge) return "bridge";
  if (isDockerBridge(mode.iface_name)) return "docker_bridge";
  if (dev?.dev_kind === "bridge" || dev?.create_dev_type?.t === "bridge")
    return "existing_bridge";
  return "direct_iface";
}

export function buildLogicalTopology(input: LogicalGraphInput): {
  nodes: LogicalGraphNode[];
  edges: LogicalGraphEdge[];
} {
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
  const sortedLinks = [...input.wanLinks].sort((a, b) => {
    const aName = a.name || a.id;
    const bName = b.name || b.id;
    return aName.localeCompare(bName, undefined, {
      numeric: true,
      sensitivity: "base",
    });
  });

  const wanNodes: LogicalGraphNode[] = [];
  const linksByPort = new Map<string, number>();
  for (const link of sortedLinks) {
    const port = link.section_iface_name();
    linksByPort.set(port, (linksByPort.get(port) ?? 0) + 1);
  }

  for (const link of sortedLinks) {
    const isPppd = link.session.kind.t === "pppd";
    const ifaceName = link.ppp_iface_name ?? link.attach_iface_name;
    const liveDev = devByName.get(ifaceName);
    const attachDev = devByName.get(link.attach_iface_name);
    // PPPoE's live device is a virtual ppp iface which the physical view cannot
    // select directly, so point "edit" at the underlying physical NIC instead.
    const manageIfaceName = isPppd
      ? link.attach_iface_name
      : (liveDev?.name ?? link.attach_iface_name);
    const status = input.wanStatuses.get(link.id);
    const health =
      healthFamilies(link).length > 0
        ? (input.wanHealths.get(link.id) ?? "unknown")
        : undefined;

    const sharedPort = (linksByPort.get(ifaceName) ?? 0) > 1;
    // Netns routes and sibling links can share an interface name.
    const ownsRoute = (entry: RouteStatusView["ipv4_wan"][number]) =>
      "Link" in entry.owner && entry.owner.Link === link.id;
    const v4Route = input.routeStatus?.ipv4_wan?.find(ownsRoute);
    const v6Route = input.routeStatus?.ipv6_wan?.find(ownsRoute);

    const services: LogicalServiceBadge[] = [];
    if (link.nat.enable && link.session.v4.enable) {
      services.push({
        key: "nat4",
        editor: "nat",
        label: "NAT4",
        status: sectionStatus(link.nat.enable, status?.nat4),
      });
    }
    if (link.nat.enable && link.session.pd.enable) {
      services.push({
        key: "nat6",
        editor: "nat",
        label: "NAT6",
        status: sectionStatus(link.nat.enable, status?.nat6),
      });
    }
    if (link.session.pd.enable) {
      services.push({
        key: "pd",
        editor: "ipv6pd",
        label: "IPv6-PD",
        status: sectionStatus(link.session.pd.enable, status?.pd),
      });
    }
    if (link.firewall.enable) {
      services.push({
        key: "fw",
        editor: "firewall",
        label: "FW",
        status: sectionStatus(link.firewall.enable, status?.firewall),
      });
    }
    if (link.mss.enable) {
      services.push({
        key: "mss",
        editor: "mss_clamp",
        label: "MSS",
        status: sectionStatus(link.mss.enable, status?.mss),
      });
    }

    const metric = metricForIface(ifaceName);
    const state = wanConnectionState(
      link,
      attachDev,
      status,
      Boolean(v4Route || v6Route),
      input.deviceLoadState,
      input.statusLoadState,
    );
    const online = state === "connected";
    const wr =
      input.wrLoadState === "ready" && liveDev?.present
        ? input.wrStatuses?.get(link.section_iface_name())
        : undefined;
    const issues = wanIssues(
      link,
      state,
      status,
      Boolean(liveDev?.present),
      wr,
      input.wrLoadState ?? "pending",
      {
        IPv4: v4Route?.health ?? undefined,
        IPv6: v6Route?.health ?? undefined,
      },
    );
    if (online) {
      for (const svc of services) {
        if (svc.key !== "pd" && svc.status?.t === "failed")
          issues.push({
            key: "service",
            editor: svc.editor,
            tone: "warning",
            params: { service: svc.label },
          });
      }
    }
    const title = wanLinkName(link);

    const node: LogicalGraphNode = {
      id: `wan:${link.id}`,
      column: 0,
      width: LOGICAL_NODE_WIDTHS.wan_link,
      height: DEFAULT_NODE_HEIGHTS.wan_link,
      data: {
        kind: "wan_link",
        title,
        link,
        manageIfaceName,
        isPppd,
        sharedPort,
        online,
        state,
        issues,
        wr,
        missing: state === "missing",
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

  // Only configured networks define nodes. Interfaces supply runtime state.
  const devicesByIface = new Map<string, LanClient[]>();
  for (const device of input.lanDevices) {
    if (!device.iface_name) continue;
    const list = devicesByIface.get(device.iface_name) ?? [];
    list.push(device);
    devicesByIface.set(device.iface_name, list);
  }

  const lanNodes: LogicalGraphNode[] = [];
  const downstreamNodes: LogicalGraphNode[] = [];

  let lanCount = 0;
  let onlineClientTotal = 0;
  let clientTotal = 0;
  for (const network of input.topology.networks) {
    if (!network.id) continue;
    const name = lanIface(network);
    const vid = lanVid(network);
    const dev = vid === undefined ? devByName.get(name) : undefined;
    const svi =
      vid === undefined ? undefined : input.svis?.find((s) => s.vid === vid);
    const index = dev?.present ? dev.index : svi?.ifindex;
    const lanOnline = svi?.up ?? (!!dev?.present && dev.dev_status.t === "up");
    // Dashboard filters change the graph, but the router summarizes all networks.
    const lanDevicesForIface = devicesByIface.get(name) ?? [];
    const onlineCount = lanDevicesForIface.filter((d) => d.online).length;
    lanCount++;
    onlineClientTotal += onlineCount;
    clientTotal += lanDevicesForIface.length;
    if (input.hideInactiveNetworks && !lanOnline) continue;

    const lanMetric =
      index === undefined ? undefined : statByIfindex.get(index);
    const lanNodeId = `lan:${network.id}`;
    const title =
      network.name?.trim() ||
      (vid
        ? `LAN · VID ${vid}`
        : name === "docker0"
          ? "Docker LAN"
          : `LAN ${lanCount}`);

    const subnetsV4 = (input.routeStatus?.ipv4_lan ?? [])
      .filter((entry) => entry.info.iface_name === name)
      .map((entry) => `${entry.info.iface_ip}/${entry.info.prefix}`);
    const subnetsV6 = (input.routeStatus?.ipv6_lan ?? [])
      .filter((entry) => entry.info.iface_name === name)
      .map((entry) => `${entry.info.iface_ip}/${entry.info.prefix}`);

    lanNodes.push({
      id: lanNodeId,
      column: 2,
      parentId: "router-core",
      width: LOGICAL_NODE_WIDTHS.lan_network,
      height: DEFAULT_NODE_HEIGHTS.lan_network,
      data: {
        kind: "lan_network",
        title,
        networkId: network.id,
        mode: logicalLanMode(network.mode, dev),
        ifaceName:
          network.mode.t === "interface" ? network.mode.iface_name : undefined,
        vid,
        online: lanOnline,
        missing: index === undefined,
        subnetsV4,
        subnetsV6,
        dhcpV4Status: input.dhcpV4StatusOf(name),
        lanIpv6Status: input.lanIpv6StatusOf(name),
        onlineClientCount: onlineCount,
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

    // ── Column 3: LAN Clients ────────────────────────────────────────────
    if (showClientSummary && lanDevicesForIface.length > 0) {
      const visibleIds = input.visibleClientIds;
      const sortedDevices = visibleIds
        ? lanDevicesForIface.filter((device) => visibleIds.has(device.entry_id))
        : [...lanDevicesForIface];
      sortedDevices.sort((a, b) => {
        if (a.online !== b.online) return a.online ? -1 : 1;
        return (b.last_active || 0) - (a.last_active || 0);
      });

      if (sortedDevices.length <= clientAggregateThreshold) {
        for (const dev of sortedDevices) {
          const clientId = `client:${network.id}:${dev.entry_id}`;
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
              parentLanName: title,
              online: dev.online,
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
        const clientsId = `clients:${network.id}`;
        const speedByEntryId: Record<string, ClientSpeed> = {};
        let clusterOnline = 0;
        let clusterEgress = 0;
        let clusterIngress = 0;
        let clusterConns = 0;
        for (const dev of sortedDevices) {
          if (dev.online) clusterOnline++;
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
        // Estimate cluster height from circle grid (7 icons per row × 32px).
        const rows = Math.ceil(sortedDevices.length / 7);
        const estimatedHeight = Math.max(
          DEFAULT_NODE_HEIGHTS.lan_clients,
          68 + rows * 32 + (hasClusterTraffic ? 28 : 0),
        );

        downstreamNodes.push({
          id: clientsId,
          column: 3,
          parentId: lanNodeId,
          width: LOGICAL_NODE_WIDTHS.lan_clients,
          height: estimatedHeight,
          data: {
            kind: "lan_clients",
            ifaceName: name,
            title,
            parentLanName: title,
            onlineCount: clusterOnline,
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
          active: clusterOnline > 0 || hasClusterTraffic,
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
  const countedPorts = new Set<number>();

  for (const wan of wanNodes) {
    const data = wan.data as LogicalWanLinkData;
    if (data.online) wanOnlineCount += 1;
    if (data.metric && !countedPorts.has(data.metric.ifindex)) {
      countedPorts.add(data.metric.ifindex);
      totalEgress += data.metric.stats.egress_bps || 0;
      totalIngress += data.metric.stats.ingress_bps || 0;
      totalConns += data.metric.stats.active_conns || 0;
    }

    // Keep failed links visible so a connectivity problem can't look like a removed link.
    if (
      input.hideInactiveNetworks &&
      (data.state === "disabled" ||
        data.state === "stopped" ||
        data.state === "stopping")
    )
      continue;
    nodes.push(wan);
    edges.push({
      id: `${wan.id}->router-core`,
      source: wan.id,
      target: "router-core",
      active: data.online,
      animated: data.online && !data.sharedPort && hasTraffic(data.metric),
      tone: "wan",
    });
  }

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
      lanCount,
      onlineClientCount: onlineClientTotal,
      totalClientCount: clientTotal,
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
 * Column 2: LAN Networks
 * Column 3: Clients and summaries (grouped alongside their parent LAN)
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
