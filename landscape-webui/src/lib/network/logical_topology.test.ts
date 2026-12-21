import { describe, expect, it } from "vitest";
import { NetDev } from "@/lib/network/dev";
import { WanLink } from "@/lib/network/wan/wan_link";
import {
  buildLogicalTopology,
  computeLogicalLayout,
  type LogicalLanNetworkData,
  type LogicalRouterData,
  type LogicalWanLinkData,
} from "./logical_topology";
import {
  IfaceZoneType,
  type LanDeviceView,
  type RouteStatusView,
} from "@landscape-router/types/api/schemas";

function makeDev(
  overrides: Partial<ConstructorParameters<typeof NetDev>[0]> & {
    name: string;
    index: number;
  },
): NetDev {
  return new NetDev({
    dev_type: "ethernet",
    dev_status: { t: "up" },
    carrier: true,
    zone_type: IfaceZoneType.undefined,
    enable_in_boot: true,
    ...overrides,
  });
}

function configuredLan(iface_name: string) {
  return {
    networks: [
      {
        id: "office",
        name: "Office",
        mode: { t: "interface" as const, iface_name, create_bridge: false },
      },
    ],
    members: [],
  };
}

describe("logical_topology", () => {
  it("builds only configured links, LANs and their clients", () => {
    const devs = [
      makeDev({ name: "lo", index: 1, dev_type: "loopback" }),
      makeDev({ name: "eth0", index: 2, zone_type: IfaceZoneType.wan }),
      makeDev({
        name: "ppp0",
        index: 3,
        dev_type: "ppp",
        zone_type: IfaceZoneType.wan,
      }),
      makeDev({
        name: "br0",
        index: 4,
        dev_kind: "bridge",
        zone_type: IfaceZoneType.lan,
      }),
      makeDev({
        name: "eth1",
        index: 5,
        controller_id: 4,
        controller_name: "br0",
      }),
      makeDev({
        name: "eth2",
        index: 6,
        controller_id: 4,
        controller_name: "br0",
      }),
      makeDev({ name: "docker0", index: 7, dev_kind: "bridge" }),
      makeDev({ name: "eth3", index: 8, zone_type: IfaceZoneType.wan }),
    ];

    const pppLink = new WanLink({
      id: "link-pppoe",
      name: "China Telecom",
      attach_iface_name: "eth0",
      session: {
        kind: {
          t: "pppd",
          ppp_iface_name: "ppp0",
          peer_id: "user",
          password: "pwd",
          ac: null,
          plugin: "rp_pppoe",
        },
      },
      nat: {
        enable: true,
        tcp_range: { start: 10000, end: 60000 },
        udp_range: { start: 10000, end: 60000 },
        icmp_in_range: { start: 10000, end: 60000 },
      },
    });

    const routeStatus: RouteStatusView = {
      ipv4_wan: [
        {
          owner: { Link: "link-pppoe" },
          health: "healthy",
          info: {
            default_route: true,
            gateway_ip: "100.64.0.1",
            iface_ip: "100.64.1.2",
            iface_name: "ppp0",
            ifindex: 3,
            is_docker: false,
            weight: 1,
          },
        },
      ],
      ipv6_wan: [],
      ipv4_lan: [
        {
          owner: "br0",
          info: {
            iface_ip: "192.168.5.1",
            iface_name: "br0",
            ifindex: 4,
            mode: "Reachable",
            prefix: 24,
          },
        },
      ],
      ipv6_lan: [],
    };

    const lanDevices: LanDeviceView[] = [
      {
        entry_id: "d1",
        iface_name: "br0",
        hostname: "macbook",
        online: true,
        last_active: 1000,
        arp_presence: [true],
        ipv6_addrs: [],
        ipv4: { ip: "192.168.5.10", source: "lease" },
      },
      {
        entry_id: "d2",
        iface_name: "br0",
        hostname: "nas",
        online: false,
        last_active: 500,
        arp_presence: [false],
        ipv6_addrs: [],
        ipv4: { ip: "192.168.5.20", source: "arp" },
      },
    ];

    const { nodes, edges } = buildLogicalTopology({
      topology: configuredLan("br0"),
      devs,
      wanLinks: [pppLink],
      wanStatuses: new Map(),
      wanHealths: new Map([["link-pppoe", "healthy"]]),
      routeStatus,
      ifaceStats: [
        {
          ifindex: 3,
          last_report_time: 1000,
          stats: {
            ingress_bps: 2000,
            egress_bps: 1000,
            ingress_pps: 20,
            egress_pps: 10,
            active_conns: 5,
          },
        },
      ],
      srcIpStats: [
        {
          ip: "192.168.5.10",
          stats: {
            ingress_bps: 5000,
            egress_bps: 1200,
            ingress_pps: 50,
            egress_pps: 12,
            active_conns: 3,
          },
        },
      ],
      lanDevices,
      dhcpV4StatusOf: (name) => (name === "br0" ? { t: "running" } : undefined),
      lanIpv6StatusOf: () => undefined,
    });

    // Loopback excluded.
    expect(nodes.find((n) => n.id.includes("lo"))).toBeUndefined();

    // The extra WAN interface has no corresponding link.
    const wanLinkNode = nodes.find((n) => n.id === "wan:link-pppoe");
    expect(wanLinkNode).toBeDefined();
    expect((wanLinkNode!.data as LogicalWanLinkData).ipv4).toBe("100.64.1.2");
    expect((wanLinkNode!.data as LogicalWanLinkData).defaultRoute).toBe(true);
    expect((wanLinkNode!.data as LogicalWanLinkData).isPppd).toBe(true);
    expect((wanLinkNode!.data as LogicalWanLinkData).manageIfaceName).toBe(
      "eth0",
    );

    expect(nodes.filter((n) => n.column === 0)).toHaveLength(1);
    expect(nodes.some((n) => n.id.includes("docker0"))).toBe(false);

    // Column 1: Router core aggregates WAN metrics and client counts.
    const routerNode = nodes.find((n) => n.id === "router-core");
    expect(routerNode).toBeDefined();
    const routerData = routerNode!.data as LogicalRouterData;
    expect(routerData.wanCount).toBe(1);
    expect(routerData.lanCount).toBe(1);
    expect(routerData.onlineClientCount).toBe(1);
    expect(routerData.ingressBps).toBe(2000);
    expect(routerData.egressBps).toBe(1000);

    // Column 2: br0 has subnet and client counts.
    const br0Node = nodes.find((n) => n.id === "lan:office");
    expect(br0Node).toBeDefined();
    expect((br0Node!.data as LogicalLanNetworkData).subnetsV4).toEqual([
      "192.168.5.1/24",
    ]);
    expect(br0Node!.data).toMatchObject({
      title: "Office",
      totalClientCount: 2,
    });

    // Column 3: individual client cards only (no physical member port nodes).
    expect(nodes.find((n) => n.id === "port:eth1")).toBeUndefined();
    expect(nodes.find((n) => n.id === "port:eth2")).toBeUndefined();
    const d1Node = nodes.find((n) => n.id === "client:office:d1");
    expect(d1Node).toBeDefined();
    if (d1Node!.data.kind === "lan_client") {
      expect(d1Node!.data.parentLanName).toBe("Office");
      expect(d1Node!.data.speed?.ingressBps).toBe(5000);
      expect(d1Node!.data.speed?.egressBps).toBe(1200);
    }
    expect(nodes.find((n) => n.id === "client:office:d2")).toBeDefined();
    expect(nodes.find((n) => n.id === "clients:office")).toBeUndefined();

    // Edges connect WAN -> router -> LAN -> clients.
    expect(
      edges.some(
        (e) => e.source === "wan:link-pppoe" && e.target === "router-core",
      ),
    ).toBe(true);
    expect(
      edges.some(
        (e) => e.source === "router-core" && e.target === "lan:office",
      ),
    ).toBe(true);
    expect(
      edges.some(
        (e) => e.source === "lan:office" && e.target === "client:office:d1",
      ),
    ).toBe(true);

    // Layout maintains Left -> Right column ordering.
    const layout = computeLogicalLayout(nodes, edges);
    const byId = new Map(layout.nodes.map((n) => [n.id, n]));
    expect(byId.get("wan:link-pppoe")!.position.x).toBeLessThan(
      byId.get("router-core")!.position.x,
    );
    expect(byId.get("router-core")!.position.x).toBeLessThan(
      byId.get("lan:office")!.position.x,
    );
    expect(byId.get("lan:office")!.position.x).toBeLessThan(
      byId.get("client:office:d1")!.position.x,
    );
  });

  it("respects showClientSummary toggle", () => {
    const devs = [
      makeDev({
        name: "br0",
        index: 4,
        dev_kind: "bridge",
        zone_type: IfaceZoneType.lan,
      }),
      makeDev({
        name: "eth1",
        index: 5,
        controller_id: 4,
        controller_name: "br0",
      }),
    ];

    const lanDevices: LanDeviceView[] = [
      {
        entry_id: "d1",
        iface_name: "br0",
        hostname: "pc",
        online: true,
        last_active: 1000,
        arp_presence: [true],
        ipv6_addrs: [],
      },
    ];

    const { nodes } = buildLogicalTopology({
      topology: configuredLan("br0"),
      devs,
      wanLinks: [],
      wanStatuses: new Map(),
      wanHealths: new Map(),
      ifaceStats: [],
      lanDevices,
      dhcpV4StatusOf: () => undefined,
      lanIpv6StatusOf: () => undefined,
      showClientSummary: false,
    });

    expect(nodes.find((n) => n.id === "port:eth1")).toBeUndefined();
    expect(nodes.find((n) => n.id === "client:office:d1")).toBeUndefined();
    expect(nodes.find((n) => n.id === "clients:office")).toBeUndefined();
    expect(nodes.find((n) => n.id === "lan:office")).toBeDefined();
  });

  it("aggregates clients into a single cluster node when exceeding threshold", () => {
    const devs = [
      makeDev({ name: "ens5", index: 10, zone_type: IfaceZoneType.lan }),
    ];
    const lanDevices: LanDeviceView[] = Array.from({ length: 8 }, (_, i) => ({
      entry_id: `dev-${i + 1}`,
      iface_name: "ens5",
      hostname: `host-${i + 1}`,
      online: i < 5,
      last_active: 1000 - i,
      arp_presence: [i < 5],
      ipv6_addrs: [],
      ipv4: { ip: `192.168.10.${10 + i}`, source: "lease" as const },
    }));

    const { nodes, edges } = buildLogicalTopology({
      topology: configuredLan("ens5"),
      devs,
      wanLinks: [],
      wanStatuses: new Map(),
      wanHealths: new Map(),
      ifaceStats: [],
      lanDevices,
      dhcpV4StatusOf: () => undefined,
      lanIpv6StatusOf: () => undefined,
    });

    expect(
      nodes.find((n) => n.id.startsWith("client:office:")),
    ).toBeUndefined();
    const cluster = nodes.find((n) => n.id === "clients:office");
    expect(cluster).toBeDefined();
    expect(cluster!.data.kind).toBe("lan_clients");
    if (cluster!.data.kind === "lan_clients") {
      expect(cluster!.data.onlineCount).toBe(5);
      expect(cluster!.data.totalCount).toBe(8);
      expect(cluster!.data.devices).toHaveLength(8);
    }
    expect(
      edges.some(
        (e) => e.source === "lan:office" && e.target === "clients:office",
      ),
    ).toBe(true);
  });

  it("keeps configured missing networks and omits bare offline adapters", () => {
    const devs = [
      makeDev({
        name: "br_missing",
        index: -1,
        dev_kind: "bridge",
        create_dev_type: { t: "bridge" },
        zone_type: IfaceZoneType.lan,
        dev_status: { t: "notpresent" },
        carrier: false,
        present: false,
      }),
      makeDev({
        name: "eth_missing",
        index: -2,
        create_dev_type: { t: "no_need_to_create" },
        controller_name: "br_missing",
        dev_status: { t: "notpresent" },
        carrier: false,
        present: false,
      }),
      makeDev({
        name: "wan_missing",
        index: -3,
        create_dev_type: { t: "no_need_to_create" },
        zone_type: IfaceZoneType.wan,
        dev_status: { t: "notpresent" },
        carrier: false,
        present: false,
      }),
    ];

    const visible = buildLogicalTopology({
      topology: configuredLan("br_missing"),
      devs,
      wanLinks: [],
      wanStatuses: new Map(),
      wanHealths: new Map(),
      ifaceStats: [],
      lanDevices: [],
      dhcpV4StatusOf: () => undefined,
      lanIpv6StatusOf: () => undefined,
    });

    const lanNode = visible.nodes.find((n) => n.id === "lan:office");
    expect(lanNode).toBeDefined();
    const lanData = lanNode!.data as LogicalLanNetworkData;
    expect(lanData.missing).toBe(true);
    expect(lanData.online).toBe(false);
    expect(visible.nodes.map((n) => n.id)).toEqual([
      "router-core",
      "lan:office",
    ]);
  });
});

it("counts a shared interface once and uses per-link status and routes", () => {
  const links = [41, 42, 43, 44].map(
    (vid) =>
      new WanLink({
        id: String(vid),
        attach_iface_name: "eth0",
        vlan: { t: "single", vid },
        session: { v4: { enable: vid !== 43, model: { t: "dhcp_client" } } },
      }),
  );
  const stopped = { t: "stop" } as const;
  const base = {
    state: "running" as const,
    firewall: stopped,
    health_check: stopped,
    health_check_v6: stopped,
    ipv4: stopped,
    mss: stopped,
    nat4: stopped,
    nat6: stopped,
    pd: stopped,
  };
  const { nodes } = buildLogicalTopology({
    topology: { networks: [], members: [] },
    devs: [makeDev({ name: "eth0", index: 4, zone_type: IfaceZoneType.wan })],
    wanLinks: links,
    wanHealths: new Map(),
    wanStatuses: new Map<
      string,
      import("@landscape-router/types/api/schemas").WanLinkStatus
    >([
      ["41", { ...base, session: { t: "running" } }],
      ["42", { ...base, state: "failed", session: { t: "failed" } }],
      ["43", { ...base, session: { t: "running" } }],
      [
        "44",
        {
          ...base,
          state: "starting",
          session: { t: "running" },
          ipv4: { t: "staring" },
        },
      ],
    ]),
    routeStatus: {
      ipv4_wan: [
        {
          owner: { Link: "41" },
          info: {
            iface_name: "eth0",
            ifindex: 4,
            iface_ip: "192.0.2.1",
            gateway_ip: "192.0.2.254",
            is_docker: false,
            weight: 1,
            default_route: true,
          },
        },
      ],
      ipv4_lan: [],
      ipv6_lan: [],
      ipv6_wan: [],
    },
    lanDevices: [],
    dhcpV4StatusOf: () => undefined,
    lanIpv6StatusOf: () => undefined,
    ifaceStats: [
      {
        ifindex: 4,
        last_report_time: 1,
        stats: {
          ingress_bps: 1000,
          egress_bps: 500,
          active_conns: 4,
          egress_pps: 5,
          ingress_pps: 10,
        },
      },
    ],
  });
  const data = (id: string) => nodes.find((n) => n.id === id)?.data;
  expect(data("router-core")).toMatchObject({
    wanOnlineCount: 1,
    ingressBps: 1000,
    egressBps: 500,
    activeConns: 4,
  });
  expect(data("wan:41")).toMatchObject({
    online: true,
    sharedPort: true,
    ipv4: "192.0.2.1",
    title: "eth0 · DHCP · VLAN 41",
  });
  expect(data("wan:42")).toMatchObject({
    online: false,
    ipv4: undefined,
    defaultRoute: false,
  });
  expect(data("wan:43")).toMatchObject({ online: false });
  expect(data("wan:44")).toMatchObject({ online: false });
});
