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
            kind: "wan_link",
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

  it("filters before grouping, keeping full counts and hiding a down LAN with its clients", () => {
    const lanDevices = Array.from({ length: 9 }, (_, i) => ({
      entry_id: String(i),
      iface_name: i === 8 ? "guest" : "office",
      online: i === 0,
      last_active: 0,
      arp_presence: [],
      ipv6_addrs: [],
    }));
    const visibleClientIds = new Set(["1", "2", "3", "4", "5", "6", "8"]);
    const input = {
      topology: {
        networks: ["office", "guest"].map((id) => ({
          ...configuredLan(id).networks[0],
          id,
        })),
        members: [],
      },
      devs: [
        makeDev({ name: "office", index: 1 }),
        makeDev({ name: "guest", index: 2, dev_status: { t: "down" } }),
      ],
      wanLinks: [],
      wanStatuses: new Map(),
      wanHealths: new Map(),
      ifaceStats: [],
      lanDevices,
      visibleClientIds,
      hideInactiveNetworks: true,
      dhcpV4StatusOf: () => undefined,
      lanIpv6StatusOf: () => undefined,
    };
    const graph = buildLogicalTopology(input);
    expect(graph.nodes.filter((n) => n.column === 3)).toHaveLength(6);
    expect(graph.nodes.some((n) => n.id === "lan:guest")).toBe(false);
    expect(graph.edges.some((e) => e.target.includes("guest"))).toBe(false);
    expect(graph.nodes.find((n) => n.id === "router-core")?.data).toMatchObject(
      { lanCount: 2, totalClientCount: 9, onlineClientCount: 1 },
    );
    expect(graph.nodes.find((n) => n.id === "lan:office")?.data).toMatchObject({
      totalClientCount: 8,
      onlineClientCount: 1,
    });
    visibleClientIds.add("7");
    const clustered = buildLogicalTopology(input);
    expect(
      clustered.nodes.find((n) => n.id === "clients:office")?.data,
    ).toMatchObject({ totalCount: 7, onlineCount: 0 });
    expect(
      clustered.edges.find((e) => e.target === "clients:office")?.active,
    ).toBe(false);
    expect(
      buildLogicalTopology({
        ...input,
        hideInactiveNetworks: false,
      }).nodes.some((n) => n.id === "client:guest:8"),
    ).toBe(true);
    visibleClientIds.clear();
    expect(buildLogicalTopology(input).nodes.some((n) => n.column === 3)).toBe(
      false,
    );
  });

  it("distinguishes LAN creation modes from the device a network binds", () => {
    const { nodes } = buildLogicalTopology({
      topology: {
        networks: [
          { id: "tagged", mode: { t: "vlan_filtering", vid: 10 } },
          {
            id: "new",
            mode: { t: "interface", iface_name: "br0", create_bridge: true },
          },
          {
            id: "bound",
            mode: { t: "interface", iface_name: "br1", create_bridge: false },
          },
          { id: "docker", mode: { t: "interface", iface_name: "docker0" } },
          { id: "direct", mode: { t: "interface", iface_name: "eth0.10" } },
        ],
        members: [],
      },
      devs: [
        makeDev({ name: "br1", index: 3, dev_kind: "bridge" }),
        makeDev({ name: "eth0.10", index: 4, dev_kind: "vlan" }),
      ],
      wanLinks: [],
      wanStatuses: new Map(),
      wanHealths: new Map(),
      ifaceStats: [],
      lanDevices: [],
      dhcpV4StatusOf: () => undefined,
      lanIpv6StatusOf: () => undefined,
    });
    expect(
      nodes.filter((n) => n.data.kind === "lan_network").map((n) => n.data),
    ).toMatchObject([
      { mode: "vlan", vid: 10, ifaceName: undefined },
      { mode: "bridge", ifaceName: "br0", missing: true },
      { mode: "existing_bridge", ifaceName: "br1" },
      { mode: "docker_bridge", ifaceName: "docker0" },
      { mode: "direct_iface", ifaceName: "eth0.10" },
    ]);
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
    expect(lanData.mode).toBe("existing_bridge");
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
    portal: stopped,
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
            kind: "wan_link",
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

describe("logical WAN diagnostics", () => {
  function fixture() {
    const link = new WanLink({
      id: "link",
      attach_iface_name: "eth0",
      session: { v4: { enable: true, model: { t: "dhcp_client" } } },
    });
    const running = { t: "running" } as const;
    const stop = { t: "stop" } as const;
    const status: import("@landscape-router/types/api/schemas").WanLinkStatus =
      {
        state: "running",
        session: running,
        ipv4: running,
        pd: stop,
        nat4: stop,
        nat6: stop,
        firewall: stop,
        mss: stop,
        health_check: stop,
        portal: stop,
        health_check_v6: stop,
      };
    const input: import("./logical_topology").LogicalGraphInput = {
      topology: { networks: [], members: [] },
      devs: [makeDev({ name: "eth0", index: 1 })],
      wanLinks: [link],
      wanStatuses: new Map([[link.id, status]]),
      wanHealths: new Map(),
      wrLoadState: "ready",
      wrStatuses: new Map([["eth0", running]]),
      ifaceStats: [],
      lanDevices: [],
      dhcpV4StatusOf: () => undefined,
      lanIpv6StatusOf: () => undefined,
    };
    const read = () =>
      buildLogicalTopology(input).nodes[0]!.data as LogicalWanLinkData;
    return { link, input, status, read };
  }

  it("hides stopped and disabled uplinks but keeps WAN failures visible", () => {
    const { link, input, status, read } = fixture();
    input.hideInactiveNetworks = true;
    expect(read().state).toBe("connected");
    status.session = { t: "failed" };
    expect(read().state).toBe("failed");
    status.session = { t: "stop" };
    expect(buildLogicalTopology(input).edges).toHaveLength(0);
    status.session = { t: "running" };
    link.session.v4.enable = false;
    expect(buildLogicalTopology(input).nodes.map((n) => n.id)).toEqual([
      "router-core",
    ]);
    input.hideInactiveNetworks = false;
    expect(read().state).toBe("disabled");
  });

  it("separates missing, disabled, failed and unreadable WR from the session", () => {
    const { input, read } = fixture();
    input.wrStatuses!.clear();
    input.wrLoadState = "pending";
    expect(read().issues).toEqual([]);
    input.wrLoadState = "failed";
    expect(read().issues[0]?.key).toBe("wr_unknown");
    input.wrLoadState = "ready";
    expect(read().issues[0]?.key).toBe("wr_missing");
    input.wrStatuses!.set("eth0", { t: "disabled" });
    expect(read()).toMatchObject({
      online: true,
      issues: [{ key: "wr_disabled", params: { iface: "eth0" } }],
    });
    input.wrStatuses!.set("eth0", { t: "failed" });
    expect(read()).toMatchObject({
      online: true,
      issues: [{ key: "wr_failed" }],
    });
  });

  it("prioritizes link intent and device availability over runtime snapshots", () => {
    const { link, input, read } = fixture();
    input.devs[0]!.carrier = false;
    expect(read().state).toBe("no_carrier");
    input.devs = [];
    expect(read().state).toBe("missing");
    input.deviceLoadState = "failed";
    expect(read().state).toBe("unknown");
    link.session.v4.enable = false;
    expect(read()).toMatchObject({
      state: "disabled",
      online: false,
      issues: [],
    });
    link.session.pd.enable = true;
    expect(read().state).toBe("unknown");
  });

  it("waits for PPPD and then checks its own WR instead of the carrier", () => {
    const { input, link, status, read } = fixture();
    link.session.kind = {
      t: "pppd",
      ppp_iface_name: "ppp0",
      peer_id: "demo",
      plugin: "rp_pppoe",
      password: "",
      ac: null,
    };
    status.session = { t: "staring" };
    status.state = "starting";
    expect(read()).toMatchObject({
      state: "dialing",
      issues: [{ key: "waiting_ppp" }],
    });
    status.session = { t: "failed" };
    expect(read()).toMatchObject({ state: "dial_failed", issues: [] });
    input.devs.push(makeDev({ name: "ppp0", index: 2, dev_type: "ppp" }));
    input.wrStatuses!.set("ppp0", { t: "disabled" });
    status.session = { t: "running" };
    status.state = "running";
    expect(read().issues).toMatchObject([
      { key: "wr_disabled", params: { iface: "ppp0" } },
    ]);
  });

  it("reports family and service failures only while the session is live", () => {
    const { link, input, status, read } = fixture();
    link.session.pd.enable = true;
    link.health_check.enable = true;
    link.health_check.probe.probe_gateway = true;
    link.nat.enable = true;
    status.state = "degraded";
    status.pd = { t: "failed" };
    status.nat4 = { t: "failed" };
    input.routeStatus = {
      ipv4_wan: [
        {
          owner: { Link: link.id },
          health: "unhealthy",
          info: {
            iface_name: "eth0",
            ifindex: 1,
            iface_ip: "192.0.2.1",
            gateway_ip: "192.0.2.254",
            kind: "wan_link",
            weight: 1,
            default_route: false,
          },
        },
      ],
      ipv6_wan: [],
      ipv4_lan: [],
      ipv6_lan: [],
    };
    expect(read()).toMatchObject({
      state: "connected",
      issues: [
        { key: "pd" },
        { key: "health", params: { family: "IPv4" } },
        { key: "service", params: { service: "NAT4" } },
      ],
    });
    status.session = { t: "stop" };
    expect(read()).toMatchObject({
      online: false,
      state: "stopped",
      issues: [],
    });
  });
});
