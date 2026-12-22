import { expect, it } from "vitest";
import {
  availableVid,
  canHostVlan,
  checkNetwork,
  directIfaceOptions,
  membershipOptions,
  isLanIface,
  nativeOnly,
  wireVids,
} from "./lan";
import { NetDev } from "./dev";
import { getBridgeAttachIssue } from "./topology";
import { buildLogicalTopology } from "./logical_topology";
import type { LanTopology } from "@landscape-router/types/api/schemas";

const dev = new NetDev({
  name: "eth0",
  mac: "02:00:00:00:00:01",
  index: 2,
  dev_status: { t: "up" },
  dev_type: "ethernet",
  enable_in_boot: true,
  carrier: true,
  zone_type: "lan",
});
const vlan = new NetDev({
  ...dev,
  name: "eth0.1",
  index: 3,
  create_dev_type: { t: "vlan", parent_iface_name: "eth0", vlan_id: 1 },
});
const topology: LanTopology = {
  networks: [
    { id: "a", name: "Home", mode: { t: "vlan_filtering", vid: 10 } },
    { id: "b", mode: { t: "vlan_filtering", vid: 20 } },
  ],
  members: [
    { iface_name: "eth0", lan_network_id: "a", tagged: false },
    { iface_name: "eth0", lan_network_id: "b", tagged: true },
  ],
};

it("allows standalone VLANs only on free ports or VLAN-filtering members", () => {
  const attached = new NetDev({ ...dev, controller_id: 8 });
  const bridge: LanTopology = {
    networks: [
      {
        id: "a",
        mode: { t: "interface", iface_name: "office", create_bridge: true },
      },
    ],
    members: [topology.members[0]],
  };
  expect(canHostVlan(attached, topology)).toBe(true);
  expect(canHostVlan(attached, bridge)).toBe(false);
  expect(canHostVlan(dev, bridge)).toBe(false);
  expect(canHostVlan(attached, { networks: [], members: [] })).toBe(false);
  expect(canHostVlan(dev, { networks: [], members: [] })).toBe(true);
  expect(canHostVlan(new NetDev({ ...dev, zone_type: "wan" }), topology)).toBe(
    false,
  );
});

it("reserves Linux VLAN, WAN and QinQ VIDs for the LAN editor", () => {
  const used = wireVids(
    [dev, vlan],
    [
      { attach_iface_name: "wan", vlan: { t: "qinq", c_vid: 2, s_vid: 3 } },
      { attach_iface_name: "wan2", vlan: { t: "single", vid: 4 } },
    ],
  );
  expect(availableVid(topology, used)).toBe(5);
  const first = topology.networks[0];
  expect(checkNetwork(first, topology, used)).toEqual([]);
  for (const vid of [3, 20])
    expect(
      checkNetwork(
        { ...first, mode: { t: "vlan_filtering", vid } },
        topology,
        used,
      )[0].key,
    ).toBe("conflict");
  expect(isLanIface(vlan)).toBe(true);
  expect(isLanIface(new NetDev({ ...dev, managed: false }))).toBe(false);
  expect(nativeOnly(new NetDev({ ...dev, wifi_mode: "ap" }))).toBe(true);
  expect(nativeOnly(vlan)).toBe(true);
});

it("uses docker0 as an existing LAN interface without managing the bridge", () => {
  const mode = {
    t: "interface" as const,
    iface_name: "docker0",
    create_bridge: false,
  };
  expect(checkNetwork({ mode }, topology, new Map())).toEqual([]);
  expect(
    checkNetwork(
      { mode: { ...mode, create_bridge: true } },
      topology,
      new Map(),
    ),
  ).toContainEqual({ key: "docker_bridge", args: {} });
  const docker = new NetDev({ ...dev, name: "docker0", dev_kind: "bridge" });
  const port = new NetDev({ ...dev, index: 7, zone_type: "undefined" });
  expect(isLanIface(docker)).toBe(false);
  expect(getBridgeAttachIssue(docker, port)).toBe("connect_unavailable");
  expect(
    getBridgeAttachIssue(new NetDev({ ...docker, name: "br0" }), port),
  ).toBeUndefined();
});

it("offers external bridges and free adapters before busy LAN devices", () => {
  const options = directIfaceOptions(
    [
      dev,
      new NetDev({ ...dev, name: "eth10" }),
      new NetDev({ ...dev, name: "eth2" }),
      new NetDev({
        ...dev,
        name: "docker0",
        dev_kind: "bridge",
        managed: false,
      }),
      new NetDev({ ...dev, name: "wan0", zone_type: "wan" }),
      new NetDev({ ...dev, name: "veth0", controller_id: 42 }),
      new NetDev({ ...dev, name: "ld_sw.10" }),
      new NetDev({ ...dev, name: "lo" }),
      new NetDev({ ...dev, name: "ppp0", virtual: true }),
      new NetDev({ ...dev, name: "br0", dev_kind: "bridge" }),
    ],
    {
      ...topology,
      networks: [
        ...topology.networks,
        {
          id: "c",
          mode: { t: "interface", iface_name: "br0", create_bridge: true },
        },
      ],
    },
  );
  expect(options.map((o) => [o.value, o.disabled])).toEqual([
    ["docker0", false],
    ["eth2", false],
    ["eth10", false],
    ["br0", true],
    ["eth0", true],
    ["veth0", true],
    ["wan0", true],
  ]);
});

it("checks Ethernet capability for present direct LAN interfaces only", () => {
  const disabled = (d: NetDev) =>
    directIfaceOptions([d], { networks: [], members: [] })[0]?.disabled;
  expect(disabled(new NetDev({ ...dev, dev_type: "tunnel" }))).toBe(true);
  for (const mac of [undefined, "00:00:00:00:00:00", "01:00:00:00:00:01"])
    expect(disabled(new NetDev({ ...dev, mac }))).toBe(true);
  expect(disabled(new NetDev({ ...dev, present: false, mac: undefined }))).toBe(
    false,
  );
});

it("keeps an unassigned interface out of both LAN selection modes", () => {
  const port = new NetDev({ ...dev, name: "trunk", zone_type: "undefined" });
  expect(isLanIface(port)).toBe(false);
  expect(directIfaceOptions([port], topology)[0]?.disabled).toBe(true);
});

it("checks the parent of an external VLAN before offering direct LAN binding", () => {
  const external = new NetDev({
    ...vlan,
    dev_kind: "vlan",
    peer_link_id: dev.index,
    managed: false,
    zone_type: "undefined",
  });
  const disabled = (parent: NetDev) =>
    directIfaceOptions([parent, external], topology).find(
      (o) => o.value === external.name,
    )?.disabled;
  expect(disabled(dev)).toBe(false);
  expect(disabled(new NetDev({ ...dev, zone_type: "wan" }))).toBe(true);
  expect(disabled(new NetDev({ ...dev, dev_kind: "vlan" }))).toBe(true);
});

it("checks membership against the saved owners", () => {
  expect(membershipOptions(topology, "b", "eth0")).toEqual({
    native: false,
    tagged: true,
  });
  const bridge = {
    id: "c",
    mode: { t: "interface" as const, iface_name: "br0", create_bridge: true },
  };
  const mixed = { ...topology, networks: [...topology.networks, bridge] };
  expect(membershipOptions(mixed, "c", "eth0")).toEqual({
    native: false,
    tagged: false,
  });
  expect(membershipOptions(mixed, "c", "eth1")).toEqual({
    native: true,
    tagged: false,
  });
  expect(
    checkNetwork(
      { ...bridge, mode: { ...bridge.mode, iface_name: "eth0" } },
      mixed,
      new Map(),
    )[0].key,
  ).toBe("in_use");
});

it("renders LAN UUIDs and SVI metrics instead of treating trunk interfaces as networks", () => {
  const graph = buildLogicalTopology({
    topology,
    devs: [dev, vlan],
    svis: [{ ifindex: 12, vid: 10, up: true, mac: "02:00:00:00:00:01" }],
    wanLinks: [],
    wanStatuses: new Map(),
    wanHealths: new Map(),
    ifaceStats: [],
    lanDevices: [],
    dhcpV4StatusOf: (name) =>
      name === "ld_sw.10" ? { t: "running" } : undefined,
    lanIpv6StatusOf: () => undefined,
  });
  expect(
    graph.nodes.filter((n) => n.data.kind === "lan_network").map((n) => n.id),
  ).toEqual(["lan:a", "lan:b"]);
  expect(graph.nodes.find((n) => n.id === "lan:a")?.data).toMatchObject({
    networkId: "a",
    title: "Home",
    online: true,
    dhcpV4Status: { t: "running" },
  });
  expect(graph.nodes.find((n) => n.id === "lan:b")?.data).toMatchObject({
    missing: true,
    title: "LAN · VID 20",
  });
});

it("allows replacing but not exceeding eight tagged networks", () => {
  const networks = Array.from({ length: 9 }, (_, i) => ({
    id: String(i),
    mode: { t: "vlan_filtering" as const, vid: i + 1 },
  }));
  const members = networks.slice(0, 8).map((n) => ({
    iface_name: dev.name,
    lan_network_id: n.id,
    tagged: true,
  }));
  const full = { networks, members };
  expect(membershipOptions(full, "8", dev.name)).toEqual({
    native: true,
    tagged: false,
  });
  expect(membershipOptions(full, "0", dev.name)).toEqual({
    native: true,
    tagged: true,
  });
});
