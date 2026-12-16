import { expect, it } from "vitest";
import {
  availableVid,
  checkNetwork,
  membershipOptions,
  isLanIface,
  nativeOnly,
  wireVids,
} from "./lan";
import { NetDev } from "./dev";
import { buildLogicalTopology } from "./logical_topology";
import type { LanTopology } from "@landscape-router/types/api/schemas";

const dev = new NetDev({
  name: "eth0",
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
    ifaceName: "ld_sw.10",
    title: "Home",
    memberCount: 1,
    online: true,
    dhcpV4Status: { t: "running" },
  });
  expect(graph.nodes.find((n) => n.id === "lan:b")?.data).toMatchObject({
    missing: true,
    ifaces: [{ tagged: true }],
  });
});
