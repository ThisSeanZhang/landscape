import { expect, it } from "vitest";
import {
  availableVid,
  checkDraft,
  isLanIface,
  nativeOnly,
  replacement,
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
    { id: "a", name: "Home", vid: 10 },
    { id: "b", vid: 20 },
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
  expect(checkDraft(topology, used, [dev])).toEqual([]);
  expect(
    checkDraft({ networks: [{ vid: 3 }], members: [] }, used, [])[0].key,
  ).toBe("conflict");
  expect(isLanIface(vlan)).toBe(true);
  expect(isLanIface(new NetDev({ ...dev, managed: false }))).toBe(false);
  expect(nativeOnly(new NetDev({ ...dev, wifi_mode: "ap" }))).toBe(true);
  expect(
    checkDraft(
      {
        networks: topology.networks,
        members: [{ lan_network_id: "a", iface_name: "eth0.1", tagged: true }],
      },
      used,
      [vlan],
    )[0].key,
  ).toBe("native_only");
});

it("checks native and tagged limits and lists only explicitly removed UUIDs", () => {
  const members = Array.from({ length: 11 }, (_, i) => ({
    lan_network_id: String(i),
    iface_name: dev.name,
    tagged: i >= 2,
  }));
  expect(
    checkDraft({ ...topology, members }, new Map(), [dev]).map((i) => i.key),
  ).toEqual(["native_limit", "tag_limit"]);
  expect(
    checkDraft({ ...topology, members: members.slice(1, 10) }, new Map(), [
      dev,
    ]),
  ).toEqual([]);
  expect(
    replacement(
      { revision: "r", topology },
      { networks: [topology.networks[1]], members: [] },
    ).delete_ids,
  ).toEqual(["a"]);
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
