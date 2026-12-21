import { describe, expect, it } from "vitest";
import { NetDev } from "@/lib/network/dev";
import { WanLink } from "@/lib/network/wan/wan_link";
import {
  externalBridgePorts,
  buildLanInventory,
  buildPhysicalInventory,
  isAdoptableIface,
} from "./physical_topology";
import { IfaceZoneType } from "@landscape-router/types/api/schemas";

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

describe("physical_topology", () => {
  it("identifies external ports independently of device management and visibility", () => {
    const dev = makeDev({
      name: "br-0123456789ab",
      index: 1,
      dev_kind: "bridge",
      managed: false,
    });
    expect(isAdoptableIface(dev)).toBe(true);
    expect(
      isAdoptableIface(
        makeDev({
          name: "br-ld1",
          index: 2,
          dev_kind: "bridge",
          managed: false,
        }),
      ),
    ).toBe(false);
    const known = makeDev({
      name: "eth0",
      index: 3,
      controller_id: 1,
      controller_name: dev.name,
    });
    const foreign = makeDev({
      name: "eth1",
      index: 4,
      controller_id: 1,
      dev_status: { t: "down" },
    });
    const guest = makeDev({
      name: "veth123",
      dev_kind: "veth",
      index: 5,
      controller_id: 1,
      managed: false,
    });
    const offline = makeDev({
      name: "eth2",
      index: -2,
      present: false,
      controller_name: dev.name,
    });
    const bridge = { dev, members: [known, foreign, guest, offline] };
    const tap = makeDev({
      name: "tap0",
      index: 6,
      dev_kind: "tun",
      managed: false,
    });
    const inventory = buildPhysicalInventory([dev, guest, tap], []);
    expect(inventory.bridges[0]?.members).toEqual([guest]);
    expect(inventory.physicalNics).toHaveLength(0);
    expect(inventory.otherDevices).toEqual([tap]);
    expect(externalBridgePorts(bridge)).toEqual([foreign, guest]);
    expect(externalBridgePorts(bridge, ["eth1"])).toEqual([known, guest]);
  });

  it("joins LANs by adapter, retaining unmatched bridges and offline networks", () => {
    const { bridges } = buildPhysicalInventory(
      [
        makeDev({ name: "br-1", index: 1, dev_kind: "bridge" }),
        makeDev({ name: "br-2", index: 2, dev_kind: "bridge" }),
        makeDev({ name: "eth0", index: 3, controller_id: 1 }),
      ],
      [],
    );
    const rows = buildLanInventory(
      {
        networks: [
          {
            id: "office",
            name: "br-2",
            mode: { t: "interface", iface_name: "br-1", create_bridge: true },
          },
          {
            id: "missing",
            name: "",
            mode: { t: "interface", iface_name: "br-3", create_bridge: false },
          },
          {
            id: "guest",
            name: "Guest",
            mode: { t: "vlan_filtering", vid: 20 },
          },
        ],
        members: [
          { lan_network_id: "office", iface_name: "eth0", tagged: false },
        ],
      },
      bridges,
    );
    expect(
      rows.map((row) => [row.name, row.lan?.id, row.bridge?.dev.name]),
    ).toEqual([
      ["br-2", "office", "br-1"],
      ["br-3", "missing", undefined],
      ["Guest", "guest", undefined],
      ["br-2", undefined, "br-2"],
    ]);
    expect(rows[0]!.ports.map((p) => p.name)).toEqual(["eth0"]);
    expect(rows[0]!.bridge?.members.map((m) => m.name)).toEqual(["eth0"]);
    expect(
      buildLanInventory({ networks: [], members: [] }, bridges).map(
        (row) => row.name,
      ),
    ).toEqual(["br-1", "br-2"]);
  });

  it("keeps per-LAN port modes and merges saved bridge members with live ports", () => {
    const shared = makeDev({ name: "eth1", index: 1 });
    const bridge = makeDev({ name: "br0", index: 2, dev_kind: "bridge" });
    const managed = makeDev({ name: "eth2", index: 3, controller_id: 2 });
    const guest = makeDev({ name: "veth0", index: 4, controller_id: 2 });
    const devices = [shared, bridge, managed, guest];
    const rows = buildLanInventory(
      {
        networks: [
          { id: "a", mode: { t: "vlan_filtering", vid: 10 } },
          { id: "b", mode: { t: "vlan_filtering", vid: 20 } },
          {
            id: "c",
            mode: { t: "interface", iface_name: "br0", create_bridge: true },
          },
        ],
        members: [
          { lan_network_id: "a", iface_name: "eth1" },
          { lan_network_id: "b", iface_name: "eth1", tagged: true },
          { lan_network_id: "c", iface_name: "eth10" },
          { lan_network_id: "c", iface_name: "eth2" },
        ],
      },
      [{ dev: bridge, members: [managed, guest] }],
      devices,
    );
    expect(rows[0]!.ports).toEqual([
      { name: "eth1", dev: shared, configured: true, tagged: false },
    ]);
    expect(rows[1]!.ports).toEqual([
      { name: "eth1", dev: shared, configured: true, tagged: true },
    ]);
    expect(rows[2]!.ports).toEqual([
      { name: "eth2", dev: managed, configured: true, external: false },
      { name: "eth10", configured: true, dev: undefined },
      { name: "veth0", dev: guest, configured: false, external: true },
    ]);
  });

  it("marks direct bindings missing only after inventory loads, including devices without iface records", () => {
    const topology = {
      networks: ["eth0", "eth1", "br-1"].map((iface_name) => ({
        name: iface_name,
        mode: { t: "interface" as const, iface_name, create_bridge: false },
      })),
      members: [],
    };
    const devs = [
      makeDev({ name: "eth0", index: 1, dev_status: { t: "down" } }),
      makeDev({ name: "eth1", index: -1, present: false }),
    ];
    expect(buildLanInventory(topology, []).some((row) => row.missing)).toBe(
      false,
    );
    expect(
      buildLanInventory(topology, [], devs).map((row) => row.missing),
    ).toEqual([false, true, true]);
  });

  it("groups physical NICs with their dependent PPPoE links and bridge memberships", () => {
    const pppLink = new WanLink({
      id: "link-1",
      name: "PPPoE-1",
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
    });

    const devs = [
      makeDev({ name: "lo", index: 1, dev_type: "loopback" }),
      makeDev({ name: "eth0", index: 2, zone_type: IfaceZoneType.wan }),
      makeDev({
        name: "ppp0",
        index: 3,
        dev_type: "ppp",
        zone_type: IfaceZoneType.wan,
        wan_link: pppLink,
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
      makeDev({ name: "eth2", index: 6 }),
      makeDev({ name: "docker0", index: 7, dev_kind: "bridge" }),
    ];

    const inv = buildPhysicalInventory(devs, [pppLink]);

    // 3 physical NICs: eth0, eth1, eth2 (no lo, no br0, no docker0, no ppp0).
    expect(inv.physicalNics.map((n) => n.dev.name)).toEqual([
      "eth0",
      "eth1",
      "eth2",
    ]);

    const eth0 = inv.physicalNics.find((n) => n.dev.name === "eth0")!;
    expect(eth0.pppDependents).toHaveLength(1);
    expect(eth0.pppDependents[0]!.pppIfaceName).toBe("ppp0");
    expect(eth0.pppDependents[0]!.dev?.index).toBe(3);

    const eth1 = inv.physicalNics.find((n) => n.dev.name === "eth1")!;
    expect(eth1.parentBridge?.name).toBe("br0");

    // 2 bridges: br0 first, docker0 last.
    expect(inv.bridges.map((b) => b.dev.name)).toEqual(["br0", "docker0"]);
    expect(inv.bridges[0]!.members.map((m) => m.name)).toEqual(["eth1"]);

    // ppp0 is covered under eth0, so otherDevices is empty.
    expect(inv.otherDevices).toHaveLength(0);
    expect(inv.orphanWanLinks).toHaveLength(0);
  });

  it("collects orphan WanLinks whose attach_iface_name is missing", () => {
    const orphanEth = new WanLink({
      id: "orphan-1",
      name: "Old USB WAN",
      attach_iface_name: "usb0",
    });
    const orphanPpp = new WanLink({
      id: "orphan-2",
      name: "Old PPPoE",
      attach_iface_name: "eth99",
      session: {
        kind: {
          t: "pppd",
          ppp_iface_name: "ppp9",
          peer_id: "u",
          password: "p",
          ac: null,
          plugin: "rp_pppoe",
        },
      },
    });

    const devs = [
      makeDev({ name: "eth0", index: 2, zone_type: IfaceZoneType.wan }),
    ];

    const inv = buildPhysicalInventory(devs, [orphanEth, orphanPpp]);
    expect(inv.orphanWanLinks.map((l) => l.id)).toEqual([
      "orphan-2",
      "orphan-1",
    ]);
  });

  it("keeps down NICs and their WAN links so hide-down filtering cannot orphan them", () => {
    const downLink = new WanLink({
      id: "link-down",
      name: "Down WAN",
      attach_iface_name: "eth0",
    });
    const devs = [
      makeDev({
        name: "eth0",
        index: 2,
        zone_type: IfaceZoneType.wan,
        dev_status: { t: "down" },
        carrier: false,
      }),
    ];

    const inv = buildPhysicalInventory(devs, [downLink]);
    expect(inv.physicalNics.map((n) => n.dev.name)).toEqual(["eth0"]);
    expect(inv.physicalNics[0]!.ethernetLinks[0]?.id).toBe("link-down");
    expect(inv.orphanWanLinks).toHaveLength(0);
  });

  it("nests VLAN interfaces under their parent physical NIC and nests PPPoE under VLAN", () => {
    const pppOverVlan = new WanLink({
      id: "link-vlan-ppp",
      name: "ISP-VLAN41",
      attach_iface_name: "eth0.41",
      session: {
        kind: {
          t: "pppd",
          ppp_iface_name: "ppp1",
          peer_id: "isp",
          password: "pwd",
          ac: null,
          plugin: "rp_pppoe",
        },
      },
    });

    const devs = [
      makeDev({ name: "eth0", index: 2, zone_type: IfaceZoneType.undefined }),
      makeDev({
        name: "eth0.41",
        index: 10,
        dev_kind: "vlan",
        peer_link_id: 2,
        zone_type: IfaceZoneType.wan,
        create_dev_type: {
          t: "vlan",
          parent_iface_name: "eth0",
          vlan_id: 41,
        },
      }),
      makeDev({
        name: "ppp1",
        index: 11,
        dev_type: "ppp",
        zone_type: IfaceZoneType.wan,
        wan_link: pppOverVlan,
      }),
    ];

    const inv = buildPhysicalInventory(devs, [pppOverVlan]);
    expect(inv.physicalNics.map((n) => n.dev.name)).toEqual(["eth0"]);
    expect(inv.physicalNics[0]!.vlanDependents).toHaveLength(1);
    const vlan = inv.physicalNics[0]!.vlanDependents[0]!;
    expect(vlan.dev.name).toBe("eth0.41");
    expect(vlan.vlanId).toBe(41);
    expect(vlan.pppDependents).toHaveLength(1);
    expect(vlan.pppDependents[0]!.pppIfaceName).toBe("ppp1");
    expect(inv.orphanWanLinks).toHaveLength(0);
    expect(inv.otherDevices).toHaveLength(0);
  });

  it("adopts only present unmanaged physical NICs, bridges and VLANs as interfaces", () => {
    const nic = { name: "eth0", index: 1, managed: false };
    expect(isAdoptableIface(makeDev(nic))).toBe(true);
    expect(isAdoptableIface(makeDev({ ...nic, dev_kind: "vlan" }))).toBe(true);
    expect(
      isAdoptableIface(makeDev({ ...nic, name: "br-1", dev_kind: "bridge" })),
    ).toBe(true);
    expect(
      isAdoptableIface(
        makeDev({ ...nic, name: "docker0", dev_kind: "bridge" }),
      ),
    ).toBe(true);
    for (const dev of [
      makeDev({ ...nic, managed: true }),
      makeDev({ ...nic, present: false }),
      makeDev({ ...nic, virtual: true }),

      makeDev({ ...nic, dev_type: "ppp" }),
      makeDev({ ...nic, dev_kind: "veth" }),
    ]) {
      expect(isAdoptableIface(dev)).toBe(false);
    }
  });

  it("retains offline managed bridges, VLANs, and members using controller_name", () => {
    const devs = [
      makeDev({ name: "eth0", index: 2 }),
      makeDev({
        name: "br_missing",
        lifecycle: "landscape",
        index: -1,
        dev_kind: "bridge",
        create_dev_type: { t: "bridge" },
        zone_type: IfaceZoneType.lan,
        dev_status: { t: "notpresent" },
        carrier: false,
        present: false,
      }),
      makeDev({
        name: "eth0.100",
        index: -2,
        dev_kind: "vlan",
        create_dev_type: { t: "vlan", parent_iface_name: "eth0", vlan_id: 100 },
        controller_name: "br_missing",
        lifecycle: "landscape",
        dev_status: { t: "notpresent" },
        carrier: false,
        present: false,
      }),
    ];

    const inv = buildPhysicalInventory(devs, []);
    expect(inv.bridges).toHaveLength(1);
    expect(inv.bridges[0]!.dev.name).toBe("br_missing");
    expect(inv.bridges[0]!.dev.can_create_dev).toBe(true);
    expect(inv.bridges[0]!.members.map((m) => m.name)).toEqual(["eth0.100"]);

    expect(inv.physicalNics[0]!.vlanDependents).toHaveLength(1);
    expect(inv.physicalNics[0]!.vlanDependents[0]!.parentBridge?.name).toBe(
      "br_missing",
    );
    expect(inv.physicalNics[0]!.vlanDependents[0]!.dev.can_create_dev).toBe(
      true,
    );
  });
});
