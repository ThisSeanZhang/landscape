import { describe, expect, it } from "vitest";
import { NetDev } from "@/lib/network/dev";
import { WanLink } from "@/lib/network/wan/wan_link";
import { buildPhysicalInventory, isAdoptableIface } from "./physical_topology";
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
  it("groups physical NICs with their dependent PPPoE links and bridge memberships", () => {
    const pppLink = new WanLink({
      id: "link-1",
      name: "PPPoE-1",
      attach_iface_name: "eth0",
      kind: {
        t: "pppd",
        ppp_iface_name: "ppp0",
        peer_id: "user",
        password: "pwd",
        ac: null,
        plugin: "rp_pppoe",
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
      kind: {
        t: "pppd",
        ppp_iface_name: "ppp9",
        peer_id: "u",
        password: "p",
        ac: null,
        plugin: "rp_pppoe",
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
    expect(inv.physicalNics[0]!.ethernetLink?.id).toBe("link-down");
    expect(inv.orphanWanLinks).toHaveLength(0);
  });

  it("nests VLAN interfaces under their parent physical NIC and nests PPPoE under VLAN", () => {
    const pppOverVlan = new WanLink({
      id: "link-vlan-ppp",
      name: "ISP-VLAN41",
      attach_iface_name: "eth0.41",
      kind: {
        t: "pppd",
        ppp_iface_name: "ppp1",
        peer_id: "isp",
        password: "pwd",
        ac: null,
        plugin: "rp_pppoe",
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

  it("only allows physical NICs, bridges and VLANs to be adopted", () => {
    const physical = makeDev({ name: "eth0", index: 1 });
    const bridge = makeDev({ name: "br0", index: 2, dev_kind: "bridge" });
    const vlan = makeDev({ name: "eth0.10", index: 3, dev_kind: "vlan" });
    const ppp = makeDev({ name: "ppp0", index: 4, dev_type: "ppp" });
    const veth = makeDev({ name: "veth0", index: 5, dev_kind: "veth" });
    const placeholder = makeDev({
      name: "ppp1",
      index: 6,
      dev_type: "ppp",
      virtual: true,
    });

    expect(isAdoptableIface(physical)).toBe(true);
    expect(isAdoptableIface(bridge)).toBe(true);
    expect(isAdoptableIface(vlan)).toBe(true);
    expect(isAdoptableIface(ppp)).toBe(false);
    expect(isAdoptableIface(veth)).toBe(false);
    expect(isAdoptableIface(placeholder)).toBe(false);
    expect(
      isAdoptableIface(
        makeDev({
          name: "br_missing",
          index: -1,
          dev_kind: "bridge",
          present: false,
        }),
      ),
    ).toBe(false);
  });

  it("retains offline managed bridges, VLANs, and members using controller_name", () => {
    const devs = [
      makeDev({ name: "eth0", index: 2 }),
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
        name: "eth0.100",
        index: -2,
        dev_kind: "vlan",
        create_dev_type: { t: "vlan", parent_iface_name: "eth0", vlan_id: 100 },
        controller_name: "br_missing",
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
