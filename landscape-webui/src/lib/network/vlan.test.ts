import { IfaceZoneType, VlanProto } from "@landscape-router/types/api/schemas";
import { describe, expect, it } from "vitest";
import { NetDev } from "./dev";
import { ServiceExhibitSwitch } from "./services";
import {
  formatVlanProto,
  isEligibleVlanParent,
  isVlanDevice,
  resolveVlanParentIndex,
  suggestVlanIfname,
  validateVlanCreateInput,
} from "./vlan";

describe("VLAN frontend helpers and NetDev integration", () => {
  it("generates valid <=15 byte VLAN names and falls back on long parent names", () => {
    expect(suggestVlanIfname("eth0", 100)).toBe("eth0.100");
    expect(suggestVlanIfname("eth0.100", 200)).toBe("eth0.100.200");
    expect(suggestVlanIfname("enp12s0f0np0", 1000)).toBe("vlan.1000");
    expect(suggestVlanIfname("", 100)).toBe("");
    expect(suggestVlanIfname("eth0", 0)).toBe("");
    expect(suggestVlanIfname("eth0", 4095)).toBe("");
  });

  it("validates VLAN creation input constraints", () => {
    expect(
      validateVlanCreateInput({
        name: "eth0.100",
        parent_dev_name: "eth0",
        vlan_id: 100,
      }),
    ).toBeUndefined();
    expect(
      validateVlanCreateInput({
        name: "eth0.100",
        parent_dev_name: "",
        vlan_id: 100,
      }),
    ).toBe("parent_required");
    expect(
      validateVlanCreateInput({
        name: "eth0.100",
        parent_dev_name: "eth0",
        vlan_id: 4095,
      }),
    ).toBe("invalid_vlan_id");
    expect(
      validateVlanCreateInput({
        name: "eth0123456789012",
        parent_dev_name: "eth0",
        vlan_id: 100,
      }),
    ).toBe("name_too_long");
    expect(
      validateVlanCreateInput({
        name: "eth0/100",
        parent_dev_name: "eth0",
        vlan_id: 100,
      }),
    ).toBe("invalid_name");
    expect(
      validateVlanCreateInput({
        name: "eth0",
        parent_dev_name: "eth0",
        vlan_id: 100,
      }),
    ).toBe("same_as_parent");
  });

  it("preserves enable_in_boot and WAN/LAN services on VLAN NetDev instances", () => {
    const managedVlan = new NetDev({
      name: "eth0.100",
      index: 11,
      dev_type: "ethernet",
      dev_kind: "vlan",
      dev_status: { t: "up" },
      carrier: true,
      zone_type: IfaceZoneType.wan,
      enable_in_boot: true,
      peer_link_id: 2,
      create_dev_type: {
        t: "vlan",
        parent_dev_name: "eth0",
        vlan_id: 100,
        protocol: VlanProto.ieee8021_ad,
      },
    });

    expect(managedVlan.create_dev_type).toEqual({
      t: "vlan",
      parent_dev_name: "eth0",
      vlan_id: 100,
      protocol: VlanProto.ieee8021_ad,
    });
    expect(managedVlan.vlan_config).toEqual({
      parent_dev_name: "eth0",
      vlan_id: 100,
      protocol: VlanProto.ieee8021_ad,
    });
    expect(managedVlan.vlan_id).toBe(100);
    expect(formatVlanProto(managedVlan.vlan_protocol)).toBe("802.1ad (QinQ)");
    expect(isEligibleVlanParent(managedVlan)).toBe(true);

    const exhibit = new ServiceExhibitSwitch(managedVlan);
    expect(exhibit.enable_in_boot).toBe(true);
    expect(exhibit.ip_config).toBe(true);
    expect(exhibit.pppd).toBe(true);

    const lo = new NetDev({
      name: "lo",
      index: 1,
      dev_type: "loopback",
      dev_kind: "unknow",
      dev_status: { t: "up" },
      carrier: true,
      zone_type: IfaceZoneType.undefined,
      enable_in_boot: true,
    });
    expect(isEligibleVlanParent(lo)).toBe(false);

    const eth0 = new NetDev({
      name: "eth0",
      index: 2,
      dev_type: "ethernet",
      dev_kind: "unknow",
      dev_status: { t: "up" },
      carrier: true,
      zone_type: IfaceZoneType.undefined,
      enable_in_boot: true,
    });
    const qinqInner = new NetDev({
      name: "eth0.100.300",
      index: 12,
      dev_type: "ethernet",
      dev_kind: "vlan",
      dev_status: { t: "up" },
      carrier: true,
      zone_type: IfaceZoneType.undefined,
      enable_in_boot: true,
      peer_link_id: 11,
      vlan_id: 300,
    });
    expect(isVlanDevice(eth0)).toBe(false);
    expect(isVlanDevice(managedVlan)).toBe(true);
    expect(resolveVlanParentIndex(managedVlan, [eth0, managedVlan])).toBe(2);
    expect(
      resolveVlanParentIndex(qinqInner, [eth0, managedVlan, qinqInner]),
    ).toBe(11);
  });
});
