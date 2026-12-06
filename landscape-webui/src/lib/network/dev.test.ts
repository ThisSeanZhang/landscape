import { describe, expect, it } from "vitest";
import { IfaceZoneType, WifiMode } from "@landscape-router/types/api/schemas";
import { NetDev } from "./dev";

describe("NetDev.fromIfacesInfo", () => {
  it("converts managed live interfaces, skips offline managed configs, and applies unmanaged defaults", () => {
    const devs = NetDev.fromIfacesInfo({
      managed: [
        {
          config: {
            name: "br0",
            create_dev_type: { t: "bridge" },
            zone_type: IfaceZoneType.lan,
            enable_in_boot: true,
            wifi_mode: WifiMode.undefined,
            xps_rps: null,
          },
          status: {
            iface_name: "br0",
            index: 2,
            dev_type: "ethernet",
            dev_kind: "bridge",
            dev_status: { t: "up" },
            carrier: true,
            is_wireless: false,
          },
        },
        {
          config: {
            name: "usb0",
            create_dev_type: { t: "no_need_to_create" },
            zone_type: IfaceZoneType.wan,
            enable_in_boot: true,
            wifi_mode: WifiMode.undefined,
            xps_rps: null,
          },
        },
      ],
      unmanaged: [
        {
          status: {
            iface_name: "eth2",
            index: 5,
            dev_type: "ethernet",
            dev_kind: "unknow",
            dev_status: { t: "down" },
            carrier: false,
            is_wireless: false,
          },
        },
        {
          status: {
            iface_name: "ppp0",
            index: 9,
            dev_type: "ppp",
            dev_kind: "unknow",
            dev_status: { t: "up" },
            carrier: true,
            is_wireless: false,
          },
        },
        {
          status: {
            iface_name: "docker0",
            index: 10,
            dev_type: "ethernet",
            dev_kind: "bridge",
            dev_status: { t: "up" },
            carrier: true,
            is_wireless: false,
          },
        },
      ],
    });

    expect(devs.map((d) => d.name)).toEqual(["br0", "eth2", "ppp0", "docker0"]);

    expect(devs[0].managed).toBe(true);
    expect(devs[0].zone_type).toBe(IfaceZoneType.lan);
    expect(devs[0].create_dev_type).toEqual({ t: "bridge" });

    expect(devs[1].managed).toBe(false);
    expect(devs[1].zone_type).toBe(IfaceZoneType.undefined);
    expect(devs[1].enable_in_boot).toBe(false);
    expect(devs[1].create_dev_type).toEqual({ t: "no_need_to_create" });

    expect(devs[2].managed).toBe(false);
    expect(devs[2].zone_type).toBe(IfaceZoneType.wan);
    expect(devs[2].enable_in_boot).toBe(true);

    expect(devs[3].managed).toBe(false);
    expect(devs[3].create_dev_type).toEqual({ t: "bridge" });
  });
});
