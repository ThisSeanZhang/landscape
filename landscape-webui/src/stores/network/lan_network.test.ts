import { createPinia, setActivePinia } from "pinia";
import { beforeEach, expect, it, vi } from "vitest";
import { listLanNetworkChoices } from "@landscape-router/types/api/route-lan/route-lan";
import {
  listDeviceTags,
  createDeviceTag,
  updateDeviceTag,
  deleteDeviceTag,
} from "@landscape-router/types/api/enrolled-devices/enrolled-devices";
import { get_enrolled_devices } from "@/api/network/enrolled_device";
import { useLanNetworkStore } from "./lan_network";
import { useEnrolledDeviceStore } from "./enrolled_device";
import { useLanDeviceStore } from "./lan_device";

vi.mock("@landscape-router/types/api/route-lan/route-lan", () => ({
  listLanNetworkChoices: vi.fn(),
}));
vi.mock("@/stores/app/front_end_config", () => ({
  useFrontEndStore: () => ({ presentation_mode: false }),
}));
vi.mock(
  "@landscape-router/types/api/enrolled-devices/enrolled-devices",
  () => ({
    listDeviceTags: vi.fn(),
    createDeviceTag: vi.fn(),
    updateDeviceTag: vi.fn(),
    deleteDeviceTag: vi.fn(),
  }),
);
vi.mock("@/api/network/enrolled_device", () => ({
  get_enrolled_devices: vi.fn(),
}));
vi.mock("@/api/network/lan_device", () => ({
  get_lan_devices: vi.fn(),
}));

beforeEach(() => setActivePinia(createPinia()));

it("uses a static LAN only until an interface is observed, without changing liveness", () => {
  const devices = useLanDeviceStore();
  const networks = useLanNetworkStore();
  const enrolled = useEnrolledDeviceStore();
  const binding = {
    id: "registered",
    name: "Printer",
    mac: "02:00:00:00:00:01",
    lan_network_id: "office",
    tag_ids: [],
  };
  devices.devices = [
    {
      entry_id: "printer",
      device_id: binding.id,
      mac: binding.mac,
      online: false,
      last_active: 0,
      arp_presence: [],
      ipv6_addrs: [],
    },
  ];
  enrolled.bindings = [binding];
  expect(devices.devicesWithInterfaces[0].iface_name).toBeUndefined();
  networks.networks = [
    { id: "office", name: "Office", iface_name: "ld_sw.10" },
  ];
  expect(devices.devicesWithInterfaces).toMatchObject([
    {
      entry_id: "printer",
      iface_name: "ld_sw.10",
      online: false,
      last_active: 0,
    },
  ]);
  expect(devices.devices[0].iface_name).toBeUndefined();
  expect(devices.dashboardEntryIds.size).toBe(0);
  enrolled.bindings = [
    {
      ...binding,
      icon: { t: "preset", name: "printer" },
      show_in_topology: true,
    },
  ];
  expect(devices.devicesWithInterfaces[0].icon).toEqual({
    t: "preset",
    name: "printer",
  });
  expect(devices.dashboardEntryIds.has("printer")).toBe(true);
  devices.devices[0].iface_name = "br_guest";
  expect(devices.devicesWithInterfaces.map((d) => d.iface_name)).toEqual([
    "br_guest",
  ]);
  delete devices.devices[0].iface_name;
  delete devices.devices[0].device_id;
  expect(devices.devicesWithInterfaces[0].icon).toEqual({
    t: "preset",
    name: "printer",
  });
  expect(devices.dashboardEntryIds.has("printer")).toBe(true);
  expect(devices.devicesWithInterfaces[0].iface_name).toBe("ld_sw.10");
  enrolled.bindings = [{ ...binding, lan_network_id: undefined }];
  expect(devices.devicesWithInterfaces[0].iface_name).toBeUndefined();
});

it("uses network IDs for assignment and maps only known IDs to service interfaces", async () => {
  vi.mocked(listLanNetworkChoices).mockResolvedValue([
    { id: "office", name: "LAN", vid: 1, iface_name: "br_lan" },
    { id: "guest", name: "LAN", vid: 3, iface_name: "eth2" },
  ]);
  const store = useLanNetworkStore();
  const status = await store.statusByIface({
    office: { t: "running" },
    unknown: { t: "failed" },
  });
  expect(store.idForIface("eth2")).toBe("guest");
  expect(store.idForIface("LAN")).toBeUndefined();
  expect(store.label("guest")).toBe("LAN · VID 3");
  expect([...status]).toEqual([["br_lan", { t: "running" }]]);
});

it("keeps an unassigned device editable without activating any MAC or IP binding", () => {
  const store = useEnrolledDeviceStore();
  const device = {
    id: "phone",
    mac: "02:00:00:00:00:01",
    name: "phone",
    ipv4: "10.0.0.2",
    tag_ids: [],
  };
  store.bindings = [device];
  expect(store.GET_BINDING_ID(device.mac)).toBe(device.id);
  expect(store.GET_BINDING(device.mac)).toBeUndefined();
  expect(store.GET_BINDING(device.ipv4)).toBeUndefined();
  store.bindings = [{ ...device, lan_network_id: "office" }];
  expect(store.GET_BINDING(device.ipv4)?.id).toBe(device.id);
});

it("shares pending and recent reads, then renews expired device lists", async () => {
  const load = vi
    .mocked(get_enrolled_devices)
    .mockReset()
    .mockResolvedValue([]);
  const store = useEnrolledDeviceStore();
  const now = vi.spyOn(Date, "now").mockReturnValue(1000);
  try {
    await Promise.all([store.UPDATE_INFO(), store.UPDATE_INFO()]);
    await store.UPDATE_INFO();
    expect(load).toHaveBeenCalledTimes(1);
    now.mockReturnValue(31_000);
    await store.UPDATE_INFO();
    expect(load).toHaveBeenCalledTimes(2);
    await store.UPDATE_INFO(true);
    expect(load).toHaveBeenCalledTimes(3);
  } finally {
    now.mockRestore();
  }
});

it("a delayed read cannot overwrite a refresh after deleting a device", async () => {
  const store = useEnrolledDeviceStore();
  const stale = [{ name: "NAS", mac: "02:00:00:00:00:01", tag_ids: [] }];
  store.bindings = stale;
  let finish!: () => void;
  vi.mocked(get_enrolled_devices)
    .mockReset()
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = () => resolve(stale);
        }),
    )
    .mockResolvedValueOnce([]);
  const earlier = store.UPDATE_INFO();
  await store.UPDATE_INFO(true);
  finish();
  await earlier;
  expect(store.bindings).toEqual([]);
  expect(store.loading).toBe(false);
});

it("shares tag reads and discards snapshots overtaken by a write", async () => {
  const store = useEnrolledDeviceStore();
  const initial = { id: "one", name: "NAS", color: "#123456", update_at: 1 };
  const added = { ...initial, id: "two", name: "Work" };
  let finish!: () => void;
  const load = vi
    .mocked(listDeviceTags)
    .mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finish = () => resolve([initial]);
        }),
    )
    .mockResolvedValueOnce([initial, added]);
  vi.mocked(createDeviceTag).mockResolvedValueOnce(added);
  const first = store.loadTags();
  const second = store.loadTags();
  expect(load).toHaveBeenCalledTimes(1);
  await store.createTag(added.name, added.color);
  expect(store.tagsById.get("two")).toEqual(added);
  finish();
  await Promise.all([first, second]);
  expect(load).toHaveBeenCalledTimes(2);
  expect(store.tags).toEqual([initial, added]);

  const renamed = { ...initial, name: "Home", update_at: 2 };
  vi.mocked(updateDeviceTag).mockResolvedValueOnce(renamed);
  await store.updateTag(renamed);
  expect(store.tagsById.get("one")?.name).toBe("Home");
  vi.mocked(deleteDeviceTag).mockResolvedValueOnce(undefined);
  vi.mocked(get_enrolled_devices).mockResolvedValueOnce([]);
  await store.deleteTag("one");
  expect(store.tags).toEqual([added]);
});
