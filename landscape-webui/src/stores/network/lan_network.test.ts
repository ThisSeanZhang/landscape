import { createPinia, setActivePinia } from "pinia";
import { beforeEach, expect, it, vi } from "vitest";
import { listLanNetworkChoices } from "@landscape-router/types/api/route-lan/route-lan";
import { useLanNetworkStore } from "./lan_network";
import { useEnrolledDeviceStore } from "./enrolled_device";

vi.mock("@landscape-router/types/api/route-lan/route-lan", () => ({
  listLanNetworkChoices: vi.fn(),
}));
vi.mock("@/stores/app/front_end_config", () => ({
  useFrontEndStore: () => ({ presentation_mode: false }),
}));
vi.mock("@/api/network/enrolled_device", () => ({
  get_enrolled_devices: vi.fn(),
}));

beforeEach(() => setActivePinia(createPinia()));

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
    tag: [],
  };
  store.bindings = [device];
  expect(store.GET_BINDING_ID(device.mac)).toBe(device.id);
  expect(store.GET_BINDING(device.mac)).toBeUndefined();
  expect(store.GET_BINDING(device.ipv4)).toBeUndefined();
  store.bindings = [{ ...device, lan_network_id: "office" }];
  expect(store.GET_BINDING(device.ipv4)?.id).toBe(device.id);
});
