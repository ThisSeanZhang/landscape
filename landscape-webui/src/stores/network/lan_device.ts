import { get_lan_devices } from "@/api/network/lan_device";
import type { LanDeviceView } from "@landscape-router/types/api/schemas";
import type { LanClient } from "@/lib/network/lan";
import { defineStore } from "pinia";
import { computed, ref } from "vue";
import { useEnrolledDeviceStore } from "./enrolled_device";
import { useLanNetworkStore } from "./lan_network";

export const useLanDeviceStore = defineStore("lan_device", () => {
  const devices = ref<LanDeviceView[]>([]);
  const enrolled = useEnrolledDeviceStore();
  const networks = useLanNetworkStore();

  // An enrolled device can be in the directory before its first observation.
  // Keep the raw records intact and never add a second row for a binding.
  const devicesWithInterfaces = computed<LanClient[]>(() => {
    const ifaceByLan = new Map(
      networks.networks.map((n) => [n.id, n.iface_name]),
    );
    const byId = new Map(enrolled.bindings.map((b) => [b.id, b]));
    return devices.value.map((device) => {
      const id = device.device_id ?? enrolled.GET_BINDING_ID(device.mac);
      const binding = id ? byId.get(id) : undefined;
      if (!binding) return device;
      const lan = binding.lan_network_id;
      return {
        ...device,
        device_id: binding.id,
        iface_name:
          device.iface_name || (lan ? ifaceByLan.get(lan) : undefined),
        fake_name: binding.fake_name,
        icon: binding.icon,
        tag_ids: binding.tag_ids,
        show_in_topology: binding.show_in_topology,
      };
    });
  });

  const dashboardEntryIds = computed(
    () =>
      new Set(
        devicesWithInterfaces.value
          .filter((d) => d.show_in_topology)
          .map((d) => d.entry_id),
      ),
  );

  async function UPDATE_INFO() {
    devices.value = await get_lan_devices();
  }

  function GET_DEVICE_BY_MAC(mac?: string): LanDeviceView | undefined {
    if (!mac) return undefined;
    return devices.value.find((device) => device.mac === mac);
  }

  return {
    devices,
    devicesWithInterfaces,
    dashboardEntryIds,
    UPDATE_INFO,
    GET_DEVICE_BY_MAC,
  };
});
