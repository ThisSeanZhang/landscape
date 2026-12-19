import { get_lan_devices } from "@/api/network/lan_device";
import type { LanDeviceView } from "@landscape-router/types/api/schemas";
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
  const devicesWithInterfaces = computed(() => {
    const ifaceByLan = new Map(
      networks.networks.map((n) => [n.id, n.iface_name]),
    );
    const lanByDevice = new Map(
      enrolled.bindings.map((b) => [b.id, b.lan_network_id]),
    );
    return devices.value.map((device) => {
      if (device.iface_name) return device;
      const lan = device.device_id
        ? lanByDevice.get(device.device_id)
        : enrolled.GET_BINDING(device.mac)?.lan_network_id;
      const iface = lan && ifaceByLan.get(lan);
      return iface ? { ...device, iface_name: iface } : device;
    });
  });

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
    UPDATE_INFO,
    GET_DEVICE_BY_MAC,
  };
});
