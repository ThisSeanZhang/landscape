import { computed, ref } from "vue";
import { defineStore } from "pinia";
import { listLanNetworkChoices } from "@landscape-router/types/api/route-lan/route-lan";
import type {
  LanNetworkChoice,
  ServiceStatus,
} from "@landscape-router/types/api/schemas";

export const useLanNetworkStore = defineStore("lan_network", () => {
  const networks = ref<LanNetworkChoice[]>([]);
  let pending: Promise<void> | undefined;
  let loaded = false;

  function load(refresh = false): Promise<void> {
    if (pending) return pending;
    if (loaded && !refresh) return Promise.resolve();
    pending = listLanNetworkChoices()
      .then((data) => {
        networks.value = data;
        loaded = true;
      })
      .finally(() => {
        pending = undefined;
      });
    return pending;
  }

  const options = computed(() =>
    networks.value.map(({ id, name, vid, iface_name }) => ({
      value: id,
      label: !vid
        ? name && name !== iface_name
          ? name + " · " + iface_name
          : iface_name
        : name
          ? `${name} · VID ${vid}`
          : `VID ${vid}`,
    })),
  );
  function label(id?: string | null) {
    return options.value.find((option) => option.value === id)?.label;
  }
  function idForIface(name?: string) {
    return networks.value.find((network) => network.iface_name === name)?.id;
  }

  // Resolve service UUIDs against the latest SVI names after a VID change.
  async function statusByIface(status: Record<string, ServiceStatus>) {
    if (pending) await pending;
    else await load();
    const result = new Map<string, ServiceStatus>();
    for (const network of networks.value) {
      if (status[network.id])
        result.set(network.iface_name, status[network.id]);
    }
    return result;
  }
  return { networks, options, load, label, idForIface, statusByIface };
});
