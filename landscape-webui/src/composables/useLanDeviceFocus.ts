import { computed, watch } from "vue";
import { useLanDeviceStore } from "@/stores/network/lan_device";
import { useRouteFocus } from "./useRouteFocus";

// The directory assigns a new entry UUID when it is rebuilt. Resolve the
// persistent enrollment UUID against the current snapshot, including groups.
export function useLanDeviceFocus(
  ready: () => boolean,
  otherKeys: string[] = [],
) {
  const store = useLanDeviceStore();
  const focus = useRouteFocus(["device_id", "entry", ...otherKeys]);
  const byDevice = computed(() => focus.key.value === "device_id");
  const key = computed(() => (byDevice.value ? "entry" : focus.key.value));
  const id = computed(() => {
    if (!byDevice.value) return focus.id.value;
    const target = focus.id.value;
    return store.devicesWithInterfaces.find(
      (device) => device.device_id === target,
    )?.entry_id;
  });
  watch(
    [ready, byDevice, id],
    ([loaded, enrolled, entry]) => {
      if (loaded && enrolled && !entry) focus.missing();
    },
    { immediate: true },
  );
  return { ...focus, key, id };
}
