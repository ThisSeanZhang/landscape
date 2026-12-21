import type { ServiceStatus } from "@landscape-router/types/api/schemas";
import { defineStore } from "pinia";
import { computed, ref } from "vue";

export function defineInterfaceStatusStore<Id extends string>(
  id: Id,
  fetchStatus: () => Promise<Map<string, ServiceStatus>>,
) {
  return defineStore(id, () => {
    const status = ref(new Map<string, ServiceStatus>());

    const loadState = ref<"pending" | "ready" | "failed">("pending");
    let latestRequest = 0;

    async function UPDATE_INFO() {
      const id = ++latestRequest;
      try {
        const result = await fetchStatus();
        if (id !== latestRequest) return;
        status.value = result;
        loadState.value = "ready";
      } catch (error) {
        if (id !== latestRequest) return;
        loadState.value = "failed";
        throw error;
      }
    }

    function GET_STATUS_BY_IFACE_NAME(name: string) {
      return computed(() => status.value.get(name));
    }

    return { UPDATE_INFO, GET_STATUS_BY_IFACE_NAME, loadState, status };
  });
}
