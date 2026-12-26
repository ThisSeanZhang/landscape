import { ref, watch, type Ref } from "vue";

export function usePortalParamDrafts(selection: Ref<string | null>) {
  const params = ref<Record<string, string>>({});
  const paramsBySelection = ref<Record<string, Record<string, string>>>({});
  let hydrating = false;

  watch(
    selection,
    (next, prev) => {
      if (hydrating) return;
      if (prev) {
        paramsBySelection.value[prev] = { ...params.value };
      }
      params.value = next ? { ...paramsBySelection.value[next] } : {};
    },
    { flush: "sync" },
  );

  function hydrateSelection(
    profileId: string | null,
    initialParams?: Record<string, string> | null,
  ) {
    hydrating = true;
    try {
      paramsBySelection.value = profileId
        ? { [profileId]: { ...(initialParams ?? {}) } }
        : {};
      params.value = profileId ? { ...(initialParams ?? {}) } : {};
      selection.value = profileId;
    } finally {
      hydrating = false;
    }
  }

  return { params, hydrateSelection };
}
