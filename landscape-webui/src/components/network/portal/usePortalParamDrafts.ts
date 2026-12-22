import { ref, watch, type Ref } from "vue";

export function usePortalParamDrafts(
  selection: Ref<string | null>,
  templatePrefix: string,
) {
  const params = ref<Record<string, string>>({});
  const paramsBySelection = ref<Record<string, Record<string, string>>>({});
  let hydrating = false;

  watch(
    selection,
    (next, prev) => {
      if (hydrating) return;
      if (prev && !prev.startsWith(templatePrefix)) {
        paramsBySelection.value[prev] = { ...params.value };
      }
      if (next && !next.startsWith(templatePrefix)) {
        params.value = { ...(paramsBySelection.value[next] ?? {}) };
      } else {
        params.value = {};
      }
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
