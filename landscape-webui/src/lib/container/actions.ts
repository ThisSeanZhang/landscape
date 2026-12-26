import type { ContainerInspect } from "@landscape-router/types/api/schemas";
import { computed, ref, watch, type Ref, type WatchSource } from "vue";

export function containerDisplayName(
  container?: {
    display_name?: string | null;
    config?: { name?: string | null } | null;
  } | null,
): string {
  const display = container?.display_name?.trim();
  if (display) return display;
  return container?.config?.name ?? "";
}

export function useInspection(
  show: Ref<boolean>,
  selected: () => string | null,
  inspect_container: (id: string) => Promise<ContainerInspect>,
) {
  const loading = ref(false);
  const resetting = ref(false);
  const data = ref<ContainerInspect | null>(null);

  const generation = ref(0);
  const confirmation = ref<{
    id: string;
    name: string;
    restart: boolean;
  } | null>(null);
  const canReset = computed(
    () =>
      !!selected() &&
      data.value?.container.id === selected() &&
      !loading.value &&
      !resetting.value,
  );

  async function loadInspect() {
    const id = selected();
    const request = ++generation.value;
    data.value = null;
    confirmation.value = null;
    loading.value = false;
    if (!id || !show.value) return;
    loading.value = true;
    try {
      const result = await inspect_container(id);
      if (
        request === generation.value &&
        selected() === id &&
        result.container.id === id
      )
        data.value = result;
    } finally {
      if (request === generation.value) loading.value = false;
    }
  }

  watch([show, selected], loadInspect, { immediate: true, flush: "sync" });

  function confirmReset(visible: boolean) {
    const loaded = data.value;
    if (visible && canReset.value && loaded?.container.id) {
      confirmation.value = {
        id: loaded.container.id,
        name: containerDisplayName(loaded.container),
        // Immediate restart depends on runtime state independently of boot policy.
        restart: loaded.runtime.status === "running",
      };
    }
  }

  return {
    data,
    loading,
    resetting,
    generation,
    confirmation,
    canReset,
    loadInspect,
    confirmReset,
  };
}

export function usePullCredentials(scope: WatchSource[]) {
  const pullUsername = ref("");
  const pullPassword = ref("");
  watch(
    scope,
    () => {
      pullUsername.value = "";
      pullPassword.value = "";
    },
    { flush: "sync" },
  );
  return { pullUsername, pullPassword };
}

const MIB = 1024 * 1024;

export function mountSizeMiB(bytes?: number) {
  return bytes == null ? null : Math.max(1, Math.round(bytes / MIB));
}

export function mountSizeBytes(mib: number | null, original?: number) {
  if (mib === mountSizeMiB(original)) return original;
  return mib != null && mib > 0 ? Math.round(mib * MIB) : undefined;
}
