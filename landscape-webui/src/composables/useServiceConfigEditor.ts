import { computed, shallowRef, watch, type Ref } from "vue";

// The parent network/interface already has a key even before its first service
// config exists. Only the service's own missing-config error enables creation.
export function useServiceConfigEditor<T extends object>(
  show: Ref<boolean>,
  read: (key: string) => Promise<T>,
  create: (config: T) => Promise<void>,
  update: (key: string, config: T) => Promise<void>,
  missingId: "dhcp.config_not_found" | "service.config_not_found",
) {
  const target = shallowRef<{ key: string; existing: boolean }>();
  const saving = shallowRef(false);
  const ready = computed(() => !!target.value && !saving.value);
  let revision = 0;
  watch(
    show,
    () => {
      revision++;
      target.value = undefined;
    },
    { flush: "sync" },
  );

  async function load(key: string) {
    const current = ++revision;
    target.value = undefined;
    let config: T | undefined;
    try {
      config = await read(key);
      if (!config) throw new Error("Missing service configuration");
    } catch (error) {
      if (current !== revision) return;
      if ((error as { error_id?: string } | null)?.error_id !== missingId)
        throw error;
    }
    if (current !== revision || !show.value) return;
    target.value = { key, existing: !!config };
    return { config };
  }

  async function save(config: T) {
    const request = target.value;
    if (!request || saving.value) return false;
    saving.value = true;
    try {
      if (request.existing) await update(request.key, config);
      else await create(config);
      if (target.value !== request) return false;
      target.value = undefined;
      return true;
    } catch (error) {
      // API errors already have a localized toast. Keep the same write intent
      // and draft until the user reloads or explicitly retries.
      if ((error as { error_id?: string } | null)?.error_id) return false;
      throw error;
    } finally {
      saving.value = false;
    }
  }

  return { load, save, ready };
}
