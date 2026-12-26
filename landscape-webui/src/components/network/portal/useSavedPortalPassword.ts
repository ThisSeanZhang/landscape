import { computed, ref, watch, type Ref } from "vue";
import type { WanLinkPortalConfig } from "@landscape-router/types/api/schemas";

export function useSavedPortalPassword(
  selection: Ref<string | null>,
  username: Ref<string>,
) {
  const saved = ref<{ profileId: string | null; username: string } | null>(
    null,
  );
  const clearPassword = ref(false);
  const sameCredentialBinding = computed(
    () =>
      saved.value !== null &&
      selection.value === saved.value.profileId &&
      username.value === saved.value.username,
  );
  const canKeepSavedPassword = computed(
    () => sameCredentialBinding.value && !clearPassword.value,
  );

  function resetSavedPassword(portal: WanLinkPortalConfig) {
    clearPassword.value = false;
    saved.value = portal.credentials?.has_password
      ? {
          profileId: portal.profile_id ?? null,
          username: portal.credentials.username ?? "",
        }
      : null;
  }

  watch(
    sameCredentialBinding,
    (same) => {
      if (!same) clearPassword.value = false;
    },
    { flush: "sync" },
  );
  return {
    clearPassword,
    sameCredentialBinding,
    canKeepSavedPassword,
    resetSavedPassword,
  };
}
