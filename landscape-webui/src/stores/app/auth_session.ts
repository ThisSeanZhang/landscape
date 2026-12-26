import { defineStore } from "pinia";
import { ref, shallowRef } from "vue";
import type { AuthSessionInfo } from "@landscape-router/types/api/schemas";
import { get_auth_session } from "@/api/system/auth";

// The server determines the mode and eligible accounts. Never persist either.
export const useAuthSessionStore = defineStore("auth_session", () => {
  const session = shallowRef<AuthSessionInfo | null>(null);
  const loading = ref(false);
  let revision = 0;

  function reset() {
    revision++;
    session.value = null;
    loading.value = false;
  }

  async function load() {
    reset();
    const request = revision;
    loading.value = true;
    try {
      const current = await get_auth_session();
      if (request === revision) session.value = current;
    } catch {
      // A failed lookup must leave both password actions unavailable.
    } finally {
      if (request === revision) loading.value = false;
    }
  }

  return { session, loading, load, reset };
});
