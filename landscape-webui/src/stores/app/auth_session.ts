import { defineStore } from "pinia";
import { ref, shallowRef } from "vue";
import { isAxiosError } from "axios";
import type { AuthSessionInfo } from "@landscape-router/types/api/schemas";
import { get_auth_session } from "@/api/system/auth";

// The server determines the mode and eligible accounts. Never persist either.
export const useAuthSessionStore = defineStore("auth_session", () => {
  const session = shallowRef<AuthSessionInfo | null>(null);
  const loading = ref(false);
  const checking = ref(false);
  let revision = 0;

  function reset() {
    revision++;
    session.value = null;
    loading.value = false;
    checking.value = false;
  }

  function requirePasswordChange(username: string) {
    reset();
    // Only local sign-ins can receive this restricted grant.
    session.value = {
      mode: "local",
      username,
      must_change_password: true,
      targets: [],
    };
  }

  // A restored login must be checked before mounting the management UI.
  // Retrying a failed check keeps the gate closed until the lookup succeeds.
  async function load(verify = checking.value) {
    reset();
    const request = revision;
    checking.value = verify;
    loading.value = true;
    try {
      const current = await get_auth_session();
      if (request !== revision) return;
      session.value = current;
      checking.value = false;
    } catch (error) {
      // Older servers lack the session endpoint and do not issue restricted logins.
      if (
        request === revision &&
        isAxiosError(error) &&
        error.response?.status === 404
      ) {
        checking.value = false;
      }
    } finally {
      if (request === revision) loading.value = false;
    }
  }

  return { session, loading, checking, requirePasswordChange, load, reset };
});
