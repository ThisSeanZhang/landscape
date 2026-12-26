import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import { usePtyStore } from "@/stores/app/pty";
import { useContainerShellStore } from "@/stores/container/container_shell";
import { ref } from "vue";

// Changes on login/logout, never on a normal bearer token refresh.
export const sessionRevision = ref(0);

export function invalidateSession() {
  sessionRevision.value++;
  usePtyStore().resetSession();
  useContainerShellStore().closeAllSessions();
}

export function clearAuthSession() {
  localStorage.removeItem(LANDSCAPE_TOKEN_KEY);
  invalidateSession();
}

export function saveLoginToken(token: string) {
  // A concurrent login in another tab may have completed during this request.
  // A remove/add pair lets other tabs distinguish login from token renewal.
  localStorage.removeItem(LANDSCAPE_TOKEN_KEY);
  localStorage.setItem(LANDSCAPE_TOKEN_KEY, token);
}
