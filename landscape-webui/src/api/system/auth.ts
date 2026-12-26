import type {
  AuthSessionInfo,
  AuthStatusResponse,
  InitAdminRequest,
  LoginInfo,
  LoginResult,
} from "@landscape-router/types/api/schemas";
import {
  getAuthStatus,
  initAdmin,
  loginHandler,
} from "@landscape-router/types/api/auth/auth";
import { getAuthSession } from "@landscape-router/types/api/system-config/system-config";

export {
  changePassword as change_password,
  resetLocalPassword as reset_local_password,
} from "@landscape-router/types/api/system-config/system-config";

export async function do_login(login: LoginInfo): Promise<LoginResult> {
  return loginHandler(login);
}

export async function get_auth_status(): Promise<AuthStatusResponse> {
  return getAuthStatus({ silent: true });
}

export async function do_init_admin(
  payload: InitAdminRequest,
): Promise<LoginResult> {
  return initAdmin(payload);
}

export async function get_auth_session(): Promise<AuthSessionInfo> {
  const data = await getAuthSession({ silent: true });
  if (
    (data?.mode !== "local" && data?.mode !== "temporary") ||
    !data.username ||
    !Array.isArray(data.targets) ||
    data.targets.some((target) => !target?.id || !target.username)
  ) {
    throw new Error("Invalid authentication session");
  }
  return data;
}
