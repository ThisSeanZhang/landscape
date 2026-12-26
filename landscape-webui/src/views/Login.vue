<script setup lang="ts">
import { onMounted, ref, watch } from "vue";
import { isAxiosError } from "axios";
import { do_init_admin, do_login, get_auth_status } from "@/api/system/auth";
import type {
  InitAdminRequest,
  LoginInfo,
  LoginResult,
} from "@landscape-router/types/api/schemas";
import { useRouter } from "vue-router";
import { useMessage } from "naive-ui";

import PasswordConfigCard from "@/components/config/PasswordConfigCard.vue";
import { useAuthSessionStore } from "@/stores/app/auth_session";
import CopyRight from "@/components/common/CopyRight.vue";
import { passwordError, validUsername } from "@/lib/system/credentials";
import { clearAuthSession, saveLoginToken } from "@/lib/system/session";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const login_info = ref<LoginInfo>({ username: "", password: "" });
const init_info = ref<InitAdminRequest>({
  username: "root",
  nickname: "Administrator",
  password: "",
  confirm_password: "",
});
const authView = ref<"loading" | "error" | "init" | "login">("loading");
const submitting = ref(false);

const router = useRouter();
const auth = useAuthSessionStore();
const frontEndStore = useFrontEndStore();
const message = useMessage();

async function checkStatus() {
  authView.value = "loading";
  try {
    const status = await get_auth_status();
    if (typeof status?.need_init !== "boolean") {
      authView.value = "error";
      return;
    }
    authView.value = status.need_init ? "init" : "login";
  } catch (err) {
    // Earlier servers do not expose the status endpoint.
    authView.value =
      isAxiosError(err) && err.response?.status === 404 ? "login" : "error";
  }
}

onMounted(() => {
  if (auth.session?.must_change_password || auth.checking) {
    authView.value = "login";
    return;
  }
  void checkStatus();
});

function openConsole() {
  const redirect = (history.state?.redirect as string) || "/";
  void router.push(redirect === "/login" ? "/" : redirect);
}

watch(
  () => auth.checking,
  (checking, wasChecking) => {
    if (
      wasChecking &&
      !checking &&
      auth.session &&
      !auth.session.must_change_password
    ) {
      openConsole();
    }
  },
);

function finishAuth(result: LoginResult) {
  if (!result.success) return;
  saveLoginToken(result.token);
  login_info.value.password = "";
  if (result.must_change_password) {
    auth.requirePasswordChange(login_info.value.username);
    return;
  }
  const displayName = result.nickname || "Administrator";
  frontEndStore.INSERT_USERNAME(displayName);
  openConsole();
  message.success(t("config.welcome", { username: displayName }));
}

async function login() {
  if (submitting.value) return;
  if (!validUsername(login_info.value.username)) {
    message.warning(t("config.username_required"));
    return;
  }
  const pwdError = passwordError(login_info.value.password, false);
  if (pwdError) {
    message.warning(t(pwdError));
    return;
  }
  submitting.value = true;
  try {
    clearAuthSession();
    const result = await do_login(login_info.value);
    finishAuth(result);
  } catch (err) {
    // The axios interceptor only reports errors with an API response.
    if (isAxiosError(err) && !err.response) {
      message.error(t("config.auth_request_failed"));
    }
  } finally {
    submitting.value = false;
  }
}

async function initAdminAccount() {
  if (submitting.value) return;
  const username = init_info.value.username.trim();
  if (!validUsername(username)) {
    message.warning(t("config.username_required"));
    return;
  }
  const pwdError = passwordError(init_info.value.password, true);
  if (pwdError) {
    message.warning(t(pwdError));
    return;
  }
  if (init_info.value.password !== init_info.value.confirm_password) {
    message.warning(t("config.password_mismatch"));
    return;
  }

  submitting.value = true;
  try {
    clearAuthSession();
    const nickname = init_info.value.nickname?.trim();
    const result = await do_init_admin({
      username,
      nickname: nickname ? nickname : undefined,
      password: init_info.value.password,
      confirm_password: init_info.value.confirm_password,
    });
    finishAuth(result);
  } catch (err: any) {
    // If another tab or CLI initialized the account first, switch back to Login
    if (
      err?.error_id === "auth.init_not_available" ||
      err?.response?.status === 404
    ) {
      authView.value = "login";
    } else if (isAxiosError(err)) {
      message.error(t("config.auth_request_failed"));
      // Setup may have committed even if the proxy returned an error page.
      await checkStatus();
    }
  } finally {
    submitting.value = false;
  }
}
</script>

<template>
  <n-layout
    class="login-layout"
    content-style="display: flex; flex-direction: column"
  >
    <n-layout-header class="login-header">Landscape</n-layout-header>
    <main class="login-content">
      <PasswordConfigCard
        v-if="auth.session?.must_change_password || auth.checking"
        style="max-width: 460px"
        standalone
      />
      <n-spin v-else-if="authView === 'loading'" class="login-spin" />
      <n-card v-else-if="authView === 'error'" style="max-width: 400px">
        <p role="alert">{{ t("config.auth_status_failed") }}</p>
        <n-button type="primary" block @click="checkStatus">
          {{ t("common.retry") }}
        </n-button>
      </n-card>
      <n-card
        v-else-if="authView === 'init'"
        :title="t('config.init_admin_title')"
        style="max-width: 440px"
      >
        <n-text depth="3" style="display: block; margin-bottom: 16px">
          {{ t("config.init_admin_desc") }}
        </n-text>
        <n-form>
          <n-form-item-row :label="t('common.username')">
            <n-input
              v-model:value="init_info.username"
              :placeholder="t('config.username_placeholder')"
            />
          </n-form-item-row>
          <n-form-item-row :label="t('config.nickname')">
            <n-input
              v-model:value="init_info.nickname"
              :placeholder="t('config.nickname_placeholder')"
            />
          </n-form-item-row>
          <n-form-item-row :label="t('common.password')">
            <n-input
              type="password"
              show-password-on="click"
              v-model:value="init_info.password"
              :placeholder="t('config.new_password_placeholder')"
            />
          </n-form-item-row>
          <n-form-item-row :label="t('config.confirm_password_short')">
            <n-input
              type="password"
              show-password-on="click"
              @keyup.enter="initAdminAccount()"
              v-model:value="init_info.confirm_password"
              :placeholder="t('config.confirm_password_placeholder')"
            />
          </n-form-item-row>
        </n-form>
        <n-button
          type="primary"
          block
          secondary
          strong
          :loading="submitting"
          @click="initAdminAccount"
        >
          {{ t("config.init_admin_submit") }}
        </n-button>
      </n-card>
      <n-card v-else :title="t('common.login')" style="max-width: 400px">
        <n-form>
          <n-form-item-row :label="t('common.username')">
            <n-input v-model:value="login_info.username" />
          </n-form-item-row>
          <n-form-item-row :label="t('common.password')">
            <n-input
              type="password"
              show-password-on="click"
              @keyup.enter="login()"
              v-model:value="login_info.password"
            />
          </n-form-item-row>
        </n-form>
        <n-button
          type="primary"
          block
          secondary
          strong
          :loading="submitting"
          @click="login"
        >
          {{ t("common.login") }}
        </n-button>
      </n-card>
    </main>
    <n-layout-footer class="login-footer">
      <CopyRight />
    </n-layout-footer>
  </n-layout>
</template>

<style scoped>
.login-layout {
  height: 100%;
}
.login-header,
.login-footer {
  display: flex;
  flex: none;
  align-items: center;
  min-height: 24px;
}
.login-header {
  padding-inline: 10px;
}
.login-content {
  display: flex;
  flex: 1;
  min-height: 0;
  overflow: auto;
}
.login-content .n-card,
.login-spin {
  margin: auto;
}
</style>
