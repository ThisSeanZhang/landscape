<script setup lang="ts">
import { ref } from "vue";
import { do_login } from "@/api/system/auth";
import type { LoginInfo } from "@landscape-router/types/api/schemas";
import { useRouter, useRoute } from "vue-router";
import { useMessage } from "naive-ui";

import CopyRight from "@/components/common/CopyRight.vue";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const login_info = ref<LoginInfo>({ username: "", password: "" });

const router = useRouter();
const route = useRoute();
const frontEndStore = useFrontEndStore();
const message = useMessage();

async function login() {
  localStorage.removeItem(LANDSCAPE_TOKEN_KEY);
  let result = await do_login(login_info.value);
  if (result.success) {
    localStorage.setItem(LANDSCAPE_TOKEN_KEY, result.token);
  }
  frontEndStore.INSERT_USERNAME(login_info.value.username);
  let redirect = (history.state?.redirect as string) || "/";
  if (redirect === "/login") {
    redirect = "/";
  }
  router.push({
    path: redirect,
  });
  message.success(t("config.welcome", { username: login_info.value.username }));
}
</script>

<template>
  <n-layout
    class="login-layout"
    content-style="display: flex; flex-direction: column"
  >
    <n-layout-header class="login-header">Landscape</n-layout-header>
    <main class="login-content">
      <n-card :title="t('common.login')" style="max-width: 400px">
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
        <n-button type="primary" block secondary strong @click="login">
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
.login-content .n-card {
  margin: auto;
}
</style>
