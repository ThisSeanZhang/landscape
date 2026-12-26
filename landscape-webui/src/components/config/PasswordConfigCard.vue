<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useMessage } from "naive-ui";
import { isAxiosError } from "axios";
import { useI18n } from "vue-i18n";
import { change_password, reset_local_password } from "@/api/system/auth";
import { useRouter } from "vue-router";
import { passwordError } from "@/lib/system/credentials";
import { clearAuthSession } from "@/lib/system/session";
import { useAuthSessionStore } from "@/stores/app/auth_session";
import { useFrontEndStore } from "@/stores/app/front_end_config";

defineProps<{ standalone?: boolean }>();

const { t } = useI18n();
const message = useMessage();
const router = useRouter();
const auth = useAuthSessionStore();
const frontEnd = useFrontEndStore();
const loading = ref(false);
const temporary = computed(() => auth.session?.mode === "temporary");
const targets = computed(() => auth.session?.targets ?? []);
const selectionHidden = computed(
  () =>
    temporary.value && targets.value.length > 1 && frontEnd.presentation_mode,
);
const selectedId = ref<string | null>(null);
const target = computed(() =>
  targets.value.length === 1
    ? targets.value[0]
    : targets.value.find((item) => item.id === selectedId.value),
);
const options = computed(() =>
  targets.value.map(({ id, username }) => ({
    label: frontEnd.MASK_INFO(username),
    value: id,
  })),
);

function emptyForm() {
  return { current_password: "", new_password: "", confirm_password: "" };
}
const form = ref(emptyForm());

watch(
  () => auth.session,
  () => {
    selectedId.value = null;
    form.value = emptyForm();
    loading.value = false;
  },
  { flush: "sync" },
);

function logout() {
  clearAuthSession();
  void router.replace("/login");
}

async function handleSubmit() {
  const session = auth.session;
  if (!session || loading.value || selectionHidden.value) return;
  const user = target.value;
  if (session.mode === "temporary" && !user) {
    message.warning(t("config.choose_local_admin"));
    return;
  }
  if (!form.value.current_password) {
    message.warning(
      t(
        temporary.value
          ? "config.temporary_password_placeholder"
          : "config.current_password_required",
      ),
    );
    return;
  }
  const pwdError = passwordError(form.value.new_password, true);
  if (pwdError) {
    message.warning(t(pwdError));
    return;
  }
  if (form.value.new_password !== form.value.confirm_password) {
    message.warning(t("config.password_mismatch"));
    return;
  }
  if (form.value.new_password === form.value.current_password) {
    message.warning(
      t(
        temporary.value
          ? "config.password_same_as_temporary"
          : "config.password_same_as_old",
      ),
    );
    return;
  }

  loading.value = true;
  try {
    if (session.mode === "temporary" && user) {
      await reset_local_password({ ...form.value, user_id: user.id });
      if (auth.session !== session) return;
      message.success(
        t("config.local_reset_success", {
          username: frontEnd.MASK_INFO(user.username),
        }),
      );
      form.value = emptyForm();
      selectedId.value = null;
    } else {
      await change_password({ ...form.value });
      if (auth.session !== session) return;
      message.success(t("config.password_change_success"));
      form.value = emptyForm();
      logout();
    }
  } catch (error: any) {
    if (auth.session !== session) return;
    if (
      error?.error_id === "auth.reset_target_unavailable" ||
      error?.error_id === "auth.temporary_login_required"
    ) {
      await auth.load();
    } else if (isAxiosError(error) || (!error?.message && !error?.error_id)) {
      message.error(t("config.save_failed"));
    }
  } finally {
    if (auth.session === session) loading.value = false;
  }
}
</script>

<template>
  <n-card
    :title="
      t(temporary ? 'config.reset_local_password' : 'config.password_title')
    "
    segmented
    id="password-config"
  >
    <n-spin v-if="auth.loading" size="small" />
    <n-flex v-else-if="!auth.session" align="center">
      <n-text type="warning">{{ t("config.session_load_failed") }}</n-text>
      <n-button size="small" @click="auth.load()">{{
        t("common.retry")
      }}</n-button>
    </n-flex>
    <template v-else>
      <n-alert
        v-if="auth.session.must_change_password"
        type="warning"
        class="account"
      >
        {{ t("config.password_change_required") }}
      </n-alert>
      <n-flex align="center" class="account">
        <n-text depth="3">{{ t("config.auth_method") }}</n-text>
        <n-tag size="small" :type="temporary ? 'warning' : 'success'">
          {{ t("config.auth_" + auth.session.mode) }}
        </n-tag>
        <bdi>{{ frontEnd.MASK_INFO(auth.session.username) }}</bdi>
      </n-flex>
      <n-alert v-if="temporary && !targets.length" type="warning">
        {{ t("config.no_local_admin") }}
        <n-button text @click="auth.load()">{{ t("common.refresh") }}</n-button>
      </n-alert>
      <template v-else>
        <n-text v-if="temporary" depth="3" class="recovery-help">
          {{ t("config.temporary_recovery") }}
        </n-text>
        <n-form
          :label-placement="standalone ? 'top' : 'left'"
          :label-width="standalone ? undefined : 160"
          :disabled="loading"
        >
          <n-form-item v-if="temporary" :label="t('config.local_admin')">
            <bdi v-if="targets.length === 1">{{
              frontEnd.MASK_INFO(targets[0].username)
            }}</bdi>
            <n-text v-else-if="selectionHidden" type="warning">
              {{ t("config.unmask_admins") }}
            </n-text>
            <n-select
              v-else
              v-model:value="selectedId"
              :options="options"
              :placeholder="t('config.choose_local_admin')"
            />
          </n-form-item>
          <n-form-item
            :label="
              t(
                temporary
                  ? 'config.temporary_password'
                  : 'config.current_password',
              )
            "
          >
            <n-input
              type="password"
              show-password-on="click"
              v-model:value="form.current_password"
              :placeholder="
                t(
                  temporary
                    ? 'config.temporary_password_placeholder'
                    : 'config.current_password_placeholder',
                )
              "
            />
          </n-form-item>
          <n-form-item :label="t('config.new_password')">
            <n-input
              type="password"
              show-password-on="click"
              v-model:value="form.new_password"
              :placeholder="t('config.new_password_placeholder')"
            />
          </n-form-item>
          <n-form-item :label="t('config.confirm_password')">
            <n-input
              type="password"
              show-password-on="click"
              v-model:value="form.confirm_password"
              :placeholder="t('config.confirm_password_placeholder')"
              @keyup.enter="handleSubmit"
            />
          </n-form-item>
        </n-form>
        <n-button
          :type="standalone ? 'primary' : 'warning'"
          :block="standalone"
          :loading="loading"
          :disabled="selectionHidden || (temporary && !target)"
          @click="handleSubmit"
        >
          {{
            t(
              temporary
                ? "config.reset_local_password"
                : "config.change_password",
            )
          }}
        </n-button>
      </template>
    </template>
    <n-button v-if="standalone" text block class="logout" @click="logout">
      {{ t("common.logout") }}
    </n-button>
  </n-card>
</template>

<style scoped>
.account,
.recovery-help {
  margin-bottom: 16px;
}
.recovery-help {
  display: block;
}
.logout {
  margin-top: 16px;
}
bdi {
  overflow-wrap: anywhere;
  font-weight: 600;
}
</style>
