<script setup lang="ts">
import { useRouteFocus, useListFocus } from "@/composables/useRouteFocus";
import { computed, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";
import { useMessage } from "naive-ui";
import { WiredIcon } from "@/icons";
import type {
  DiffservMode,
  WanLinkShaperConfig,
} from "@landscape-router/types/api/schemas";
import {
  createWanShaper,
  deleteWanShaper,
  listWanShapers,
  updateWanShaper,
} from "@landscape-router/types/api/wan-shaper/wan-shaper";
import { get_all_wan_links } from "@/api/network/services/wan_link";
import { link_label, type WanLink } from "@/lib/network/wan/wan_link";

const { t } = useI18n();
const message = useMessage();

interface ShaperForm {
  id?: string;
  update_at?: number;
  link_id: string;
  enable: boolean;
  egress_kbps: number | null;
  diffserv: DiffservMode;
  overhead: number | null;
  mpu: number | null;
  wash: boolean;
  ack_filter: boolean;
  name: string;
}

const loading = ref(false);
const links = ref<WanLink[]>([]);
const forms = ref<ShaperForm[]>([]);
const focus = useListFocus(forms, (form) => form.link_id, "shaper", {
  focus: useRouteFocus(["flow_id", "shaper"]),
});
const saving = ref<Record<string, boolean>>({});

const MAX_EGRESS_KBPS = 10_000_000;
const OVERHEAD_MIN = -64;
const OVERHEAD_MAX = 256;
const MAX_MPU = 256;

const diffserv_options = computed<{ label: string; value: DiffservMode }[]>(
  () => [
    { label: t("flow.shaper.diffserv4"), value: "diffserv4" },
    { label: t("flow.shaper.best_effort"), value: "best_effort" },
  ],
);

function default_form(link_id: string): ShaperForm {
  return {
    link_id,
    enable: false,
    egress_kbps: null,
    diffserv: "diffserv4",
    overhead: null,
    mpu: null,
    wash: false,
    ack_filter: false,
    name: "",
  };
}

function build_form(link_id: string, config?: WanLinkShaperConfig): ShaperForm {
  if (!config) {
    return default_form(link_id);
  }
  return {
    id: config.id,
    update_at: config.update_at,
    link_id,
    enable: config.enable ?? false,
    egress_kbps: config.egress_kbps ?? null,
    diffserv: config.diffserv ?? "diffserv4",
    overhead: config.overhead ?? null,
    mpu: config.mpu ?? null,
    wash: config.wash ?? false,
    ack_filter: config.ack_filter ?? false,
    name: config.name ?? "",
  };
}

async function reload() {
  loading.value = true;
  try {
    const [all_links, all_shapers] = await Promise.all([
      get_all_wan_links(),
      listWanShapers(),
    ]);
    links.value = all_links;
    const by_link = new Map(
      (all_shapers ?? []).map((shaper) => [shaper.link_id, shaper]),
    );
    forms.value = all_links.map((link) =>
      build_form(link.id, by_link.get(link.id)),
    );
  } finally {
    loading.value = false;
  }
}

async function save(form: ShaperForm) {
  if (form.enable && (!form.egress_kbps || form.egress_kbps <= 0)) {
    message.warning(t("flow.shaper.rate_required"));
    return;
  }

  const base = {
    link_id: form.link_id,
    enable: form.enable,
    egress_kbps: form.egress_kbps ?? 0,
    diffserv: form.diffserv,
    overhead: form.overhead,
    mpu: form.mpu,
    wash: form.wash,
    ack_filter: form.ack_filter,
    name: form.name,
  };

  saving.value[form.link_id] = true;
  try {
    const saved =
      form.id && form.update_at !== undefined
        ? await updateWanShaper(form.id, {
            ...base,
            id: form.id,
            update_at: form.update_at,
          })
        : await createWanShaper(base);
    form.id = saved.id;
    form.update_at = saved.update_at;
    message.success(t("flow.shaper.saved"));
  } catch {
    // The axios interceptor already surfaces the error toast.
  } finally {
    saving.value[form.link_id] = false;
  }
}

async function remove(form: ShaperForm) {
  if (!form.id) return;
  try {
    await deleteWanShaper(form.id);
    message.success(t("flow.shaper.deleted"));
    await reload();
  } catch {
    // The axios interceptor already surfaces the error toast.
  }
}

onMounted(reload);
</script>

<template>
  <n-flex vertical :size="12">
    <n-alert type="info" :bordered="false">
      {{ t("flow.shaper.description") }}
    </n-alert>
    <n-spin :show="loading">
      <n-empty
        v-if="!loading && forms.length === 0"
        :description="t('flow.shaper.empty')"
      />
      <n-grid v-else x-gap="12" y-gap="12" cols="1 1000:2 1600:3">
        <n-grid-item
          v-for="form in forms"
          :key="form.link_id"
          v-bind="focus.props(form)"
        >
          <n-card size="small" style="height: 100%">
            <template #header>
              <n-flex align="center" :size="8">
                <n-icon :component="WiredIcon" />
                <span>{{ link_label(links, form.link_id) }}</span>
                <n-tag
                  size="small"
                  :bordered="false"
                  :type="form.id ? 'success' : 'default'"
                >
                  {{
                    form.id
                      ? t("flow.shaper.configured")
                      : t("flow.shaper.unconfigured")
                  }}
                </n-tag>
              </n-flex>
            </template>
            <template #header-extra>
              <n-switch v-model:value="form.enable" />
            </template>

            <n-form size="small" label-placement="top">
              <n-grid :cols="2" :x-gap="12">
                <n-form-item-gi :span="2" :label="t('flow.shaper.egress_kbps')">
                  <n-input-number
                    v-model:value="form.egress_kbps"
                    :min="0"
                    :max="MAX_EGRESS_KBPS"
                    :step="1000"
                    clearable
                    style="width: 100%"
                  >
                    <template #suffix>kbps</template>
                  </n-input-number>
                </n-form-item-gi>

                <n-form-item-gi :label="t('flow.shaper.diffserv')">
                  <n-select
                    v-model:value="form.diffserv"
                    :options="diffserv_options"
                  />
                </n-form-item-gi>

                <n-form-item-gi :label="t('flow.shaper.overhead')">
                  <n-input-number
                    v-model:value="form.overhead"
                    :min="OVERHEAD_MIN"
                    :max="OVERHEAD_MAX"
                    :placeholder="t('flow.shaper.auto')"
                    clearable
                    style="width: 100%"
                  >
                    <template #suffix>B</template>
                  </n-input-number>
                </n-form-item-gi>

                <n-form-item-gi :label="t('flow.shaper.mpu')">
                  <n-input-number
                    v-model:value="form.mpu"
                    :min="0"
                    :max="MAX_MPU"
                    :placeholder="t('flow.shaper.auto')"
                    clearable
                    style="width: 100%"
                  >
                    <template #suffix>B</template>
                  </n-input-number>
                </n-form-item-gi>

                <n-form-item-gi :label="t('flow.shaper.name')">
                  <n-input
                    v-model:value="form.name"
                    :placeholder="t('flow.shaper.name_placeholder')"
                  />
                </n-form-item-gi>

                <n-form-item-gi :span="2" :label="t('flow.shaper.options')">
                  <n-flex :size="16">
                    <n-flex align="center" :size="6">
                      <n-switch v-model:value="form.wash" />
                      <span>{{ t("flow.shaper.wash") }}</span>
                    </n-flex>
                    <n-flex align="center" :size="6">
                      <n-switch v-model:value="form.ack_filter" />
                      <span>{{ t("flow.shaper.ack_filter") }}</span>
                    </n-flex>
                  </n-flex>
                </n-form-item-gi>
              </n-grid>
            </n-form>

            <template #action>
              <n-flex justify="space-between" align="center">
                <n-popconfirm v-if="form.id" @positive-click="remove(form)">
                  <template #trigger>
                    <n-button size="small" type="error" secondary>
                      {{ t("common.delete") }}
                    </n-button>
                  </template>
                  {{ t("common.confirm_delete") }}
                </n-popconfirm>
                <span v-else />
                <n-button
                  size="small"
                  type="primary"
                  :loading="saving[form.link_id]"
                  @click="save(form)"
                >
                  {{ t("common.save") }}
                </n-button>
              </n-flex>
            </template>
          </n-card>
        </n-grid-item>
      </n-grid>
    </n-spin>
  </n-flex>
</template>
