<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useDialog, useMessage } from "naive-ui";
import ConfigModal from "@/components/common/ConfigModal.vue";
import { useWanLinkStore } from "@/stores/network/wan_link";
import {
  availableProfileName,
  examples,
  parseConfig,
} from "@/lib/network/wan/portal_profile";
import {
  findMatchingTemplate,
  findTemplateById,
  portalTemplates,
} from "./template";
import {
  createPortalProfile,
  updatePortalProfile,
} from "@landscape-router/types/api/portal-profiles/portal-profiles";
import type {
  CreatePortalProfile,
  PortalProfile,
  PortalProfileConfig,
} from "@landscape-router/types/api/schemas";

const show = defineModel<boolean>("show", { required: true });
const props = defineProps<{
  profile?: PortalProfile;
  profiles: PortalProfile[];
}>();
const emit = defineEmits<{ saved: [PortalProfile] }>();
const { t } = useI18n();
const message = useMessage();
const dialog = useDialog();
const store = useWanLinkStore();

const saving = ref(false);
let openSession = 0;
const name = ref("");
const remark = ref("");
const editorMode = ref<"json" | "template">("json");
const jsonText = ref("");
const selectedTemplateId = ref<string | null>(null);
const templateConfig = ref<PortalProfileConfig>(examples.http);

const affected = computed(() =>
  props.profile?.id
    ? store.links
        .filter((l) => l.portal.profile_id === props.profile?.id)
        .map((l) => ({ id: l.id, label: l.name || l.attach_iface_name }))
    : [],
);

const activeTemplate = computed(() =>
  selectedTemplateId.value ? findTemplateById(selectedTemplateId.value) : null,
);

const templateOptions = computed(() =>
  portalTemplates.map((entry) => ({
    label: entry.meta.name,
    value: entry.meta.id,
  })),
);

function selectTemplate(id: string | null) {
  selectedTemplateId.value = id;
  if (!id) return;
  const entry = findTemplateById(id);
  if (!entry) return;
  if (!name.value.trim()) {
    name.value = availableProfileName(entry.meta.name, props.profiles);
  }
  if (!remark.value.trim() && entry.meta.description) {
    remark.value = entry.meta.description;
  }
  templateConfig.value = entry.meta.createDefault();
  jsonText.value = JSON.stringify(templateConfig.value, null, 2);
}

function switchMode(next: "json" | "template") {
  if (next === editorMode.value) return;
  if (next === "json") {
    if (selectedTemplateId.value) {
      jsonText.value = JSON.stringify(templateConfig.value, null, 2);
    }
    editorMode.value = "json";
    return;
  }
  // Switching from JSON -> Template: pick matching template if available.
  let parsed: PortalProfileConfig | null = null;
  try {
    parsed = parseConfig(JSON.parse(jsonText.value));
  } catch {
    message.warning(t("network.portal.invalid_json"));
    parsed = null;
  }
  let matched = undefined;
  if (parsed) {
    try {
      matched = findMatchingTemplate(parsed);
    } catch {
      matched = undefined;
    }
  }
  if (matched && parsed) {
    selectedTemplateId.value = matched.meta.id;
    templateConfig.value = parsed;
  } else {
    selectedTemplateId.value = null;
  }
  editorMode.value = "template";
}

watch(
  show,
  (open) => {
    if (!open) return;
    openSession += 1;
    editorMode.value = "json";
    selectedTemplateId.value = null;
    name.value = props.profile?.name ?? "";
    remark.value = props.profile?.remark ?? "";
    const initial = props.profile ? props.profile.config : examples.http;
    templateConfig.value = initial;
    jsonText.value = JSON.stringify(initial, null, 2);
  },
  { immediate: true },
);

async function persist(
  payload: CreatePortalProfile,
  expectedLinkedWanIds?: string[],
) {
  if (saving.value) return;
  const session = openSession;
  saving.value = true;
  try {
    const existing = props.profile;
    const saved =
      existing?.id && existing.update_at != null
        ? await updatePortalProfile(existing.id, {
            ...payload,
            id: existing.id,
            update_at: existing.update_at,
            expected_linked_wan_ids: expectedLinkedWanIds,
          })
        : await createPortalProfile(payload);
    if (session === openSession) {
      emit("saved", saved);
      show.value = false;
    }
  } catch (err) {
    if (
      (err as { error_id?: string } | null)?.error_id !==
      "wan_link.portal.bindings_changed"
    )
      throw err;
    await store.UPDATE_INFO();
    if (session === openSession && show.value) {
      message.warning(t("network.portal.bindings_changed"));
    }
  } finally {
    saving.value = false;
  }
}

async function save() {
  let config: PortalProfileConfig;
  try {
    config =
      editorMode.value === "template"
        ? parseConfig(templateConfig.value)
        : parseConfig(JSON.parse(jsonText.value));
  } catch {
    message.error(t("network.portal.invalid_json"));
    return;
  }
  const payload: CreatePortalProfile = {
    name: name.value.trim(),
    remark: remark.value.trim() || null,
    config,
  };
  if (
    props.profile?.id &&
    JSON.stringify(payload.config) !== JSON.stringify(props.profile.config)
  ) {
    // The store may refresh while the user is reading this dialog.
    const confirmed = affected.value;
    const session = openSession;
    const profile = props.profile;
    dialog.warning({
      title: t("network.portal.confirm_changes"),
      content: t("network.portal.warning", {
        links:
          confirmed.map((l) => l.label).join(", ") ||
          t("network.portal.no_links"),
      }),
      positiveText: t("common.save"),
      negativeText: t("common.cancel"),
      onPositiveClick: () => {
        if (session !== openSession || !show.value || props.profile !== profile)
          return;
        return persist(
          payload,
          confirmed.map((l) => l.id),
        );
      },
    });
    return;
  }
  await persist(payload);
}
</script>

<template>
  <ConfigModal
    v-model:show="show"
    hide-switch
    width="760px"
    :closable="!saving"
    :mask-closable="!saving"
    :close-on-esc="!saving"
    :title="t('network.portal.profile')"
  >
    <n-form
      label-placement="top"
      :disabled="saving"
      style="max-height: 68vh; overflow: auto"
    >
      <n-grid cols="1 480:2" :x-gap="12">
        <n-form-item-gi :label="t('common.name')" required>
          <n-input v-model:value="name" />
        </n-form-item-gi>
        <n-form-item-gi :label="t('common.remark')">
          <n-input v-model:value="remark" />
        </n-form-item-gi>
      </n-grid>

      <n-alert
        v-if="affected.length"
        type="warning"
        style="margin-bottom: 12px"
      >
        {{
          t("network.portal.warning", {
            links: affected.map((l) => l.label).join(", "),
          })
        }}
      </n-alert>

      <n-flex style="margin-bottom: 12px">
        <n-radio-group
          :value="editorMode"
          size="small"
          @update:value="switchMode"
        >
          <n-radio-button value="json">
            {{ t("network.portal.mode_json") }}
          </n-radio-button>
          <n-radio-button value="template">
            {{ t("network.portal.mode_template") }}
          </n-radio-button>
        </n-radio-group>
      </n-flex>

      <template v-if="editorMode === 'template'">
        <n-form-item :label="t('network.portal.template_select')">
          <n-select
            :value="selectedTemplateId"
            filterable
            clearable
            :options="templateOptions"
            :placeholder="t('network.portal.template_placeholder')"
            @update:value="selectTemplate"
          />
        </n-form-item>
        <n-text
          v-if="activeTemplate?.meta.description"
          depth="3"
          style="display: block; margin-bottom: 12px"
        >
          {{ activeTemplate.meta.description }}
        </n-text>
        <n-text v-if="activeTemplate?.meta.editor === 'wan'" depth="3">
          {{ t("network.portal.wan_params_hint") }}
        </n-text>
        <component
          v-else-if="activeTemplate"
          :is="activeTemplate.component"
          :key="activeTemplate.meta.id"
          v-model:config="templateConfig"
        />
      </template>

      <template v-else>
        <n-form-item :label="t('network.portal.steps')" :show-feedback="false">
          <n-input
            v-model:value="jsonText"
            type="textarea"
            :rows="16"
            :input-props="{ spellcheck: false }"
            style="font-family: monospace"
          />
        </n-form-item>
        <n-text depth="3">{{ t("network.portal.hint") }}</n-text>
      </template>
    </n-form>

    <template #footer>
      <n-flex justify="end">
        <n-button :disabled="saving" @click="show = false">{{
          t("common.cancel")
        }}</n-button>
        <n-button
          type="primary"
          :disabled="
            !name.trim() || (editorMode === 'template' && !selectedTemplateId)
          "
          :loading="saving"
          @click="save"
        >
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
