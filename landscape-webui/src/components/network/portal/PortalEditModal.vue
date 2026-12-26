<script setup lang="ts">
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useDialog, useMessage, type SelectGroupOption } from "naive-ui";
import { isIPv4 } from "is-ip";
import ConfigModal from "@/components/common/ConfigModal.vue";
import { useWanLinkDraft } from "@/composables/useWanLinkDraft";
import { useWanLinkStore } from "@/stores/network/wan_link";
import {
  create_wan_link,
  update_wan_link,
} from "@/api/network/services/wan_link";
import {
  availableProfileName,
  examples,
  parseConfig,
  profileDestinations,
  profileParamDefaults,
  profileRequiresPassword,
  profileRequiresUsername,
} from "@/lib/network/wan/portal_profile";
import {
  findMatchingTemplate,
  findTemplateById,
  portalTemplates,
  type PortalTemplateEntry,
} from "./template";
import type {
  PortalProfile,
  PortalProfileConfig,
} from "@landscape-router/types/api/schemas";
import {
  createPortalProfile,
  deletePortalProfile,
  listPortalProfiles,
} from "@landscape-router/types/api/portal-profiles/portal-profiles";
import { usePortalParamDrafts } from "./usePortalParamDrafts";
import { useSavedPortalPassword } from "./useSavedPortalPassword";
import PortalProfileEditor from "./PortalProfileEditor.vue";

const TEMPLATE_PREFIX = "template:";

const show = defineModel<boolean>("show", { required: true });
const props = defineProps<{ iface_name: string; linkId?: string }>();
const emit = defineEmits(["refresh"]);
const { t } = useI18n();
const store = useWanLinkStore();
const message = useMessage();
const dialog = useDialog();
const saving = ref(false);
let openSession = 0;
const enabled = ref(false);
const initialEnabled = ref(false);
const reconfirmDestinations = ref(false);
const username = ref("");
const password = ref("");
const passwordOwner = ref<{
  selection: string | null;
  username: string;
} | null>(null);
const initialProfileId = ref<string | null>(null);
const dns = ref<string[]>([]);
const profiles = ref<PortalProfile[]>([]);
// Either a saved profile UUID or `template:<id>` for a registered Vue template component.
const selection = ref<string | null>(null);
const { params, hydrateSelection } = usePortalParamDrafts(selection);
const templateDraftConfig = ref<PortalProfileConfig>(examples.http);
const interval = ref<number | null>(null);
const retry = ref<number | null>(null);
const editorOpen = ref(false);
const editing = ref<PortalProfile>();
const loading = ref(false);

const selectedSaved = computed<PortalProfile | undefined>(() =>
  selection.value && !selection.value.startsWith(TEMPLATE_PREFIX)
    ? profiles.value.find((p) => p.id === selection.value)
    : undefined,
);

const selectedTemplate = computed<PortalTemplateEntry | undefined>(() =>
  selection.value?.startsWith(TEMPLATE_PREFIX)
    ? findTemplateById(selection.value.slice(TEMPLATE_PREFIX.length))
    : undefined,
);

const {
  clearPassword,
  sameCredentialBinding,
  canKeepSavedPassword,
  resetSavedPassword,
} = useSavedPortalPassword(selection, username);

watch(password, (val) => {
  if (val) {
    clearPassword.value = false;
    passwordOwner.value = {
      selection: selection.value,
      username: username.value.trim(),
    };
  } else {
    passwordOwner.value = null;
  }
});

function commitUsernameOwner() {
  if (
    password.value &&
    passwordOwner.value &&
    passwordOwner.value.username === "" &&
    username.value.trim() !== ""
  ) {
    passwordOwner.value = {
      selection: passwordOwner.value.selection,
      username: username.value.trim(),
    };
  }
}

watch(username, (next) => {
  if (
    password.value &&
    passwordOwner.value &&
    passwordOwner.value.username !== "" &&
    next.trim() !== passwordOwner.value.username
  ) {
    password.value = "";
    passwordOwner.value = null;
  }
});

watch(selection, (next, prev) => {
  if (next !== prev) {
    password.value = "";
    passwordOwner.value = null;
  }
});

watch(selectedTemplate, (entry) => {
  if (entry) {
    templateDraftConfig.value = entry.meta.createDefault();
  }
});

const inlineProfile = computed<PortalProfile | undefined>(() => {
  const meta = selectedTemplate.value?.meta;
  if (!meta) return;
  return {
    name: availableProfileName(meta.name, profiles.value),
    remark: meta.description ?? null,
    config: templateDraftConfig.value,
  };
});

const selectedConfig = computed(
  () => selectedSaved.value?.config ?? inlineProfile.value?.config,
);

const destinations = computed(() =>
  selectedConfig.value ? profileDestinations(selectedConfig.value) : [],
);

const paramDefaults = computed(() =>
  selectedConfig.value ? profileParamDefaults(selectedConfig.value) : {},
);

const paramKeys = computed(() => Object.keys(paramDefaults.value));

function updateParam(key: string, value?: string) {
  // SRun requires a non-empty ac_id. Other profiles allow an empty override.
  if (
    value === undefined ||
    (selectedConfig.value?.t === "srun4000" && value === "")
  ) {
    delete params.value[key];
  } else {
    params.value[key] = value;
  }
}

const wanParamTemplate = computed(() => {
  const entry =
    selectedTemplate.value ??
    (selectedSaved.value && findMatchingTemplate(selectedSaved.value.config));
  return entry?.meta.editor === "wan" ? entry : undefined;
});

const selectOptions = computed<SelectGroupOption[]>(() => {
  const groups: SelectGroupOption[] = [];
  if (profiles.value.length) {
    groups.push({
      type: "group",
      label: t("network.portal.group_saved"),
      key: "saved",
      children: profiles.value
        .filter((p): p is PortalProfile & { id: string } => !!p.id)
        .map((p) => ({ label: p.name, value: p.id })),
    });
  }
  if (portalTemplates.length) {
    groups.push({
      type: "group",
      label: t("network.portal.group_templates"),
      key: "templates",
      children: portalTemplates.map((entry) => ({
        label: entry.meta.name,
        value: TEMPLATE_PREFIX + entry.meta.id,
      })),
    });
  }
  return groups;
});

const profileRefresh = ref(0);
watch(
  [show, profileRefresh],
  async ([open], _, onCleanup) => {
    if (!open) return;
    let cancelled = false;
    onCleanup(() => {
      cancelled = true;
    });
    profiles.value = [];
    loading.value = true;
    try {
      const items = await listPortalProfiles();
      if (!cancelled) profiles.value = items;
    } catch {
      if (!cancelled) show.value = false;
    } finally {
      if (!cancelled) loading.value = false;
    }
  },
  { immediate: true },
);

function editProfile(profile?: PortalProfile) {
  editing.value = profile;
  editorOpen.value = true;
}

function editSelected() {
  editProfile(selectedSaved.value ?? inlineProfile.value);
}

function savedProfile(profile: PortalProfile) {
  // Saving an inline preset assigns a profile ID, but its WAN settings still
  // belong to this draft. Changing selection normally restores a separate draft.
  const inlineParams =
    selectedTemplate.value &&
    wanParamTemplate.value?.meta.matches?.(profile.config)
      ? params.value
      : undefined;
  profiles.value = [
    ...profiles.value.filter((p) => p.id !== profile.id),
    profile,
  ];
  selection.value = profile.id ?? null;
  if (inlineParams) params.value = inlineParams;
}

const { link, ready, reload } = useWanLinkDraft(props, show, (draft) => {
  openSession += 1;
  const p = draft.portal;
  enabled.value = p.enable ?? false;
  initialEnabled.value = p.enable ?? false;
  reconfirmDestinations.value = false;
  username.value = p.credentials?.username ?? "";
  password.value = "";
  passwordOwner.value = null;
  resetSavedPassword(p);
  initialProfileId.value = p.profile_id ?? null;
  dns.value = [...(p.dns_servers ?? [])];
  hydrateSelection(p.profile_id ?? null, p.params);
  interval.value = p.interval_secs ?? null;
  retry.value = p.retry_interval_secs ?? null;
});

async function commitSave(expectedVersion?: number) {
  if (!ready.value || loading.value || saving.value) return;
  const session = openSession;
  saving.value = true;
  let createdProfile: PortalProfile | null = null;
  try {
    let profileId: string | null = selectedSaved.value?.id ?? null;
    if (inlineProfile.value) {
      createdProfile = await createPortalProfile(inlineProfile.value);
      profileId = createdProfile.id ?? null;
    }

    // Capture the displayed carrier for a new binding. Existing links keep
    // inheriting profile defaults until the user overrides them.
    const presetDefaults =
      wanParamTemplate.value && profileId !== initialProfileId.value
        ? paramDefaults.value
        : {};
    // A profile edit can retire keys. Keep explicit empty strings for active keys.
    const overrides = Object.fromEntries(
      Object.entries(params.value).filter(([key]) =>
        paramKeys.value.includes(key),
      ),
    );

    link.value.portal = {
      profile_id: profileId,
      expected_profile_update_at: expectedVersion ?? createdProfile?.update_at,
      enable: enabled.value,
      interval_secs: interval.value,
      retry_interval_secs: retry.value,
      dns_servers: dns.value,
      params: profileId ? { ...presetDefaults, ...overrides } : {},
      credentials: {
        username: username.value,
        password: clearPassword.value ? undefined : password.value || undefined,
        clear_password: clearPassword.value || undefined,
      },
    };
    try {
      if (link.value.is_new()) await create_wan_link(link.value);
      else await update_wan_link(link.value);
    } catch (err) {
      const errorId = (err as { error_id?: string } | null)?.error_id;
      const profileChanged =
        errorId === "wan_link.portal.profile_version_conflict";
      const wanChanged = errorId === "config.conflict";
      let retained = false;
      if (createdProfile?.id) {
        // Never issue an unconditional rollback, even if a response lacks its version.
        if (profileChanged || createdProfile.update_at == null) {
          retained = true;
        } else {
          try {
            await deletePortalProfile(createdProfile.id, {
              expected_update_at: createdProfile.update_at,
            });
          } catch {
            retained = true;
          }
        }
      }
      if (session !== openSession || !show.value) return;
      if (retained)
        message.warning(t("network.portal.profile_created_bind_failed"));
      if (wanChanged) {
        reload();
        profileRefresh.value++;
        message.warning(t("network.portal.wan_conflict"));
        return;
      }
      if (profileChanged || retained) {
        reconfirmDestinations.value = true;
        if (profileChanged) message.warning(t("network.portal.bind_conflict"));
        if (createdProfile?.id) savedProfile(createdProfile);
        profileRefresh.value++;
        return;
      }
      // Do not rethrow raw AxiosError (may contain serialized credentials in config.data).
      if (!errorId) {
        message.error(t("network.health_check.save_failed"));
      }
      return;
    }
    await store.UPDATE_INFO();
    if (session === openSession) {
      if (createdProfile) {
        savedProfile(createdProfile);
      }
      emit("refresh");
      show.value = false;
    }
  } finally {
    saving.value = false;
  }
}

async function save() {
  if (!ready.value || loading.value || saving.value) return;
  if (dns.value.some((ip) => !isIPv4(ip))) {
    message.error(t("network.portal.invalid_dns"));
    return;
  }
  if (!selectedConfig.value && (enabled.value || selection.value !== null)) {
    message.error(t("network.portal.required"));
    return;
  }
  if (selectedTemplate.value) {
    try {
      parseConfig(templateDraftConfig.value);
    } catch {
      message.error(t("network.portal.invalid_json"));
      return;
    }
  }
  if (enabled.value && selectedConfig.value) {
    if (
      profileRequiresUsername(selectedConfig.value) &&
      !username.value.trim()
    ) {
      message.error(t("network.portal.username_required"));
      return;
    }
    if (
      profileRequiresPassword(selectedConfig.value) &&
      !password.value &&
      !canKeepSavedPassword.value
    ) {
      message.error(t("network.portal.password_required"));
      return;
    }
    if (
      reconfirmDestinations.value ||
      !initialEnabled.value ||
      selection.value !== initialProfileId.value
    ) {
      const confirmedProfile = selectedSaved.value;
      const expectedVersion = confirmedProfile?.update_at;
      const confirmedConfig = selectedConfig.value;
      const session = openSession;
      const targetLines = destinations.value
        .map((d) => {
          const flags: string[] = [];
          if (d.serverIp) {
            flags.push(t("network.portal.dest_server_ip", { ip: d.serverIp }));
          }
          if (d.sendsCredentials) {
            flags.push(t("network.portal.dest_credentials"));
          }
          if (d.sendsCredentials && d.insecureHttp) {
            flags.push(t("network.portal.dest_insecure_http"));
          }
          const suffix = flags.length ? ` [${flags.join(", ")}]` : "";
          return `${d.label} ${d.url}${suffix}`;
        })
        .join("\n");
      dialog.warning({
        title: t("network.portal.confirm_bind"),
        content: t("network.portal.bind_warning", { targets: targetLines }),
        positiveText: t("common.update"),
        negativeText: t("common.cancel"),
        onPositiveClick: () => {
          if (session !== openSession || !show.value) return;
          if (
            selectedSaved.value !== confirmedProfile ||
            selectedConfig.value !== confirmedConfig
          ) {
            message.warning(t("network.portal.bind_conflict"));
            return;
          }
          return commitSave(expectedVersion);
        },
      });
      return;
    }
  }
  await commitSave(
    enabled.value || selection.value !== initialProfileId.value
      ? selectedSaved.value?.update_at
      : undefined,
  );
}
</script>

<template>
  <ConfigModal
    v-model:show="show"
    v-model:enabled="enabled"
    :title="t('network.portal.title')"
    :closable="!saving"
    :mask-closable="!saving"
    :close-on-esc="!saving"
    :switch-disabled="!ready || loading || saving"
  >
    <n-spin :show="!ready || loading">
      <n-form
        label-placement="top"
        :disabled="!ready || loading || saving"
        style="max-height: 65vh; overflow: auto"
      >
        <n-form-item :label="t('network.portal.profile')">
          <n-flex style="width: 100%" :wrap="false">
            <n-select
              v-model:value="selection"
              filterable
              clearable
              :options="selectOptions"
              :placeholder="t('network.portal.required')"
            />
            <n-button v-if="selectedConfig" @click="editSelected">
              {{ t("common.edit") }}
            </n-button>
            <n-button @click="editProfile()">
              {{ t("common.create") }}
            </n-button>
          </n-flex>
        </n-form-item>

        <n-text
          v-if="
            inlineProfile && inlineProfile.name !== selectedTemplate?.meta.name
          "
          depth="3"
          style="display: block; margin-bottom: 12px"
        >
          {{
            t("network.portal.new_profile_name", { name: inlineProfile.name })
          }}
        </n-text>

        <!-- Render contributed Vue template UI inline when picking a template directly -->
        <component
          :is="selectedTemplate.component"
          v-if="selectedTemplate && !wanParamTemplate"
          :key="selectedTemplate.meta.id"
          v-model:config="templateDraftConfig"
        />

        <n-alert
          v-if="selectedConfig"
          style="margin-bottom: 16px; overflow-wrap: anywhere"
          :show-icon="false"
          :title="t('network.portal.destinations')"
        >
          <n-flex vertical :size="4">
            <n-flex
              v-for="(dest, idx) in destinations"
              :key="idx"
              align="center"
              :size="6"
            >
              <span>{{ dest.label }} {{ dest.url }}</span>
              <n-tag v-if="dest.serverIp" size="tiny" type="info">
                {{ t("network.portal.dest_server_ip", { ip: dest.serverIp }) }}
              </n-tag>
              <n-tag v-if="dest.sendsCredentials" size="tiny" type="warning">
                {{ t("network.portal.dest_credentials") }}
              </n-tag>
              <n-tag
                v-if="dest.sendsCredentials && dest.insecureHttp"
                size="tiny"
                type="error"
              >
                {{ t("network.portal.dest_insecure_http") }}
              </n-tag>
            </n-flex>
          </n-flex>
        </n-alert>

        <component
          :is="wanParamTemplate.component"
          v-if="wanParamTemplate"
          :key="selection"
          v-model:params="params"
          :defaults="paramDefaults"
        />

        <n-grid cols="1 480:2" :x-gap="12">
          <n-form-item-gi :label="t('network.portal.username')">
            <n-input
              v-model:value="username"
              :input-props="{ 'aria-label': t('network.portal.username') }"
              autocomplete="off"
              @blur="commitUsernameOwner"
            />
          </n-form-item-gi>
          <n-form-item-gi :label="t('network.portal.password')">
            <n-flex vertical style="width: 100%" :size="6">
              <n-input
                v-model:value="password"
                :input-props="{ 'aria-label': t('network.portal.password') }"
                type="password"
                :disabled="sameCredentialBinding && clearPassword"
                :placeholder="
                  canKeepSavedPassword
                    ? t('network.portal.password_hint')
                    : t('network.portal.password_placeholder')
                "
                show-password-on="click"
                autocomplete="new-password"
              />
              <n-checkbox
                v-if="sameCredentialBinding"
                v-model:checked="clearPassword"
              >
                {{ t("network.portal.clear_password") }}
              </n-checkbox>
            </n-flex>
          </n-form-item-gi>
        </n-grid>

        <n-grid
          v-if="selectedSaved && !wanParamTemplate && paramKeys.length"
          cols="1 480:2"
          :x-gap="12"
        >
          <n-form-item-gi
            v-for="key in paramKeys"
            :key="key"
            :label="`${t('network.portal.param')}: ${key}`"
          >
            <n-input-group>
              <n-input
                :value="params[key] ?? null"
                :placeholder="
                  params[key] === ''
                    ? t('network.portal.empty_override')
                    : paramDefaults[key] || key
                "
                @update:value="(value: string) => updateParam(key, value)"
              />
              <n-button
                v-if="params[key] !== undefined"
                @click="updateParam(key)"
              >
                {{ t("network.portal.use_default") }}
              </n-button>
            </n-input-group>
          </n-form-item-gi>
        </n-grid>

        <n-form-item
          :label="t('network.portal.dns')"
          :feedback="
            dns.length ? undefined : t('network.portal.dns_unavailable')
          "
        >
          <n-select
            v-model:value="dns"
            filterable
            tag
            multiple
            :placeholder="t('network.portal.dns_hint')"
          />
        </n-form-item>
        <n-grid cols="1 480:2" :x-gap="12">
          <n-form-item-gi :label="t('network.portal.interval')">
            <n-input-number
              v-model:value="interval"
              :min="1"
              :max="65535"
              :precision="0"
              placeholder="60"
              style="width: 100%"
            />
          </n-form-item-gi>
          <n-form-item-gi :label="t('network.portal.retry')">
            <n-input-number
              v-model:value="retry"
              :min="1"
              :max="65535"
              :precision="0"
              placeholder="15"
              style="width: 100%"
            />
          </n-form-item-gi>
        </n-grid>
      </n-form>
    </n-spin>
    <template #footer>
      <n-flex justify="end">
        <n-button
          round
          type="primary"
          :disabled="!ready || loading"
          :loading="saving"
          @click="save"
        >
          {{ t("common.update") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
  <PortalProfileEditor
    v-model:show="editorOpen"
    :profile="editing"
    :profiles="profiles"
    @saved="savedProfile"
  />
</template>
