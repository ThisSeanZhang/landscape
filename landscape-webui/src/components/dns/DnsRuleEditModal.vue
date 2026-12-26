<script setup lang="ts">
import { FilterResult } from "@landscape-router/types/api/schemas";
import type {
  DnsRuleConfig,
  RuleSource,
} from "@landscape-router/types/api/schemas";
import { useDnsRuleDraft } from "@/composables/useDnsRuleDraft";
import {
  cloneRuleSources,
  getCatchAllSaveWarningReason,
  isCatchAllDnsRule,
  parseRuleSources,
  resolveDnsRuleMatchMode,
  validateDnsRuleSource,
  getDnsRuleOrderWarning,
  type CatchAllSaveWarningReason,
  type DnsRuleMatchMode,
  type DnsRuleValidationError,
} from "@/lib/dns/rules";
import { useDialog, useMessage } from "naive-ui";
import { computed, onBeforeUnmount, ref, watch } from "vue";
import ConfigModal from "@/components/common/ConfigModal.vue";
import QosClassSelect from "@/components/common/QosClassSelect.vue";
import DomainMatchInput from "@/components/dns/DomainMatchInput.vue";
import FlowMarkEdit from "@/components/flow/FlowMarkEdit.vue";
import {
  copy_context_to_clipboard,
  read_context_from_clipboard,
} from "@/lib/common";
import { useI18n } from "vue-i18n";

type Props = {
  flow_id: number;
  rule_id?: string | null;
  flowRules?: DnsRuleConfig[];
};

const props = defineProps<Props>();

const message = useMessage();
const dialog = useDialog();
const { t } = useI18n();

const emit = defineEmits(["refresh"]);

const show = defineModel<boolean>("show", { required: true });

const origin_rule_json = ref<string>("");
const {
  rule,
  currentFlowRules,
  flowRulesKnown,
  originallyEnabled,
  priorityConflict,
  loading,
  loadFailed,
  submitting,
  checkingNeighbors,
  staleVersion,
  getSession,
  load,
  reset,
  refreshNeighbors,
  submit,
} = useDnsRuleDraft(props);
const matchMode = ref<DnsRuleMatchMode>("conditional");
const originalMatchMode = ref<DnsRuleMatchMode>("conditional");
const originallyCatchAll = ref(false);
const draftSources = ref<RuleSource[]>([]);
const validationError = ref<DnsRuleValidationError | null>(null);

const isEditing = computed(() => props.rule_id != null);

const isModified = computed(() => {
  return (
    JSON.stringify(rule.value) !== origin_rule_json.value ||
    matchMode.value !== originalMatchMode.value
  );
});

const rule_enabled = computed({
  get() {
    return rule.value?.enable ?? false;
  },
  set(value: boolean) {
    if (rule.value) {
      rule.value.enable = value;
    }
  },
});

const matchModeOptions = computed(() => [
  {
    label: t("dns.rule_edit.match_mode_conditional"),
    value: "conditional" as const,
  },
  {
    label: t("dns.rule_edit.match_mode_catch_all"),
    value: "catch_all" as const,
  },
]);

const filter_options = computed(() => [
  {
    label: t("dns.rule_edit.filter_unfilter"),
    value: FilterResult.unfilter,
  },
  {
    label: t("dns.rule_edit.filter_ipv4"),
    value: FilterResult.only_ipv4,
  },
  {
    label: t("dns.rule_edit.filter_ipv6"),
    value: FilterResult.only_ipv6,
  },
]);

const orderWarning = computed(() =>
  priorityConflict.value
    ? null
    : getDnsRuleOrderWarning(
        rule.value,
        matchMode.value,
        currentFlowRules.value,
      ),
);

function validationMessage(error: DnsRuleValidationError): string {
  switch (error) {
    case "invalid_priority":
      return t("dns.rule_edit.invalid_priority");
    case "missing_upstream":
      return t("dns.rule_edit.err_upstream_required");
    case "empty_sources":
      return t("dns.rule_edit.err_sources_required");
    case "empty_config_value":
      return t("dns.rule_edit.err_empty_config_value");
    case "empty_geo_key":
      return t("dns.rule_edit.err_empty_geo_key");
  }
}

const activeValidationText = computed(() =>
  validationError.value ? validationMessage(validationError.value) : "",
);

const priorityFeedback = computed(() => {
  if (priorityConflict.value) {
    return t("dns.rule_edit.priority_in_use", { index: rule.value.index });
  }
  return validationError.value === "invalid_priority"
    ? activeValidationText.value
    : undefined;
});

watch(
  [
    () => rule.value.index,
    () => rule.value.upstream_id,
    () => rule.value.source,
  ],
  () => {
    if (validationError.value) {
      validationError.value = null;
    }
  },
  { deep: true },
);

let pasteToken = 0;
let activeConfirmDialog: { destroy: () => void } | null = null;

function destroyConfirmDialog() {
  activeConfirmDialog?.destroy();
  activeConfirmDialog = null;
}

function clearLocalDraft() {
  pasteToken += 1;
  destroyConfirmDialog();
  validationError.value = null;
  matchMode.value = "conditional";
  originalMatchMode.value = "conditional";
  originallyCatchAll.value = false;
  draftSources.value = [];
  origin_rule_json.value = "";
}

watch(show, (visible) => {
  if (!visible) {
    clearLocalDraft();
    reset();
  }
});

onBeforeUnmount(() => {
  clearLocalDraft();
  reset();
});

async function enter() {
  clearLocalDraft();
  if (!isEditing.value) {
    const loadPromise = load();
    matchMode.value = resolveDnsRuleMatchMode(rule.value, true);
    originalMatchMode.value = matchMode.value;
    originallyCatchAll.value = false;
    draftSources.value = [];
    origin_rule_json.value = JSON.stringify(rule.value);
    await loadPromise;
    return;
  }
  const loaded = await load();
  if (!loaded) return;
  matchMode.value = resolveDnsRuleMatchMode(rule.value, false);
  originalMatchMode.value = matchMode.value;
  originallyCatchAll.value = isCatchAllDnsRule(rule.value);
  draftSources.value = cloneRuleSources(rule.value.source);
  origin_rule_json.value = JSON.stringify(rule.value);
}

async function handleRecheckPriority() {
  const status = await refreshNeighbors();
  if (status === "failed") {
    message.warning(t("dns.rule_edit.recheck_failed"));
  }
}

function handleMatchModeChange(nextMode: DnsRuleMatchMode) {
  if (nextMode === matchMode.value) return;
  if (nextMode === "catch_all") {
    draftSources.value = cloneRuleSources(rule.value.source);
    rule.value.source = [];
  } else {
    rule.value.source = cloneRuleSources(draftSources.value);
  }
  matchMode.value = nextMode;
  validationError.value = null;
}

function buildPayload(): DnsRuleConfig {
  return {
    ...rule.value,
    source: matchMode.value === "catch_all" ? [] : rule.value.source,
  };
}

function confirmWarningContent(reason: CatchAllSaveWarningReason): string {
  switch (reason) {
    case "losing_last_catchall_by_mode":
      return t("dns.rule_edit.confirm_losing_last_catch_all_mode");
    case "losing_last_catchall_by_disable":
      return t("dns.rule_edit.confirm_losing_last_catch_all_disable");
    case "converting_catchall_to_conditional":
      return t("dns.rule_edit.confirm_converting_catch_all_mode");
  }
}

async function submitRule(payload: DnsRuleConfig) {
  const result = await submit(payload);
  if (result.status === "saved") {
    show.value = false;
    emit("refresh");
  } else if (result.status === "stale_saved") {
    emit("refresh");
  } else if (
    (result.status === "failed" || result.status === "stale_failed") &&
    result.networkError
  ) {
    message.error(t("dns.rule_edit.save_network_error"));
  }
}

async function saveRule() {
  if (
    submitting.value ||
    loading.value ||
    loadFailed.value ||
    staleVersion.value ||
    priorityConflict.value
  ) {
    return;
  }

  const payload = buildPayload();
  const error = validateDnsRuleSource(payload, matchMode.value);
  if (error) {
    validationError.value = error;
    message.warning(validationMessage(error));
    return;
  }

  const warningReason = getCatchAllSaveWarningReason({
    isEditing: isEditing.value,
    originallyCatchAll: originallyCatchAll.value,
    originallyEnabled: originallyEnabled.value,
    nextMatchMode: matchMode.value,
    nextEnabled: payload.enable,
    ruleId: payload.id,
    flowRules: currentFlowRules.value,
    flowRulesKnown: flowRulesKnown.value,
  });

  if (warningReason) {
    const session = getSession();
    destroyConfirmDialog();
    activeConfirmDialog = dialog.warning({
      title: t("dns.rule_edit.confirm_catch_all_change_title"),
      content: confirmWarningContent(warningReason),
      positiveText: t("dns.rule_edit.confirm_catch_all_save"),
      negativeText: t("common.cancel"),
      onPositiveClick: () => {
        activeConfirmDialog = null;
        if (session !== getSession() || !show.value) return;
        return submitRule(payload);
      },
      onNegativeClick: () => {
        activeConfirmDialog = null;
      },
      onClose: () => {
        activeConfirmDialog = null;
      },
    });
    return;
  }

  await submitRule(payload);
}

async function export_config() {
  let configs = rule.value.source;
  await copy_context_to_clipboard(message, JSON.stringify(configs, null, 2));
}

async function import_rules() {
  if (loading.value || loadFailed.value) return;
  const session = getSession();
  const pToken = ++pasteToken;
  try {
    const raw = await read_context_from_clipboard();
    if (session !== getSession() || pToken !== pasteToken || !show.value) {
      return;
    }
    const parsed = parseRuleSources(JSON.parse(raw));
    if (parsed === null) {
      message.warning(t("dns.rule_edit.invalid_source_import"));
      return;
    }
    rule.value.source = parsed;
  } catch {
    if (session !== getSession() || pToken !== pasteToken || !show.value) {
      return;
    }
    message.warning(t("dns.rule_edit.invalid_source_import"));
  }
}

async function append_import_rules() {
  if (loading.value || loadFailed.value) return;
  const session = getSession();
  const pToken = ++pasteToken;
  try {
    const raw = await read_context_from_clipboard();
    if (session !== getSession() || pToken !== pasteToken || !show.value) {
      return;
    }
    const parsed = parseRuleSources(JSON.parse(raw));
    if (parsed === null) {
      message.warning(t("dns.rule_edit.invalid_source_import"));
      return;
    }
    rule.value.source.unshift(...parsed);
  } catch {
    if (session !== getSession() || pToken !== pasteToken || !show.value) {
      return;
    }
    message.warning(t("dns.rule_edit.invalid_source_import"));
  }
}
</script>

<template>
  <ConfigModal
    v-model:show="show"
    v-model:enabled="rule_enabled"
    :switch-disabled="loading || loadFailed"
    :title="t('dns.rule_edit.title')"
    width="600px"
    @after-enter="enter"
  >
    <n-alert v-if="loadFailed" type="error" style="margin-bottom: 12px">
      <n-flex align="center" justify="space-between">
        <span>{{ t("dns.rule_edit.load_failed") }}</span>
        <n-button size="tiny" @click="enter">
          {{ t("dns.rule_edit.reload") }}
        </n-button>
      </n-flex>
    </n-alert>
    <n-alert
      v-else-if="staleVersion"
      type="warning"
      style="margin-bottom: 12px"
    >
      <n-flex align="center" justify="space-between">
        <span>{{ t("dns.rule_edit.stale_version_warning") }}</span>
        <n-button size="tiny" @click="enter">
          {{ t("dns.rule_edit.reload") }}
        </n-button>
      </n-flex>
    </n-alert>
    <n-form
      style="flex: 1"
      ref="formRef"
      :model="rule"
      :cols="5"
      :disabled="loading || loadFailed"
    >
      <n-grid x-gap="10" :cols="5">
        <n-form-item-gi
          :label="t('dns.rule_edit.priority')"
          :span="2"
          :validation-status="priorityFeedback ? 'error' : undefined"
          :feedback="priorityFeedback"
        >
          <n-flex align="center" :wrap="false" style="width: 100%">
            <n-input-number v-model:value="rule.index" clearable />
            <n-button
              v-if="priorityConflict"
              size="small"
              quaternary
              :loading="checkingNeighbors"
              @click="handleRecheckPriority"
            >
              {{ t("dns.rule_edit.recheck_priority") }}
            </n-button>
          </n-flex>
        </n-form-item-gi>

        <n-form-item-gi
          :offset="1"
          :span="2"
          :label="t('dns.rule_edit.filter_result')"
        >
          <n-radio-group v-model:value="rule.filter" name="filter">
            <n-radio-button
              v-for="opt in filter_options"
              :key="opt.value"
              :value="opt.value"
              :label="opt.label"
            />
          </n-radio-group>
        </n-form-item-gi>
        <n-form-item-gi :span="5" :label="t('dns.rule_edit.remark')">
          <n-input v-model:value="rule.name" type="text" />
        </n-form-item-gi>

        <n-form-item-gi :span="5" :label="t('dns.rule_edit.qos')">
          <QosClassSelect v-model:qos="rule.qos" style="max-width: 320px" />
        </n-form-item-gi>

        <n-form-item-gi :span="5" :label="t('flow.rule_card.traffic_routing')">
          <FlowMarkEdit v-model:mark="rule.mark"></FlowMarkEdit>
        </n-form-item-gi>

        <n-form-item-gi
          :span="5"
          :label="t('dns.rule_edit.upstream_select')"
          :validation-status="
            validationError === 'missing_upstream' ? 'error' : undefined
          "
          :feedback="
            validationError === 'missing_upstream'
              ? activeValidationText
              : undefined
          "
        >
          <SelectUpstream v-model:upstream_id="rule.upstream_id">
          </SelectUpstream>
        </n-form-item-gi>

        <n-form-item-gi :span="5" :label="t('dns.rule_edit.match_mode')">
          <n-radio-group
            :value="matchMode"
            name="match_mode"
            @update:value="handleMatchModeChange"
          >
            <n-radio-button
              v-for="opt in matchModeOptions"
              :key="opt.value"
              :value="opt.value"
              :label="opt.label"
            />
          </n-radio-group>
        </n-form-item-gi>
      </n-grid>

      <n-alert v-if="orderWarning" type="warning">
        {{ t(`dns.rule_edit.${orderWarning}`, { index: rule.index }) }}
      </n-alert>

      <n-alert
        v-if="matchMode === 'catch_all'"
        type="info"
        :title="t('dns.rule_edit.catch_all_alert_title')"
      >
        {{ t("dns.rule_edit.catch_all_alert_desc") }}
      </n-alert>

      <n-form-item
        v-else
        :validation-status="
          validationError === 'empty_sources' ||
          validationError === 'empty_config_value' ||
          validationError === 'empty_geo_key'
            ? 'error'
            : undefined
        "
        :feedback="
          validationError === 'empty_sources' ||
          validationError === 'empty_config_value' ||
          validationError === 'empty_geo_key'
            ? activeValidationText
            : undefined
        "
      >
        <template #label>
          <n-flex
            align="center"
            justify="space-between"
            :wrap="false"
            @click.stop
          >
            <n-flex>
              {{ t("dns.rule_edit.source_rules_title") }}
            </n-flex>
            <n-flex>
              <!-- 不确定为什么点击 label 会触发第一个按钮, 所以放置一个不可见的按钮 -->
              <button
                style="
                  width: 0;
                  height: 0;
                  overflow: hidden;
                  opacity: 0;
                  position: absolute;
                "
              ></button>

              <n-button
                :focusable="false"
                size="tiny"
                :disabled="loading || loadFailed"
                @click="export_config"
              >
                {{ t("dns.rule_edit.copy") }}
              </n-button>
              <n-button
                :focusable="false"
                size="tiny"
                :disabled="loading || loadFailed"
                @click="import_rules"
              >
                {{ t("dns.rule_edit.paste_replace") }}
              </n-button>
              <n-button
                :focusable="false"
                size="tiny"
                :disabled="loading || loadFailed"
                @click="append_import_rules"
              >
                {{ t("dns.rule_edit.paste_append") }}
              </n-button>
            </n-flex>
          </n-flex>
        </template>
        <DomainMatchInput v-model:source="rule.source" />
      </n-form-item>
    </n-form>
    <template #footer>
      <n-flex justify="space-between">
        <n-button @click="show = false">{{ t("common.cancel") }}</n-button>
        <n-button
          :loading="submitting"
          @click="saveRule"
          :disabled="
            loading ||
            loadFailed ||
            staleVersion ||
            priorityConflict ||
            (isEditing && !isModified)
          "
        >
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
