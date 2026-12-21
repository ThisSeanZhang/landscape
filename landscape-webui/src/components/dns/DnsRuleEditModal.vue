<script setup lang="ts">
import { FilterResult } from "@landscape-router/types/api/schemas";
import type {
  DNSRuleConfig,
  RuleSource,
} from "@landscape-router/types/api/schemas";
import {
  getDnsRule,
  getFlowDnsRules,
  addDnsRules,
  updateDnsRule,
} from "@landscape-router/types/api/dns-rules/dns-rules";
import {
  cloneRuleSources,
  createDnsRule,
  getCatchAllSaveWarningReason,
  isCatchAllDnsRule,
  resolveDnsRuleMatchMode,
  validateDnsRuleSource,
  willCatchAllShadowOtherRules,
  type CatchAllSaveWarningReason,
  type DnsRuleMatchMode,
  type DnsRuleValidationError,
} from "@/lib/dns/rules";
import { useDialog, useMessage } from "naive-ui";
import { computed, ref, watch } from "vue";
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
  flowRules?: DNSRuleConfig[];
};

const props = defineProps<Props>();

const message = useMessage();
const dialog = useDialog();
const { t } = useI18n();

const emit = defineEmits(["refresh"]);

const show = defineModel<boolean>("show", { required: true });

const origin_rule_json = ref<string>("");
const rule = ref(createDnsRule());
const matchMode = ref<DnsRuleMatchMode>("conditional");
const originalMatchMode = ref<DnsRuleMatchMode>("conditional");
const originallyCatchAll = ref(false);
const draftSources = ref<RuleSource[]>([]);
const currentFlowRules = ref<DNSRuleConfig[]>([]);
const validationError = ref<DnsRuleValidationError | null>(null);

const commit_spin = ref(false);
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

const willShadowOtherRules = computed(() =>
  willCatchAllShadowOtherRules(
    rule.value,
    matchMode.value,
    currentFlowRules.value,
  ),
);

function validationMessage(error: DnsRuleValidationError): string {
  switch (error) {
    case "invalid_priority":
      return t("dns.rule_edit.duplicate_priority_warning");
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

async function enter() {
  validationError.value = null;

  if (props.flowRules) {
    currentFlowRules.value = [...props.flowRules];
  } else {
    try {
      currentFlowRules.value = await getFlowDnsRules(props.flow_id);
    } catch {
      currentFlowRules.value = [];
    }
  }

  if (props.rule_id != null) {
    const fetched = createDnsRule(await getDnsRule(props.rule_id));
    const initialMode = resolveDnsRuleMatchMode(fetched, false);
    rule.value = fetched;
    matchMode.value = initialMode;
    originalMatchMode.value = initialMode;
    originallyCatchAll.value = isCatchAllDnsRule(fetched);
    draftSources.value = cloneRuleSources(fetched.source);
  } else {
    const fresh = createDnsRule({
      flow_id: props.flow_id,
    });
    rule.value = fresh;
    matchMode.value = resolveDnsRuleMatchMode(fresh, true);
    originalMatchMode.value = matchMode.value;
    originallyCatchAll.value = false;
    draftSources.value = [];
  }
  origin_rule_json.value = JSON.stringify(rule.value);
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

function buildPayload(): DNSRuleConfig {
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

async function submitRule(payload: DNSRuleConfig) {
  try {
    commit_spin.value = true;
    if (props.rule_id) {
      await updateDnsRule(props.rule_id, payload);
    } else {
      await addDnsRules(payload);
    }
    show.value = false;
    emit("refresh");
  } catch (e: any) {
    // interceptor already shows error toast; e = { error_id, message, args }
  } finally {
    commit_spin.value = false;
  }
}

async function saveRule() {
  if (commit_spin.value) return;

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
    nextMatchMode: matchMode.value,
    nextEnabled: payload.enable,
    ruleId: payload.id,
    flowRules: currentFlowRules.value,
  });

  if (warningReason) {
    dialog.warning({
      title: t("dns.rule_edit.confirm_catch_all_change_title"),
      content: confirmWarningContent(warningReason),
      positiveText: t("dns.rule_edit.confirm_catch_all_save"),
      negativeText: t("common.cancel"),
      onPositiveClick: () => submitRule(payload),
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
  try {
    let rules = JSON.parse(await read_context_from_clipboard());
    if (Array.isArray(rules)) {
      rule.value.source = rules;
    }
  } catch (e) {}
}

async function append_import_rules() {
  try {
    let rules = JSON.parse(await read_context_from_clipboard());
    if (Array.isArray(rules)) {
      rule.value.source.unshift(...rules);
    }
  } catch (e) {}
}
</script>

<template>
  <ConfigModal
    v-model:show="show"
    v-model:enabled="rule_enabled"
    :title="t('dns.rule_edit.title')"
    width="600px"
    @after-enter="enter"
  >
    <n-form style="flex: 1" ref="formRef" :model="rule" :cols="5">
      <n-grid x-gap="10" :cols="5">
        <n-form-item-gi
          :label="t('dns.rule_edit.priority')"
          :span="2"
          :validation-status="
            validationError === 'invalid_priority' ? 'error' : undefined
          "
          :feedback="
            validationError === 'invalid_priority'
              ? activeValidationText
              : undefined
          "
        >
          <n-input-number v-model:value="rule.index" clearable />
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

      <n-flex v-if="matchMode === 'catch_all'" vertical :size="10">
        <n-alert type="info" :title="t('dns.rule_edit.catch_all_alert_title')">
          {{ t("dns.rule_edit.catch_all_alert_desc") }}
        </n-alert>
        <n-alert v-if="willShadowOtherRules" type="warning">
          {{
            t("dns.rule_edit.catch_all_priority_warning", {
              index: rule.index,
            })
          }}
        </n-alert>
      </n-flex>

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

              <n-button :focusable="false" size="tiny" @click="export_config">
                {{ t("dns.rule_edit.copy") }}
              </n-button>
              <n-button :focusable="false" size="tiny" @click="import_rules">
                {{ t("dns.rule_edit.paste_replace") }}
              </n-button>
              <n-button
                :focusable="false"
                size="tiny"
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
          :loading="commit_spin"
          @click="saveRule"
          :disabled="isEditing && !isModified"
        >
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
