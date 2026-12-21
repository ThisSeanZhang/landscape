<script setup lang="ts">
import {
  getFlowRule,
  addFlowRule,
  updateFlowRule,
} from "@landscape-router/types/api/flow-rules/flow-rules";
import { useMessage } from "naive-ui";
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import ConfigModal from "@/components/common/ConfigModal.vue";
import FlowMatchRule from "./match/FlowMatchRule.vue";
import { flow_config_default } from "@/lib/flow/default_value";
import type {
  ApiFlowConfig as FlowConfig,
  FlowEntryRule,
  FlowBalanceMode,
  ApiWeightedFlowTarget as WeightedFlowTarget,
} from "@landscape-router/types/api/schemas";
import { useFrontEndStore } from "@/stores/app/front_end_config";
interface Props {
  rule_id?: string;
}

const props = defineProps<Props>();

const frontEndStore = useFrontEndStore();

const message = useMessage();
const { t } = useI18n();

const emit = defineEmits(["refresh"]);

const show = defineModel<boolean>("show", { required: true });

const rule_json = ref("");
const rule = ref<FlowConfig>();

const commit_spin = ref(false);
const isModified = computed(() => {
  return JSON.stringify(rule.value) !== rule_json.value;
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

const balanceModeValue = computed<FlowBalanceMode["t"]>({
  get() {
    return rule.value?.balance_mode?.t ?? "dst_ip";
  },
  set(value) {
    if (rule.value) {
      rule.value.balance_mode = { t: value };
    }
  },
});

const failover = computed(() => balanceModeValue.value === "failover");

// A direct link can mount the modal already open, without an enter transition.
watch(
  show,
  async (open, _, onCleanup) => {
    if (!open) return;
    let cancelled = false;
    onCleanup(() => {
      cancelled = true;
    });
    const config = props.rule_id
      ? await getFlowRule(props.rule_id)
      : flow_config_default();
    if (cancelled) return;
    config.flow_targets = normalizeFlowTargets(config.flow_targets);
    config.balance_mode ??= { t: "dst_ip" };
    rule.value = config;
    rule_json.value = JSON.stringify(config);
  },
  { immediate: true },
);

function findDuplicateEntryRules(rules: FlowEntryRule[]): string | null {
  const seen = new Set<string>();
  for (const rule of rules) {
    let key: string;
    if (rule.mode.t === "mac") {
      key = `mac:${rule.mode.mac_addr.toLowerCase()}`;
    } else if (rule.mode.t === "ip") {
      key = `ip:${rule.mode.ip}/${rule.mode.prefix_len}`;
    } else {
      key = `device:${rule.mode.device_id}`;
    }
    if (seen.has(key)) {
      return key;
    }
    seen.add(key);
  }
  return null;
}

async function saveRule() {
  if (!rule.value) {
    return;
  }

  rule.value.flow_targets = normalizeFlowTargets(rule.value.flow_targets);

  if (rule.value.flow_id == -1) {
    message.warning(t("flow.edit.duplicate_id_warning"));
    return;
  }

  if (rule.value.flow_id === 0) {
    message.warning(t("flow.edit.reserved_id_warning"));
    return;
  }

  if (
    rule.value.flow_targets.length > 0 &&
    rule.value.flow_targets.every((target) => (target.weight ?? 1) === 0)
  ) {
    message.warning(
      t(
        failover.value
          ? "flow.edit.all_zero_priority_warning"
          : "flow.edit.all_zero_weight_warning",
      ),
    );
    return;
  }

  const dup = findDuplicateEntryRules(rule.value.flow_match_rules);
  if (dup) {
    message.warning(t("flow.edit.duplicate_entry_warning", { dup }));
    return;
  }

  try {
    commit_spin.value = true;
    if (props.rule_id) {
      await updateFlowRule(props.rule_id, rule.value);
    } else {
      await addFlowRule(rule.value);
    }
    show.value = false;
    emit("refresh");
  } catch (_e: any) {
    // Error message already shown by axios interceptor
  } finally {
    commit_spin.value = false;
  }
}

function normalizeFlowTargets(
  flowTargets: WeightedFlowTarget[],
): WeightedFlowTarget[] {
  return flowTargets.map((target) => ({
    ...target,
    weight: target.weight ?? 1,
  }));
}
</script>

<template>
  <ConfigModal
    v-model:show="show"
    v-model:enabled="rule_enabled"
    :title="t('flow.edit.title')"
    :switch-disabled="!rule"
    width="600px"
    @after-leave="rule = undefined"
  >
    <!-- {{ rule }} -->
    <n-form v-if="rule" style="flex: 1" ref="formRef" :model="rule" :cols="5">
      <n-grid :cols="5" :x-gap="10">
        <n-form-item-gi :label="t('flow.edit.flow_id_label')" :span="2">
          <n-input-number
            :min="1"
            :max="255"
            v-model:value="rule.flow_id"
            clearable
          />
        </n-form-item-gi>
        <n-form-item-gi :span="3" :label="t('flow.edit.name')">
          <n-input
            :type="frontEndStore.presentation_mode ? 'password' : 'text'"
            v-model:value="rule.name"
            :placeholder="t('flow.edit.name_placeholder')"
          />
        </n-form-item-gi>
        <n-form-item-gi :span="5" :label="t('flow.edit.remark')">
          <n-input
            :type="frontEndStore.presentation_mode ? 'password' : 'text'"
            v-model:value="rule.remark"
          />
        </n-form-item-gi>
      </n-grid>
      <n-form-item>
        <template #label>
          <Notice
            >{{ t("flow.edit.entry_rules_title") }}
            <template #msg>
              {{ t("flow.edit.entry_rules_desc_1") }}<br />
              {{ t("flow.edit.entry_rules_desc_2") }}<br />
              {{ t("flow.edit.entry_rules_desc_3") }}
            </template>
          </Notice>
        </template>
        <FlowMatchRule v-model:match_rules="rule.flow_match_rules">
        </FlowMatchRule>
      </n-form-item>
      <n-form-item>
        <template #label>
          <Notice>
            {{ t("flow.edit.balance_mode_label") }}
            <template #msg>
              <template v-if="failover">{{
                t("flow.edit.balance_mode_desc_failover")
              }}</template>
              <template v-else>
                {{ t("flow.edit.balance_mode_desc_dst_ip") }}<br />
                {{ t("flow.edit.balance_mode_desc_five_tuple") }}
              </template>
            </template>
          </Notice>
        </template>
        <n-radio-group v-model:value="balanceModeValue" size="small">
          <n-radio-button value="dst_ip">
            {{ t("flow.edit.balance_mode_dst_ip") }}
          </n-radio-button>
          <n-radio-button value="five_tuple">
            {{ t("flow.edit.balance_mode_five_tuple") }}
          </n-radio-button>
          <n-radio-button value="failover">
            {{ t("flow.edit.balance_mode_failover") }}
          </n-radio-button>
        </n-radio-group>
      </n-form-item>
      <n-form-item label="">
        <template #label>
          <Notice>
            {{ t("flow.edit.target_rules_title") }}
            <template #msg>
              {{
                t(
                  failover
                    ? "flow.edit.failover_priority_hint"
                    : "flow.edit.target_rules_desc_1",
                )
              }}<br />
              {{ t("flow.edit.target_rules_desc_2") }}
            </template>
          </Notice>
        </template>

        <n-flex vertical style="width: 100%">
          <n-text v-if="failover" depth="3" style="font-size: 12px">
            {{ t("flow.edit.failover_priority_hint") }}
          </n-text>
          <FlowTargetRule
            v-model:target_rules="rule.flow_targets"
            :failover="failover"
          />
        </n-flex>
      </n-form-item>
    </n-form>
    <template #footer>
      <n-flex justify="space-between">
        <n-button @click="show = false">{{ t("common.cancel") }}</n-button>
        <n-button
          :loading="commit_spin"
          @click="saveRule"
          :disabled="!rule || !isModified"
        >
          {{ t("common.save") }}
        </n-button>
      </n-flex>
    </template>
  </ConfigModal>
</template>
