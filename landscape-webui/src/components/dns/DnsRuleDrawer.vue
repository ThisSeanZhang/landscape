<script setup lang="ts">
import { computed, ref } from "vue";
import type { DnsRuleConfig } from "@landscape-router/types/api/schemas";
import DnsRuleCard from "@/components/dns/DnsRuleCard.vue";
import {
  getFlowDnsRules,
  addManyDnsRules,
} from "@landscape-router/types/api/dns-rules/dns-rules";
import {
  copy_context_to_clipboard,
  read_context_from_clipboard,
} from "@/lib/common";
import {
  analyzeFlowDnsRules,
  compareDnsRules,
  prepareDnsRuleImport,
} from "@/lib/dns/rules";
import { useMessage } from "naive-ui";
import { DnsLookupIcon } from "@/icons";
import { useI18n } from "vue-i18n";
const message = useMessage();
const { t } = useI18n();
interface Props {
  flow_id?: number;
}

const props = withDefaults(defineProps<Props>(), {
  flow_id: 0,
});

const show = defineModel<boolean>("show", { required: true });
const rules = ref<DnsRuleConfig[]>([]);

async function read_rules() {
  rule_loading_spin.value = true;
  try {
    rules.value = (await getFlowDnsRules(props.flow_id)).sort(compareDnsRules);
  } finally {
    rule_loading_spin.value = false;
  }
}

const show_create_modal = ref(false);
const show_query_modal = ref(false);

async function export_config() {
  let configs = await getFlowDnsRules(props.flow_id);
  await copy_context_to_clipboard(
    message,
    JSON.stringify(
      configs,
      (key, value) => {
        if (key === "id") {
          return undefined;
        }
        // if (key === "flow_id") {
        //   return undefined;
        // }
        return value;
      },
      2,
    ),
  );
}

async function import_rules() {
  let input: unknown;
  try {
    input = JSON.parse(await read_context_from_clipboard());
  } catch {
    message.warning(t("dns.rule_drawer.invalid_import"));
    return;
  }
  const batch = prepareDnsRuleImport(input, props.flow_id, rules.value);
  if ("error" in batch) {
    message.warning(
      batch.error === "index_conflict"
        ? t("dns.rule_drawer.import_conflict", { index: batch.index })
        : t("dns.rule_drawer.invalid_import"),
    );
    return;
  }
  try {
    await addManyDnsRules(batch.rules);
    message.success(t("dns.rule_drawer.import_success"));
    await read_rules();
  } catch {
    // The API interceptor already reports the error.
  }
}

const title = computed(() => {
  if (props.flow_id === 0) {
    return t("dns.rule_drawer.title_default");
  } else {
    return t("dns.rule_drawer.title_flow", { flow_id: props.flow_id });
  }
});
const rule_loading_spin = ref(false);
const flowRuleAnalysis = computed(() => analyzeFlowDnsRules(rules.value));
</script>
<template>
  <n-drawer
    @after-enter="read_rules()"
    v-model:show="show"
    width="500px"
    placement="right"
  >
    <n-drawer-content
      :loading="true"
      :title="title"
      closable
      :native-scrollbar="false"
      body-content-style="height: 100%; padding: 14px 16px"
    >
      <n-spin
        style="height: 100%"
        content-style="height: 100%"
        :show="rule_loading_spin"
      >
        <n-flex style="height: 100%" vertical>
          <n-flex>
            <n-button style="flex: 1" @click="show_create_modal = true">
              {{ t("dns.rule_drawer.add_rule") }}
            </n-button>
            <n-button style="flex: 1" @click="export_config">
              {{ t("dns.rule_drawer.export_clipboard") }}
            </n-button>
            <n-popconfirm @positive-click="import_rules">
              <template #trigger>
                <n-button style="flex: 1" @click="">
                  {{ t("dns.rule_drawer.import_clipboard") }}
                </n-button>
              </template>
              {{ t("dns.rule_drawer.confirm_import") }}
            </n-popconfirm>
            <n-button
              :aria-label="t('dns.check_domain.run_query')"
              @click="show_query_modal = true"
            >
              <template #icon>
                <n-icon>
                  <DnsLookupIcon />
                </n-icon>
              </template>
            </n-button>
          </n-flex>
          <n-alert
            v-if="flowRuleAnalysis.duplicatePriorities.length"
            type="warning"
          >
            {{
              t("dns.rule_drawer.legacy_priorities", {
                indices: flowRuleAnalysis.duplicatePriorities.join(", "),
              })
            }}
          </n-alert>
          <n-alert
            v-if="flowRuleAnalysis.missingEnabledCatchAll"
            type="warning"
            :title="t('dns.rule_drawer.missing_catch_all_title')"
          >
            {{ t("dns.rule_drawer.missing_catch_all_desc") }}
          </n-alert>
          <n-scrollbar
            class="drawer-scroll-gutter"
            content-class="drawer-scroll-content"
          >
            <n-flex vertical>
              <DnsRuleCard
                @refresh="read_rules()"
                v-for="rule in rules"
                :key="rule.id ?? rule.index"
                :rule="rule"
                :flow-rules="rules"
                :is-last-enabled-catch-all="
                  flowRuleAnalysis.isLastEnabledCatchAll(rule.id)
                "
                :is-shadowed="
                  Boolean(
                    rule.id && flowRuleAnalysis.shadowedRuleIds.has(rule.id),
                  )
                "
              >
              </DnsRuleCard>
            </n-flex>
          </n-scrollbar>
        </n-flex>
      </n-spin>
      <DnsRuleEditModal
        v-model:show="show_create_modal"
        :flow_id="props.flow_id"
        :rule_id="null"
        :flow-rules="rules"
        @refresh="read_rules()"
      ></DnsRuleEditModal>
      <CheckDomainDrawer
        v-model:show="show_query_modal"
        :flow_id="flow_id"
        @rules-changed="read_rules"
      ></CheckDomainDrawer>
    </n-drawer-content>
  </n-drawer>
</template>
