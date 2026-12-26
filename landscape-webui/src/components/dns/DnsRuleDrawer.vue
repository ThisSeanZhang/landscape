<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from "vue";
import type { DnsRuleConfig } from "@landscape-router/types/api/schemas";
import DnsRuleCard from "@/components/dns/DnsRuleCard.vue";
import {
  getFlowDnsRules,
  addManyDnsRules,
} from "@landscape-router/types/api/dns-rules/dns-rules";
import { getDnsUpstreams } from "@landscape-router/types/api/dns-upstreams/dns-upstreams";
import {
  copy_context_to_clipboard,
  read_context_from_clipboard,
} from "@/lib/common";
import {
  analyzeFlowDnsRules,
  compareDnsRules,
  isUnreportedNetworkError,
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

let readToken = 0;
let activeReads = 0;
let importToken = 0;
let mounted = true;

watch([show, () => props.flow_id], ([visible]) => {
  importToken += 1;
  if (!visible) {
    readToken += 1;
  }
});

onBeforeUnmount(() => {
  mounted = false;
  importToken += 1;
  readToken += 1;
});

function isImportActive(token: number, flowId: number) {
  return (
    mounted && token === importToken && show.value && flowId === props.flow_id
  );
}

async function read_rules() {
  const token = ++readToken;
  const flowId = props.flow_id;
  activeReads += 1;
  rule_loading_spin.value = true;
  try {
    const fresh = (await getFlowDnsRules(flowId)).sort(compareDnsRules);
    if (!mounted || token !== readToken || flowId !== props.flow_id) return;
    rules.value = fresh;
  } finally {
    activeReads = Math.max(0, activeReads - 1);
    if (mounted) {
      rule_loading_spin.value = activeReads > 0;
    }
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
  const iToken = ++importToken;
  const flowId = props.flow_id;
  let input: unknown;
  try {
    const raw = await read_context_from_clipboard();
    if (!isImportActive(iToken, flowId)) {
      return;
    }
    input = JSON.parse(raw);
  } catch {
    if (!isImportActive(iToken, flowId)) {
      return;
    }
    message.warning(t("dns.rule_drawer.invalid_import"));
    return;
  }

  let latestRules: DnsRuleConfig[];
  let validUpstreamIds: Set<string>;
  try {
    const rToken = ++readToken;
    const [freshRules, upstreams] = await Promise.all([
      getFlowDnsRules(flowId),
      getDnsUpstreams(),
    ]);
    if (!isImportActive(iToken, flowId)) {
      return;
    }
    if (rToken !== readToken) {
      message.warning(t("dns.rule_drawer.import_stale_retry"));
      return;
    }
    latestRules = [...freshRules].sort(compareDnsRules);
    rules.value = latestRules;
    validUpstreamIds = new Set(
      upstreams
        .map((item) => item.id)
        .filter((id): id is string => typeof id === "string" && id.length > 0),
    );
  } catch (error) {
    if (isImportActive(iToken, flowId) && isUnreportedNetworkError(error)) {
      message.error(t("dns.rule_drawer.import_preflight_error"));
    }
    return;
  }

  const batch = prepareDnsRuleImport(
    input,
    flowId,
    latestRules,
    validUpstreamIds,
  );
  if ("error" in batch) {
    if (batch.error === "index_conflict") {
      message.warning(
        t("dns.rule_drawer.import_conflict", { index: batch.index }),
      );
    } else if (batch.error === "missing_upstream") {
      message.warning(
        t("dns.rule_drawer.import_missing_upstream", {
          upstream_id: batch.upstreamId,
        }),
      );
    } else {
      message.warning(t("dns.rule_drawer.invalid_import"));
    }
    return;
  }
  try {
    await addManyDnsRules(batch.rules);
  } catch (error) {
    const errorId = (error as { error_id?: string } | null)?.error_id;
    if (errorId === "dns_rule.index_conflict") {
      if (mounted && show.value && flowId === props.flow_id) {
        await read_rules().catch(() => {});
      }
    } else if (isUnreportedNetworkError(error)) {
      message.error(t("dns.rule_drawer.import_network_error"));
    }
    return;
  }
  message.success(t("dns.rule_drawer.import_success"));
  if (!mounted || !show.value || flowId !== props.flow_id) return;
  try {
    await read_rules();
  } catch (error) {
    if (isUnreportedNetworkError(error)) {
      message.warning(t("dns.rule_drawer.import_refresh_failed"));
    }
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
