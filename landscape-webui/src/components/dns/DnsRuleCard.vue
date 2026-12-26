<script setup lang="ts">
import type { DnsRuleConfig } from "@landscape-router/types/api/schemas";
import { computed, ref } from "vue";
import { useI18n } from "vue-i18n";
import RoutingRuleCard from "@/components/flow/RoutingRuleCard.vue";
import { UpstreamIcon } from "@/icons";
import DnsRuleEditModal from "@/components/dns/DnsRuleEditModal.vue";
import { delDnsRules } from "@landscape-router/types/api/dns-rules/dns-rules";
import FlowMarkExhibit from "@/components/flow/FlowMarkExhibit.vue";
import { isCatchAllDnsRule } from "@/lib/dns/rules";

const props = withDefaults(
  defineProps<{
    rule: DnsRuleConfig;
    flowRules?: DnsRuleConfig[];
    isLastEnabledCatchAll?: boolean;
    isShadowed?: boolean;
  }>(),
  {
    isLastEnabledCatchAll: false,
    isShadowed: false,
  },
);
const { t } = useI18n();
const emit = defineEmits<{ refresh: [] }>();
const showEditor = ref(false);
const filterDisplay = {
  unfilter: { label: "dns.rule_edit.filter_unfilter", tone: "default" },
  only_ipv4: { label: "dns.rule_edit.filter_ipv4", tone: "info" },
  only_ipv6: { label: "dns.rule_edit.filter_ipv6", tone: "success" },
} as const;

const filter = computed(() => filterDisplay[props.rule.filter ?? "unfilter"]);
const isCatchAll = computed(() => isCatchAllDnsRule(props.rule));
const deleteConfirmText = computed(() =>
  props.isLastEnabledCatchAll
    ? t("dns.rule_card.confirm_delete_last_catch_all")
    : undefined,
);

async function deleteRule() {
  if (props.rule.id) {
    await delDnsRules(props.rule.id);
    emit("refresh");
  }
}
</script>

<template>
  <RoutingRuleCard
    :title="rule.name?.trim() || t('common.no_remark')"
    :enabled="rule.enable"
    :priority="rule.index"
    :sources="rule.source"
    :delete-rule="deleteRule"
    :delete-confirm="deleteConfirmText"
    :delete-confirm-danger="isLastEnabledCatchAll"
    @edit="showEditor = true"
  >
    <template #summary>
      <div class="upstream">
        <n-icon aria-hidden="true"><UpstreamIcon /></n-icon>
        <span>{{ t("dns.rule_card.upstream_config") }}</span>
        <strong><UpstreamExhibit :rule_id="rule.upstream_id" /></strong>
      </div>
    </template>

    <dl class="rule-facts">
      <div>
        <dt>{{ t("flow.rule_card.traffic_routing") }}</dt>
        <dd><FlowMarkExhibit :mark="rule.mark" :flow_id="rule.flow_id" /></dd>
      </div>
      <div v-if="rule.qos">
        <dt>{{ t("dns.rule_edit.qos") }}</dt>
        <dd>
          <n-tag size="small" :bordered="false" type="info">
            {{ t(`flow.qos.${rule.qos}`) }}
          </n-tag>
        </dd>
      </div>
      <div>
        <dt>{{ t("dns.rule_card.answer_filter") }}</dt>
        <dd>
          <n-tag size="small" :bordered="false" :type="filter.tone">
            {{ t(filter.label) }}
          </n-tag>
        </dd>
      </div>
    </dl>

    <template #source="{ source }">
      <RuleSourceExhibit :source="source" show-geo-details />
    </template>
    <template #empty>
      <div class="catch-all-empty">
        <n-tag
          v-if="isCatchAll"
          size="small"
          :bordered="false"
          :type="rule.enable ? 'info' : 'default'"
        >
          {{ t("dns.rule_card.catch_all_badge") }}
        </n-tag>
        <n-text>{{ t("dns.rule_card.no_match_rules") }}</n-text>
      </div>
    </template>
    <template v-if="isShadowed" #footer>
      <div class="shadowed-hint">
        <n-alert type="warning" :bordered="false">
          {{ t("dns.rule_card.shadowed_warning") }}
        </n-alert>
      </div>
    </template>
  </RoutingRuleCard>
  <DnsRuleEditModal
    v-model:show="showEditor"
    :flow_id="rule.flow_id"
    :rule_id="rule.id"
    :flow-rules="flowRules"
    @refresh="emit('refresh')"
  />
</template>

<style scoped>
.upstream {
  min-width: 0;
  color: var(--muted);
  font-size: 12px;
}
.upstream .n-icon {
  vertical-align: -0.12em;
  margin-inline-end: 4px;
  color: var(--accent);
}
.upstream strong {
  margin-inline-start: 4px;
  font-weight: 500;
}
.rule-facts {
  display: grid;
  grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
  margin: 12px;
}
.rule-facts > div:not(:last-child) {
  padding-inline-end: 12px;
}
.rule-facts > div + div {
  padding-inline-start: 12px;
  border-inline-start: 1px solid var(--n-border-color);
}
.rule-facts dt {
  margin: 0 0 4px;
  color: var(--muted);
  font-size: 12px;
  font-weight: 500;
}
.rule-facts dd {
  display: flex;
  align-items: flex-start;
  margin: 0;
}
.rule-facts dd :deep(.n-tag) {
  height: auto;
  min-height: var(--n-height);
  max-width: 100%;
  line-height: 1.35;
  white-space: normal;
}
.catch-all-empty {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.shadowed-hint {
  margin: 0 12px 12px;
}
</style>
