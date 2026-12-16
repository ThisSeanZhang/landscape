<script setup lang="ts">
import { computed, ref } from "vue";
import { delete_dns_redirect } from "@/api/dns/redirect";
import type { DNSRedirectRule } from "@landscape-router/types/api/schemas";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useI18n } from "vue-i18n";

const frontEndStore = useFrontEndStore();
const { t } = useI18n();
type Props = {
  rule: DNSRedirectRule;
};

const props = defineProps<Props>();
const emit = defineEmits(["refresh"]);

const show_edit_modal = ref(false);
const answerModeText = computed(() =>
  props.rule.answer_mode === "all_local_ips"
    ? t("dns.redirect_card.answer_mode_all_local_ips")
    : t("dns.redirect_card.answer_mode_static_ips"),
);
const blockMetadataQueriesText = computed(() =>
  props.rule.block_metadata_queries !== false
    ? t("dns.redirect_card.block_metadata_queries_on")
    : t("dns.redirect_card.block_metadata_queries_off"),
);
const title = computed(
  () => props.rule.name?.trim() || props.rule.remark || t("common.unnamed"),
);

async function del() {
  if (props.rule.id) {
    await delete_dns_redirect(props.rule.id);
    emit("refresh");
  }
}
</script>

<template>
  <n-card size="small">
    <template #header>
      <StatusTitle :enable="rule.enable" :remark="title"></StatusTitle>
    </template>

    <n-descriptions
      label-style="width: 81px"
      bordered
      label-placement="left"
      :column="1"
      size="small"
    >
      <n-descriptions-item :label="t('dns.redirect_card.apply_to')">
        <n-flex v-if="rule.apply_flows.length > 0">
          <n-tag v-for="value in rule.apply_flows" :bordered="false">
            {{ value === 0 ? t("dns.redirect_card.default_flow") : value }}
          </n-tag>
        </n-flex>
        <n-flex v-else>
          <span style="min-height: 28px">{{
            t("dns.redirect_card.all_flows")
          }}</span>
        </n-flex>
      </n-descriptions-item>

      <n-descriptions-item :label="t('dns.redirect_card.answer_mode')">
        {{ answerModeText }}
      </n-descriptions-item>

      <n-descriptions-item
        :label="t('dns.redirect_card.block_metadata_queries')"
      >
        {{ blockMetadataQueriesText }}
      </n-descriptions-item>

      <n-descriptions-item :label="t('dns.redirect_card.response_info')">
        <n-flex v-if="rule.answer_mode === 'all_local_ips'">
          <span style="min-height: 28px">{{
            t("dns.redirect_card.response_all_local_ips")
          }}</span>
        </n-flex>
        <n-flex v-else-if="rule.result_info.length > 0">
          <n-tag v-for="value in rule.result_info" :bordered="false">
            {{ frontEndStore.MASK_INFO(value) }}
          </n-tag>
        </n-flex>
        <n-flex v-else>
          <span style="min-height: 28px">{{
            t("dns.redirect_card.response_block")
          }}</span>
        </n-flex>
      </n-descriptions-item>

      <n-descriptions-item :label="t('dns.rule_card.match_rules')">
        <n-scrollbar style="height: 90px">
          <n-flex>
            <RuleSourceExhibit v-for="item in rule.match_rules" :source="item">
            </RuleSourceExhibit>
          </n-flex>
        </n-scrollbar>
        <!-- {{ rule.match_rules }} -->
      </n-descriptions-item>
      <n-descriptions-item
        v-if="rule.name && rule.remark"
        :label="t('common.remark')"
      >
        {{ rule.remark }}
      </n-descriptions-item>
    </n-descriptions>

    <template #header-extra>
      <n-flex>
        <n-button
          size="small"
          type="warning"
          secondary
          @click="show_edit_modal = true"
        >
          {{ t("common.edit") }}
        </n-button>

        <n-popconfirm @positive-click="del()">
          <template #trigger>
            <n-button size="small" type="error" secondary @click="">
              {{ t("common.delete") }}
            </n-button>
          </template>
          {{ t("common.confirm_delete") }}
        </n-popconfirm>
      </n-flex>
    </template>
  </n-card>
  <DnsRedirectEditModal
    @refresh="emit('refresh')"
    :rule_id="rule.id"
    v-model:show="show_edit_modal"
  >
  </DnsRedirectEditModal>
</template>
