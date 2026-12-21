<script lang="ts" setup>
import { useListFocus } from "@/composables/useRouteFocus";
import { get_dns_redirects } from "@/api/dns/redirect";
import type { DNSRedirectRule } from "@landscape-router/types/api/schemas";
import { ref, onMounted } from "vue";
import { useI18n } from "vue-i18n";

const redirect_rules = ref<DNSRedirectRule[]>([]);
const { t } = useI18n();

async function refresh_rules() {
  redirect_rules.value = await get_dns_redirects();
}

onMounted(async () => {
  await refresh_rules();
});

const show_edit_modal = ref(false);

const focus = useListFocus(redirect_rules, (row) => row.id);
</script>
<template>
  <div class="page-stack">
    <n-flex>
      <n-button @click="show_edit_modal = true">{{
        t("common.create")
      }}</n-button>
    </n-flex>
    <n-flex>
      <n-grid x-gap="12" y-gap="12" cols="1 600:2 1200:3 1600:3">
        <n-grid-item
          v-for="rule in redirect_rules"
          :key="rule.id"
          v-bind="focus.props(rule)"
        >
          <DnsRedirectCard @refresh="refresh_rules()" :rule="rule">
          </DnsRedirectCard>
        </n-grid-item>
      </n-grid>
    </n-flex>

    <DnsRedirectEditModal
      :rule_id="null"
      @refresh="refresh_rules"
      v-model:show="show_edit_modal"
    >
    </DnsRedirectEditModal>
  </div>
</template>
