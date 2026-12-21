<script setup lang="ts">
import { useListFocus } from "@/composables/useRouteFocus";
import { get_firewall_blacklists } from "@/api/firewall/blacklist";
import FirewallBlacklistEditModal from "@/components/firewall/FirewallBlacklistEditModal.vue";
import FirewallBlacklistCard from "@/components/firewall/FirewallBlacklistCard.vue";
import type { FirewallBlacklistConfig } from "@landscape-router/types/api/schemas";
import { onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";

const configs = ref<FirewallBlacklistConfig[]>([]);
const show_create_modal = ref(false);
const { t } = useI18n();

async function read_configs() {
  configs.value = await get_firewall_blacklists();
}

onMounted(async () => {
  await read_configs();
});

const focus = useListFocus(configs, (row) => row.id);
</script>
<template>
  <div class="page-stack">
    <n-flex align="center">
      <n-button @click="show_create_modal = true">{{
        t("common.create")
      }}</n-button>
      <n-text depth="3">
        {{ t("firewall.card.ip_blacklist_desc") }}
      </n-text>
    </n-flex>

    <n-divider style="margin: 0" />

    <n-grid
      v-if="configs.length > 0"
      x-gap="12"
      y-gap="12"
      cols="1 600:2 900:3 1200:4 1600:5"
    >
      <n-grid-item
        v-for="config in configs"
        :key="config.id"
        v-bind="focus.props(config)"
        style="display: flex"
      >
        <FirewallBlacklistCard :rule="config" @refresh="read_configs()" />
      </n-grid-item>
    </n-grid>

    <n-empty
      v-else
      :description="t('common.no_firewall_rules')"
      style="padding-block: 40px"
    />

    <FirewallBlacklistEditModal
      v-model:show="show_create_modal"
      :id="null"
      @refresh="read_configs()"
    />
  </div>
</template>
