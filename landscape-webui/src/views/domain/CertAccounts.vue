<script lang="ts" setup>
import { useListFocus } from "@/composables/useRouteFocus";
import { get_cert_accounts } from "@/api/domain/cert/account";
import type { CertAccountConfig } from "@landscape-router/types/api/schemas";
import { ref, onMounted } from "vue";
import { useI18n } from "vue-i18n";

const items = ref<CertAccountConfig[]>([]);
const { t } = useI18n();
const show_edit_modal = ref(false);

async function refresh() {
  items.value = await get_cert_accounts();
}

onMounted(async () => {
  await refresh();
});

const focus = useListFocus(items, (row) => row.id);
</script>

<template>
  <div class="page-stack">
    <n-flex>
      <n-button @click="show_edit_modal = true">
        {{ t("common.create") }}
      </n-button>
    </n-flex>
    <n-flex
      v-if="items.length === 0"
      justify="center"
      style="padding-block: 40px"
    >
      <n-empty :description="t('cert.no_accounts')" />
    </n-flex>
    <n-flex v-else>
      <n-grid x-gap="12" y-gap="12" cols="1 600:2 1200:3">
        <n-grid-item
          v-for="item in items"
          :key="item.id"
          v-bind="focus.props(item)"
        >
          <CertAccountCard @refresh="refresh()" :rule="item" />
        </n-grid-item>
      </n-grid>
    </n-flex>

    <CertAccountEditModal
      :rule_id="null"
      @refresh="refresh"
      v-model:show="show_edit_modal"
    />
  </div>
</template>
