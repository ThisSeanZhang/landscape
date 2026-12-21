<script lang="ts" setup>
import { useListFocus } from "@/composables/useRouteFocus";
import { get_static_nat_mappings_v4 } from "@/api/firewall/static_nat_mapping";
import type { StaticNatMappingV4ConfigView as StaticNatMappingV4Config } from "@landscape-router/types/api/schemas";
import { ref, onMounted } from "vue";
import { useI18n } from "vue-i18n";

const mapping_rules = ref<StaticNatMappingV4Config[]>([]);
const { t } = useI18n();

async function refresh_rules() {
  mapping_rules.value = await get_static_nat_mappings_v4();
}

onMounted(async () => {
  await refresh_rules();
});

const show_edit_modal = ref(false);

const focus = useListFocus(mapping_rules, (row) => row.id);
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
          v-for="rule in mapping_rules"
          :key="rule.id"
          v-bind="focus.props(rule)"
        >
          <StaticMappingV4Card @refresh="refresh_rules()" :rule="rule">
          </StaticMappingV4Card>
        </n-grid-item>
      </n-grid>
    </n-flex>

    <MappingEditV4Modal @refresh="refresh_rules" v-model:show="show_edit_modal">
    </MappingEditV4Modal>
  </div>
</template>
