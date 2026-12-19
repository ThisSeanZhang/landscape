<script setup lang="ts">
import { useI18n } from "vue-i18n";
import LogicalTopologyView from "@/components/network/topology/logical/LogicalTopologyView.vue";
import { useTopologyData } from "@/composables/useTopologyData";

const { t } = useI18n();
useTopologyData();
</script>

<template>
  <section class="topology-widget" :aria-label="t('common.topology_divider')">
    <LogicalTopologyView :initial-show-clients="false" />
  </section>
</template>

<style scoped>
.topology-widget {
  display: flex;
  height: 100%;
  min-width: 0;
}
</style>
