<script setup lang="ts">
import { ref } from "vue";
import { useI18n } from "vue-i18n";
import MobileInterfaceList from "@/components/network/topology/MobileInterfaceList.vue";
import NetFlow from "@/components/network/topology/NetFlow.vue";

defineProps<{ mobile: boolean }>();
const { t } = useI18n();
const mapOpen = ref(false);
</script>

<template>
  <section
    class="topology-widget"
    :class="{ mobile }"
    :aria-label="t('common.topology_divider')"
  >
    <div v-if="mobile" class="section-heading">
      <h2>{{ t("topology.interfaces") }}</h2>
      <n-button-group
        size="small"
        role="group"
        :aria-label="t('topology.interfaces')"
      >
        <n-button
          v-for="map in [false, true]"
          :key="String(map)"
          :aria-pressed="mapOpen === map"
          :type="mapOpen === map ? 'primary' : 'default'"
          secondary
          @click="mapOpen = map"
        >
          {{ t(map ? "topology.graph_view" : "topology.list_view") }}
        </n-button>
      </n-button-group>
    </div>
    <MobileInterfaceList v-if="mobile && !mapOpen" />
    <NetFlow v-else class="topology" />
  </section>
</template>

<style scoped>
.topology-widget {
  display: flex;
  flex-direction: column;
  gap: var(--page-gap);
  height: 100%;
  min-width: 0;
}
.section-heading {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
h2 {
  margin: 0;
  font-size: 17px;
}
.topology {
  flex: 1;
  min-height: 360px;
  min-width: 0;
}
.mobile .topology {
  min-height: 550px;
}
</style>
