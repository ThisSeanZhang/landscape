<script setup lang="ts">
import type { CardLayout } from "./cardLayout";
defineProps<{ layout?: CardLayout }>();
</script>

<template>
  <div class="overview-sections" :class="layout">
    <div><slot /></div>
    <template v-if="layout !== 'strip'">
      <n-divider :vertical="layout === 'wide'" />
      <div><slot name="below" /></div>
    </template>
  </div>
</template>

<style scoped>
.overview-sections {
  flex: 1;
  display: grid;
  grid-template-rows: 1fr 1px 1fr;
  grid-template-columns: minmax(0, 1fr);
  align-items: center;
  row-gap: var(--overview-gap, 10px);
}
.overview-sections > .n-divider {
  margin: 0;
}
.strip,
.wide {
  grid-template-rows: 1fr;
}
.wide {
  grid-template-columns: minmax(0, 1fr) 1px minmax(0, 1fr);
  column-gap: var(--inset);
}
.wide > .n-divider {
  height: 80%;
}
</style>
