<script setup lang="ts">
import { useListFocus } from "@/composables/useRouteFocus";
import { computed } from "vue";
import { useDockerStore } from "@/stores/container/status_docker";
import DockerContainerCard from "@/components/docker/DockerContainerCard.vue";

const dockerStatus = useDockerStore();
const focus = useListFocus(
  computed(() => dockerStatus.container_summarys),
  (row) => row.Id || row.Names?.[0]?.replace(/^\/+/, ""),
);
</script>
<template>
  <n-grid x-gap="12" y-gap="12" cols="1 600:3 1200:4 1900:6">
    <n-gi
      :span="1"
      v-for="container in dockerStatus.container_summarys"
      :key="container.Id || container.Names?.[0]"
      v-bind="focus.props(container)"
    >
      <!-- {{ container }} -->
      <DockerContainerCard :container="container" />
    </n-gi>
  </n-grid>
</template>
