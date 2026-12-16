<script setup lang="ts">
import { onMounted, onBeforeUnmount } from "vue";
import { useDockerStore } from "@/stores/container/status_docker";
import useDockerImgTask from "@/stores/container/docker_img_task";
import DockerAllContainer from "@/components/docker/DockerAllContainer.vue";
import DockerStatusCard from "@/components/docker/DockerStatusCard.vue";

const dockerStore = useDockerStore();
const dockerImgTask = useDockerImgTask();

onMounted(() => {
  dockerStore.SET_ACTIVE(true);
  dockerImgTask.SET_ACTIVE(true);
});

onBeforeUnmount(() => {
  dockerStore.SET_ACTIVE(false);
  dockerImgTask.SET_ACTIVE(false);
  dockerImgTask.DISCONNECT();
});
</script>
<template>
  <div class="page-stack">
    <DockerStatusCard />
    <DockerAllContainer />
  </div>
</template>
