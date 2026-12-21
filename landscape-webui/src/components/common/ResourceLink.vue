<script lang="ts" setup>
import { computed } from "vue";
import { resourceRoute, type Resource } from "@/router/resources";

const props = defineProps<{
  resource: Resource;
  resourceId?: string | number | null;
}>();
const destination = computed(() =>
  props.resourceId == null || props.resourceId === ""
    ? undefined
    : resourceRoute(props.resource, props.resourceId),
);
</script>

<template>
  <RouterLink
    v-if="destination"
    class="resource-link"
    :to="destination"
    :title="$t(destination.name)"
    @click.stop
    ><slot
  /></RouterLink>
  <slot v-else />
</template>

<style scoped>
.resource-link {
  color: inherit;
  text-decoration: underline;
  text-underline-offset: 3px;
  text-decoration-color: color-mix(in srgb, currentColor 55%, transparent);
  overflow-wrap: anywhere;
}
.resource-link:hover,
.resource-link:focus-visible {
  color: var(--route-focus-color, #2080f0);
  text-decoration-color: currentColor;
}
</style>
