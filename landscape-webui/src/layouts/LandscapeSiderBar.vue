<script setup lang="ts">
import { computed, h, ref } from "vue";
import { NIcon, type MenuOption } from "naive-ui";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";
import CopyRight from "@/components/common/CopyRight.vue";
import { useCapabilityStore } from "@/stores/system/capability";
import { navigation, type NavigationItem } from "@/router/navigation";

const route = useRoute();
const router = useRouter();
const { t } = useI18n();
const capabilityStore = useCapabilityStore();
defineProps<{ mobile: boolean }>();
const open = defineModel<boolean>("open", { default: false });
const collapsed = ref(true);

function buildMenu(items: NavigationItem[]): MenuOption[] {
  return items.flatMap(({ name, icon, children, hideWhenUnavailable }) => {
    const options = children ? buildMenu(children) : undefined;
    const capability = children
      ? undefined
      : router.resolve({ name }).meta.capability;
    const disabled =
      typeof capability === "string" && !capabilityStore.HAS(capability);
    if (disabled && hideWhenUnavailable) return [];
    return [
      {
        key: name,
        label: t(name),
        icon: icon
          ? () => h(NIcon, null, { default: () => h(icon) })
          : undefined,
        children: options,
        disabled: options ? options.every((child) => child.disabled) : disabled,
      },
    ];
  });
}

const menuOptions = computed(() => buildMenu(navigation));
const activeMenu = computed(() => String(route.meta.activeMenu ?? route.name));
function openRoute(name: string) {
  open.value = false;
  router.push({ name });
}
</script>
<template>
  <n-drawer v-if="mobile" v-model:show="open" placement="left" :width="280">
    <n-drawer-content
      :title="t('common.navigation')"
      closable
      :body-content-style="{ padding: 0 }"
    >
      <n-menu
        :options="menuOptions"
        :value="activeMenu"
        @update:value="openRoute"
      />
      <template #footer><CopyRight :icon="true" /></template>
    </n-drawer-content>
  </n-drawer>
  <n-layout-sider
    v-else
    v-model:collapsed="collapsed"
    bordered
    collapse-mode="width"
    :collapsed-width="64"
    :width="240"
    show-trigger="bar"
    content-style="display: flex; flex-direction: column; overflow: hidden"
  >
    <n-layout-header class="sidebar-header" :bordered="!collapsed">
      <span v-if="!collapsed">Landscape</span>
    </n-layout-header>
    <n-scrollbar style="flex: 1; min-height: 0">
      <n-menu
        :value="activeMenu"
        :options="menuOptions"
        :collapsed="collapsed"
        :collapsed-width="64"
        :collapsed-icon-size="22"
        @update:value="openRoute"
      />
    </n-scrollbar>
    <n-layout-footer class="sidebar-footer" bordered>
      <CopyRight :icon="true" />
    </n-layout-footer>
  </n-layout-sider>
</template>

<style scoped>
.sidebar-header,
.sidebar-footer {
  flex: none;
  display: flex;
  align-items: center;
  justify-content: center;
  min-height: var(--app-header-height);
}
</style>
