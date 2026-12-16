<script setup lang="ts">
import { computed, h, ref } from "vue";
import { NIcon, type MenuOption } from "naive-ui";
import { useI18n } from "vue-i18n";
import { useRoute, useRouter } from "vue-router";
import CopyRight from "@/components/common/CopyRight.vue";
import { PanelLeftCloseIcon, PanelLeftOpenIcon } from "@/icons";
import { useCapabilityStore } from "@/stores/system/capability";
import { navigation, type NavigationItem } from "@/router/navigation";

const route = useRoute();
const router = useRouter();
const { t } = useI18n();
const capabilityStore = useCapabilityStore();
defineProps<{ mobile: boolean }>();
const open = defineModel<boolean>("open", { default: false });
const collapsed = ref(true);
const menuSizing = { collapsedWidth: 64, collapsedIconSize: 22 };

function menuIcon(icon: NonNullable<NavigationItem["icon"]>) {
  return () => h(NIcon, null, { default: () => h(icon) });
}

const toggleOptions = computed<MenuOption[]>(() => [
  {
    key: "toggle-sidebar",
    label: collapsed.value
      ? t("common.expand_menu")
      : t("common.collapse_menu"),
    icon: menuIcon(collapsed.value ? PanelLeftOpenIcon : PanelLeftCloseIcon),
  },
]);

function toggleNodeProps() {
  return {
    tabindex: 0,
    "aria-expanded": collapsed.value ? "false" : "true",
    "aria-controls": "sidebar-menu",
  } as const;
}

function toggleSidebar() {
  collapsed.value = !collapsed.value;
}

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
        icon: icon ? menuIcon(icon) : undefined,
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
    :collapsed-width="menuSizing.collapsedWidth"
    :width="240"
    show-trigger="bar"
    content-style="display: flex; flex-direction: column; overflow: hidden"
  >
    <n-layout-header class="sidebar-header" :bordered="!collapsed">
      <span v-if="!collapsed">Landscape</span>
    </n-layout-header>
    <n-scrollbar style="flex: 1; min-height: 0">
      <n-menu
        id="sidebar-menu"
        :value="activeMenu"
        :options="menuOptions"
        :collapsed="collapsed"
        v-bind="menuSizing"
        @update:value="openRoute"
      />
    </n-scrollbar>
    <n-menu
      class="sidebar-toggle"
      :value="null"
      :options="toggleOptions"
      :node-props="toggleNodeProps"
      :collapsed="collapsed"
      v-bind="menuSizing"
      @update:value="toggleSidebar"
      @keydown.enter.prevent="toggleSidebar"
      @keydown.space.prevent="toggleSidebar"
    />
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

.sidebar-toggle {
  flex: none;
}

.sidebar-toggle :deep([role="menuitem"]:focus-visible) {
  outline-offset: -2px;
}
</style>
