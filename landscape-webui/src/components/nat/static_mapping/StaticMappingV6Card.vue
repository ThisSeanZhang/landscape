<script setup lang="ts">
import ResourceLink from "@/components/common/ResourceLink.vue";
import { delete_static_nat_mapping_v6 } from "@/api/firewall/static_nat_mapping";
import type { StaticNatMappingV6ConfigView as StaticNatMappingV6Config } from "@landscape-router/types/api/schemas";
import { computed, ref } from "vue";

import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { link_label } from "@/lib/network/wan/wan_link";
import { usePreferenceStore } from "@/stores/app/preference";
import { useI18n } from "vue-i18n";

const enrolledDeviceStore = useEnrolledDeviceStore();
const wan = useWanLinkStore();
const prefStore = usePreferenceStore();
const frontEndStore = useFrontEndStore();
const { t } = useI18n();

const rule = defineModel<StaticNatMappingV6Config>("rule", { required: true });
const title = computed(
  () => rule.value.name?.trim() || rule.value.remark || t("common.unnamed"),
);

const target = computed(
  () => rule.value.lan_target ?? { t: "address" as const, ipv6: "" },
);

const portConfigPorts = computed<number[]>(() => {
  const pc = rule.value?.port_config;
  return pc?.mode === "ports" ? (pc.ports ?? []) : [];
});

function formatTarget(): string {
  if (target.value.t === "local") return t("nat.mapping.target_type_local");
  if (target.value.t === "device") {
    const ids = target.value.device_ids ?? [];
    if (ids.length === 0) return t("nat.mapping.target_type_device");
    return ids
      .map((id: string) => enrolledDeviceStore.GET_DISPLAY_NAME_BY_ID(id))
      .join(", ");
  }
  return formatIPv6(target.value.ipv6 ?? null);
}

function formatIPv6(ip: string | null): string {
  if (!ip) return "";
  const masked = enrolledDeviceStore.GET_NAME_WITH_FALLBACK(ip);
  if (!masked) return "";
  if (masked.length < 15) return `[${masked}]`;
  const parts = masked.split(":");
  if (parts.length > 4) {
    const suffix = parts.slice(-3).join(":");
    return `[...:${suffix}]`;
  }
  return `[${masked}]`;
}

const show_edit_modal = ref(false);

const emit = defineEmits(["refresh"]);

function openEditModal() {
  const selection = window.getSelection();
  if (selection && selection.toString().length > 0) return;
  show_edit_modal.value = true;
}

async function del() {
  if (rule.value.id) {
    await delete_static_nat_mapping_v6(rule.value.id);
    emit("refresh");
  }
}
</script>

<template>
  <div class="mapping-card-wrapper">
    <n-card
      size="small"
      class="mapping-card"
      :class="{ 'is-disabled': !rule.enable }"
      hoverable
      :bordered="false"
      embedded
      content-style="display: flex; flex-direction: column; height: 100%;"
      @click="openEditModal()"
    >
      <template #header>
        <StatusTitle :enable="rule.enable" :remark="title"></StatusTitle>
      </template>

      <template #header-extra>
        <n-flex size="small">
          <n-button
            secondary
            size="small"
            type="warning"
            @click.stop="openEditModal()"
          >
            {{ t("common.edit") }}
          </n-button>
          <n-popconfirm @positive-click="del()">
            <template #trigger>
              <n-button secondary size="small" type="error" @click.stop>
                {{ t("common.delete") }}
              </n-button>
            </template>
            {{ t("common.confirm_delete") }}
          </n-popconfirm>
        </n-flex>
      </template>

      <div v-if="rule.wan_link_id" class="stat-label">
        WAN ·
        <ResourceLink resource="wan" :resource-id="rule.wan_link_id">{{
          frontEndStore.MASK_INFO(
            link_label(wan.links, rule.wan_link_id) || rule.wan_link_id,
          )
        }}</ResourceLink>
      </div>
      <div class="target-section">
        <div class="stat-label">{{ t("common.ipv6_target") }}</div>
        <div class="stat-value-row">
          <div class="stat-value text-ellipsis" :title="formatTarget()">
            <template v-if="target.t === 'device' && target.device_ids?.length">
              <template v-for="(id, index) in target.device_ids" :key="id">
                {{ index ? ", " : ""
                }}<ResourceLink resource="device" :resource-id="id">{{
                  enrolledDeviceStore.GET_DISPLAY_NAME_BY_ID(id)
                }}</ResourceLink>
              </template>
            </template>
            <template v-else>{{ formatTarget() }}</template>
          </div>
          <div class="stat-tags">
            <n-tag
              v-for="proto in rule.l4_protocols"
              :key="proto"
              size="tiny"
              :bordered="false"
              :type="proto === 6 ? 'success' : 'info'"
            >
              {{ proto === 6 ? "TCP" : "UDP" }}
            </n-tag>
          </div>
        </div>
      </div>

      <n-divider style="margin: 8px 0 12px 0" />

      <div class="ports-container">
        <div class="section-label">
          <template v-if="rule.port_config?.mode === 'all'">
            {{ t("common.port_mapping") }} ({{
              t("nat.mapping.port_mode_all")
            }})
          </template>
          <template v-else>
            {{ t("common.port_mapping") }}
            ({{ portConfigPorts.length }})
          </template>
        </div>
        <n-scrollbar style="height: 100px; padding-right: 4px">
          <div v-if="rule.port_config?.mode === 'all'" class="ports-grid">
            <div class="port-box port-box-all">
              <span class="all-ports-label">{{
                t("nat.mapping.port_mode_all")
              }}</span>
            </div>
          </div>
          <div v-else class="ports-grid">
            <div
              v-for="(port, index) in portConfigPorts"
              :key="index"
              class="port-box"
              @click.stop="openEditModal()"
            >
              <span class="lan-port">{{
                frontEndStore.MASK_PORT(port.toString())
              }}</span>
            </div>
          </div>
        </n-scrollbar>
      </div>

      <n-text v-if="rule.name && rule.remark" depth="3">
        {{ rule.remark }}
      </n-text>

      <div class="card-footer">
        <n-text depth="3" style="font-size: 12px">
          {{ t("common.updated_at") }}
          <n-time
            :time="rule.update_at"
            format="yyyy-MM-dd HH:mm"
            :time-zone="prefStore.timezone"
          />
        </n-text>
      </div>
    </n-card>

    <MappingEditV6Modal
      @refresh="emit('refresh')"
      :rule_id="rule.id"
      v-model:show="show_edit_modal"
    >
    </MappingEditV6Modal>
  </div>
</template>

<style scoped>
.mapping-card-wrapper {
  display: flex;
  flex: 1;
  min-width: 400px;
}

.mapping-card {
  flex: 1;
  border-radius: 4px;
  transition: all 0.2s ease-in-out;
  border: 1px solid transparent;
  cursor: pointer;
}

.mapping-card.is-disabled {
  opacity: 0.7;
  border-color: var(--n-error-color);
}

.target-section {
  display: flex;
  flex-direction: column;
}

.stat-label {
  font-size: 12px;
  color: var(--n-text-color-3);
  margin-bottom: 2px;
}

.stat-value-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-height: 24px;
}

.stat-value {
  font-size: 18px;
  font-weight: 500;
  line-height: 1.2;
  font-family: var(--font-mono);
}

.stat-value.text-ellipsis {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 100%;
}

.stat-tags {
  display: flex;
  gap: 4px;
}

.ports-container {
  display: flex;
  flex-direction: column;
}

.section-label {
  font-size: 12px;
  color: var(--n-text-color-3);
  margin-bottom: 8px;
}

.ports-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(115px, 1fr));
  gap: 8px;
  padding: 4px 2px;
}

.port-box {
  background-color: rgba(128, 128, 128, 0.08);
  border: 1px solid rgba(128, 128, 128, 0.15);
  border-radius: 4px;
  padding: 6px 8px;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 13px;
  transition:
    transform 0.15s ease,
    box-shadow 0.15s ease,
    border-color 0.15s ease;
  user-select: none;
  cursor: pointer;
  white-space: nowrap;
}

.port-box:hover {
  transform: translateY(-2px);
  box-shadow: 0 4px 8px rgba(0, 0, 0, 0.1);
  border-color: var(--n-primary-color);
  z-index: 1;
}

.port-box-all {
  grid-column: 1 / -1;
  background-color: rgba(0, 128, 0, 0.08);
  border-color: rgba(0, 128, 0, 0.25);
}

.port-box-all:hover {
  border-color: var(--n-success-color);
}

.all-ports-label {
  color: var(--n-success-color);
  font-weight: 600;
  font-size: 14px;
  user-select: none;
}

.lan-port {
  color: var(--n-info-color);
  font-weight: 600;
  font-family: var(--font-mono);
  user-select: text;
}

.card-footer {
  margin-top: auto;
  padding-top: 12px;
  text-align: right;
}

:global(.n-config-provider--dark) .port-box {
  background-color: rgba(255, 255, 255, 0.04);
  border-color: rgba(255, 255, 255, 0.1);
}

:global(.n-config-provider--dark) .port-box:hover {
  border-color: var(--n-primary-color);
  box-shadow: 0 4px 12px rgba(0, 0, 0, 0.3);
}
</style>
