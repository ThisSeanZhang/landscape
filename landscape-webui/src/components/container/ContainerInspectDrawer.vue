<script setup lang="ts">
import {
  inspect_container,
  reset_container_rootfs,
} from "@/api/container/native";
import { CleanIcon, RefreshIcon } from "@/icons";
import { shortDigest } from "@/lib/container/image";
import { containerDisplayName, useInspection } from "@/lib/container/actions";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useMessage } from "naive-ui";
import { computed } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  containerId: string | null;
  containerName?: string;
}>();

const emit = defineEmits<{
  (e: "updated"): void;
}>();

const show = defineModel<boolean>("show", { required: true });

const { t } = useI18n();
const message = useMessage();
const frontEndStore = useFrontEndStore();
const {
  data,
  loading,
  resetting,
  generation,
  confirmation,
  canReset,
  loadInspect,
  confirmReset,
} = useInspection(show, () => props.containerId, inspect_container);

function formatBytes(bytes?: number | null): string {
  if (bytes === undefined || bytes === null) return "-";
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[unit]}`;
}

function formatCpuUsec(usec?: number | null): string {
  if (usec === undefined || usec === null) return "-";
  const sec = usec / 1_000_000;
  if (sec < 60) return `${sec.toFixed(2)} s`;
  const mins = Math.floor(sec / 60);
  const rem = sec % 60;
  return `${mins}m ${rem.toFixed(1)}s`;
}

function statusTagType(status?: string) {
  switch (status) {
    case "running":
      return "success";
    case "creating":
    case "created":
      return "info";
    case "restarting":
    case "paused":
      return "warning";
    default:
      return "default";
  }
}

async function handleResetRootfs() {
  const target = confirmation.value;
  if (!target || !canReset.value || target.id !== props.containerId) return;
  resetting.value = true;
  try {
    await reset_container_rootfs(target.id, target.restart);
    message.success(t("container.container.reset_rootfs_success"));
  } finally {
    resetting.value = false;
    emit("updated");
    if (target.id === props.containerId) {
      await loadInspect().catch(() => {});
    }
  }
}

const envEntries = computed(() =>
  Object.entries(data.value?.container.config.env ?? {}),
);
</script>

<template>
  <n-drawer v-model:show="show" :width="620" style="max-width: 96vw">
    <n-drawer-content closable>
      <template #header>
        <n-flex align="center" justify="space-between" style="width: 100%">
          <span>
            {{
              t("container.inspect.title", {
                name: frontEndStore.MASK_INFO(
                  data
                    ? containerDisplayName(data.container)
                    : (containerName ?? ""),
                ),
              })
            }}
          </span>
          <n-flex :size="6" align="center">
            <n-popconfirm
              :key="generation"
              @update:show="confirmReset"
              @positive-click="handleResetRootfs"
            >
              <template #trigger>
                <n-button
                  size="tiny"
                  type="warning"
                  secondary
                  :disabled="!canReset"
                  :loading="resetting"
                >
                  <template #icon><n-icon :component="CleanIcon" /></template>
                  {{ t("container.actions.reset_rootfs") }}
                </n-button>
              </template>
              {{
                t("container.container.reset_rootfs_confirm", {
                  name: frontEndStore.MASK_INFO(confirmation?.name ?? ""),
                })
              }}
            </n-popconfirm>
            <n-button
              size="tiny"
              quaternary
              :loading="loading"
              @click="loadInspect"
            >
              <template #icon><n-icon :component="RefreshIcon" /></template>
              {{ t("container.actions.refresh") }}
            </n-button>
          </n-flex>
        </n-flex>
      </template>

      <n-spin :show="loading && !data">
        <n-flex v-if="data" vertical :size="16">
          <!-- Runtime & Basic -->
          <div>
            <div class="inspect-section-title">
              {{ t("container.inspect.runtime_section") }}
            </div>
            <n-descriptions
              bordered
              :column="2"
              size="small"
              label-placement="left"
            >
              <n-descriptions-item :label="t('container.container.status')">
                <n-flex align="center" :size="6">
                  <n-tag
                    size="small"
                    :bordered="false"
                    :type="statusTagType(data.runtime.status)"
                  >
                    {{ t(`container.status.${data.runtime.status}`) }}
                  </n-tag>
                  <n-tag
                    v-if="data.runtime.needs_restart"
                    size="small"
                    :bordered="false"
                    type="warning"
                  >
                    {{ t("container.container.needs_restart") }}
                  </n-tag>
                  <n-tag
                    v-if="data.container.enable === false"
                    size="small"
                    :bordered="false"
                    type="default"
                  >
                    {{ t("common.disabled") }}
                  </n-tag>
                </n-flex>
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.container.pid')">
                <n-text code>{{ data.runtime.pid ?? "-" }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.inspect.id')" :span="2">
                <n-text code>{{
                  frontEndStore.MASK_INFO(data.container.id)
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                v-if="data.container.display_name"
                :label="t('container.container.name')"
                :span="2"
              >
                <n-text code>{{
                  frontEndStore.MASK_INFO(data.container.config.name)
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.image')"
                :span="2"
              >
                <n-text code>{{
                  frontEndStore.MASK_INFO(data.container.config.image)
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.restart_policy')"
              >
                {{
                  t(
                    `container.restart_policy.${data.container.config.restart ?? "no"}`,
                  )
                }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.inspect.created')">
                {{ data.runtime.created ?? "-" }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.inspect.upper_size')">
                {{ formatBytes(data.upper_size_bytes) }}
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.inspect.restart_count')"
              >
                {{ data.runtime.restart_count ?? 0 }}
              </n-descriptions-item>
              <n-descriptions-item
                v-if="data.runtime.last_exit_code != null"
                :label="t('container.inspect.last_exit_code')"
              >
                <n-text code>{{ data.runtime.last_exit_code }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                v-if="data.runtime.next_restart_at"
                :label="t('container.inspect.next_restart_at')"
              >
                {{ data.runtime.next_restart_at }}
              </n-descriptions-item>
              <n-descriptions-item
                v-if="data.runtime.running_image_digest"
                :label="t('container.inspect.running_image_digest')"
                :span="2"
              >
                <n-text code>{{
                  frontEndStore.presentation_mode
                    ? "sha256:************"
                    : shortDigest(data.runtime.running_image_digest)
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                v-if="data.runtime.last_error"
                :label="t('container.inspect.last_error')"
                :span="2"
              >
                <n-text type="error" style="font-size: 12px">
                  {{ frontEndStore.MASK_INFO(data.runtime.last_error) }}
                </n-text>
              </n-descriptions-item>
            </n-descriptions>
          </div>

          <!-- Live Network -->
          <div>
            <div class="inspect-section-title">
              {{ t("container.inspect.network_section") }}
            </div>
            <n-descriptions
              bordered
              :column="2"
              size="small"
              label-placement="left"
            >
              <n-descriptions-item
                :label="t('container.container.network_mode')"
              >
                {{
                  t(
                    `container.network_mode.${data.container.network_mode ?? "none"}`,
                  )
                }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.inspect.host_veth')">
                <n-text code>{{ data.network.host_veth ?? "-" }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                v-if="data.network.bridge_name"
                :label="t('container.container.bridge_network')"
                :span="2"
              >
                {{
                  data.network.network_name
                    ? `${frontEndStore.MASK_INFO(data.network.network_name)} (${data.network.bridge_name})`
                    : data.network.bridge_name
                }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.container.mac')">
                <n-text code>{{
                  data.network.mac || data.container.mac
                    ? frontEndStore.MASK_INFO(
                        data.network.mac ?? data.container.mac,
                      )
                    : "-"
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.enable_ipv6')"
              >
                <n-tag
                  size="small"
                  :bordered="false"
                  :type="
                    data.container.config.enable_ipv6 ? 'success' : 'default'
                  "
                >
                  {{
                    data.container.config.enable_ipv6
                      ? t("common.enabled")
                      : t("common.disabled")
                  }}
                </n-tag>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.inspect.ipv4_addrs')"
                :span="2"
              >
                <n-flex v-if="data.network.ipv4_addrs?.length" :size="6" wrap>
                  <n-tag
                    v-for="addr in data.network.ipv4_addrs"
                    :key="addr"
                    size="small"
                    :bordered="false"
                  >
                    {{ frontEndStore.MASK_INFO(addr) }}
                  </n-tag>
                </n-flex>
                <span v-else>-</span>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.inspect.ipv6_addrs')"
                :span="2"
              >
                <n-flex v-if="data.network.ipv6_addrs?.length" :size="6" wrap>
                  <n-tag
                    v-for="addr in data.network.ipv6_addrs"
                    :key="addr"
                    size="small"
                    :bordered="false"
                    type="info"
                  >
                    {{ frontEndStore.MASK_INFO(addr) }}
                  </n-tag>
                </n-flex>
                <span v-else>-</span>
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.inspect.ipv4_gateway')">
                <n-text code>{{
                  data.network.ipv4_gateway
                    ? frontEndStore.MASK_INFO(data.network.ipv4_gateway)
                    : "-"
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.inspect.ipv6_gateway')">
                <n-text code>{{
                  data.network.ipv6_gateway
                    ? frontEndStore.MASK_INFO(data.network.ipv6_gateway)
                    : "-"
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.flow_edge_section')"
                :span="2"
              >
                <n-flex
                  v-if="data.container.config.flow_edge?.enable"
                  align="center"
                  :size="6"
                  wrap
                >
                  <n-tag
                    size="small"
                    :bordered="false"
                    :type="data.flow_edge_active ? 'success' : 'warning'"
                  >
                    {{
                      data.flow_edge_active
                        ? t("container.inspect.flow_edge_attached")
                        : t("container.inspect.flow_edge_inactive")
                    }}
                  </n-tag>
                  <n-tag size="small" :bordered="false">
                    {{
                      t(
                        `container.container.flow_edge_mode_${data.container.config.flow_edge.mode ?? "tproxy"}`,
                      )
                    }}
                  </n-tag>
                  <n-text
                    v-if="data.container.config.flow_edge.mode !== 'route'"
                    code
                  >
                    {{
                      frontEndStore.MASK_INFO(
                        data.container.config.flow_edge.server_addr,
                      )
                    }}:{{
                      frontEndStore.MASK_PORT(
                        data.container.config.flow_edge.server_port,
                      )
                    }}
                  </n-text>
                </n-flex>
                <span v-else>{{ t("common.disabled") }}</span>
              </n-descriptions-item>
            </n-descriptions>
          </div>

          <!-- Live Resources -->
          <div v-if="data.resources">
            <div class="inspect-section-title">
              {{ t("container.inspect.resources_section") }}
            </div>
            <n-descriptions
              bordered
              :column="2"
              size="small"
              label-placement="left"
            >
              <n-descriptions-item :label="t('container.inspect.memory_usage')">
                {{ formatBytes(data.resources.memory_current_bytes) }}
                <span v-if="data.resources.memory_limit_bytes">
                  / {{ formatBytes(data.resources.memory_limit_bytes) }}
                </span>
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.inspect.pids_usage')">
                {{ data.resources.pids_current ?? "-" }}
                <span v-if="data.resources.pids_limit">
                  / {{ data.resources.pids_limit }}
                </span>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.inspect.cpu_usage')"
                :span="2"
              >
                {{ formatCpuUsec(data.resources.cpu_usage_usec) }}
              </n-descriptions-item>
            </n-descriptions>
          </div>

          <!-- Process & Mounts & Security -->
          <div>
            <div class="inspect-section-title">
              {{ t("container.inspect.config_section") }}
            </div>
            <n-descriptions
              bordered
              :column="2"
              size="small"
              label-placement="left"
            >
              <n-descriptions-item
                :label="t('container.container.entrypoint')"
                :span="2"
              >
                <n-text code>
                  {{
                    data.container.config.entrypoint?.length
                      ? frontEndStore.MASK_INFO(
                          data.container.config.entrypoint.join(" "),
                        )
                      : "-"
                  }}
                </n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.args')"
                :span="2"
              >
                <n-text code>
                  {{
                    data.container.config.args?.length
                      ? frontEndStore.MASK_INFO(
                          data.container.config.args.join(" "),
                        )
                      : "-"
                  }}
                </n-text>
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.container.run_as')">
                <n-text code>
                  {{
                    data.container.config.security?.run_as ||
                    (data.container.config.security?.run_as_root
                      ? "root"
                      : "default")
                  }}
                </n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.readonly_rootfs')"
              >
                {{
                  data.container.config.security?.readonly_rootfs
                    ? t("common.enabled")
                    : t("common.disabled")
                }}
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.cap_add')"
                :span="2"
              >
                <n-flex
                  v-if="data.container.config.security?.cap_add?.length"
                  :size="4"
                  wrap
                >
                  <n-tag
                    v-for="cap in data.container.config.security.cap_add"
                    :key="cap"
                    size="tiny"
                    :bordered="false"
                    type="success"
                  >
                    {{ cap }}
                  </n-tag>
                </n-flex>
                <span v-else>-</span>
              </n-descriptions-item>
              <n-descriptions-item :label="t('container.container.hostname')">
                <n-text code>{{
                  frontEndStore.MASK_INFO(
                    data.container.config.hostname ||
                      data.container.config.name,
                  )
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.working_dir')"
              >
                <n-text code>{{
                  data.container.config.working_dir
                    ? frontEndStore.MASK_INFO(data.container.config.working_dir)
                    : "-"
                }}</n-text>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.shm_size_mb')"
              >
                {{
                  data.container.config.shm_size_bytes
                    ? formatBytes(data.container.config.shm_size_bytes)
                    : "64 MiB"
                }}
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.sync_timezone')"
              >
                {{
                  data.container.config.sync_timezone
                    ? t("common.enabled")
                    : t("common.disabled")
                }}
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.mounts_section')"
                :span="2"
              >
                <n-flex
                  v-if="data.container.config.mounts?.length"
                  vertical
                  :size="4"
                >
                  <n-text
                    v-for="(m, idx) in data.container.config.mounts"
                    :key="idx"
                    code
                  >
                    {{ frontEndStore.MASK_INFO(m.source) }} ->
                    {{ frontEndStore.MASK_INFO(m.target)
                    }}{{ m.readonly ? " (ro)" : ""
                    }}{{ m.create_source ? " [auto-create]" : "" }}
                  </n-text>
                </n-flex>
                <span v-else>-</span>
              </n-descriptions-item>
              <n-descriptions-item
                v-if="data.container.config.tmpfs?.length"
                :label="t('container.container.tmpfs_section')"
                :span="2"
              >
                <n-flex vertical :size="4">
                  <n-text
                    v-for="(tm, idx) in data.container.config.tmpfs"
                    :key="idx"
                    code
                  >
                    {{ tm.target
                    }}{{
                      tm.size_bytes ? ` (${formatBytes(tm.size_bytes)})` : ""
                    }}{{ tm.mode ? ` mode=${tm.mode}` : ""
                    }}{{ tm.noexec ? " noexec" : "" }}
                  </n-text>
                </n-flex>
              </n-descriptions-item>
              <n-descriptions-item
                :label="t('container.container.env_section')"
                :span="2"
              >
                <n-flex v-if="envEntries.length" vertical :size="4">
                  <n-text v-for="[k, v] in envEntries" :key="k" code>
                    {{ k }}={{ frontEndStore.presentation_mode ? "******" : v }}
                  </n-text>
                </n-flex>
                <span v-else>-</span>
              </n-descriptions-item>
            </n-descriptions>
          </div>
        </n-flex>
      </n-spin>
    </n-drawer-content>
  </n-drawer>
</template>

<style scoped>
.inspect-section-title {
  margin-bottom: 8px;
  font-size: 13px;
  font-weight: 600;
}
</style>
