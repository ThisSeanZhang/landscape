<script setup lang="ts">
import {
  download_container_file,
  list_container_files,
  preview_container_file,
} from "@/api/container/native";
import {
  formatUnixMode,
  parentContainerPath,
  splitContainerPath,
} from "@/lib/container/files";
import { formatSize } from "@/lib/util";
import { ArrowLeftIcon, CopyIcon, DownloadIcon, RefreshIcon } from "@/icons";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import type {
  ContainerFileEntry,
  ContainerFileOrigin,
  ContainerFilePreviewResp,
} from "@landscape-router/types/api/schemas";
import { useMessage } from "naive-ui";
import { computed, ref, watch } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  containerId?: string;
  containerName?: string;
}>();

const show = defineModel<boolean>("show", { required: true });

const { t } = useI18n();
const message = useMessage();
const frontEndStore = useFrontEndStore();

const currentPath = ref("/");
const changesOnly = ref(false);
const entries = ref<ContainerFileEntry[]>([]);
const listTruncated = ref(false);
const loadingList = ref(false);

const selectedPath = ref<string | null>(null);
const preview = ref<ContainerFilePreviewResp | null>(null);
const loadingPreview = ref(false);
const downloading = ref(false);

let listRequestGen = 0;
let previewRequestGen = 0;

const breadcrumbs = computed(() => splitContainerPath(currentPath.value));

async function loadDir(path = currentPath.value) {
  const containerId = props.containerId;
  if (!containerId) return;
  const reqGen = ++listRequestGen;
  loadingList.value = true;
  try {
    const resp = await list_container_files(
      containerId,
      path,
      changesOnly.value,
    );
    if (reqGen !== listRequestGen || props.containerId !== containerId) {
      return;
    }
    currentPath.value = resp.path;
    entries.value = resp.entries ?? [];
    listTruncated.value = Boolean(resp.truncated);
  } finally {
    if (reqGen === listRequestGen) {
      loadingList.value = false;
    }
  }
}

async function loadPreview(path: string) {
  const containerId = props.containerId;
  if (!containerId) return;
  const reqGen = ++previewRequestGen;
  selectedPath.value = path;
  loadingPreview.value = true;
  try {
    const resp = await preview_container_file(containerId, path);
    if (reqGen !== previewRequestGen || props.containerId !== containerId) {
      return;
    }
    preview.value = resp;
  } catch {
    if (reqGen === previewRequestGen && props.containerId === containerId) {
      preview.value = null;
    }
  } finally {
    if (reqGen === previewRequestGen) {
      loadingPreview.value = false;
    }
  }
}

async function handleEntryClick(entry: ContainerFileEntry) {
  if (entry.origin === "whiteout") return;
  if (entry.kind === "directory") {
    await loadDir(entry.path);
    return;
  }
  if (entry.kind === "symlink") {
    // Symlinks may resolve to either a directory or a regular file inside the
    // container root; probe file preview silently first, then fall back to directory listing.
    const containerId = props.containerId;
    if (!containerId) return;
    const listGen = listRequestGen;
    const reqGen = ++previewRequestGen;
    selectedPath.value = entry.path;
    loadingPreview.value = true;
    try {
      const resp = await preview_container_file(containerId, entry.path, true);
      if (
        reqGen !== previewRequestGen ||
        listGen !== listRequestGen ||
        props.containerId !== containerId
      ) {
        return;
      }
      preview.value = resp;
      return;
    } catch {
      if (
        reqGen !== previewRequestGen ||
        listGen !== listRequestGen ||
        props.containerId !== containerId
      ) {
        return;
      }
      preview.value = null;
    } finally {
      if (reqGen === previewRequestGen) {
        loadingPreview.value = false;
      }
    }
    if (listGen !== listRequestGen || props.containerId !== containerId) {
      return;
    }
    try {
      await loadDir(entry.path);
    } catch {
      // Error toast already handled by interceptor if unreachable.
    }
    return;
  }
  if (entry.kind === "file") {
    await loadPreview(entry.path);
  }
}

async function navigateUp() {
  if (currentPath.value === "/") return;
  await loadDir(parentContainerPath(currentPath.value));
}

async function handleDownload() {
  if (!props.containerId || !preview.value) return;
  downloading.value = true;
  try {
    await download_container_file(
      props.containerId,
      preview.value.path,
      preview.value.name,
    );
  } catch (err) {
    message.error(
      err instanceof Error
        ? err.message
        : t("errors.container.file_access_failed"),
    );
  } finally {
    downloading.value = false;
  }
}

async function handleCopyText() {
  if (!preview.value?.text) return;
  try {
    await navigator.clipboard.writeText(preview.value.text);
    message.success(t("container.files.copied"));
  } catch {
    // Clipboard unavailable in insecure context.
  }
}

function originTagType(
  origin: ContainerFileOrigin,
): "default" | "warning" | "info" | "error" {
  switch (origin) {
    case "upper":
      return "warning";
    case "mount":
      return "info";
    case "whiteout":
      return "error";
    default:
      return "default";
  }
}

function originLabel(origin: ContainerFileOrigin): string {
  return t(`container.files.origin_${origin}`);
}

watch(
  [show, () => props.containerId],
  ([visible, id]) => {
    // Invalidate any in-flight list/preview responses whenever modal hides or
    // switches to another container.
    listRequestGen += 1;
    previewRequestGen += 1;
    loadingList.value = false;
    loadingPreview.value = false;
    if (visible && id) {
      currentPath.value = "/";
      entries.value = [];
      listTruncated.value = false;
      selectedPath.value = null;
      preview.value = null;
      if (changesOnly.value) {
        changesOnly.value = false;
      } else {
        void loadDir("/");
      }
    }
  },
  { immediate: true },
);

watch(changesOnly, () => {
  if (show.value && props.containerId) {
    void loadDir(currentPath.value);
  }
});
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    style="width: 1080px; max-width: 96vw"
    :title="
      t('container.files.title', {
        name: frontEndStore.MASK_INFO(containerName ?? ''),
      })
    "
    :bordered="false"
  >
    <n-flex vertical :size="10">
      <!-- Navigation & Filter Bar -->
      <n-flex justify="space-between" align="center" wrap :size="8">
        <n-flex align="center" :size="6" wrap>
          <n-button
            size="small"
            secondary
            :disabled="currentPath === '/' || loadingList"
            @click="navigateUp"
          >
            <template #icon><n-icon :component="ArrowLeftIcon" /></template>
            {{ t("container.files.parent_dir") }}
          </n-button>
          <n-breadcrumb>
            <n-breadcrumb-item
              v-for="crumb in breadcrumbs"
              :key="crumb.path"
              @click="loadDir(crumb.path)"
            >
              <n-text code style="cursor: pointer">{{ crumb.label }}</n-text>
            </n-breadcrumb-item>
          </n-breadcrumb>
        </n-flex>

        <n-flex align="center" :size="10">
          <n-tooltip>
            <template #trigger>
              <n-flex align="center" :size="6">
                <n-text depth="2" style="font-size: 12px">
                  {{ t("container.files.changes_only") }}
                </n-text>
                <n-switch v-model:value="changesOnly" size="small" />
              </n-flex>
            </template>
            {{ t("container.files.changes_only_hint") }}
          </n-tooltip>
          <n-button
            size="small"
            secondary
            :loading="loadingList"
            @click="loadDir(currentPath)"
          >
            <template #icon><n-icon :component="RefreshIcon" /></template>
            {{ t("container.actions.refresh") }}
          </n-button>
        </n-flex>
      </n-flex>

      <n-alert v-if="listTruncated" type="warning" :bordered="false">
        {{ t("container.files.truncated_list") }}
      </n-alert>

      <!-- Split View: File List + File Preview -->
      <div class="files-split">
        <div class="files-list-pane">
          <n-spin :show="loadingList">
            <div v-if="entries.length === 0" class="pane-empty">
              <n-empty
                size="small"
                :description="
                  changesOnly
                    ? t('container.files.empty_changes')
                    : t('container.files.empty_dir')
                "
              />
            </div>
            <div v-else class="entry-list">
              <div
                v-for="entry in entries"
                :key="entry.path"
                class="entry-row"
                :class="{
                  'entry-row--active': selectedPath === entry.path,
                  'entry-row--deleted': entry.origin === 'whiteout',
                }"
                @click="handleEntryClick(entry)"
              >
                <n-flex
                  align="center"
                  :size="6"
                  :wrap="false"
                  style="min-width: 0; flex: 1"
                >
                  <n-tag
                    size="tiny"
                    :bordered="false"
                    :type="
                      entry.kind === 'directory'
                        ? 'info'
                        : entry.kind === 'symlink'
                          ? 'warning'
                          : 'default'
                    "
                    style="flex-shrink: 0"
                  >
                    {{
                      entry.kind === "directory"
                        ? "DIR"
                        : entry.kind === "symlink"
                          ? "LNK"
                          : entry.kind === "file"
                            ? "FILE"
                            : "OTH"
                    }}
                  </n-tag>
                  <n-ellipsis style="min-width: 0; flex: 1">
                    <span
                      :class="{
                        'entry-name--dir': entry.kind === 'directory',
                        'entry-name--deleted': entry.origin === 'whiteout',
                      }"
                    >
                      {{ entry.name }}
                    </span>
                    <span
                      v-if="entry.symlink_target"
                      class="entry-symlink-target"
                    >
                      -> {{ entry.symlink_target }}
                    </span>
                  </n-ellipsis>
                </n-flex>

                <n-flex
                  align="center"
                  :size="6"
                  :wrap="false"
                  style="flex-shrink: 0"
                >
                  <n-tag
                    v-if="entry.origin !== 'image'"
                    size="tiny"
                    :bordered="false"
                    :type="originTagType(entry.origin)"
                  >
                    {{ originLabel(entry.origin) }}
                  </n-tag>
                  <n-text
                    depth="3"
                    code
                    style="font-size: 11px; width: 68px; text-align: right"
                  >
                    {{
                      entry.origin === "whiteout"
                        ? "-"
                        : formatUnixMode(entry.mode)
                    }}
                  </n-text>
                  <n-text
                    depth="3"
                    style="font-size: 11px; width: 62px; text-align: right"
                  >
                    {{ entry.kind === "file" ? formatSize(entry.size) : "-" }}
                  </n-text>
                </n-flex>
              </div>
            </div>
          </n-spin>
        </div>

        <div class="files-preview-pane">
          <n-spin :show="loadingPreview">
            <div v-if="!preview" class="pane-empty">
              <n-empty
                size="small"
                :description="t('container.files.select_file_hint')"
              />
            </div>
            <n-flex v-else vertical :size="8" style="height: 100%">
              <n-flex justify="space-between" align="center" wrap :size="6">
                <n-flex align="center" :size="6" wrap>
                  <n-text code strong style="font-size: 12px">
                    {{ preview.path }}
                  </n-text>
                  <n-tag
                    size="tiny"
                    :bordered="false"
                    :type="originTagType(preview.origin)"
                  >
                    {{ originLabel(preview.origin) }}
                  </n-tag>
                  <n-text depth="3" style="font-size: 12px">
                    {{ formatSize(preview.size) }} · {{ preview.mime }}
                  </n-text>
                </n-flex>
                <n-flex :size="6">
                  <n-button
                    v-if="preview.preview_kind === 'text' && preview.text"
                    size="tiny"
                    secondary
                    @click="handleCopyText"
                  >
                    <template #icon><n-icon :component="CopyIcon" /></template>
                    {{ t("container.files.copy_content") }}
                  </n-button>
                  <n-button
                    size="tiny"
                    type="primary"
                    secondary
                    :loading="downloading"
                    @click="handleDownload"
                  >
                    <template #icon>
                      <n-icon :component="DownloadIcon" />
                    </template>
                    {{ t("container.files.download") }}
                  </n-button>
                </n-flex>
              </n-flex>

              <n-alert
                v-if="preview.truncated"
                type="info"
                :bordered="false"
                style="padding: 6px 10px; font-size: 12px"
              >
                {{ t("container.files.truncated_preview") }}
              </n-alert>

              <pre
                v-if="preview.preview_kind === 'text'"
                class="preview-code"
                >{{ preview.text }}</pre>

              <div
                v-else-if="preview.preview_kind === 'image' && preview.base64"
                class="preview-image-wrap"
              >
                <img
                  :src="`data:${preview.mime};base64,${preview.base64}`"
                  :alt="preview.name"
                  class="preview-image"
                />
              </div>

              <div v-else class="pane-empty">
                <n-empty
                  size="small"
                  :description="t('container.files.binary_notice')"
                />
              </div>
            </n-flex>
          </n-spin>
        </div>
      </div>
    </n-flex>
  </n-modal>
</template>

<style scoped>
.files-split {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.15fr);
  gap: 12px;
  height: 540px;
}

@media (max-width: 820px) {
  .files-split {
    grid-template-columns: 1fr;
    height: auto;
  }
}

.files-list-pane,
.files-preview-pane {
  border: 1px solid rgba(128, 128, 128, 0.2);
  border-radius: 6px;
  padding: 8px;
  overflow: auto;
  min-height: 260px;
}

.pane-empty {
  display: flex;
  align-items: center;
  justify-content: center;
  height: 100%;
  min-height: 220px;
}

.entry-list {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.entry-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 8px;
  border-radius: 4px;
  cursor: pointer;
  font-size: 13px;
}

.entry-row:hover {
  background-color: rgba(128, 128, 128, 0.1);
}

.entry-row--active {
  background-color: rgba(24, 160, 88, 0.14);
}

.entry-row--deleted {
  cursor: default;
  opacity: 0.7;
}

.entry-name--dir {
  font-weight: 500;
}

.entry-name--deleted {
  text-decoration: line-through;
}

.entry-symlink-target {
  margin-left: 6px;
  font-size: 11px;
  opacity: 0.65;
}

.preview-code {
  margin: 0;
  padding: 10px;
  border-radius: 4px;
  background-color: rgba(128, 128, 128, 0.08);
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12px;
  line-height: 1.5;
  overflow: auto;
  max-height: 440px;
  white-space: pre;
}

.preview-image-wrap {
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 16px;
  background-color: rgba(128, 128, 128, 0.06);
  border-radius: 4px;
  min-height: 240px;
}

.preview-image {
  max-width: 100%;
  max-height: 420px;
  object-fit: contain;
}
</style>
