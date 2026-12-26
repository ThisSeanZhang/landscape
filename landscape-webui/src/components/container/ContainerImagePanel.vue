<script setup lang="ts">
import {
  cancel_container_image_task,
  gc_container_images,
  import_container_image,
  pull_container_image,
  remove_container_image,
} from "@/api/container/native";
import {
  formatImageCreated,
  formatImagePlatform,
  mutableImageTags,
  shortDigest,
  taskProgress,
  taskState,
} from "@/lib/container/image";
import { formatSize } from "@/lib/util";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import useContainerImgTask from "@/stores/container/container_img_task";
import type {
  ContainerImageSummary,
  ContainerImageTask,
  ContainerRegistry,
} from "@landscape-router/types/api/schemas";
import {
  ArchiveIcon,
  CleanIcon,
  CloseIcon,
  DownloadIcon,
  RefreshIcon,
  TrashIcon,
} from "@/icons";
import {
  NButton,
  NDropdown,
  NFlex,
  NIcon,
  NPopconfirm,
  NTag,
  NText,
  NTooltip,
  useMessage,
  type DataTableColumns,
  type DropdownOption,
  type UploadFileInfo,
} from "naive-ui";
import { usePullCredentials } from "@/lib/container/actions";
import { computed, h, ref } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  images: ContainerImageSummary[];
  registries: ContainerRegistry[];
  rowProps: (row: ContainerImageSummary) => Record<string, unknown>;
  loading: boolean;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const { t } = useI18n();
const message = useMessage();
const frontEndStore = useFrontEndStore();
const imgTaskStore = useContainerImgTask();

// Pull modal state
const showPullModal = ref(false);
const pullSource = ref<string>("auto");
const pullImageName = ref("");
const pullTag = ref("");
const pulling = ref(false);

// Import tar modal state
const showImportModal = ref(false);
const importFileList = ref<UploadFileInfo[]>([]);
const importing = ref(false);

// Row / task action busy states
const gcLoading = ref(false);
const deletingId = ref<string | null>(null);
const updatingId = ref<string | null>(null);
const cancellingTaskId = ref<string | null>(null);

const selectedRegistry = computed<ContainerRegistry | null>(() => {
  if (pullSource.value === "auto" || pullSource.value === "direct") {
    return null;
  }
  return props.registries.find((r) => r.id === pullSource.value) ?? null;
});

const { pullUsername, pullPassword } = usePullCredentials([
  showPullModal,
  pullSource,
  pullImageName,
  () => selectedRegistry.value?.endpoint,
  () => selectedRegistry.value?.upstream_host,
]);

const pullSourceOptions = computed(() => {
  const base = [
    { label: t("container.image.pull_source_auto"), value: "auto" },
    { label: t("container.image.pull_source_direct"), value: "direct" },
  ];
  const configured = props.registries
    .filter((r): r is ContainerRegistry & { id: string } => Boolean(r.id))
    .map((r) => {
      const kindLabel =
        r.kind === "registry"
          ? t("container.registry.kind_registry")
          : t("container.registry.kind_mirror");
      const detail =
        r.kind === "mirror" && r.upstream_host
          ? `${frontEndStore.MASK_INFO(r.upstream_host)} -> ${frontEndStore.MASK_INFO(r.endpoint)}`
          : frontEndStore.MASK_INFO(r.endpoint);
      return {
        value: r.id,
        label: `[${kindLabel}] ${frontEndStore.MASK_INFO(r.name)} (${detail})`,
      };
    });
  return [...base, ...configured];
});

const pullSourceHint = computed(() => {
  if (pullSource.value === "auto") {
    return t("container.image.pull_source_hint_auto");
  }
  if (pullSource.value === "direct") {
    return t("container.image.pull_source_hint_direct");
  }
  const reg = selectedRegistry.value;
  if (!reg) return "";
  if (reg.kind === "registry") {
    return t("container.image.pull_source_hint_registry", {
      endpoint: frontEndStore.MASK_INFO(reg.endpoint),
    });
  }
  return t("container.image.pull_source_hint_mirror");
});

const pullImagePlaceholder = computed(() =>
  selectedRegistry.value?.kind === "registry"
    ? t("container.image.image_name_placeholder_registry")
    : t("container.image.image_name_placeholder"),
);

async function handlePull() {
  const name = pullImageName.value.trim();
  if (!name) {
    message.warning(t("container.image.validation_image_required"));
    return;
  }
  pulling.value = true;
  try {
    const username = pullUsername.value.trim();
    const password = pullPassword.value;
    await pull_container_image({
      image_name: name,
      tag: pullTag.value.trim() ? pullTag.value.trim() : null,
      ...(pullSource.value === "direct"
        ? { direct: true }
        : selectedRegistry.value?.id
          ? { registry_id: selectedRegistry.value.id }
          : {}),
      ...(username || password ? { auth: { username, password } } : {}),
    });
    message.success(t("container.image.pull_submitted"));
    showPullModal.value = false;
    pullSource.value = "auto";
    pullImageName.value = "";
    pullTag.value = "";
    pullUsername.value = "";
    pullPassword.value = "";
    await imgTaskStore.INIT();
    imgTaskStore.CONNECT();
  } finally {
    pulling.value = false;
  }
}

async function handleUpdateImage(
  img: ContainerImageSummary,
  reference: string,
) {
  updatingId.value = img.id;
  try {
    await pull_container_image({
      image_name: reference,
      tag: null,
    });
    message.success(t("container.image.update_submitted", { ref: reference }));
    await imgTaskStore.INIT();
    imgTaskStore.CONNECT();
  } finally {
    updatingId.value = null;
  }
}

async function handleCancelTask(task: ContainerImageTask) {
  cancellingTaskId.value = task.id;
  try {
    await cancel_container_image_task(task.id);
    message.info(t("container.image.task_cancel_submitted"));
  } finally {
    cancellingTaskId.value = null;
  }
}

function handleImportFileChange(fileList: UploadFileInfo[]) {
  importFileList.value = fileList.slice(-1);
}

async function handleImport() {
  const file = importFileList.value[0]?.file;
  if (!file) {
    message.warning(t("container.image.import_validation_file"));
    return;
  }
  importing.value = true;
  try {
    const imported = await import_container_image(file);
    message.success(
      t("container.image.import_success", { count: imported.length }),
    );
    showImportModal.value = false;
    importFileList.value = [];
    emit("refresh");
  } finally {
    importing.value = false;
  }
}

async function handleGc(all: boolean) {
  gcLoading.value = true;
  try {
    const count = await gc_container_images(all);
    message.success(t("container.image.gc_success", { count }));
    emit("refresh");
  } finally {
    gcLoading.value = false;
  }
}

async function handleDelete(img: ContainerImageSummary) {
  deletingId.value = img.id;
  try {
    await remove_container_image(img.id);
    message.success(t("container.image.delete_success"));
    emit("refresh");
  } finally {
    deletingId.value = null;
  }
}

function taskTagType(
  task: ContainerImageTask,
): "error" | "warning" | "success" | "info" {
  const state = taskState(task);
  switch (state) {
    case "failed":
      return "error";
    case "cancelled":
      return "warning";
    case "complete":
      return "success";
    default:
      return "info";
  }
}

function taskProgressStatus(
  task: ContainerImageTask,
): "error" | "warning" | "success" | "default" {
  const state = taskState(task);
  switch (state) {
    case "failed":
      return "error";
    case "cancelled":
      return "warning";
    case "complete":
      return "success";
    default:
      return "default";
  }
}

function taskTagLabel(task: ContainerImageTask): string {
  const state = taskState(task);
  switch (state) {
    case "failed":
      return t("container.image.task_failed");
    case "cancelled":
      return t("container.image.task_cancelled");
    case "complete":
      return t("container.image.task_complete");
    default:
      return t("container.image.task_running");
  }
}

const columns = computed<DataTableColumns<ContainerImageSummary>>(() => [
  {
    title: t("container.image.references"),
    key: "references",
    minWidth: 200,
    render(row) {
      const refs = row.references ?? [];
      if (refs.length === 0) {
        return h(
          NText,
          { depth: 3 },
          { default: () => t("container.image.untagged") },
        );
      }
      return h(
        NFlex,
        { size: 6, wrap: true },
        {
          default: () =>
            refs.map((r) =>
              h(
                NTag,
                { size: "small", bordered: false },
                { default: () => frontEndStore.MASK_INFO(r) },
              ),
            ),
        },
      );
    },
  },
  {
    title: t("container.image.platform"),
    key: "platform",
    width: 115,
    render(row) {
      const platform = formatImagePlatform(row);
      if (!platform) {
        return h(NText, { depth: 3 }, { default: () => "-" });
      }
      return h(
        NTag,
        { size: "small", bordered: false, type: "default" },
        { default: () => platform },
      );
    },
  },
  {
    title: t("container.image.size"),
    key: "size_bytes",
    width: 120,
    render(row) {
      const size = row.size_bytes ?? 0;
      const layers = row.layer_count ?? 0;
      return h(
        NFlex,
        { vertical: true, size: 0 },
        {
          default: () => [
            h(
              NText,
              { style: "font-size: 13px" },
              { default: () => (size > 0 ? formatSize(size) : "-") },
            ),
            layers > 0
              ? h(
                  NText,
                  { depth: 3, style: "font-size: 11px" },
                  {
                    default: () =>
                      t("container.image.layers_count", { count: layers }),
                  },
                )
              : null,
          ],
        },
      );
    },
  },
  {
    title: t("container.image.created"),
    key: "created",
    width: 165,
    render(row) {
      const formatted = formatImageCreated(row.created);
      if (!formatted) {
        return h(NText, { depth: 3 }, { default: () => "-" });
      }
      return h(NTooltip, null, {
        trigger: () =>
          h(
            NText,
            { depth: 2, style: "font-size: 12px" },
            { default: () => formatted },
          ),
        default: () => row.created,
      });
    },
  },
  {
    title: t("container.image.used_by"),
    key: "used_by",
    minWidth: 130,
    render(row) {
      const used = row.used_by ?? [];
      if (used.length === 0) {
        return h(
          NText,
          { depth: 3, style: "font-size: 12px" },
          { default: () => t("container.image.unused") },
        );
      }
      return h(
        NFlex,
        { size: 4, wrap: true },
        {
          default: () =>
            used.map((c) =>
              h(
                NTag,
                { size: "small", bordered: false, type: "info" },
                {
                  default: () =>
                    frontEndStore.MASK_INFO(c.display_name?.trim() || c.name),
                },
              ),
            ),
        },
      );
    },
  },
  {
    title: t("container.image.digest"),
    key: "id",
    width: 175,
    render(row) {
      const masked = frontEndStore.presentation_mode;
      return h(NTooltip, null, {
        trigger: () =>
          h(
            NText,
            { code: true, depth: 3, style: "font-size: 12px" },
            {
              default: () =>
                masked ? "sha256:************" : shortDigest(row.id),
            },
          ),
        default: () => (masked ? "sha256:************" : row.id),
      });
    },
  },
  {
    title: t("common.actions"),
    key: "actions",
    width: 195,
    align: "right",
    render(row) {
      const rawDisplayName =
        row.references && row.references.length > 0
          ? row.references[0]
          : row.id.slice(0, 19);
      const displayName = frontEndStore.MASK_INFO(rawDisplayName);
      const tags = mutableImageTags(row);
      const inUseCount = (row.used_by ?? []).length;

      let updateControl = null;
      if (tags.length === 1) {
        updateControl = h(
          NButton,
          {
            size: "small",
            secondary: true,
            type: "info",
            loading: updatingId.value === row.id,
            onClick: () => handleUpdateImage(row, tags[0]),
          },
          {
            icon: () => h(NIcon, null, { default: () => h(RefreshIcon) }),
            default: () => t("container.actions.update_image"),
          },
        );
      } else if (tags.length > 1) {
        const options: DropdownOption[] = tags.map((tag) => ({
          label: frontEndStore.MASK_INFO(tag),
          key: tag,
        }));
        updateControl = h(
          NDropdown,
          {
            trigger: "click",
            options,
            onSelect: (key: string) => handleUpdateImage(row, key),
          },
          {
            default: () =>
              h(
                NButton,
                {
                  size: "small",
                  secondary: true,
                  type: "info",
                  loading: updatingId.value === row.id,
                },
                {
                  icon: () => h(NIcon, null, { default: () => h(RefreshIcon) }),
                  default: () => t("container.actions.update_image"),
                },
              ),
          },
        );
      }

      const deleteControl =
        inUseCount > 0
          ? h(NTooltip, null, {
              trigger: () =>
                h(
                  NButton,
                  {
                    size: "small",
                    type: "error",
                    secondary: true,
                    disabled: true,
                  },
                  {
                    icon: () => h(NIcon, null, { default: () => h(TrashIcon) }),
                    default: () => t("container.actions.delete"),
                  },
                ),
              default: () =>
                t("container.image.in_use_delete_disabled", {
                  count: inUseCount,
                }),
            })
          : h(
              NPopconfirm,
              {
                onPositiveClick: () => handleDelete(row),
              },
              {
                trigger: () =>
                  h(
                    NButton,
                    {
                      size: "small",
                      type: "error",
                      secondary: true,
                      loading: deletingId.value === row.id,
                    },
                    {
                      icon: () =>
                        h(NIcon, null, { default: () => h(TrashIcon) }),
                      default: () => t("container.actions.delete"),
                    },
                  ),
                default: () =>
                  t("container.image.delete_confirm", { name: displayName }),
              },
            );

      return h(
        NFlex,
        { justify: "end", size: 6, wrap: false },
        {
          default: () => [updateControl, deleteControl].filter(Boolean),
        },
      );
    },
  },
]);
</script>

<template>
  <n-flex vertical :size="12">
    <n-flex justify="space-between" align="center" wrap>
      <n-flex :size="8" wrap>
        <n-button type="primary" size="small" @click="showPullModal = true">
          <template #icon><n-icon :component="DownloadIcon" /></template>
          {{ t("container.actions.pull_image") }}
        </n-button>
        <n-button size="small" secondary @click="showImportModal = true">
          <template #icon><n-icon :component="ArchiveIcon" /></template>
          {{ t("container.actions.import_image") }}
        </n-button>
        <n-popconfirm @positive-click="handleGc(false)">
          <template #trigger>
            <n-button size="small" secondary :loading="gcLoading">
              <template #icon><n-icon :component="CleanIcon" /></template>
              {{ t("container.actions.gc_images") }}
            </n-button>
          </template>
          {{ t("container.image.gc_confirm") }}
        </n-popconfirm>
        <n-popconfirm @positive-click="handleGc(true)">
          <template #trigger>
            <n-button
              size="small"
              secondary
              type="warning"
              :loading="gcLoading"
            >
              <template #icon><n-icon :component="CleanIcon" /></template>
              {{ t("container.actions.gc_all_images") }}
            </n-button>
          </template>
          {{ t("container.image.gc_all_confirm") }}
        </n-popconfirm>
      </n-flex>
      <n-button
        size="small"
        secondary
        :loading="loading"
        @click="emit('refresh')"
      >
        <template #icon><n-icon :component="RefreshIcon" /></template>
        {{ t("container.actions.refresh") }}
      </n-button>
    </n-flex>

    <!-- Active / recent pull tasks -->
    <n-card
      v-if="imgTaskStore.tasks.length > 0"
      size="small"
      :title="t('container.image.tasks_title')"
    >
      <n-flex vertical :size="10">
        <div
          v-for="task in imgTaskStore.tasks"
          :key="task.id"
          class="task-item"
        >
          <n-flex
            justify="space-between"
            align="center"
            style="margin-bottom: 4px"
          >
            <n-text strong>{{
              frontEndStore.MASK_INFO(task.image_name)
            }}</n-text>
            <n-flex align="center" :size="8">
              <n-tag size="small" :bordered="false" :type="taskTagType(task)">
                {{ taskTagLabel(task) }}
              </n-tag>
              <n-button
                v-if="taskState(task) === 'running'"
                size="tiny"
                type="error"
                secondary
                :loading="cancellingTaskId === task.id"
                @click="handleCancelTask(task)"
              >
                <template #icon><n-icon :component="CloseIcon" /></template>
                {{ t("container.actions.cancel_task") }}
              </n-button>
            </n-flex>
          </n-flex>
          <n-progress
            type="line"
            :percentage="taskProgress(task)"
            :status="taskProgressStatus(task)"
            :processing="taskState(task) === 'running'"
          />
          <n-text
            v-if="task.error"
            type="error"
            style="font-size: 12px; margin-top: 4px; display: block"
          >
            {{ frontEndStore.MASK_INFO(task.error) }}
          </n-text>
        </div>
      </n-flex>
    </n-card>

    <!-- Local images table -->
    <n-data-table
      :columns="columns"
      :data="images"
      :row-props="rowProps"
      :loading="loading"
      :bordered="false"
      :scroll-x="1050"
      :row-key="(row: ContainerImageSummary) => row.id"
    >
      <template #empty>
        <n-empty :description="t('container.image.empty')" />
      </template>
    </n-data-table>

    <!-- Pull Image Modal -->
    <n-modal
      v-model:show="showPullModal"
      preset="card"
      style="width: 500px; max-width: 95vw"
      :title="t('container.image.pull_title')"
      :bordered="false"
    >
      <n-form label-placement="top" size="small">
        <n-form-item :label="t('container.image.pull_source')">
          <n-flex vertical style="width: 100%" :size="4">
            <n-select
              v-model:value="pullSource"
              :options="pullSourceOptions"
              filterable
            />
            <n-text v-if="pullSourceHint" depth="3" style="font-size: 12px">
              {{ pullSourceHint }}
            </n-text>
          </n-flex>
        </n-form-item>
        <n-form-item :label="t('container.image.image_name')" required>
          <n-input
            v-model:value="pullImageName"
            :placeholder="pullImagePlaceholder"
            @keyup.enter="handlePull"
          />
        </n-form-item>
        <n-form-item :label="t('container.image.tag')">
          <n-input
            v-model:value="pullTag"
            :placeholder="t('container.image.tag_placeholder')"
            @keyup.enter="handlePull"
          />
        </n-form-item>
        <n-collapse>
          <n-collapse-item
            :title="t('container.image.auth_section')"
            name="auth"
          >
            <n-flex vertical :size="8">
              <n-text depth="3" style="font-size: 12px">
                {{ t("container.image.auth_hint") }}
              </n-text>
              <n-form-item
                :label="t('container.image.username')"
                :show-feedback="false"
              >
                <n-input
                  v-model:value="pullUsername"
                  autocomplete="off"
                  @keyup.enter="handlePull"
                />
              </n-form-item>
              <n-form-item
                :label="t('container.image.password')"
                :show-feedback="false"
              >
                <n-input
                  v-model:value="pullPassword"
                  type="password"
                  show-password-on="click"
                  autocomplete="new-password"
                  @keyup.enter="handlePull"
                />
              </n-form-item>
            </n-flex>
          </n-collapse-item>
        </n-collapse>
      </n-form>
      <template #footer>
        <n-flex justify="end">
          <n-button @click="showPullModal = false">
            {{ t("common.cancel") }}
          </n-button>
          <n-button type="primary" :loading="pulling" @click="handlePull">
            {{ t("container.actions.pull_image") }}
          </n-button>
        </n-flex>
      </template>
    </n-modal>

    <!-- Import Tar Modal -->
    <n-modal
      v-model:show="showImportModal"
      preset="card"
      style="width: 500px; max-width: 95vw"
      :title="t('container.image.import_title')"
      :bordered="false"
    >
      <n-flex vertical :size="12">
        <n-text depth="3" style="font-size: 12px">
          {{ t("container.image.import_hint") }}
        </n-text>
        <n-upload
          :default-upload="false"
          :max="1"
          accept=".tar,.tar.gz,.tgz,.tar.zst,.zst"
          :file-list="importFileList"
          @update:file-list="handleImportFileChange"
        >
          <n-upload-dragger>
            <n-flex vertical align="center" :size="6" style="padding: 12px 0">
              <n-icon :size="28" :component="ArchiveIcon" :depth="3" />
              <n-text style="font-size: 13px">
                {{ t("container.image.import_select_file") }}
              </n-text>
            </n-flex>
          </n-upload-dragger>
        </n-upload>
      </n-flex>
      <template #footer>
        <n-flex justify="end">
          <n-button :disabled="importing" @click="showImportModal = false">
            {{ t("common.cancel") }}
          </n-button>
          <n-button
            type="primary"
            :loading="importing"
            :disabled="importFileList.length === 0"
            @click="handleImport"
          >
            {{ t("container.actions.import_image") }}
          </n-button>
        </n-flex>
      </template>
    </n-modal>
  </n-flex>
</template>

<style scoped>
.task-item {
  padding: 6px 8px;
  border-radius: 6px;
  background-color: rgba(128, 128, 128, 0.06);
}
</style>
