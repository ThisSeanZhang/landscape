<script setup lang="ts">
import {
  gc_container_images,
  pull_container_image,
  remove_container_image,
} from "@/api/container/native";
import useContainerImgTask from "@/stores/container/container_img_task";
import type {
  ContainerImageSummary,
  ContainerImageTask,
} from "@landscape-router/types/api/schemas";
import { CleanIcon, DownloadIcon, RefreshIcon, TrashIcon } from "@/icons";
import {
  NButton,
  NFlex,
  NIcon,
  NPopconfirm,
  NTag,
  NText,
  useMessage,
  type DataTableColumns,
} from "naive-ui";
import { computed, h, ref } from "vue";
import { useI18n } from "vue-i18n";

const props = defineProps<{
  images: ContainerImageSummary[];
  rowProps: (row: ContainerImageSummary) => Record<string, unknown>;
  loading: boolean;
}>();

const emit = defineEmits<{
  (e: "refresh"): void;
}>();

const { t } = useI18n();
const message = useMessage();
const imgTaskStore = useContainerImgTask();

const showPullModal = ref(false);
const pullImageName = ref("");
const pullTag = ref("");
const pulling = ref(false);
const gcLoading = ref(false);
const deletingId = ref<string | null>(null);

async function handlePull() {
  const name = pullImageName.value.trim();
  if (!name) {
    message.warning(t("container.image.validation_image_required"));
    return;
  }
  pulling.value = true;
  try {
    await pull_container_image({
      image_name: name,
      tag: pullTag.value.trim() ? pullTag.value.trim() : null,
    });
    message.success(t("container.image.pull_submitted"));
    showPullModal.value = false;
    pullImageName.value = "";
    pullTag.value = "";
    await imgTaskStore.INIT();
    imgTaskStore.CONNECT();
  } finally {
    pulling.value = false;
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

function taskProgress(task: ContainerImageTask): number {
  if (task.complete && !task.error) return 100;
  const items = Object.values(task.layers ?? {});
  if (items.length === 0) return 0;
  let current = 0;
  let total = 0;
  for (const item of items) {
    if (item.total && item.total > 0) {
      total += item.total;
      current += Math.min(item.current ?? 0, item.total);
    }
  }
  if (total === 0) return 0;
  return Math.min(100, Math.round((current / total) * 100));
}

const columns = computed<DataTableColumns<ContainerImageSummary>>(() => [
  {
    title: t("container.image.references"),
    key: "references",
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
              h(NTag, { size: "small", bordered: false }, { default: () => r }),
            ),
        },
      );
    },
  },
  {
    title: t("container.image.digest"),
    key: "id",
    width: 280,
    ellipsis: { tooltip: true },
    render(row) {
      return h(
        NText,
        { code: true, depth: 3, style: "font-size: 12px" },
        { default: () => row.id },
      );
    },
  },
  {
    title: t("common.actions"),
    key: "actions",
    width: 110,
    align: "right",
    render(row) {
      const displayName =
        row.references && row.references.length > 0
          ? row.references[0]
          : row.id.slice(0, 19);
      return h(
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
                icon: () => h(NIcon, null, { default: () => h(TrashIcon) }),
                default: () => t("container.actions.delete"),
              },
            ),
          default: () =>
            t("container.image.delete_confirm", { name: displayName }),
        },
      );
    },
  },
]);
</script>

<template>
  <n-flex vertical :size="12">
    <n-flex justify="space-between" align="center">
      <n-flex :size="8">
        <n-button type="primary" size="small" @click="showPullModal = true">
          <template #icon><n-icon :component="DownloadIcon" /></template>
          {{ t("container.actions.pull_image") }}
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
            <n-text strong>{{ task.image_name }}</n-text>
            <n-tag
              size="small"
              :bordered="false"
              :type="task.error ? 'error' : task.complete ? 'success' : 'info'"
            >
              {{
                task.error
                  ? t("container.image.task_failed")
                  : task.complete
                    ? t("container.image.task_complete")
                    : t("container.image.task_running")
              }}
            </n-tag>
          </n-flex>
          <n-progress
            type="line"
            :percentage="taskProgress(task)"
            :status="
              task.error ? 'error' : task.complete ? 'success' : 'default'
            "
            :processing="!task.complete && !task.error"
          />
          <n-text
            v-if="task.error"
            type="error"
            style="font-size: 12px; margin-top: 4px; display: block"
          >
            {{ task.error }}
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
      style="width: 480px; max-width: 95vw"
      :title="t('container.image.pull_title')"
      :bordered="false"
    >
      <n-form label-placement="top" size="small">
        <n-form-item :label="t('container.image.image_name')" required>
          <n-input
            v-model:value="pullImageName"
            :placeholder="t('container.image.image_name_placeholder')"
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
  </n-flex>
</template>

<style scoped>
.task-item {
  padding: 6px 8px;
  border-radius: 6px;
  background-color: rgba(128, 128, 128, 0.06);
}
</style>
