import { useMessage } from "naive-ui";
import { ref, watch } from "vue";
import { useI18n } from "vue-i18n";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";

export function useDeviceTagFilter() {
  const store = useEnrolledDeviceStore();
  const message = useMessage();
  const { t } = useI18n();
  const filterTag = ref<string | null>(null);

  watch(
    () => store.tagsById,
    (tags) => {
      if (filterTag.value && !tags.has(filterTag.value)) filterTag.value = null;
    },
  );

  async function loadTags() {
    try {
      await store.loadTags();
    } catch {
      message.error(t("device.tags_load_failed"));
    }
  }

  function matchesTag(device: { tag_ids?: string[] }) {
    return (
      !filterTag.value || device.tag_ids?.includes(filterTag.value) === true
    );
  }

  return { filterTag, loadTags, matchesTag };
}
