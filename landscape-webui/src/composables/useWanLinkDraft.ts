import { ref, watch, type Ref } from "vue";
import { useMessage } from "naive-ui";
import { useI18n } from "vue-i18n";
import {
  default_ethernet_link,
  type WanLink,
} from "@/lib/network/wan/wan_link";
import { useWanLinkStore } from "@/stores/network/wan_link";

interface DraftTarget {
  iface_name: string;
  linkId?: string;
  create?: boolean;
}

/** Each modal edits an isolated snapshot, including the server's update_at. */
export function useWanLinkDraft(
  target: DraftTarget,
  show: Ref<boolean>,
  initialize?: (link: WanLink) => void,
) {
  const store = useWanLinkStore();
  const message = useMessage();
  const { t } = useI18n();
  const link = ref(default_ethernet_link(target.iface_name));
  const ready = ref(false);
  const revision = ref(0);

  function reload() {
    ready.value = false;
    revision.value++;
  }

  watch(
    [show, () => target.linkId, () => target.iface_name, revision],
    async ([open, id, iface], _, onCleanup) => {
      ready.value = false;
      if (!open) return;
      let cancelled = false;
      onCleanup(() => {
        cancelled = true;
      });
      await store.UPDATE_INFO();
      if (cancelled) return;

      // Creating on an occupied NIC must never reuse a sibling. Likewise an
      // explicitly selected link must never fall back to creating a new one.
      const existing = target.create
        ? undefined
        : store.DRAFT_NODE_LINK(iface, id);
      if (id && !existing) {
        message.error(t("interface.link_missing"));
        show.value = false;
        return;
      }
      link.value = existing ?? default_ethernet_link(iface);
      initialize?.(link.value);
      ready.value = true;
    },
    { immediate: true },
  );
  return { link, ready, reload };
}
