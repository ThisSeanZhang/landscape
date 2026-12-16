import {
  provide,
  inject,
  type InjectionKey,
  computed,
  onMounted,
  onUnmounted,
  ref,
  watch,
} from "vue";
import { useI18n } from "vue-i18n";
import { validateLanTopology } from "@landscape-router/types/api/lan-network/lan-network";
import type {
  LanTopology,
  LanTopologySnapshot,
} from "@landscape-router/types/api/schemas";
import { useLanTopologyStore } from "@/stores/lan_topology";
import { useIfaceNodeStore } from "@/stores/iface_node";
import { useWanLinkStore } from "@/stores/wan_link";
import { useEnrolledDeviceStore } from "@/stores/enrolled_device";
import {
  availableVid,
  checkDraft,
  isLanIface,
  nativeOnly,
  newLanId,
  replacement,
  svi,
  wireVids,
} from "@/lib/network/lan";

import { onBeforeRouteLeave, onBeforeRouteUpdate } from "vue-router";
import { useMessage } from "naive-ui";

export const lanEditorKey: InjectionKey<ReturnType<typeof provideLanEditor>> =
  Symbol("lanEditor");
export function useLanEditor() {
  const editor = inject(lanEditorKey);
  if (!editor)
    throw new Error("LAN editor requires the physical interface manager");
  return editor;
}
export function provideLanEditor(refresh: () => void) {
  const { t } = useI18n();
  const message = useMessage();
  const store = useLanTopologyStore();
  const ifaceStore = useIfaceNodeStore();
  const wan = useWanLinkStore();
  const devices = useEnrolledDeviceStore();
  const base = ref<LanTopologySnapshot>();
  const draft = ref<LanTopology>({ networks: [], members: [] });
  const selected = ref<string>();
  const busy = ref<"save" | "check">();
  const conflict = ref(false);
  const active = computed(() =>
    draft.value.networks.find((n) => n.id === selected.value),
  );
  const liveSvi = computed(() =>
    store.status?.svis.find((s) => s.vid === active.value?.vid),
  );
  const dirty = computed(
    () =>
      !!base.value &&
      JSON.stringify(base.value.topology) !== JSON.stringify(draft.value),
  );
  const stale = computed(
    () => conflict.value || base.value?.revision !== store.snapshot?.revision,
  );
  const reserved = computed(() => wireVids(ifaceStore.net_devs, wan.links));
  const issues = computed(() =>
    checkDraft(draft.value, reserved.value, ifaceStore.net_devs),
  );
  const nextVid = computed(() => availableVid(draft.value, reserved.value));
  const request = computed(
    () => base.value && replacement(base.value, draft.value),
  );
  const removed = computed(
    () =>
      base.value?.topology.networks
        .filter((n) => n.id && request.value?.delete_ids?.includes(n.id))
        .map((n) => n.name || svi(n.vid)) ?? [],
  );
  const blocked = computed(
    () =>
      !dirty.value || stale.value || !!busy.value || issues.value.length > 0,
  );
  const ifaces = computed(() => {
    const eligible = ifaceStore.net_devs.filter(isLanIface);
    const names = new Set([
      ...eligible.map((d) => d.name),
      ...draft.value.members.map((m) => m.iface_name),
    ]);
    return [...names].sort().map((name) => {
      const dev = eligible.find((d) => d.name === name);
      const rows = draft.value.members.filter((m) => m.iface_name === name);
      const member = rows.find((m) => m.lan_network_id === selected.value);
      return {
        name,
        onlyNative: dev && nativeOnly(dev),
        available: !!dev,
        mode: member ? (member.tagged ? "tagged" : "native") : "off",
        others: rows
          .filter((m) => m !== member)
          .map((m) => {
            const lan = draft.value.networks.find(
              (n) => n.id === m.lan_network_id,
            );
            return (m.tagged ? "Tagged " : "Native ") + lan?.vid;
          }),
      };
    });
  });

  function reset(snapshot = store.snapshot) {
    if (!snapshot) return;
    base.value = snapshot;
    draft.value = JSON.parse(JSON.stringify(snapshot.topology));
    conflict.value = false;
    if (!active.value) selected.value = undefined;
  }
  watch(
    () => store.snapshot,
    (s) => {
      if (!dirty.value) reset(s);
    },
    { immediate: true },
  );
  function canLeave() {
    return !busy.value && (!dirty.value || window.confirm(t("lan.leave")));
  }
  onBeforeRouteLeave(canLeave);
  onBeforeRouteUpdate((to, from) => to.path === from.path || canLeave());
  function warnUnload(e: BeforeUnloadEvent) {
    if (dirty.value) {
      e.preventDefault();
      e.returnValue = true;
    }
  }
  onMounted(() => window.addEventListener("beforeunload", warnUnload));
  onUnmounted(() => window.removeEventListener("beforeunload", warnUnload));

  function add() {
    if (!base.value || busy.value || nextVid.value === undefined) return;
    const id = newLanId();
    draft.value.networks.push({ id, vid: nextVid.value, name: "", pcp: 0 });
    selected.value = id;
  }
  function remove() {
    draft.value.networks = draft.value.networks.filter(
      (n) => n.id !== selected.value,
    );
    draft.value.members = draft.value.members.filter(
      (m) => m.lan_network_id !== selected.value,
    );
    selected.value = draft.value.networks[0]?.id;
  }
  function setMode(id: string, name: string, mode: string) {
    if (busy.value) return;
    const rows = draft.value.members;
    const i = rows.findIndex(
      (m) => m.lan_network_id === id && m.iface_name === name,
    );
    if (mode === "off") {
      if (i >= 0) rows.splice(i, 1);
    } else if (i >= 0) rows[i].tagged = mode === "tagged";
    else
      rows.push({
        lan_network_id: id,
        iface_name: name,
        tagged: mode === "tagged",
      });
  }
  async function submit(action: "save" | "check") {
    if (!request.value || blocked.value) return;
    busy.value = action;
    try {
      if (action === "check") {
        await validateLanTopology(request.value);
        message.success(t("lan.valid"));
        return;
      }
      reset(await store.save(request.value));
      message.success(t("lan.saved"));
    } catch (e) {
      const code = (e as { error_id?: string })?.error_id;
      if (code === "config.conflict") {
        conflict.value = true;
        await store.refresh();
      }
      if (code !== "lan_network.apply_pending") return;
      conflict.value = true;
      await store.refresh();
      if (!store.failed) reset();
    } finally {
      busy.value = undefined;
    }
    refresh();
    await devices.UPDATE_INFO();
  }
  async function discard() {
    await store.refresh();
    if (!store.failed) reset();
  }
  const editor = {
    base,
    draft,
    selected,
    busy,
    active,
    liveSvi,
    dirty,
    stale,
    issues,
    nextVid,
    removed,
    blocked,
    ifaces,
    add,
    remove,
    setMode,
    submit,
    discard,
    refresh,
  };
  provide(lanEditorKey, editor);
  return editor;
}
