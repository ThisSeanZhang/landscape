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
import {
  createLanNetwork,
  updateLanNetwork,
  deleteLanNetwork,
  replaceLanIfaceMemberships,
} from "@landscape-router/types/api/lan-network/lan-network";
import type {
  LanNetworkConfig,
  LanTopology,
} from "@landscape-router/types/api/schemas";
import { useLanTopologyStore } from "@/stores/network/lan_topology";
import { useIfaceNodeStore } from "@/stores/network/iface_node";
import { useWanLinkStore } from "@/stores/network/wan_link";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import type { NetDev } from "@/lib/network/dev";
import {
  availableVid,
  checkNetwork,
  directIfaceOptions,
  isLanIface,
  newLanId,
  lanIface,
  lanVid,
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
  const base = computed(() => store.snapshot);
  const topology = computed<LanTopology>(
    () => base.value ?? { networks: [], members: [] },
  );
  const active = ref<LanNetworkConfig>();
  const original = ref<LanNetworkConfig>();
  const editing = ref(false);
  const busy = ref(false);
  const conflict = ref(false);
  const dirty = computed(
    () => JSON.stringify(active.value) !== JSON.stringify(original.value),
  );
  const saved = computed(() =>
    topology.value.networks.find((n) => n.id === active.value?.id),
  );
  const stale = computed(
    () =>
      conflict.value || original.value?.update_at !== saved.value?.update_at,
  );
  const reserved = computed(() => wireVids(ifaceStore.net_devs, wan.links));
  const nextVid = computed(() => availableVid(topology.value, reserved.value));
  const directIfaces = computed(() =>
    directIfaceOptions(ifaceStore.net_devs, topology.value),
  );
  const directByIface = computed(() => {
    const networks = new Map<string, LanNetworkConfig>();
    for (const network of topology.value.networks) {
      if (network.mode.t === "interface")
        networks.set(network.mode.iface_name, network);
    }
    return networks;
  });
  function hasVlanChildren(dev: NetDev) {
    return ifaceStore.net_devs.some(
      (child) =>
        child.vlan_parent_name === dev.name ||
        (child.dev_kind === "vlan" && child.peer_link_id === dev.index),
    );
  }
  function isLanBridge(name: string) {
    const mode = directByIface.value.get(name)?.mode;
    return mode?.t === "interface" && mode.create_bridge;
  }
  const canAdd = computed(() => !!base.value && !busy.value && !store.failed);
  const issues = computed(() => {
    if (!active.value || !dirty.value) return [];
    const issues = checkNetwork(active.value, topology.value, reserved.value);
    const { mode } = active.value;
    if (issues.length || original.value || mode.t !== "interface")
      return issues;
    const iface = mode.iface_name;
    const adapter = directIfaces.value.find((o) => o.value === iface);
    if (adapter?.disabled) {
      issues.push({ key: "unavailable", args: { iface } });
    } else if (adapter && mode.create_bridge) {
      issues.push({ key: "already_exists", args: { iface } });
    }
    return issues;
  });
  const blocked = computed(
    () =>
      !dirty.value ||
      busy.value ||
      stale.value ||
      !!issues.value.length ||
      store.failed,
  );
  const liveSvi = computed(
    () =>
      active.value &&
      store.status?.svis.find((s) => s.vid === lanVid(active.value!)),
  );
  const ifaces = computed(() =>
    ifaceStore.net_devs
      .filter(isLanIface)
      .sort((a, b) =>
        a.name.localeCompare(b.name, undefined, { numeric: true }),
      ),
  );
  function reset(network?: LanNetworkConfig, keepEditing = false) {
    if (!keepEditing) editing.value = false;
    conflict.value = false;
    original.value = network;
    active.value = network ? JSON.parse(JSON.stringify(network)) : undefined;
  }
  function canLeave() {
    return !busy.value && (!dirty.value || window.confirm(t("lan.leave")));
  }
  const selected = computed({
    get: () => active.value?.id,
    set: (id: string | undefined) => {
      if (id !== active.value?.id && canLeave())
        reset(topology.value.networks.find((n) => n.id === id));
    },
  });
  watch(base, () => {
    if (!busy.value && !dirty.value) reset(saved.value, true);
  });
  onBeforeRouteLeave(canLeave);
  onBeforeRouteUpdate((to, from) => {
    if (to.path !== from.path) return canLeave();
    if (!active.value || to.query.lan === selected.value) return true;
    // A new draft has no URL. Dropping the previous selection keeps it open.
    if (!original.value && !to.query.lan && !to.query.link && !to.query.iface)
      return true;
    if (!canLeave()) return false;
    if (dirty.value) reset(saved.value);
    return true;
  });
  function warnUnload(e: BeforeUnloadEvent) {
    if (dirty.value) {
      e.preventDefault();
      e.returnValue = true;
    }
  }
  onMounted(() => window.addEventListener("beforeunload", warnUnload));
  onUnmounted(() => window.removeEventListener("beforeunload", warnUnload));

  function add() {
    if (!canAdd.value || !canLeave()) return;
    reset();
    editing.value = true;
    active.value = {
      id: newLanId(),
      name: "",
      enable_routing: true,
      mode:
        nextVid.value === undefined
          ? { t: "interface", iface_name: "", create_bridge: true }
          : { t: "vlan_filtering", vid: nextVid.value, pcp: 0 },
    };
  }
  async function write(action: () => Promise<string | undefined>) {
    if (busy.value) return;
    busy.value = true;
    try {
      let id;
      try {
        id = await action();
        message.success(t("lan.saved"));
      } catch (e) {
        const code = (e as { error_id?: string })?.error_id;
        if (code === "config.conflict") {
          conflict.value = dirty.value;
          await store.refresh();
          if (!dirty.value) reset(saved.value);
          return "conflict";
        }
        if (code !== "lan_network.apply_pending") return;
        id = selected.value;
      }
      await Promise.all([store.refresh(), store.refreshStatus()]);
      reset(topology.value.networks.find((n) => n.id === id));
      refresh();
      return "saved";
    } finally {
      busy.value = false;
    }
  }
  async function submit() {
    const lan = active.value;
    if (!lan?.id || blocked.value) return;
    const { name, mode, mac, enable_routing } = lan;
    const fields = { name, mode, mac, enable_routing };
    await write(async () => {
      if (!original.value) return (await createLanNetwork(fields)).id;
      return (
        await updateLanNetwork(lan.id!, {
          ...fields,
          id: lan.id!,
          update_at: original.value.update_at!,
        })
      ).id;
    });
  }
  async function remove() {
    const id = original.value?.id;
    if (!id || stale.value) return;
    await write(async () => {
      await deleteLanNetwork(id);
      return undefined;
    });
    await devices.UPDATE_INFO(true);
  }
  // Submit the versions seen when the dialog opened, even if the store refreshed.
  async function saveMemberships(
    snapshot: LanTopology,
    name: string,
    tagged_by_network: Record<string, boolean>,
  ) {
    if (dirty.value || busy.value || store.failed || stale.value) return;
    const versions = Object.fromEntries(
      snapshot.members
        .filter((m) => m.iface_name === name)
        .map((m) => [m.lan_network_id, m.update_at!]),
    );
    return write(async () => {
      await replaceLanIfaceMemberships(name, { versions, tagged_by_network });
      return selected.value;
    });
  }
  function discard() {
    reset(saved.value);
  }
  const editor = {
    base,
    topology,
    selected,
    editing,
    busy,
    active,
    original,
    liveSvi,
    dirty,
    stale,
    issues,
    nextVid,
    blocked,
    ifaces,
    directIfaces,
    directByIface,
    isLanBridge,
    hasVlanChildren,
    canAdd,
    add,
    remove,
    saveMemberships,
    submit,
    discard,
    refresh,
  };
  provide(lanEditorKey, editor);
  return editor;
}
