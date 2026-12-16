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
import {
  availableVid,
  checkNetwork,
  isLanIface,
  nativeOnly,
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
  const issues = computed(() =>
    active.value && dirty.value
      ? checkNetwork(active.value, topology.value, reserved.value)
      : [],
  );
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
  const ifaces = computed(() => {
    const eligible = ifaceStore.net_devs.filter(
      (d) =>
        isLanIface(d) ||
        topology.value.members.some((m) => m.iface_name === d.name),
    );
    const names = new Set([
      ...eligible.map((d) => d.name),
      ...topology.value.members.map((m) => m.iface_name),
    ]);
    return [...names].sort().map((name) => {
      const dev = eligible.find((d) => d.name === name);
      const rows = topology.value.members.filter((m) => m.iface_name === name);
      const member = rows.find((m) => m.lan_network_id === active.value?.id);
      return {
        name,
        onlyNative: dev && nativeOnly(dev),
        available: !!dev,
        mode: member ? (member.tagged ? "tagged" : "native") : "off",
        others: rows
          .filter((m) => m !== member)
          .map((m) => {
            const lan = topology.value.networks.find(
              (n) => n.id === m.lan_network_id,
            );
            return lan?.name || (lan && lanIface(lan));
          }),
      };
    });
  });

  function reset(network?: LanNetworkConfig) {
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
    if (!busy.value && !dirty.value) reset(saved.value);
  });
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
    if (!base.value || !canLeave()) return;
    reset();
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
        }
        if (code !== "lan_network.apply_pending") return;
        id = selected.value;
      }
      await Promise.all([store.refresh(), store.refreshStatus()]);
      reset(topology.value.networks.find((n) => n.id === id));
      refresh();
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
    await devices.UPDATE_INFO();
  }
  async function setMode(id: string, name: string, mode: string) {
    if (dirty.value || busy.value || store.failed) return;
    const rows = topology.value.members.filter((m) => m.iface_name === name);
    const versions = Object.fromEntries(
      rows.map((m) => [m.lan_network_id, m.update_at!]),
    );
    const tagged_by_network = Object.fromEntries(
      rows.map((m) => [m.lan_network_id, !!m.tagged]),
    );
    if (mode === "off") delete tagged_by_network[id];
    else tagged_by_network[id] = mode === "tagged";
    await write(async () => {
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
