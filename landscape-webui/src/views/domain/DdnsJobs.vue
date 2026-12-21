<script lang="ts" setup>
import ResourceLink from "@/components/common/ResourceLink.vue";
import { useListFocus } from "@/composables/useRouteFocus";
import { get_current_ip_prefix_info } from "@/api/network/services/ipv6pd";
import {
  cancel_ddns_job_sync,
  delete_ddns_job,
  get_ddns_job_status,
  get_ddns_jobs,
  get_ddns_tasks,
  push_ddns_job,
  sync_ddns_job,
} from "@/api/domain/ddns";
import { get_dns_provider_profiles } from "@/api/domain/provider_profile";
import { get_all_wan_links } from "@/api/network/services/wan_link";
import { useWindowSize } from "@vueuse/core";
import type {
  ApiDdnsJob as DdnsJob,
  ApiDdnsSource as DdnsSource,
  DdnsFamilyRuntime,
  DdnsJobRuntime,
  DdnsRecordConfig,
  DdnsTaskProgress,
  DnsProviderProfile,
  IpFamily,
} from "@landscape-router/types/api/schemas";
import { computed, h, onMounted, onUnmounted, ref, watch } from "vue";
import {
  NButton,
  NFlex,
  NPopconfirm,
  NTag,
  useMessage,
  type DataTableColumns,
} from "naive-ui";
import ConfigModal from "@/components/common/ConfigModal.vue";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { useEnrolledDeviceStore } from "@/stores/network/enrolled_device";
import { link_label, wan_link_options } from "@/lib/network/wan/wan_link";
import type { WanLink } from "@/lib/network/wan/wan_link";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const message = useMessage();
const frontEndStore = useFrontEndStore();
const items = ref<DdnsJob[]>([]);
const runtimeMap = ref<Map<string, DdnsJobRuntime>>(new Map());
const taskProgress = ref<Map<string, DdnsTaskProgress>>(new Map());
const providerProfiles = ref<DnsProviderProfile[]>([]);
const wanLinks = ref<WanLink[]>([]);
const ifaceOptions = ref<{ label: string; value: string }[]>([]);
const wanPdOptions = ref<
  { label: string; value: string; disabled?: boolean }[]
>([]);
type SourceInputItem =
  | { kind: "wan"; target_id: string; family: IpFamily }
  | {
      kind: "lan_device";
      target_id: string;
      wan_pd_link_id: string;
      family: "ipv6";
    };
const loading = ref(false);
const showModal = ref(false);
const focus = useListFocus(items, (job) => job.id, "job", {
  interactive: true,
});
const { visible: showDetailDrawer } = focus;
const saving = ref(false);
const syncingIds = ref<Set<string>>(new Set());
const editingId = ref<string | null>(null);

const formRef = ref();
const recordInputs = ref<string[]>([]);
const sourceInputs = ref<SourceInputItem[]>([]);
const { width: windowWidth } = useWindowSize();
const form = ref<DdnsJob>({
  name: "",
  enable: true,
  sources: [],
  zone_name: "",
  provider_profile_id: "",
  max_ips_per_record: 1,
  records: [],
});

const formEnabled = computed({
  get() {
    return form.value.enable ?? true;
  },
  set(value: boolean) {
    form.value.enable = value;
  },
});

const enrolledDeviceStore = useEnrolledDeviceStore();
const familyOptions = [
  { label: "IPv4", value: "ipv4" },
  { label: "IPv6", value: "ipv6" },
];
const deviceOptions = computed(() =>
  enrolledDeviceStore.bindings.map((d) => ({
    label: d.name,
    value: d.id!,
  })),
);
const sourceKindOptions = computed(() => [
  { label: t("ddns.source_kind_wan"), value: "wan" },
  { label: t("ddns.source_kind_lan_device"), value: "lan_device" },
]);

const rules = {
  name: {
    required: true,
    message: () => t("ddns.job_name_required"),
    trigger: ["input", "blur"],
  },
  zone_name: {
    required: true,
    message: () => t("ddns.zone_name_required"),
    trigger: ["input", "blur"],
  },
  provider_profile_id: {
    required: true,
    message: () => t("dns_provider.provider_profile_required"),
    trigger: ["change", "blur"],
  },
};

const providerOptions = computed(() =>
  providerProfiles.value.map((item) => ({ label: item.name, value: item.id! })),
);
const selectedProviderProfile = computed(
  () =>
    providerProfiles.value.find(
      (item) => item.id === form.value.provider_profile_id,
    ) ?? null,
);
const selectedProviderDefaultTtl = computed(
  () => selectedProviderProfile.value?.ddns_default_ttl ?? 120,
);
const useProfileDefaultTtl = computed({
  get: () => form.value.ttl == null,
  set: (useProfileDefault) => {
    if (useProfileDefault) {
      form.value.ttl = undefined;
    } else {
      form.value.ttl = selectedProviderDefaultTtl.value;
    }
  },
});

const selectedDetailJob = computed(() => focus.selected.value ?? null);

const detailDrawerWidth = computed(() => {
  const width = windowWidth.value || 920;
  return width < 768 ? width : 920;
});

const detailDrawerTitle = computed(() => {
  if (!selectedDetailJob.value) return t("ddns.ddns_job_details");
  return `${frontEndStore.MASK_INFO(selectedDetailJob.value.name)} · ${frontEndStore.MASK_INFO(selectedDetailJob.value.zone_name)}`;
});

function resetForm(item?: DdnsJob) {
  form.value = item
    ? JSON.parse(JSON.stringify(item))
    : {
        name: "",
        enable: true,
        sources: [],
        zone_name: "",
        provider_profile_id: providerProfiles.value[0]?.id ?? "",
        max_ips_per_record: 1,
        records: [],
      };
  form.value.max_ips_per_record = form.value.max_ips_per_record ?? 1;
  editingId.value = item?.id ?? null;
  sourceInputs.value = item?.sources?.map((source) =>
    source.t === "local_wan"
      ? {
          kind: "wan" as const,
          target_id: source.link_id,
          family: source.family,
        }
      : {
          kind: "lan_device" as const,
          target_id: source.device_id,
          wan_pd_link_id: source.wan_pd_link_id,
          family: "ipv6" as const,
        },
  ) ?? [
    {
      kind: "wan",
      target_id: ifaceOptions.value[0]?.value ?? "",
      family: "ipv6" as IpFamily,
    },
  ];
  recordInputs.value = item?.records?.map((record) => record.name) ?? ["@"];
}

async function refresh() {
  loading.value = true;
  try {
    const [jobs, runtimeStatuses, profiles, links, prefixInfos, tasks] =
      await Promise.all([
        get_ddns_jobs(),
        get_ddns_job_status(),
        get_dns_provider_profiles(),
        get_all_wan_links(),
        get_current_ip_prefix_info(),
        get_ddns_tasks(),
      ]);
    items.value = jobs;
    runtimeMap.value = new Map(
      runtimeStatuses.map((item) => [item.job_id, item]),
    );
    taskProgress.value = new Map(tasks.map((task) => [task.job_id, task]));
    providerProfiles.value = profiles;
    wanLinks.value = links;
    ifaceOptions.value = wan_link_options(links);
    wanPdOptions.value = links.map((link) => ({
      label: link_label(links, link.id),
      value: link.id,
      // The backend keys prefix infos by the wan link uuid.
      disabled: prefixInfos.get(link.id) == null,
    }));
  } finally {
    loading.value = false;
  }
}

async function refresh_status() {
  try {
    const [runtimeStatuses, tasks] = await Promise.all([
      get_ddns_job_status(),
      get_ddns_tasks(),
    ]);
    runtimeMap.value = new Map(
      runtimeStatuses.map((item) => [item.job_id, item]),
    );
    taskProgress.value = new Map(tasks.map((task) => [task.job_id, task]));
  } catch {
    // The axios interceptor already surfaces API errors; keep polling silent.
  }
}

const has_syncing = computed(
  () =>
    taskProgress.value.size > 0 ||
    [...runtimeMap.value.values()].some(
      (runtime) => runtime.status === "syncing",
    ),
);

let poll_timer: ReturnType<typeof setInterval> | null = null;

function start_polling() {
  if (poll_timer) return;
  poll_timer = setInterval(refresh_status, 5000);
}

function stop_polling() {
  if (poll_timer) {
    clearInterval(poll_timer);
    poll_timer = null;
  }
}

watch(has_syncing, (val) => {
  if (val) {
    start_polling();
  } else {
    stop_polling();
  }
});

onUnmounted(stop_polling);

function providerName(id: string) {
  return providerProfiles.value.find((item) => item.id === id)?.name ?? id;
}

function wanSource(id: string) {
  const label = link_label(wanLinks.value, id);
  if (!label) return t("common.deleted_link");
  return h(ResourceLink, { resource: "wan", resourceId: id }, () =>
    frontEndStore.MASK_INFO(label),
  );
}

function providerLink(id: string) {
  return h(ResourceLink, { resource: "provider", resourceId: id }, () =>
    frontEndStore.MASK_INFO(providerName(id)),
  );
}

function sourceTags(job: DdnsJob | null) {
  if (!job) return null;
  const tags = job.sources.map((source) =>
    source.t === "local_wan"
      ? h(NTag, { size: "small", type: "info" }, () => [
          wanSource(source.link_id),
          " / " + source.family.toUpperCase(),
        ])
      : h(NTag, { size: "small", type: "success" }, () => [
          h(
            ResourceLink,
            { resource: "device", resourceId: source.device_id },
            () => enrolledDeviceStore.GET_DISPLAY_NAME_BY_ID(source.device_id),
          ),
          " @",
          wanSource(source.wan_pd_link_id),
        ]),
  );
  return h(NFlex, { size: 4, wrap: true }, { default: () => tags });
}

function statusType(status?: string) {
  switch (status) {
    case "success":
      return "success";
    case "error":
      return "error";
    case "syncing":
      return "warning";
    default:
      return "default";
  }
}

function recordsSummary(job: DdnsJob) {
  return (job.records ?? [])
    .map((record) => frontEndStore.MASK_INFO(record.name))
    .join(", ");
}

function getJobRuntime(job: DdnsJob) {
  return job.id ? runtimeMap.value.get(job.id) : undefined;
}

function aggregateStatus(job: DdnsJob) {
  return getJobRuntime(job)?.status ?? "idle";
}

function renderFamilyStatus(status?: string) {
  return h(NTag, { size: "small", type: statusType(status) }, () =>
    statusLabel(status),
  );
}

function formatIp(ips?: string[] | null) {
  return ips && ips.length > 0
    ? ips.map((ip) => frontEndStore.MASK_INFO(ip)).join(", ")
    : "-";
}

function formatError(err?: string | null) {
  return err ? frontEndStore.MASK_INFO(err) : "-";
}

function formatTimestamp(ts?: number | null) {
  if (!ts) return "-";
  return new Date(ts).toLocaleString();
}

function runtimeReasonLabel(reason?: string | null) {
  return reason ? t(`ddns.ddns_reason_${reason}`) : "-";
}

function statusLabel(status?: string | null) {
  return t(`ddns.status_${status ?? "idle"}`);
}

function formatRetry(runtime?: {
  retryable?: boolean;
  next_retry_at?: number | null;
}) {
  if (!runtime?.retryable) return "-";
  return runtime.next_retry_at
    ? formatTimestamp(runtime.next_retry_at)
    : t("ddns.retry_scheduled");
}

function formatRuntimeSummary(runtime?: {
  reason?: string | null;
  retryable?: boolean;
  next_retry_at?: number | null;
}) {
  if (!runtime) return "-";
  const reason = runtimeReasonLabel(runtime.reason);
  const retry = formatRetry(runtime);
  const summary =
    retry === "-" ? reason : `${reason} · ${t("ddns.next_retry_at")}: ${retry}`;
  if (summary === "-") return summary;
  return summary ? frontEndStore.MASK_INFO(summary) : summary;
}

function fallbackFamilyRuntime(
  jobEnabled: boolean,
  recordEnabled: boolean,
): DdnsFamilyRuntime {
  const enabled = jobEnabled && recordEnabled;
  return {
    status: "idle",
    reason: enabled ? "pending" : "disabled",
    last_published_ips: [],
    message: undefined,
    last_error: undefined,
    last_sync_at: undefined,
    retryable: false,
    next_retry_at: undefined,
  };
}

function detailRecords(job: DdnsJob | null) {
  if (!job) return [];
  return (
    getJobRuntime(job)?.records ??
    (job.records ?? []).map((record) => ({
      name: record.name,
      ipv4: fallbackFamilyRuntime(job.enable ?? true, record.enable ?? true),
      ipv6: fallbackFamilyRuntime(job.enable ?? true, record.enable ?? true),
    }))
  );
}

function mergeRecordItems(records: string[], existing: DdnsRecordConfig[]) {
  const byKey = new Map(
    existing.map((record) => [record.name.toLowerCase(), record]),
  );
  return records.map((name) => {
    const old = byKey.get(name.toLowerCase());
    return old
      ? { ...old, name }
      : {
          name,
          enable: true,
        };
  });
}

function normalizeRecordInput(value: string) {
  const normalized = value.trim();
  if (normalized.toLowerCase() === "root") {
    return "@";
  }
  return normalized;
}

function updateRecordInput(index: number, value: string) {
  recordInputs.value[index] = value;
}

function createSourceInputItem(): SourceInputItem {
  return {
    kind: "wan",
    target_id: ifaceOptions.value[0]?.value ?? "",
    family: "ipv6",
  };
}

function ddnsSourceKey(item: DdnsSource) {
  return item.t === "local_wan"
    ? `${item.t}:${item.link_id}:${item.family}`
    : `${item.t}:${item.device_id}:${item.wan_pd_link_id}:${item.family}`;
}

function updateSourceKind(index: number, value: "wan" | "lan_device") {
  if (value === "lan_device") {
    sourceInputs.value[index] = {
      kind: "lan_device",
      target_id: "",
      wan_pd_link_id:
        wanPdOptions.value.find((opt) => !opt.disabled)?.value ?? "",
      family: "ipv6",
    };
  } else {
    sourceInputs.value[index] = {
      kind: "wan",
      target_id: ifaceOptions.value[0]?.value ?? "",
      family: sourceInputs.value[index]?.family === "ipv4" ? "ipv4" : "ipv6",
    };
  }
}

function updateSourceTarget(index: number, value: string) {
  sourceInputs.value[index].target_id = value;
}

function updateSourceWanPd(index: number, value: string) {
  if (sourceInputs.value[index].kind === "lan_device") {
    (
      sourceInputs.value[index] as Extract<
        SourceInputItem,
        { kind: "lan_device" }
      >
    ).wan_pd_link_id = value;
  }
}

function updateSourceFamily(index: number, value: IpFamily) {
  if (sourceInputs.value[index].kind === "wan") {
    sourceInputs.value[index].family = value;
  }
}

function updateProviderProfile(value: string) {
  form.value.provider_profile_id = value;
  if (!useProfileDefaultTtl.value && form.value.ttl == null) {
    form.value.ttl = selectedProviderDefaultTtl.value;
  }
}

async function save() {
  try {
    await formRef.value?.validate();
    saving.value = true;
    const recordNames = recordInputs.value
      .map((item) => normalizeRecordInput(item))
      .filter(Boolean);

    const sources: DdnsSource[] = sourceInputs.value
      .filter((item) => item.target_id)
      .map((item) => {
        if (item.kind === "wan") {
          return {
            t: "local_wan" as const,
            link_id: item.target_id,
            family: item.family,
          };
        }
        return {
          t: "enrolled_device" as const,
          device_id: item.target_id,
          wan_pd_link_id: item.wan_pd_link_id,
          family: "ipv6" as const,
        };
      });

    if (recordNames.length === 0) {
      throw new Error(t("ddns.record_name_required"));
    }
    if (sources.length === 0) {
      throw new Error(t("ddns.source_required"));
    }
    if (new Set(sources.map(ddnsSourceKey)).size !== sources.length) {
      throw new Error(t("ddns.source_duplicate"));
    }

    await push_ddns_job({
      ...form.value,
      id: editingId.value ?? undefined,
      sources,
      ttl: useProfileDefaultTtl.value
        ? undefined
        : (form.value.ttl ?? selectedProviderDefaultTtl.value),
      records: mergeRecordItems(recordNames, form.value.records ?? []),
    });
    showModal.value = false;
    await refresh();
  } catch (e: any) {
    message.error(e?.response?.data || e?.message || "Operation failed");
  } finally {
    saving.value = false;
  }
}

async function remove(id: string) {
  await delete_ddns_job(id);
  await refresh();
}

async function syncNow(id: string) {
  syncingIds.value.add(id);
  try {
    await sync_ddns_job(id);
    await refresh_status();
  } finally {
    syncingIds.value.delete(id);
  }
}

async function cancelSync(id: string) {
  syncingIds.value.add(id);
  try {
    await cancel_ddns_job_sync(id);
    await refresh_status();
  } finally {
    syncingIds.value.delete(id);
  }
}

function phase_label(task: DdnsTaskProgress): string {
  const parts = [t(`ddns.phase_${task.phase}`)];
  if (task.phase_detail) {
    parts.push(frontEndStore.MASK_INFO(task.phase_detail));
  }
  return parts.join(" · ");
}

const columns = computed<DataTableColumns<DdnsJob>>(() => [
  {
    title: t("ddns.job_name"),
    key: "name",
    minWidth: 120,
    render: (row) => frontEndStore.MASK_INFO(row.name),
  },
  {
    title: t("ddns.zone_name"),
    key: "zone_name",
    minWidth: 160,
    render: (row) => frontEndStore.MASK_INFO(row.zone_name),
  },
  {
    title: t("ddns.records"),
    key: "records",
    minWidth: 220,
    render: (row) => recordsSummary(row) || "-",
  },
  {
    title: t("ddns.source"),
    key: "source",
    minWidth: 140,
    render: (row) => sourceTags(row),
  },
  {
    title: t("dns_provider.provider_profile"),
    key: "provider_profile_id",
    minWidth: 140,
    render: (row) => providerLink(row.provider_profile_id),
  },
  {
    title: t("common.enable"),
    key: "enable",
    width: 90,
    render: (row) =>
      h(
        NTag,
        { size: "small", type: row.enable ? "success" : "default" },
        () => (row.enable ? t("common.enable") : t("common.disable")),
      ),
  },
  {
    title: t("common.status"),
    key: "status",
    width: 150,
    render: (row) => {
      const tag = h(
        NTag,
        { size: "small", type: statusType(aggregateStatus(row)) },
        () => statusLabel(aggregateStatus(row)),
      );
      const task = row.id ? taskProgress.value.get(row.id) : undefined;
      if (!task) {
        return tag;
      }
      return h(NFlex, { vertical: true, size: 2 }, () => [
        tag,
        h(
          "span",
          { style: "font-size: 12px; color: var(--n-text-color-disabled);" },
          () => phase_label(task),
        ),
      ]);
    },
  },
  {
    title: t("cert.cert_status_message"),
    key: "status_message",
    minWidth: 220,
    render: (row) => formatRuntimeSummary(getJobRuntime(row)),
  },
  {
    title: t("common.actions"),
    key: "actions",
    width: 420,
    render: (row) => {
      const buttons: any[] = [
        h(
          NButton,
          {
            size: "small",
            secondary: true,
            onClick: () => focus.select(row),
          },
          () => t("common.details"),
        ),
        h(
          NButton,
          {
            size: "small",
            type: "primary",
            secondary: true,
            style: "margin-left: 8px",
            loading: row.id ? syncingIds.value.has(row.id) : false,
            disabled: !row.enable,
            onClick: () => row.id && syncNow(row.id),
          },
          () => t("ddns.sync_now"),
        ),
      ];
      if (row.id && taskProgress.value.has(row.id)) {
        buttons.push(
          h(
            NPopconfirm,
            { onPositiveClick: () => cancelSync(row.id!) },
            {
              trigger: () =>
                h(
                  NButton,
                  {
                    size: "small",
                    type: "warning",
                    secondary: true,
                    style: "margin-left: 8px",
                  },
                  () => t("ddns.cancel_sync"),
                ),
              default: () => t("ddns.confirm_cancel_sync"),
            },
          ),
        );
      }
      buttons.push(
        h(
          NButton,
          {
            size: "small",
            secondary: true,
            style: "margin-left: 8px",
            onClick: () => {
              resetForm(row);
              showModal.value = true;
            },
          },
          () => t("common.edit"),
        ),
        h(
          NPopconfirm,
          { onPositiveClick: () => remove(row.id!) },
          {
            trigger: () =>
              h(
                NButton,
                {
                  size: "small",
                  type: "error",
                  secondary: true,
                  style: "margin-left: 8px",
                },
                () => t("common.delete"),
              ),
            default: () => t("common.confirm_delete"),
          },
        ),
      );
      return buttons;
    },
  },
]);

onMounted(async () => {
  await Promise.all([refresh(), enrolledDeviceStore.UPDATE_INFO()]);
  if (!form.value.provider_profile_id && providerProfiles.value.length > 0) {
    form.value.provider_profile_id = providerProfiles.value[0].id!;
  }
  if (sourceInputs.value.length === 0) {
    sourceInputs.value = [
      {
        kind: "wan",
        target_id: ifaceOptions.value[0]?.value ?? "",
        family: "ipv6" as IpFamily,
      },
    ];
  }
});
</script>

<template>
  <div class="page-stack">
    <n-flex justify="space-between">
      <n-button
        @click="
          resetForm();
          showModal = true;
        "
        >{{ t("common.create") }}</n-button
      >
      <n-button :loading="loading" @click="refresh">{{
        t("common.refresh")
      }}</n-button>
    </n-flex>

    <n-data-table
      :columns="columns"
      :data="items"
      :row-props="focus.props"
      :bordered="false"
      :single-line="false"
    />

    <n-drawer
      v-model:show="showDetailDrawer"
      placement="right"
      :width="detailDrawerWidth"
    >
      <n-drawer-content :title="detailDrawerTitle" closable>
        <template v-if="selectedDetailJob">
          <n-flex vertical :size="12">
            <n-flex :size="8" wrap>
              <n-tag size="small">{{
                frontEndStore.MASK_INFO(selectedDetailJob.zone_name)
              }}</n-tag>
              <n-tag size="small">
                <ResourceLink
                  resource="provider"
                  :resource-id="selectedDetailJob.provider_profile_id"
                >
                  {{
                    frontEndStore.MASK_INFO(
                      providerName(selectedDetailJob.provider_profile_id),
                    )
                  }}
                </ResourceLink>
              </n-tag>
              <component :is="() => sourceTags(selectedDetailJob)" />
              <n-tag
                size="small"
                :type="statusType(aggregateStatus(selectedDetailJob))"
              >
                {{ statusLabel(aggregateStatus(selectedDetailJob)) }}
              </n-tag>
            </n-flex>

            <div>
              {{ formatRuntimeSummary(getJobRuntime(selectedDetailJob)) }}
            </div>

            <div class="ddns-detail-table-wrapper">
              <table class="ddns-detail-table">
                <thead>
                  <tr>
                    <th>{{ t("ddns.record_name") }}</th>
                    <th>IPv4</th>
                    <th>IPv4 IP</th>
                    <th>{{ t("cert.cert_status_message") }}</th>
                    <th>{{ t("ddns.next_retry_at") }}</th>
                    <th>IPv4 Error</th>
                    <th>IPv6</th>
                    <th>IPv6 IP</th>
                    <th>{{ t("cert.cert_status_message") }}</th>
                    <th>{{ t("ddns.next_retry_at") }}</th>
                    <th>IPv6 Error</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="record in detailRecords(selectedDetailJob)"
                    :key="record.name"
                  >
                    <td>{{ frontEndStore.MASK_INFO(record.name) }}</td>
                    <td>
                      <n-tag
                        size="small"
                        :type="statusType(record.ipv4.status)"
                      >
                        {{ statusLabel(record.ipv4.status) }}
                      </n-tag>
                    </td>
                    <td>{{ formatIp(record.ipv4.last_published_ips) }}</td>
                    <td>{{ formatRuntimeSummary(record.ipv4) }}</td>
                    <td>{{ formatRetry(record.ipv4) }}</td>
                    <td>{{ formatError(record.ipv4.last_error) }}</td>
                    <td>
                      <n-tag
                        size="small"
                        :type="statusType(record.ipv6.status)"
                      >
                        {{ statusLabel(record.ipv6.status) }}
                      </n-tag>
                    </td>
                    <td>{{ formatIp(record.ipv6.last_published_ips) }}</td>
                    <td>{{ formatRuntimeSummary(record.ipv6) }}</td>
                    <td>{{ formatRetry(record.ipv6) }}</td>
                    <td>{{ formatError(record.ipv6.last_error) }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </n-flex>
        </template>
      </n-drawer-content>
    </n-drawer>

    <ConfigModal
      v-model:show="showModal"
      v-model:enabled="formEnabled"
      :title="t('ddns.ddns_jobs')"
      width="680px"
    >
      <n-form
        ref="formRef"
        :model="form"
        :rules="rules"
        label-placement="left"
        label-width="auto"
      >
        <n-form-item :label="t('ddns.job_name')" path="name"
          ><n-input v-model:value="form.name"
        /></n-form-item>
        <n-form-item :label="t('ddns.zone_name')" path="zone_name">
          <n-input v-model:value="form.zone_name" placeholder="example.com" />
        </n-form-item>
        <n-form-item :label="t('ddns.records')">
          <n-dynamic-input v-model:value="recordInputs" :min="1">
            <template #default="{ value, index }">
              <n-input
                :value="value"
                :placeholder="t('ddns.record_names_placeholder')"
                @update:value="updateRecordInput(index, $event)"
              />
            </template>
          </n-dynamic-input>
        </n-form-item>
        <n-form-item :label="t('ddns.sources')">
          <n-dynamic-input
            v-model:value="sourceInputs"
            :min="1"
            :on-create="createSourceInputItem"
          >
            <template #default="{ value, index }">
              <n-flex style="width: 100%" :size="8" :wrap="false">
                <n-select
                  style="width: 110px"
                  :value="value.kind"
                  :options="sourceKindOptions"
                  @update:value="updateSourceKind(index, $event)"
                />
                <n-select
                  v-if="value.kind === 'wan'"
                  style="flex: 1"
                  :value="value.target_id"
                  :options="ifaceOptions"
                  @update:value="updateSourceTarget(index, $event)"
                />
                <template v-else>
                  <n-select
                    style="width: 120px"
                    :value="(value as any).wan_pd_link_id"
                    :options="wanPdOptions"
                    :placeholder="t('ddns.select_wan_pd')"
                    @update:value="updateSourceWanPd(index, $event)"
                  />
                  <n-select
                    style="flex: 1"
                    :value="value.target_id"
                    :options="deviceOptions"
                    :placeholder="t('ddns.select_device')"
                    @update:value="updateSourceTarget(index, $event)"
                  />
                </template>
                <n-select
                  style="width: 75px"
                  :value="value.family"
                  :options="
                    value.kind === 'wan'
                      ? familyOptions
                      : [{ label: 'IPv6', value: 'ipv6' }]
                  "
                  @update:value="updateSourceFamily(index, $event)"
                />
              </n-flex>
            </template>
          </n-dynamic-input>
        </n-form-item>
        <n-form-item
          :label="t('dns_provider.provider_profile')"
          path="provider_profile_id"
        >
          <n-select
            :value="form.provider_profile_id"
            :options="providerOptions"
            @update:value="updateProviderProfile"
          />
        </n-form-item>
        <n-form-item :label="t('ddns.ttl')">
          <n-flex vertical style="width: 100%" :size="8">
            <n-flex :wrap="false" align="center" style="width: 100%" :size="8">
              <n-switch v-model:value="useProfileDefaultTtl">
                <template #checked>{{ t("ddns.follow_profile_ttl") }}</template>
                <template #unchecked>{{ t("ddns.custom_ttl") }}</template>
              </n-switch>
              <n-input-number
                :value="
                  useProfileDefaultTtl ? selectedProviderDefaultTtl : form.ttl
                "
                :disabled="useProfileDefaultTtl"
                :min="1"
                :precision="0"
                style="flex: 1"
                @update:value="form.ttl = $event ?? undefined"
              />
            </n-flex>
            <div class="ddns-form-hint">
              {{
                useProfileDefaultTtl
                  ? `${t("ddns.follow_profile_ttl_hint")} ${selectedProviderDefaultTtl}`
                  : t("ddns.custom_ttl_hint")
              }}
            </div>
          </n-flex>
        </n-form-item>
        <n-form-item :label="t('ddns.max_ips_per_record')">
          <n-flex vertical style="width: 100%" :size="8">
            <n-input-number
              :value="form.max_ips_per_record ?? 1"
              :min="1"
              :precision="0"
              style="width: 100%"
              @update:value="form.max_ips_per_record = $event ?? 1"
            />
            <div class="ddns-form-hint">
              {{ t("ddns.max_ips_per_record_hint") }}
            </div>
          </n-flex>
        </n-form-item>
      </n-form>

      <n-alert type="info" :show-icon="false" style="margin-top: 8px">
        {{ t("ddns.zone_records_hint") }}
      </n-alert>

      <template #footer>
        <n-flex justify="space-between">
          <n-button @click="showModal = false">{{
            t("common.cancel")
          }}</n-button>
          <n-button type="primary" :loading="saving" @click="save">{{
            t("common.save")
          }}</n-button>
        </n-flex>
      </template>
    </ConfigModal>
  </div>
</template>

<style scoped>
.ddns-detail-table-wrapper {
  overflow-x: auto;
}

.ddns-form-hint {
  color: rgba(128, 128, 128, 0.9);
  font-size: 12px;
}

.ddns-detail-table {
  width: 100%;
  border-collapse: collapse;
}

.ddns-detail-table th,
.ddns-detail-table td {
  padding: 8px 10px;
  border-bottom: 1px solid rgba(128, 128, 128, 0.18);
  text-align: left;
  vertical-align: top;
}

.ddns-detail-table th {
  font-weight: 600;
}
</style>
