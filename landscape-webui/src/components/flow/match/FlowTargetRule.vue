<script setup lang="ts">
import { get_docker_container_summarys } from "@/api/container/docker";
import { list_containers } from "@/api/container/native";
import { get_all_wan_links } from "@/api/network/services/wan_link";
import type {
  ApiFlowTarget as FlowTarget,
  ApiWeightedFlowTarget as WeightedFlowTarget,
  ContainerDetail,
} from "@landscape-router/types/api/schemas";
import { containerDisplayName } from "@/lib/container/actions";
import { wan_link_options } from "@/lib/network/wan/wan_link";
import type { WanLink } from "@/lib/network/wan/wan_link";
import { useFrontEndStore } from "@/stores/app/front_end_config";
import { computed, onMounted, ref } from "vue";
import { useI18n } from "vue-i18n";

const { t } = useI18n();
const frontEndStore = useFrontEndStore();
defineProps<{ failover?: boolean }>();

const target_rules = defineModel<WeightedFlowTarget[]>("target_rules", {
  required: true,
});

const wan_links = ref<WanLink[]>([]);
const docker_containers = ref<any[]>([]);
const native_containers = ref<ContainerDetail[]>([]);

onMounted(async () => {
  const [links, dockers, containers] = await Promise.all([
    get_all_wan_links(),
    get_docker_container_summarys().catch(() => []),
    list_containers().catch(() => []),
  ]);
  wan_links.value = links;
  docker_containers.value = dockers;
  native_containers.value = containers;
});

const wan_link_opts = computed(() => wan_link_options(wan_links.value));

const docker_options = computed(() =>
  docker_containers.value.map((e) => {
    let name = e.Names[0] ?? "";
    if (name.startsWith("/")) {
      name = name.slice(1);
    }
    return {
      label: name,
      value: name,
    };
  }),
);

const native_options = computed(() =>
  native_containers.value
    .filter(
      (e) =>
        Boolean(e.container.id) &&
        e.container.enable !== false &&
        e.container.config?.flow_edge?.enable,
    )
    .map((e) => ({
      label: frontEndStore.MASK_INFO(containerDisplayName(e.container)),
      value: e.container.id!,
    })),
);

enum FlowTargetEnum {
  Interface = "interface",
  NetNS = "netns",
  NativeContainer = "native_container",
}

function onCreate(): WeightedFlowTarget {
  return {
    target: {
      t: "interface",
      link_id: wan_link_opts.value[0]?.value ?? "",
    },
    weight: 1,
  };
}

function target_type_option(): any[] {
  return [
    {
      label: t("flow.target_rule.type_wan"),
      value: "interface",
    },
    {
      label: t("flow.target_rule.type_netns"),
      value: "netns",
    },
    {
      label: t("flow.target_rule.type_native_container"),
      value: "native_container",
    },
  ];
}

function handleUpdateValue(value: FlowTarget["t"], index: number) {
  const weight = target_rules.value[index]?.weight ?? 1;
  if (value == FlowTargetEnum.Interface) {
    target_rules.value[index] = {
      target: {
        t: FlowTargetEnum.Interface,
        link_id: wan_link_opts.value[0]?.value ?? "",
      },
      weight,
    };
  } else if (value == FlowTargetEnum.NativeContainer) {
    target_rules.value[index] = {
      target: {
        t: FlowTargetEnum.NativeContainer,
        container_id: native_options.value[0]?.value ?? "",
      },
      weight,
    };
  } else {
    target_rules.value[index] = {
      target: {
        t: FlowTargetEnum.NetNS,
        container_name: "",
      },
      weight,
    };
  }
}
</script>

<template>
  <!-- {{ docker_options }} -->
  <!-- {{ docker_containers }} -->
  <n-dynamic-input
    :min="0"
    :max="16"
    v-model:value="target_rules"
    :on-create="onCreate"
  >
    <template #create-button-default>
      {{ t("flow.target_rule.add_target_rule") }}
    </template>
    <template #default="{ value, index }">
      <n-input-group>
        <n-select
          :style="{ width: '24%' }"
          v-model:value="value.target.t"
          @update:value="handleUpdateValue($event, index)"
          :options="target_type_option()"
        />

        <n-select
          v-if="value.target.t == 'interface'"
          v-model:value="value.target.link_id"
          :style="{ width: '56%' }"
          :options="wan_link_opts"
          :placeholder="t('flow.target_rule.iface_placeholder')"
        />
        <n-select
          v-else-if="value.target.t == 'netns'"
          v-model:value="value.target.container_name"
          :style="{ width: '56%' }"
          :options="docker_options"
          :placeholder="t('flow.target_rule.container_placeholder')"
        />
        <n-select
          v-else-if="value.target.t == 'native_container'"
          v-model:value="value.target.container_id"
          :style="{ width: '56%' }"
          :options="native_options"
          :placeholder="t('flow.target_rule.native_container_placeholder')"
        />

        <n-input-number
          v-model:value="value.weight"
          :style="{ width: '20%' }"
          :min="0"
          :step="1"
          :show-button="false"
          :placeholder="
            t(
              failover
                ? 'flow.target_rule.priority'
                : 'flow.target_rule.weight_placeholder',
            )
          "
        />
      </n-input-group>
    </template>
  </n-dynamic-input>
</template>
