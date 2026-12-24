import type {
  ApiFlowConfig as FlowConfig,
  FlowMark,
} from "@landscape-router/types/api/schemas";
import i18n from "@/i18n";

export function flow_config_default(): FlowConfig {
  return {
    enable: true,
    flow_id: -1,
    flow_match_rules: [],
    flow_targets: [],
    balance_mode: { t: "dst_ip" },
    name: "",
    remark: "",
  };
}

export enum FlowTargetTypes {
  INTERFACE = "interface",
  NETNS = "netns",
  NATIVE_CONTAINER = "native_container",
}

export function flow_target_options(): { label: string; value: string }[] {
  const { t } = i18n.global;
  return [
    {
      label: t("flow.target_rule.type_interface"),
      value: FlowTargetTypes.INTERFACE,
    },
    {
      label: t("flow.target_rule.type_netns"),
      value: FlowTargetTypes.NETNS,
    },
    {
      label: t("flow.target_rule.type_native_container"),
      value: FlowTargetTypes.NATIVE_CONTAINER,
    },
  ];
}

export enum FlowMarkType {
  KeepGoing = "keep_going",
  Direct = "direct",
  Drop = "drop",
  Redirect = "redirect",
}

export function createFlowMark(mark?: FlowMark): FlowMark {
  return (
    mark ?? {
      action: { t: FlowMarkType.KeepGoing },
      flow_id: 0,
      allow_reuse_port: false,
    }
  );
}
