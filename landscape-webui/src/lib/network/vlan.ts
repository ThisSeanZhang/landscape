import { VlanProto } from "@landscape-router/types/api/schemas";
import type {
  CreateDevType,
  VlanIfaceConfig,
} from "@landscape-router/types/api/schemas";
import type { NetDev } from "./dev";

export function isManagedVlanCreateType(
  createDevType: CreateDevType | undefined,
): createDevType is Extract<CreateDevType, { t: "vlan" }> {
  return createDevType?.t === "vlan";
}

export function getVlanConfig(
  createDevType: CreateDevType | undefined,
): VlanIfaceConfig | undefined {
  if (!isManagedVlanCreateType(createDevType)) {
    return undefined;
  }
  return {
    parent_dev_name: createDevType.parent_dev_name,
    vlan_id: createDevType.vlan_id,
    protocol: createDevType.protocol,
  };
}

export const MAX_LINUX_IFNAME_BYTES = 15;
export const MIN_VLAN_ID = 1;
export const MAX_VLAN_ID = 4094;

export type VlanInputIssue =
  | "parent_required"
  | "invalid_vlan_id"
  | "name_required"
  | "name_too_long"
  | "invalid_name"
  | "same_as_parent";

export function suggestVlanIfname(
  parentDevName: string,
  vlanId: number | null | undefined,
): string {
  const parent = parentDevName.trim();
  if (
    !parent ||
    vlanId === null ||
    vlanId === undefined ||
    !Number.isInteger(vlanId) ||
    vlanId < MIN_VLAN_ID ||
    vlanId > MAX_VLAN_ID
  ) {
    return "";
  }
  const candidate = `${parent}.${vlanId}`;
  if (new TextEncoder().encode(candidate).length <= MAX_LINUX_IFNAME_BYTES) {
    return candidate;
  }
  return `vlan.${vlanId}`;
}

export function validateVlanCreateInput(input: {
  name: string;
  parent_dev_name: string;
  vlan_id: number | null | undefined;
}): VlanInputIssue | undefined {
  const parent = input.parent_dev_name.trim();
  if (!parent) {
    return "parent_required";
  }
  if (
    input.vlan_id === null ||
    input.vlan_id === undefined ||
    !Number.isInteger(input.vlan_id) ||
    input.vlan_id < MIN_VLAN_ID ||
    input.vlan_id > MAX_VLAN_ID
  ) {
    return "invalid_vlan_id";
  }
  const name = input.name.trim();
  if (!name) {
    return "name_required";
  }
  if (new TextEncoder().encode(name).length > MAX_LINUX_IFNAME_BYTES) {
    return "name_too_long";
  }
  if (name === "." || name === ".." || /[\s/\0]/.test(name)) {
    return "invalid_name";
  }
  if (name === parent) {
    return "same_as_parent";
  }
  return undefined;
}

export function isEligibleVlanParent(dev: NetDev): boolean {
  if (dev.virtual) {
    return false;
  }
  const type = dev.dev_type?.toLowerCase();
  if (dev.name === "lo" || type === "loopback" || type === "ppp") {
    return false;
  }
  return true;
}

export function isVlanDevice(dev: NetDev): boolean {
  return (
    dev.dev_kind === "vlan" ||
    isManagedVlanCreateType(dev.create_dev_type) ||
    dev.vlan_id !== undefined
  );
}

export function resolveVlanParentIndex(
  dev: NetDev,
  devs: readonly NetDev[],
): number | undefined {
  if (!isVlanDevice(dev)) {
    return undefined;
  }
  if (dev.vlan_config?.parent_dev_name) {
    const byName = devs.find(
      (candidate) =>
        candidate.name === dev.vlan_config!.parent_dev_name &&
        candidate.index !== dev.index,
    );
    if (byName) {
      return byName.index;
    }
  }
  if (dev.peer_link_id !== undefined && dev.peer_link_id !== dev.index) {
    const byIndex = devs.find(
      (candidate) => candidate.index === dev.peer_link_id,
    );
    if (byIndex) {
      return byIndex.index;
    }
  }
  return undefined;
}

export function formatVlanProto(proto: VlanProto | undefined): string {
  if (proto === VlanProto.ieee8021_ad) {
    return "802.1ad (QinQ)";
  }
  return "802.1Q";
}
