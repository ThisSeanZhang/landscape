import {
  getStaticNatMappingsV4,
  getStaticNatMappingV4,
  addStaticNatMappingV4,
  updateStaticNatMappingV4,
  delStaticNatMappingV4,
  addManyStaticNatMappingsV4,
  checkStaticNatV4Conflict,
  getStaticNatMappingsV6,
  getStaticNatMappingV6,
  addStaticNatMappingV6,
  updateStaticNatMappingV6,
  delStaticNatMappingV6,
  addManyStaticNatMappingsV6,
} from "@landscape-router/types/api/static-nat-mappings/static-nat-mappings";
import type {
  CreateStaticNat4MappingConfig,
  CreateStaticNat6MappingConfig,
  CheckStaticNatV4ConflictParams,
  PortConflictCheckResponse,
  StaticNat4MappingConfigView as StaticNat4MappingConfig,
  StaticNat6MappingConfigView as StaticNat6MappingConfig,
  UpdateStaticNat4MappingConfig,
  UpdateStaticNat6MappingConfig,
} from "@landscape-router/types/api/schemas";

// --- IPv4 ---

export async function get_static_nat_mappings_v4(): Promise<
  StaticNat4MappingConfig[]
> {
  return getStaticNatMappingsV4();
}

export async function get_static_nat_mapping_v4(
  id: string,
): Promise<StaticNat4MappingConfig> {
  return getStaticNatMappingV4(id);
}

export async function create_static_nat_mapping_v4(
  rule: CreateStaticNat4MappingConfig,
): Promise<StaticNat4MappingConfig> {
  return addStaticNatMappingV4(rule);
}

export async function update_static_nat_mapping_v4(
  id: string,
  rule: UpdateStaticNat4MappingConfig,
): Promise<StaticNat4MappingConfig> {
  return updateStaticNatMappingV4(id, rule);
}

export async function push_many_static_nat_mapping_v4(
  rules: CreateStaticNat4MappingConfig[],
): Promise<void> {
  await addManyStaticNatMappingsV4(rules);
}

export async function delete_static_nat_mapping_v4(id: string): Promise<void> {
  await delStaticNatMappingV4(id);
}

export async function check_static_nat_v4_conflict(
  wan_port: number,
  protocols: number[],
): Promise<PortConflictCheckResponse> {
  const params: CheckStaticNatV4ConflictParams = {
    wan_port,
    protocols: protocols.join(","),
  };
  return checkStaticNatV4Conflict(params);
}

// --- IPv6 ---

export async function get_static_nat_mappings_v6(): Promise<
  StaticNat6MappingConfig[]
> {
  return getStaticNatMappingsV6();
}

export async function get_static_nat_mapping_v6(
  id: string,
): Promise<StaticNat6MappingConfig> {
  return getStaticNatMappingV6(id);
}

export async function create_static_nat_mapping_v6(
  rule: CreateStaticNat6MappingConfig,
): Promise<StaticNat6MappingConfig> {
  return addStaticNatMappingV6(rule);
}

export async function update_static_nat_mapping_v6(
  id: string,
  rule: UpdateStaticNat6MappingConfig,
): Promise<StaticNat6MappingConfig> {
  return updateStaticNatMappingV6(id, rule);
}

export async function push_many_static_nat_mapping_v6(
  rules: CreateStaticNat6MappingConfig[],
): Promise<void> {
  await addManyStaticNatMappingsV6(rules);
}

export async function delete_static_nat_mapping_v6(id: string): Promise<void> {
  await delStaticNatMappingV6(id);
}
