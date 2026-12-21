import type { ConnectKey } from "@landscape-router/types/api/schemas";

const destinations = {
  wan: ["routes.topology-physical", "link"],
  lan: ["routes.topology-physical", "lan"],
  flow: ["routes.flow", "flow_id"],
  shaper: ["routes.flow", "shaper"],
  ddns: ["routes.ddns", "job"],
  nat4: ["routes.nat-v4", "id"],
  nat6: ["routes.nat-v6", "id"],
  device: ["routes.mac-binding", "id"],
  provider: ["routes.dns-provider-profiles", "id"],
  certAccount: ["routes.cert-accounts", "id"],
} as const;

export type Resource = keyof typeof destinations;

export function resourceRoute(resource: Resource, id: string | number) {
  const [name, param] = destinations[resource];
  return { name, query: { [param]: id } };
}

export function connectionId(item: { key: ConnectKey }) {
  return `${item.key.cpu_id}:${item.key.create_time}`;
}
