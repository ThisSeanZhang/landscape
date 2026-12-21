import {
  getGeoIps,
  getGeoIpRule,
  addGeoIp,
  updateGeoIp,
  addManyGeoIps,
  delGeoIp,
  getGeoIpCache,
  refreshGeoIpCache,
  refreshGeoIpConfigByName,
  searchGeoIpCache,
  lookupGeoIpAddress,
  getGeoIpCacheDetail,
  updateGeoIpByUpload as _updateGeoIpByUpload,
  getGeoIpTasks,
  cancelGeoIpTask,
} from "@landscape-router/types/api/geo-ips/geo-ips";
import type {
  GeoFileCacheKey,
  QueryGeoKey,
  GeoIpConfig,
  GeoIpSourceConfig,
  GeoIpLookupResult,
  GeoTaskProgress,
} from "@landscape-router/types/api/schemas";

export async function lookup_geo_ip_address(
  ip: string,
): Promise<GeoIpLookupResult[]> {
  return lookupGeoIpAddress({ ip });
}

export async function get_geo_ip_configs(
  name?: string,
): Promise<GeoIpSourceConfig[]> {
  return getGeoIps({ name });
}

export async function get_geo_ip_config(
  id: string,
): Promise<GeoIpSourceConfig> {
  return getGeoIpRule(id);
}

export async function create_geo_ip_config(
  config: GeoIpSourceConfig,
): Promise<void> {
  await addGeoIp(config);
}

export async function update_geo_ip_config(
  id: string,
  config: GeoIpSourceConfig,
): Promise<void> {
  await updateGeoIp(id, config);
}

export async function push_many_geo_ip_rule(
  rules: GeoIpSourceConfig[],
): Promise<void> {
  await addManyGeoIps(rules);
}

export async function delete_geo_ip_config(id: string): Promise<void> {
  await delGeoIp(id);
}

export async function get_geo_cache_key(
  filter: QueryGeoKey,
): Promise<GeoFileCacheKey[]> {
  return getGeoIpCache();
}

export async function refresh_geo_cache_key(): Promise<void> {
  await refreshGeoIpCache();
}

export async function refresh_geo_ip_by_name(name: string): Promise<void> {
  await refreshGeoIpConfigByName(name);
}

export async function search_geo_ip_cache(
  query: QueryGeoKey,
): Promise<GeoFileCacheKey[]> {
  return searchGeoIpCache({
    name: query.name ?? undefined,
    key: query.key ?? undefined,
    q: query.q ?? undefined,
    limit: query.limit ?? undefined,
  });
}

export async function get_geo_ip_cache_detail(
  key: GeoFileCacheKey,
  signal?: AbortSignal,
): Promise<GeoIpConfig> {
  return getGeoIpCacheDetail({ name: key.name, key: key.key }, { signal });
}

export async function update_geo_ip_by_upload(
  name: string,
  form_data: FormData,
): Promise<void> {
  const file = form_data.get("file") as Blob;
  await _updateGeoIpByUpload(name, { file });
}

export async function get_geo_ip_tasks(): Promise<GeoTaskProgress[]> {
  return getGeoIpTasks();
}

export async function cancel_geo_ip_task(id: string): Promise<boolean> {
  return cancelGeoIpTask(id);
}
