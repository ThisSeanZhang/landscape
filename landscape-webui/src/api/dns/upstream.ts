import {
  getDnsUpstreams,
  getDnsUpstream,
  addDnsUpstream,
  updateDnsUpstream,
  delDnsUpstream,
  addManyDnsUpstreams,
} from "@landscape-router/types/api/dns-upstreams/dns-upstreams";
import type { DnsUpstreamConfig } from "@landscape-router/types/api/schemas";

export async function get_dns_upstreams(): Promise<DnsUpstreamConfig[]> {
  return getDnsUpstreams();
}

export async function get_dns_upstream(id: string): Promise<DnsUpstreamConfig> {
  return getDnsUpstream(id);
}

export async function create_dns_upstream(
  rule: DnsUpstreamConfig,
): Promise<void> {
  await addDnsUpstream(rule);
}

export async function update_dns_upstream(
  id: string,
  rule: DnsUpstreamConfig,
): Promise<void> {
  await updateDnsUpstream(id, rule);
}

export async function delete_dns_upstream(id: string): Promise<void> {
  await delDnsUpstream(id);
}

export async function push_many_dns_upstream(
  rule: DnsUpstreamConfig[],
): Promise<void> {
  await addManyDnsUpstreams(rule);
}
