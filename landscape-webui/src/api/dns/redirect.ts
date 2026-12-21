import {
  getDnsRedirects,
  getDnsRedirect,
  addDnsRedirects,
  updateDnsRedirect,
  delDnsRedirects,
  addManyDnsRedirects,
} from "@landscape-router/types/api/dns-redirects/dns-redirects";
import type { DNSRedirectRule } from "@landscape-router/types/api/schemas";

export async function get_dns_redirects(): Promise<DNSRedirectRule[]> {
  return getDnsRedirects();
}

export async function get_dns_redirect(id: string): Promise<DNSRedirectRule> {
  return getDnsRedirect(id);
}

export async function create_dns_redirect(
  rule: DNSRedirectRule,
): Promise<void> {
  await addDnsRedirects(rule);
}

export async function update_dns_redirect(
  id: string,
  rule: DNSRedirectRule,
): Promise<void> {
  await updateDnsRedirect(id, rule);
}

export async function delete_dns_redirect(id: string): Promise<void> {
  await delDnsRedirects(id);
}

export async function push_many_dns_redirect(
  rule: DNSRedirectRule[],
): Promise<void> {
  await addManyDnsRedirects(rule);
}
