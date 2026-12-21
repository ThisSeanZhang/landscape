import {
  listCerts,
  getCert,
  getCertInfo,
  createCert,
  updateCert,
  deleteCert,
  issueCert,
  cancelCert,
  revokeCert,
  renewCert,
  listCertTasks,
} from "@landscape-router/types/api/certificates/certificates";
import type {
  CertConfig,
  CertParsedInfo,
  CertTaskProgress,
} from "@landscape-router/types/api/schemas";

export async function get_certs(): Promise<CertConfig[]> {
  return listCerts();
}

export async function get_cert(id: string): Promise<CertConfig> {
  return getCert(id);
}

export async function create_cert(config: CertConfig): Promise<CertConfig> {
  return createCert(config);
}

export async function update_cert(
  id: string,
  config: CertConfig,
): Promise<CertConfig> {
  return updateCert(id, config);
}

export async function delete_cert(id: string): Promise<void> {
  await deleteCert(id);
}

export async function issue_cert(id: string): Promise<CertConfig> {
  return issueCert(id);
}

export async function cancel_cert(id: string): Promise<CertConfig> {
  return cancelCert(id);
}

export async function revoke_cert(id: string): Promise<CertConfig> {
  return revokeCert(id);
}

export async function renew_cert(id: string): Promise<CertConfig> {
  return renewCert(id);
}

export async function get_cert_info(id: string): Promise<CertParsedInfo> {
  return getCertInfo(id);
}

export async function get_cert_tasks(): Promise<CertTaskProgress[]> {
  return listCertTasks();
}
