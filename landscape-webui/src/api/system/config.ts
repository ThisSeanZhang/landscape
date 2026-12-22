import type { LandscapeApiOptions } from "@landscape-router/types/mutator";
import type {
  GetTimeConfigResponse,
  UpdateTimeConfigRequest,
  GetGatewayConfigResponse,
  GetLanHostnameConfigResponse,
  LandscapeGatewayConfig,
  LandscapeLanHostnameConfig,
  GetUiConfigResponse,
  LandscapeMetricConfig,
  LandscapeUiConfig,
  UpdateGatewayConfigRequest,
  UpdateLanHostnameConfigRequest,
  UpdateUiConfigRequest,
} from "@landscape-router/types/api/schemas";
import {
  getTimeConfig,
  updateTimeConfig,
  exportInitConfig,
  importInitConfig,
  getUiConfigFast,
  getUiConfig,
  updateUiConfig,
  getMetricConfigFast,
  getLanHostnameConfigFast,
  getLanHostnameConfig,
  updateLanHostnameConfig,
  getGatewayConfigFast,
  getGatewayConfig,
  updateGatewayConfig,
} from "@landscape-router/types/api/system-config/system-config";
import i18n from "@/i18n";

export { getTimeSyncStatus } from "@landscape-router/types/api/system-config/system-config";

export {
  getConnectMetricConfig,
  updateConnectMetricConfig,
  getDnsMetricConfig,
  updateDnsMetricConfig,
  getSelfMonitorConfig,
  updateSelfMonitorConfig,
  getDnsCacheConfig,
  updateDnsCacheConfig,
  getDohConfig,
  updateDohConfig,
} from "@landscape-router/types/api/system-config/system-config";

export async function get_init_config(): Promise<void> {
  try {
    const init_config = await exportInitConfig();
    const blob = new Blob([init_config.content], {
      type: "text/plain;charset=utf-8",
    });
    const url = window.URL.createObjectURL(blob);

    const a = document.createElement("a");
    a.href = url;
    a.download = init_config.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();

    window.URL.revokeObjectURL(url);
  } catch (error) {
    console.error(i18n.global.t("config.console_download_failed"), error);
  }
}

export async function import_init_config(file: File, upload_only: boolean) {
  return await importInitConfig({ file }, { upload_only });
}

export async function get_ui_config(): Promise<LandscapeUiConfig> {
  return await getUiConfigFast();
}

export async function get_ui_config_edit(
  options?: LandscapeApiOptions,
): Promise<GetUiConfigResponse> {
  return await (options ? getUiConfig(options) : getUiConfig());
}

export async function update_ui_config(
  payload: UpdateUiConfigRequest,
): Promise<void> {
  await updateUiConfig(payload);
}

export async function get_metric_config(): Promise<LandscapeMetricConfig> {
  return await getMetricConfigFast();
}

export async function get_lan_hostname_config(): Promise<LandscapeLanHostnameConfig> {
  return await getLanHostnameConfigFast();
}

export async function get_lan_hostname_config_edit(
  options?: LandscapeApiOptions,
): Promise<GetLanHostnameConfigResponse> {
  return await (options
    ? getLanHostnameConfig(options)
    : getLanHostnameConfig());
}

export async function update_lan_hostname_config(
  payload: UpdateLanHostnameConfigRequest,
): Promise<void> {
  await updateLanHostnameConfig(payload);
}

export async function get_gateway_config(): Promise<LandscapeGatewayConfig> {
  return await getGatewayConfigFast();
}

export async function get_gateway_config_edit(): Promise<GetGatewayConfigResponse> {
  return await getGatewayConfig();
}

export async function update_gateway_config(
  payload: UpdateGatewayConfigRequest,
): Promise<void> {
  await updateGatewayConfig(payload);
}

export async function get_time_config_edit(
  options?: LandscapeApiOptions,
): Promise<GetTimeConfigResponse> {
  return await (options ? getTimeConfig(options) : getTimeConfig());
}

export async function update_time_config(
  payload: UpdateTimeConfigRequest,
): Promise<void> {
  await updateTimeConfig(payload);
}
