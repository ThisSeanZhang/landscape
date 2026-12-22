# @landscape-router/types

A TypeScript client for the [Landscape Router REST API](https://github.com/ThisSeanZhang/landscape). [Orval](https://orval.dev/) generates the request functions and schema types from the router's OpenAPI document.

## Install

Install the client with its Axios peer dependency (1.0.0 or later).

```sh
npm install @landscape-router/types axios
# or
pnpm add @landscape-router/types axios
```

The package ships TypeScript source. Use a bundler that processes TypeScript dependencies, such as Vite. The examples use these TypeScript settings and include the `.ts` extension so imports resolve through the package's `exports` map.

```json
{
  "compilerOptions": {
    "target": "ES2020",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "allowImportingTsExtensions": true,
    "noEmit": true
  }
}
```

## Sign in and list online devices

Set `baseURL` to your router's origin. The generated functions already include paths such as `/api/auth/login` and `/api/v1/services/lan_devices`. If the app and router share an origin, you can omit `baseURL`.

```ts
import axios from "axios";
import { setAxiosInstance } from "@landscape-router/types/mutator.ts";
import { loginHandler } from "@landscape-router/types/api/auth/auth.ts";
import { getLanDevices } from "@landscape-router/types/api/lan-devices/lan-devices.ts";
import type {
  LanDeviceView,
  LoginInfo,
} from "@landscape-router/types/api/schemas/index.ts";

const http = axios.create({
  baseURL: "https://router.example:6443",
  timeout: 30_000,
});

http.interceptors.response.use((response) => {
  const token = response.headers["x-refresh-token"];
  if (token) http.defaults.headers.common.Authorization = `Bearer ${token}`;
  return response.data;
});

setAxiosInstance(http);

export async function signIn(credentials: LoginInfo) {
  const { token } = await loginHandler(credentials);
  http.defaults.headers.common.Authorization = `Bearer ${token}`;
}

export async function listOnlineDevices(
  signal?: AbortSignal,
): Promise<LanDeviceView[]> {
  const devices = await getLanDevices({ signal });
  return devices.filter((device) => device.online);
}
```

Call `await signIn({ username, password })` with credentials from your application, then call `await listOnlineDevices()`. All generated functions share the instance registered with `setAxiosInstance`. Keep it scoped to one router and user session.

**Keep the response interceptor.** It returns the JSON body, for example `{ "data": [...] }`. The client's `customInstance` then extracts the inner `data` field, so `getLanDevices()` resolves to the array. With a plain Axios instance, the same call returns the wrapper object at runtime.

## Request options and errors

Generated functions accept an optional `LandscapeApiOptions` object as the last argument. Import this type from `@landscape-router/types/mutator.ts`.

- Pass `signal` from an `AbortController` to cancel a request.
- Pass `silent: true` to let a custom error interceptor suppress notifications. The Landscape WebUI honors this flag. The request still rejects on failure.

With the setup above, Axios rejects HTTP errors with an `AxiosError`. For a Landscape API error, read `error.response?.data` for `error_id`, `message` and optional `args`. Network errors can occur without a response.

## API modules

Import functions from `@landscape-router/types/api/<module>/<module>.ts`. Import shared types such as `ApiFlowConfig`, `LanDeviceView` and `WanLinkConfig` from `@landscape-router/types/api/schemas/index.ts`. Type-only imports require no Axios setup.

| Module | Example export |
| --- | --- |
| `auth` | `loginHandler` |
| `certificate-accounts` | `listCertAccounts` |
| `certificates` | `listCerts` |
| `client` | `getClientCaller` |
| `container` | `listContainers` |
| `container-images` | `listContainerImages` |
| `dashboard` | `getDashboardLayout` |
| `ddns` | `listDdnsJobs` |
| `destination-ip-rules` | `getDstIpRules` |
| `dhcpv4` | `getDhcpV4ServiceConfig` |
| `dns-provider-profiles` | `listProviderProfiles` |
| `dns-redirects` | `getDnsRedirects` |
| `dns-rules` | `getDnsRules` |
| `dns-service` | `getDnsServiceStatus` |
| `dns-upstreams` | `getDnsUpstreams` |
| `docker` | `getAllContainers` |
| `docker-images` | `getAllDockerImages` |
| `docker-networks` | `getAllDockerNetworks` |
| `enrolled-devices` | `listEnrolledDevices` |
| `firewall-blacklists` | `getFirewallBlacklists` |
| `flow-rules` | `getFlowRules` |
| `gateway` | `listGatewayRules` |
| `geo-ips` | `getGeoIps` |
| `geo-sites` | `getGeoSites` |
| `interfaces` | `getIfaces` |
| `ip-config` | `getRuntimeIpAddresses` |
| `ipv6-pd` | `getCurrentIpPrefixInfo` |
| `lan-devices` | `getLanDevices` |
| `lan-ipv6` | `getAllLanIpv6Configs` |
| `lan-network` | `listLanNetworks` |
| `metric` | `getConnectsInfo` |
| `route` | `getRoutingStatus` |
| `route-lan` | `listLanNetworkChoices` |
| `route-wan` | `getRouteWanConfig` |
| `self-monitor` | `getMemoryModules` |
| `static-nat-mappings` | `getStaticNatMappingsV4` |
| `system-config` | `getTimeConfig` |
| `system-info` | `getBasicSysInfo` |
| `wan-link` | `listWanLinks` |
| `wan-shaper` | `listWanShapers` |
| `wi-fi` | `getWifiServiceConfig` |

## Regenerate the client in the repository

The npm package includes the generated client. When working from a Git checkout, follow the [build prerequisites](https://github.com/ThisSeanZhang/landscape/blob/main/BUILD.md) and run these commands from the repository root.

```sh
pnpm install --frozen-lockfile
./gen_ts_bindings.sh
```

Run `./gen_ts_bindings.sh` again after changing backend routes or schemas. It exports `landscape-types/openapi.json` from the Rust web server and replaces `landscape-types/src/api/` using Orval. Git ignores both generated outputs. Use `pnpm --filter @landscape-router/types generate` only when you already have an up-to-date OpenAPI document.

## License

[MIT](https://github.com/ThisSeanZhang/landscape/blob/main/LICENSE)
