import type {
  CreatePortalProfile,
  PortalHttpRequest,
  PortalHttpStep,
  PortalProfile,
  PortalProfileConfig,
} from "@landscape-router/types/api/schemas";

export interface ProfileDestination {
  role: "probe" | "login" | "keepalive" | "logout";
  label: string;
  url: string;
  serverIp?: string | null;
  sendsCredentials: boolean;
  insecureHttp: boolean;
}

export const examples = {
  http: {
    t: "http" as const,
    params: {} as Record<string, string>,
    probe: {
      request: {
        method: "GET" as const,
        url: "http://connectivity.example.com/generate_204",
      },
      online: { t: "status" as const, code: 204 },
      login_required: { t: "status" as const, code: 302 },
    },
    login: [
      {
        name: "login",
        request: {
          method: "POST" as const,
          url: "https://portal.example.com/login",
          body: {
            t: "form" as const,
            fields: { username: "${username}", password: "${password}" },
          },
        },
      },
    ],
  },
  srun4000: {
    t: "srun4000" as const,
    url: "https://portal.example.com",
    ac_id: "1",
    server_ip: null,
    probe: null,
  },
  ruijie_eportal: {
    t: "ruijie_eportal" as const,
    url: "http://portal.example.com/eportal",
    probe_url: "http://connectivity.example.com/generate_204",
    service: "",
    password_mode: "rsa_with_mac" as const,
    server_ip: null,
  },
} satisfies Record<PortalProfileConfig["t"], PortalProfileConfig>;

export const example = examples.http;

export function availableProfileName(
  base: string,
  profiles: readonly Pick<PortalProfile, "name">[],
): string {
  const used = new Set(profiles.map((profile) => profile.name.trim()));
  let name = base;
  for (let i = 2; used.has(name); i++) {
    name = `${base} (${i})`;
  }
  return name;
}

function valueContains(value: unknown, needle: string): boolean {
  if (typeof value === "string") return value.includes(needle);
  if (Array.isArray(value)) return value.some((v) => valueContains(v, needle));
  if (value && typeof value === "object") {
    return Object.values(value).some((v) => valueContains(v, needle));
  }
  return false;
}

function requestReferencesVar(
  request: PortalHttpRequest | undefined,
  varName: string,
): boolean {
  if (!request) return false;
  const needle = `\${${varName}}`;
  if (valueContains(request.headers, needle)) return true;
  if (valueContains(request.query, needle)) return true;
  if (request.body && valueContains(request.body, needle)) return true;
  return false;
}

export function requestUsesCredentials(request: PortalHttpRequest): boolean {
  return (
    requestReferencesVar(request, "username") ||
    requestReferencesVar(request, "password")
  );
}

function httpSteps(
  config: Extract<PortalProfileConfig, { t: "http" }>,
): PortalHttpStep[] {
  const steps: PortalHttpStep[] = [...config.login];
  if (config.keepalive?.step) steps.push(config.keepalive.step);
  if (config.logout) steps.push(config.logout);
  return steps;
}

export function profileRequiresPassword(config: PortalProfileConfig): boolean {
  if (config.t === "srun4000" || config.t === "ruijie_eportal") return true;
  return httpSteps(config).some((step) =>
    requestReferencesVar(step.request, "password"),
  );
}

export function profileRequiresUsername(config: PortalProfileConfig): boolean {
  if (config.t === "srun4000" || config.t === "ruijie_eportal") return true;
  return httpSteps(config).some((step) =>
    requestReferencesVar(step.request, "username"),
  );
}

function isPlainHttp(url: string): boolean {
  return url.trim().toLowerCase().startsWith("http://");
}

export function profileDestinations(
  config: PortalProfileConfig,
): ProfileDestination[] {
  switch (config.t) {
    case "http": {
      const items: ProfileDestination[] = [
        {
          role: "probe",
          label: `probe: ${config.probe.request.method}`,
          url: config.probe.request.url,
          sendsCredentials: requestUsesCredentials(config.probe.request),
          insecureHttp: isPlainHttp(config.probe.request.url),
        },
      ];
      for (const step of config.login) {
        items.push({
          role: "login",
          label: `login (${step.name}): ${step.request.method}`,
          url: step.request.url,
          sendsCredentials: requestUsesCredentials(step.request),
          insecureHttp: isPlainHttp(step.request.url),
        });
      }
      if (config.keepalive?.step) {
        const step = config.keepalive.step;
        items.push({
          role: "keepalive",
          label: `keepalive (${step.name}): ${step.request.method}`,
          url: step.request.url,
          sendsCredentials: requestUsesCredentials(step.request),
          insecureHttp: isPlainHttp(step.request.url),
        });
      }
      if (config.logout) {
        const step = config.logout;
        items.push({
          role: "logout",
          label: `logout (${step.name}): ${step.request.method}`,
          url: step.request.url,
          sendsCredentials: requestUsesCredentials(step.request),
          insecureHttp: isPlainHttp(step.request.url),
        });
      }
      return items;
    }
    case "srun4000": {
      const items: ProfileDestination[] = [
        {
          role: "login",
          label: `SRun 4000 (ac_id=${config.ac_id})`,
          url: config.url,
          serverIp: config.server_ip ?? null,
          sendsCredentials: true,
          insecureHttp: isPlainHttp(config.url),
        },
      ];
      if (config.probe) {
        items.push({
          role: "probe",
          label: `probe: ${config.probe.request.method}`,
          url: config.probe.request.url,
          sendsCredentials: requestUsesCredentials(config.probe.request),
          insecureHttp: isPlainHttp(config.probe.request.url),
        });
      }
      return items;
    }
    case "ruijie_eportal":
      return [
        {
          role: "login",
          label: "Ruijie ePortal",
          url: config.url,
          serverIp: config.server_ip ?? null,
          sendsCredentials: true,
          insecureHttp: isPlainHttp(config.url),
        },
        {
          role: "probe",
          label: "probe: GET",
          url: config.probe_url,
          sendsCredentials: false,
          insecureHttp: isPlainHttp(config.probe_url),
        },
      ];
  }
}

export function profileParamDefaults(
  config: PortalProfileConfig,
): Record<string, string> {
  switch (config.t) {
    case "http":
      return config.params ?? {};
    case "srun4000":
      return { ac_id: config.ac_id };
    case "ruijie_eportal":
      return { service: config.service ?? "" };
  }
}

// Exclude server-managed identity and version when sharing or copying a profile.
export function portableProfile(profile: PortalProfile): CreatePortalProfile {
  return { name: profile.name, remark: profile.remark, config: profile.config };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function isStringRecord(value: unknown): value is Record<string, string> {
  if (!isPlainObject(value)) return false;
  return Object.values(value).every((v) => typeof v === "string");
}

function hasOnlyKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
): boolean {
  return Object.keys(obj).every((k) => allowed.includes(k));
}

function isValidResponseMatch(value: unknown): boolean {
  if (!isPlainObject(value) || typeof value.t !== "string") return false;
  switch (value.t) {
    case "status":
      return (
        hasOnlyKeys(value, ["t", "code"]) &&
        typeof value.code === "number" &&
        Number.isInteger(value.code)
      );
    case "body_contains":
      return (
        hasOnlyKeys(value, ["t", "text"]) && typeof value.text === "string"
      );
    case "json_eq":
      return (
        hasOnlyKeys(value, ["t", "path", "value"]) &&
        typeof value.path === "string" &&
        "value" in value
      );
    default:
      return false;
  }
}

function isValidExtractMap(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  return Object.values(value).every((rule) => {
    if (!isPlainObject(rule) || typeof rule.t !== "string") return false;
    switch (rule.t) {
      case "location_query":
        return hasOnlyKeys(rule, ["t", "key"]) && typeof rule.key === "string";
      case "header":
        return (
          hasOnlyKeys(rule, ["t", "name"]) && typeof rule.name === "string"
        );
      case "json":
        return (
          hasOnlyKeys(rule, ["t", "path"]) && typeof rule.path === "string"
        );
      case "body_regex":
        return (
          hasOnlyKeys(rule, ["t", "pattern", "group"]) &&
          typeof rule.pattern === "string" &&
          (rule.group === undefined ||
            (typeof rule.group === "number" &&
              Number.isInteger(rule.group) &&
              rule.group >= 0))
        );
      default:
        return false;
    }
  });
}

function isValidBody(value: unknown): boolean {
  if (!isPlainObject(value) || typeof value.t !== "string") return false;
  switch (value.t) {
    case "none":
      return hasOnlyKeys(value, ["t"]);
    case "form":
      return (
        hasOnlyKeys(value, ["t", "fields"]) && isStringRecord(value.fields)
      );
    case "json":
      return hasOnlyKeys(value, ["t", "value"]) && "value" in value;
    case "raw":
      return (
        hasOnlyKeys(value, ["t", "content_type", "content"]) &&
        typeof value.content_type === "string" &&
        typeof value.content === "string"
      );
    default:
      return false;
  }
}

function isValidRequest(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  if (!hasOnlyKeys(value, ["method", "url", "headers", "query", "body"])) {
    return false;
  }
  if (value.method !== "GET" && value.method !== "POST") return false;
  if (typeof value.url !== "string") return false;
  if (value.headers !== undefined && !isStringRecord(value.headers)) {
    return false;
  }
  if (value.query !== undefined && !isStringRecord(value.query)) return false;
  if (value.body !== undefined && !isValidBody(value.body)) return false;
  return true;
}

function isValidProbe(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  if (!hasOnlyKeys(value, ["request", "online", "login_required", "extract"])) {
    return false;
  }
  if (!isValidRequest(value.request)) return false;
  if (!isValidResponseMatch(value.online)) return false;
  if (!isValidResponseMatch(value.login_required)) return false;
  if (value.extract !== undefined && !isValidExtractMap(value.extract)) {
    return false;
  }
  return true;
}

function isValidStep(value: unknown): boolean {
  if (!isPlainObject(value)) return false;
  if (
    !hasOnlyKeys(value, ["name", "request", "extract", "expect", "rejected"])
  ) {
    return false;
  }
  if (typeof value.name !== "string") return false;
  if (!isValidRequest(value.request)) return false;
  if (value.extract !== undefined && !isValidExtractMap(value.extract)) {
    return false;
  }
  if (
    value.expect !== undefined &&
    value.expect !== null &&
    !isValidResponseMatch(value.expect)
  ) {
    return false;
  }
  if (
    value.rejected !== undefined &&
    value.rejected !== null &&
    !isValidResponseMatch(value.rejected)
  ) {
    return false;
  }
  return true;
}

export function parseConfig(value: unknown): PortalProfileConfig {
  if (!isPlainObject(value)) throw new Error("Invalid portal config");
  switch (value.t) {
    case "http": {
      if (
        !hasOnlyKeys(value, [
          "t",
          "params",
          "probe",
          "login",
          "keepalive",
          "logout",
        ])
      ) {
        throw new Error("Unknown field in HTTP portal config");
      }
      if (value.params !== undefined && !isStringRecord(value.params)) {
        throw new Error("Invalid params");
      }
      if (!isValidProbe(value.probe)) throw new Error("Invalid probe");
      if (
        !Array.isArray(value.login) ||
        value.login.length === 0 ||
        !value.login.every(isValidStep)
      ) {
        throw new Error("Invalid login steps");
      }
      if (value.keepalive !== undefined && value.keepalive !== null) {
        if (
          !isPlainObject(value.keepalive) ||
          !hasOnlyKeys(value.keepalive, ["interval_secs", "step"]) ||
          typeof value.keepalive.interval_secs !== "number" ||
          !Number.isInteger(value.keepalive.interval_secs) ||
          !isValidStep(value.keepalive.step)
        ) {
          throw new Error("Invalid keepalive");
        }
      }
      if (
        value.logout !== undefined &&
        value.logout !== null &&
        !isValidStep(value.logout)
      ) {
        throw new Error("Invalid logout");
      }
      return value as unknown as PortalProfileConfig;
    }
    case "srun4000": {
      if (
        !hasOnlyKeys(value, [
          "t",
          "url",
          "ac_id",
          "server_ip",
          "probe",
          "n",
          "enc_type",
          "os",
          "device_name",
          "double_stack",
        ])
      ) {
        throw new Error("Unknown field in SRun 4000 config");
      }
      if (typeof value.url !== "string" || typeof value.ac_id !== "string") {
        throw new Error("Invalid SRun 4000 config");
      }
      if (
        value.server_ip !== undefined &&
        value.server_ip !== null &&
        typeof value.server_ip !== "string"
      ) {
        throw new Error("Invalid server_ip");
      }
      if (
        value.probe !== undefined &&
        value.probe !== null &&
        !isValidProbe(value.probe)
      ) {
        throw new Error("Invalid probe");
      }
      for (const opt of [
        "n",
        "enc_type",
        "os",
        "device_name",
        "double_stack",
      ]) {
        if (value[opt] !== undefined && typeof value[opt] !== "string") {
          throw new Error(`Invalid ${opt}`);
        }
      }
      return value as unknown as PortalProfileConfig;
    }
    case "ruijie_eportal": {
      if (
        !hasOnlyKeys(value, [
          "t",
          "url",
          "probe_url",
          "service",
          "password_mode",
          "server_ip",
        ])
      ) {
        throw new Error("Unknown field in Ruijie ePortal config");
      }
      if (
        typeof value.url !== "string" ||
        typeof value.probe_url !== "string"
      ) {
        throw new Error("Invalid Ruijie ePortal config");
      }
      if (value.service !== undefined && typeof value.service !== "string") {
        throw new Error("Invalid service");
      }
      if (
        value.password_mode !== undefined &&
        value.password_mode !== "plain" &&
        value.password_mode !== "rsa_with_mac" &&
        value.password_mode !== "rsa"
      ) {
        throw new Error("Invalid password_mode");
      }
      if (
        value.server_ip !== undefined &&
        value.server_ip !== null &&
        typeof value.server_ip !== "string"
      ) {
        throw new Error("Invalid server_ip");
      }
      return value as unknown as PortalProfileConfig;
    }
    default:
      throw new Error("Unknown portal profile config type");
  }
}

export function parseProfile(text: string): CreatePortalProfile {
  const parsed = JSON.parse(text);
  if (!isPlainObject(parsed)) throw new Error();
  if (!hasOnlyKeys(parsed, ["name", "remark", "config"])) throw new Error();
  const { name, remark, config } = parsed;
  if (
    typeof name !== "string" ||
    (remark != null && typeof remark !== "string")
  )
    throw new Error();
  return {
    name,
    remark: remark ?? null,
    config: parseConfig(config),
  };
}
