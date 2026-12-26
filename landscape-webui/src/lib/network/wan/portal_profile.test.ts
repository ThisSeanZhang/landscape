import { describe, it, expect } from "vitest";
import {
  availableProfileName,
  examples,
  parseConfig,
  parseProfile,
  portableProfile,
  profileDestinations,
  profileParamDefaults,
  profileRequiresPassword,
  profileRequiresUsername,
} from "./portal_profile";
import {
  findMatchingTemplate,
  findTemplateById,
  portalTemplates,
} from "@/components/network/portal/template";
import {
  buildDrcomConfig,
  createDrcomDefault,
  extractDrcomForm,
  meta as drcomMeta,
} from "@/components/network/portal/templates/DrcomEportal.vue";

function ncjtiConfig() {
  const config = parseConfig(
    findTemplateById("ncjti-student")?.meta.createDefault(),
  );
  if (config.t !== "http") throw new Error("Expected an HTTP portal");
  return config;
}

describe("Portal profiles", () => {
  it("suggests a free name for a preset without replacing a saved profile", () => {
    const name = "Campus";
    expect(availableProfileName(name, [])).toBe(name);
    expect(availableProfileName(name, [{ name }])).toBe("Campus (2)");
    expect(
      availableProfileName(name, [
        { name: "Campus (2)" },
        { name },
        { name: "Campus (4)" },
      ]),
    ).toBe("Campus (3)");
  });

  it("round-trips portal profiles without credentials or server fields", () => {
    for (const config of [...Object.values(examples), ncjtiConfig()]) {
      const template = { name: "Campus", remark: "Test network", config };
      const original = parseProfile(JSON.stringify(template));
      const saved = {
        ...original,
        id: "server-id",
        update_at: 5,
        credentials: {
          username: crypto.randomUUID(),
          password: crypto.randomUUID(),
        },
        dns_servers: ["192.0.2.1"],
      };
      expect(JSON.parse(JSON.stringify(portableProfile(saved)))).toEqual(
        template,
      );
      expect(parseProfile(JSON.stringify(portableProfile(saved)))).toEqual(
        original,
      );
      expect(profileDestinations(config).length).toBeGreaterThan(0);
    }
  });

  it("extracts parameter defaults for each profile type", () => {
    expect(profileParamDefaults(examples.srun4000)).toEqual({ ac_id: "1" });
    expect(profileParamDefaults(examples.ruijie_eportal)).toEqual({
      service: "",
    });
    expect(
      profileParamDefaults({ ...examples.http, params: { isp: "unicom" } }),
    ).toEqual({ isp: "unicom" });
  });

  it("lists all request destinations including probe, keepalive, logout, credentials and server_ip", () => {
    const httpDests = profileDestinations({
      ...examples.http,
      keepalive: {
        interval_secs: 60,
        step: {
          name: "hb",
          request: {
            method: "POST",
            url: "http://hb.example.com/keepalive",
            body: {
              t: "form",
              fields: { u: "${username}", p: "${password}" },
            },
          },
        },
      },
      logout: {
        name: "logout",
        request: {
          method: "GET",
          url: "https://logout.example.com/out",
          query: { user: "${username}" },
        },
      },
    });
    expect(httpDests.map((d) => d.role)).toEqual([
      "probe",
      "login",
      "keepalive",
      "logout",
    ]);
    expect(httpDests[0].sendsCredentials).toBe(false);
    expect(httpDests[1].sendsCredentials).toBe(true);
    expect(httpDests[1].insecureHttp).toBe(false);
    expect(httpDests[2].sendsCredentials).toBe(true);
    expect(httpDests[2].insecureHttp).toBe(true);
    expect(httpDests[3].sendsCredentials).toBe(true);

    const srunDests = profileDestinations({
      ...examples.srun4000,
      server_ip: "192.0.2.10",
    });
    expect(srunDests[0].serverIp).toBe("192.0.2.10");
    expect(srunDests[0].sendsCredentials).toBe(true);

    const ruijieDests = profileDestinations({
      ...examples.ruijie_eportal,
      server_ip: "192.0.2.20",
    });
    expect(ruijieDests.map((d) => d.role)).toEqual(["login", "probe"]);
    expect(ruijieDests[0].serverIp).toBe("192.0.2.20");
    expect(ruijieDests[0].insecureHttp).toBe(true);
    expect(profileRequiresUsername(examples.srun4000)).toBe(true);
    expect(profileRequiresPassword(examples.ruijie_eportal)).toBe(true);
  });

  it("rejects inline credentials, WAN scheduling, server fields and malformed nested JSON on import", () => {
    for (const key of [
      "credentials",
      "enable",
      "interval_secs",
      "dns_servers",
      "profile_id",
      "update_at",
      "id",
    ]) {
      expect(() =>
        parseProfile(
          JSON.stringify({ name: "Office", config: examples.http, [key]: 1 }),
        ),
      ).toThrow();
    }
    for (const bad of [
      { t: "http", probe: {} },
      { t: "http", probe: {}, login: [{}] },
      {
        t: "http",
        probe: examples.http.probe,
        login: [
          {
            name: "login",
            request: { method: "DELETE", url: "http://portal.test/" },
          },
        ],
      },
      {
        t: "http",
        probe: examples.http.probe,
        login: [],
      },
      { t: "unknown" },
    ]) {
      expect(() => parseConfig(bad)).toThrow();
    }
    // Malformed configs must never throw inside template matching.
    expect(
      findMatchingTemplate({ t: "http", probe: {}, login: [{}] } as never),
    ).toBeUndefined();
  });

  it("defaults Dr.COM requests to four digits and preserves legacy timestamp profiles", () => {
    const config = createDrcomDefault();
    for (const request of [
      config.probe.request,
      config.login[0].request,
      config.logout!.request,
    ]) {
      expect(request.query?.v).toBe("${random:4}");
      request.query!.v = "${timestamp}";
    }
    expect(drcomMeta.matches?.(config)).toBe(true);
    expect(buildDrcomConfig(extractDrcomForm(config)!)).toEqual(config);

    const campus = ncjtiConfig();
    campus.login[0].request.query!.v = "${timestamp}";
    expect(findMatchingTemplate(campus)).toBeUndefined();
    campus.probe.request.query!.v = "${timestamp}";
    expect(findMatchingTemplate(campus)?.meta.id).toBe("ncjti-student");
  });

  it("only matches Dr.COM template when config can be edited without losing fields", () => {
    const base = createDrcomDefault();
    expect(drcomMeta.matches?.(base)).toBe(true);
    // Custom chkstatus path using the same JSONP probe rules still matches Dr.COM template.
    expect(
      drcomMeta.matches?.({
        ...base,
        probe: {
          ...base.probe,
          request: {
            ...base.probe.request,
            url: "http://portal.example.com/custom/status",
          },
        },
      }),
    ).toBe(true);

    // Adding custom headers, keepalive, extra query keys, extra params, or separate logout URL must opt out.
    expect(
      drcomMeta.matches?.({
        ...base,
        keepalive: {
          interval_secs: 60,
          step: {
            name: "hb",
            request: { method: "GET", url: "http://portal.example.com/hb" },
          },
        },
      }),
    ).toBe(false);
    expect(
      drcomMeta.matches?.({
        ...base,
        params: { isp: "cmcc", extra: "1" },
      }),
    ).toBe(false);
    expect(
      drcomMeta.matches?.({
        ...base,
        login: [
          {
            ...base.login[0],
            request: {
              ...base.login[0].request,
              headers: { "X-Custom": "1" },
            },
          },
        ],
      }),
    ).toBe(false);
    expect(
      drcomMeta.matches?.({
        ...base,
        login: [
          {
            ...base.login[0],
            request: {
              ...base.login[0].request,
              query: {
                ...base.login[0].request.query,
                custom_param: "keep-me",
              },
            },
          },
        ],
      }),
    ).toBe(false);
    // Custom probe callback, extra probe query param, custom logout callback, or missing expect/rejected must opt out.
    expect(
      drcomMeta.matches?.({
        ...base,
        probe: {
          ...base.probe,
          request: {
            ...base.probe.request,
            query: { callback: "custom_cb", v: "${random:4}" },
          },
        },
      }),
    ).toBe(false);
    expect(
      drcomMeta.matches?.({
        ...base,
        probe: {
          ...base.probe,
          request: {
            ...base.probe.request,
            query: { callback: "dr1002", v: "${random:4}", extra: "1" },
          },
        },
      }),
    ).toBe(false);
    expect(
      drcomMeta.matches?.({
        ...base,
        logout: {
          ...base.logout!,
          request: {
            ...base.logout!.request,
            query: { ...base.logout!.request.query, callback: "custom_logout" },
          },
        },
      }),
    ).toBe(false);
    expect(
      drcomMeta.matches?.({
        ...base,
        login: [
          {
            ...base.login[0],
            rejected: undefined,
          },
        ],
      }),
    ).toBe(false);
    // Extra `__proto__` query key from JSON.parse must also opt out.
    const withProto = JSON.parse(JSON.stringify(base));
    withProto.login[0].request.query = JSON.parse(
      JSON.stringify(base.login[0].request.query).replace(
        /}$/,
        ',"__proto__":"extra"}',
      ),
    );
    expect(drcomMeta.matches?.(withProto)).toBe(false);
    expect(
      drcomMeta.matches?.({
        ...base,
        logout: {
          ...base.logout!,
          request: {
            ...base.logout!.request,
            url: "http://other.example.com:802/eportal/",
          },
        },
      }),
    ).toBe(false);
  });

  it("builds the NCJTI student login with WAN credentials and the selected ISP", () => {
    const config = ncjtiConfig();
    expect(profileParamDefaults(config)).toEqual({ isp: "cmcc" });
    const probe = new URL(config.probe.request.url);
    const login = new URL(config.login[0].request.url);
    expect(probe.protocol).toBe("http:");
    expect(probe.port).toBe("");
    expect(probe.pathname).toBe("/drcom/chkstatus");
    expect(login.hostname).toBe(probe.hostname);
    expect(login.protocol).toBe("http:");
    expect(login.port).toBe("801");
    expect(login.pathname).toBe("/eportal/");
    expect(config.probe.request).toMatchObject({
      method: "GET",
      query: { callback: "dr1002", v: "${random:4}" },
    });
    expect(config.login).toHaveLength(1);
    expect(config.login[0].request).toEqual({
      method: "GET",
      url: login.href,
      query: {
        c: "Portal",
        a: "login",
        callback: "dr1004",
        login_method: "1",
        user_account: ",0,${username}@${param.isp}",
        user_password: "${password}",
        wlan_user_ip: "${wan.ipv4}",
        wlan_user_ipv6: "",
        wlan_user_mac: "000000000000",
        wlan_ac_ip: "",
        wlan_ac_name: "",
        jsVersion: "3.3.3",
        v: "${random:4}",
      },
    });
    expect(config.login[0].expect).toEqual({
      t: "json_eq",
      path: "/result",
      value: "1",
    });
    expect(config.logout).toBeNull();
    expect(profileRequiresUsername(config)).toBe(true);
    expect(profileRequiresPassword(config)).toBe(true);
  });

  it("reopens saved NCJTI profiles without claiming customized requests", () => {
    const config = ncjtiConfig();
    config.params = { isp: "custom" };
    config.keepalive = null;
    config.probe.extract = {};
    config.login[0].request.body = { t: "none" };
    expect(drcomMeta.matches?.(config)).toBe(false);
    expect(findMatchingTemplate(config)?.meta.id).toBe("ncjti-student");

    config.login[0].request.headers = { "X-Custom": "keep-me" };
    expect(findMatchingTemplate(config)).toBeUndefined();
  });

  it("auto-registers and validates every Vue template component in templates/", () => {
    expect(portalTemplates.length).toBeGreaterThanOrEqual(4);
    const ids = new Set<string>();
    for (const entry of portalTemplates) {
      expect(entry.meta.id.trim().length).toBeGreaterThan(0);
      expect(ids.has(entry.meta.id)).toBe(false);
      ids.add(entry.meta.id);
      expect(entry.meta.name.trim().length).toBeGreaterThan(0);
      expect(entry.component).toBeTruthy();

      const config = parseConfig(entry.meta.createDefault());
      expect(profileDestinations(config).length).toBeGreaterThan(0);
      expect(JSON.stringify(config)).not.toContain('"credentials"');
      if (entry.meta.matches) {
        expect(findMatchingTemplate(config)?.meta.id).toBe(entry.meta.id);
      }
    }
  });
});
