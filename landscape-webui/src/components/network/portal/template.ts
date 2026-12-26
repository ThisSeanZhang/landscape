import type { Component } from "vue";
import type { PortalProfileConfig } from "@landscape-router/types/api/schemas";

export interface PortalTemplateMeta {
  /** Stable unique ID for this template (e.g. "srun4000", "drcom-eportal", or a campus ID). */
  id: string;
  /** Display name shown in the template selector. */
  name: string;
  /** Short description shown below the selector. */
  description?: string;
  /** WAN editors bind v-model:params and read defaults. Profile editors bind v-model:config. */
  editor?: "profile" | "wan";
  /** Build the initial PortalProfileConfig when the user picks this template. */
  createDefault: () => PortalProfileConfig;
  /** Return true if an existing saved config can be edited by this template component. */
  matches?: (config: PortalProfileConfig) => boolean;
}

export interface PortalTemplateEntry {
  meta: PortalTemplateMeta;
  component: Component;
}

interface TemplateModule {
  default: Component;
  meta?: PortalTemplateMeta;
}

const rawModules = import.meta.glob<TemplateModule>("./templates/*.vue", {
  eager: true,
});

export const portalTemplates: PortalTemplateEntry[] = (() => {
  const entries: PortalTemplateEntry[] = [];
  const seen = new Set<string>();
  for (const [path, mod] of Object.entries(rawModules).sort(([a], [b]) =>
    a.localeCompare(b),
  )) {
    if (!mod.meta || !mod.default) continue;
    if (seen.has(mod.meta.id)) {
      console.warn(
        `[portal-templates] Duplicate template id "${mod.meta.id}" ignored from ${path}`,
      );
      continue;
    }
    seen.add(mod.meta.id);
    entries.push({ meta: mod.meta, component: mod.default });
  }
  return entries;
})();

export function findTemplateById(id: string): PortalTemplateEntry | undefined {
  return portalTemplates.find((entry) => entry.meta.id === id);
}

export function findMatchingTemplate(
  config: PortalProfileConfig,
): PortalTemplateEntry | undefined {
  const matched: PortalTemplateEntry[] = [];
  for (const entry of portalTemplates) {
    if (!entry.meta.matches) continue;
    try {
      if (entry.meta.matches(config)) matched.push(entry);
    } catch (err) {
      console.warn(
        `[portal-templates] Template "${entry.meta.id}" matches() threw:`,
        err,
      );
    }
  }
  if (matched.length > 1) {
    console.warn(
      `[portal-templates] Multiple templates matched config: ${matched.map((e) => e.meta.id).join(", ")}`,
    );
  }
  return matched[0];
}
