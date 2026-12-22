import type {
  DashboardLayout,
  DashboardProfile,
  DashboardWidget,
} from "@landscape-router/types/api/schemas";

export type Widget = DashboardWidget;
export type Profile = DashboardProfile;
export const profileColumns = {
  mobile: 4,
  tablet: 6,
  desktop: 12,
  large: 16,
  ultrawide: 24,
} as const satisfies Record<Profile, number>;
export type Columns = (typeof profileColumns)[Profile];

// Measure the dashboard's usable width in CSS pixels, including the effect of zoom.
export function profileForWidth(width: number): Profile {
  if (width >= 3000) return "ultrawide";
  if (width >= 2000) return "large";
  if (width >= 1200) return "desktop";
  return width >= 750 ? "tablet" : "mobile";
}

export function desktopRows(columns: Columns) {
  return Math.max(14, columns);
}

export const definitions = [
  { type: "system", title: "sysinfo.system", group: "system" },
  { type: "cpu", title: "dashboard.cpu", group: "system" },
  { type: "memory", title: "sysinfo.mem", group: "system" },
  {
    type: "temperature",
    title: "sysinfo.temperatures",
    group: "system",
    optional: true,
  },
  { type: "dns", title: "dashboard.dns", group: "service" },
  { type: "topology", title: "common.topology_divider", group: "network" },
  {
    type: "traffic",
    title: "dashboard.traffic",
    group: "network",
    multiple: true,
  },
];

export function definition(type: string) {
  return definitions.find((d) => d.type === type);
}

export function limits(type: string, columns: Columns) {
  if (type === "topology") return { minW: Math.min(4, columns), minH: 8 };
  return { minW: 2, minH: 2 };
}

export function createWidget(
  type: string,
  columns: Columns,
  id: string,
): Widget {
  if (type === "topology") {
    return {
      id,
      type,
      x: 0,
      y: 0,
      w: columns,
      h: columns >= 12 ? desktopRows(columns) - 4 : 9,
    };
  }
  const small = columns === 4;
  const w = small
    ? type === "system" || type === "traffic" || type === "temperature"
      ? 4
      : 2
    : columns === 6
      ? 3
      : type === "traffic" || type === "temperature"
        ? Math.ceil(columns / 3)
        : columns / 4;
  return {
    id,
    type,
    x: 0,
    y: 0,
    w,
    h: type === "temperature" ? 4 : small ? 2 : type === "traffic" ? 3 : 4,
  };
}

function overlaps(a: Widget, b: Widget) {
  return (
    a.x < b.x + b.w && a.x + a.w > b.x && a.y < b.y + b.h && a.y + a.h > b.y
  );
}

export function place(items: Widget[], item: Widget, columns: Columns) {
  const candidate = { ...item };
  for (let y = 0; ; y++) {
    for (let x = 0; x <= columns - item.w; x++) {
      candidate.x = x;
      candidate.y = y;
      if (!items.some((other) => overlaps(other, candidate))) return candidate;
    }
  }
}

export function defaults(columns: Columns) {
  const items: Widget[] = [];
  for (const { type } of definitions.filter(
    (d) => !d.multiple && !d.optional,
  )) {
    items.push(place(items, createWidget(type, columns, type), columns));
  }
  return items;
}

export function parseLayout(
  saved: DashboardLayout,
  columns: Columns,
): Widget[] | null {
  if (!Number.isSafeInteger(saved?.updated_at) || saved.updated_at <= 0)
    return null;
  if (
    saved?.version !== 1 ||
    !Array.isArray(saved.widgets) ||
    saved.widgets.length > 256
  )
    return null;
  const items: Widget[] = [];
  for (const item of saved.widgets) {
    if (
      !item ||
      typeof item.type !== "string" ||
      !item.type ||
      typeof item.id !== "string" ||
      !item.id
    )
      return null;
    const { x, y, w, h } = item;
    const { minW, minH } = limits(item.type, columns);
    if (
      ![x, y, w, h].every(Number.isSafeInteger) ||
      x < 0 ||
      y < 0 ||
      w < minW ||
      h < minH ||
      x + w > columns ||
      y + h > 10000
    )
      return null;
    if (
      item.type === "traffic" &&
      (typeof item.config?.interface !== "string" ||
        !item.config.interface.trim())
    )
      return null;
    if (
      items.some(
        (other) =>
          other.id === item.id ||
          overlaps(other, item) ||
          (item.type === other.type &&
            definition(item.type) &&
            !definition(item.type)?.multiple),
      )
    )
      return null;
    items.push(item);
  }
  return items;
}
