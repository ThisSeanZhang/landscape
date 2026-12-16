export type Columns = 4 | 6 | 12;
export interface Widget {
  id: string;
  type: string;
  x: number;
  y: number;
  w: number;
  h: number;
  config?: { interface?: string };
}

export const definitions = [
  { type: "system", title: "sysinfo.system", group: "system" },
  { type: "cpu", title: "dashboard.cpu", group: "system" },
  { type: "memory", title: "sysinfo.mem", group: "system" },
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
    return { id, type, x: 0, y: 0, w: columns, h: columns === 12 ? 10 : 9 };
  }
  const small = columns === 4;
  const w = small
    ? type === "system" || type === "traffic"
      ? 4
      : 2
    : type === "traffic" && columns === 12
      ? 4
      : 3;
  return {
    id,
    type,
    x: 0,
    y: 0,
    w,
    h: small ? 2 : type === "traffic" ? 3 : 4,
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
  for (const { type } of definitions.filter((d) => !d.multiple)) {
    items.push(place(items, createWidget(type, columns, type), columns));
  }
  return items;
}

export function parseLayout(
  raw: string | null,
  columns: Columns,
): Widget[] | null {
  if (!raw) return null;
  try {
    const saved = JSON.parse(raw);
    if (saved?.version !== 1 || !Array.isArray(saved.widgets)) return null;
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
      if (item.type === "traffic" && typeof item.config?.interface !== "string")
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
  } catch {
    return null;
  }
}
