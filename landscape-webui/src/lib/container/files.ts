export interface PathBreadcrumb {
  label: string;
  path: string;
}

/**
 * Split a canonical container path (e.g. `/etc/nginx/conf.d`) into clickable
 * breadcrumbs starting at `/`.
 */
export function splitContainerPath(raw: string): PathBreadcrumb[] {
  const parts = raw
    .split("/")
    .map((p) => p.trim())
    .filter((p) => p.length > 0 && p !== ".");
  const crumbs: PathBreadcrumb[] = [{ label: "/", path: "/" }];
  let acc = "";
  for (const part of parts) {
    acc += `/${part}`;
    crumbs.push({ label: part, path: acc });
  }
  return crumbs;
}

/**
 * Return parent directory path (clamped at `/`).
 */
export function parentContainerPath(raw: string): string {
  const crumbs = splitContainerPath(raw);
  if (crumbs.length <= 1) return "/";
  return crumbs[crumbs.length - 2].path;
}

/**
 * Format Unix permission bits (lower 9/12 bits) into `rwxr-xr-x` string.
 */
export function formatUnixMode(mode: number): string {
  const bits = mode & 0o777;
  const chars = [
    bits & 0o400 ? "r" : "-",
    bits & 0o200 ? "w" : "-",
    bits & 0o100 ? (mode & 0o4000 ? "s" : "x") : mode & 0o4000 ? "S" : "-",
    bits & 0o040 ? "r" : "-",
    bits & 0o020 ? "w" : "-",
    bits & 0o010 ? (mode & 0o2000 ? "s" : "x") : mode & 0o2000 ? "S" : "-",
    bits & 0o004 ? "r" : "-",
    bits & 0o002 ? "w" : "-",
    bits & 0o001 ? (mode & 0o1000 ? "t" : "x") : mode & 0o1000 ? "T" : "-",
  ];
  return chars.join("");
}
