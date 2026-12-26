import { describe, expect, it } from "vitest";
import {
  formatUnixMode,
  parentContainerPath,
  splitContainerPath,
} from "./files";

describe("container file explorer helpers", () => {
  it("builds breadcrumbs and parent paths cleanly", () => {
    expect(splitContainerPath("/")).toEqual([{ label: "/", path: "/" }]);
    expect(splitContainerPath("/etc/nginx/conf.d")).toEqual([
      { label: "/", path: "/" },
      { label: "etc", path: "/etc" },
      { label: "nginx", path: "/etc/nginx" },
      { label: "conf.d", path: "/etc/nginx/conf.d" },
    ]);
    expect(parentContainerPath("/etc/nginx/conf.d")).toBe("/etc/nginx");
    expect(parentContainerPath("/etc")).toBe("/");
    expect(parentContainerPath("/")).toBe("/");
  });

  it("formats unix permission modes including special bits", () => {
    expect(formatUnixMode(0o755)).toBe("rwxr-xr-x");
    expect(formatUnixMode(0o644)).toBe("rw-r--r--");
    expect(formatUnixMode(0o1777)).toBe("rwxrwxrwt");
    expect(formatUnixMode(0o4755)).toBe("rwsr-xr-x");
  });
});
