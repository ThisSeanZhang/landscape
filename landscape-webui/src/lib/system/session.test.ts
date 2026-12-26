import { createPinia, setActivePinia } from "pinia";
import { afterEach, expect, it, vi } from "vitest";
import { usePtyStore } from "@/stores/app/pty";
import { useContainerShellStore } from "@/stores/container/container_shell";
import { clearAuthSession } from "./session";

const write = vi.hoisted(() => vi.fn<(data: string) => void>());
vi.mock("@xterm/xterm", () => ({
  Terminal: class {
    loadAddon() {}
    dispose() {}
    write = write;
  },
}));
vi.mock("@xterm/addon-serialize", () => ({ SerializeAddon: class {} }));

afterEach(() => {
  vi.unstubAllGlobals();
  write.mockClear();
});

function setupTerminal() {
  const sockets: Socket[] = [];
  class Socket {
    static OPEN = 1;
    static CONNECTING = 0;
    readyState = 1;
    send = vi.fn();
    close = vi.fn();
    onopen!: () => void;
    onmessage!: (event: MessageEvent) => void;
    onerror!: () => void;
    onclose!: () => void;
    constructor() {
      sockets.push(this);
    }
  }
  vi.stubGlobal("WebSocket", Socket);
  vi.stubGlobal(
    "window",
    Object.assign(new EventTarget(), {
      location: {
        protocol: "https:",
        host: "router",
        hostname: "router",
        port: "6443",
      },
    }),
  );
  vi.stubGlobal("localStorage", { getItem: () => null, removeItem: vi.fn() });
  setActivePinia(createPinia());
  const terminal = usePtyStore();
  terminal.connect();
  return { sockets, terminal };
}

it("decodes split UTF-8 characters only within the same PTY connection", () => {
  const { sockets, terminal } = setupTerminal();
  const receive = (index: number, bytes: Uint8Array) =>
    sockets[index].onmessage(
      new MessageEvent("message", {
        data: JSON.stringify({ t: "data", data: [...bytes] }),
      }),
    );
  const bytes = new TextEncoder().encode("中文");
  const output = () => write.mock.calls.map(([text]) => text).join("");
  receive(0, bytes.slice(0, 1));
  expect(output()).toBe("");
  receive(0, bytes.slice(1, 5));
  expect(output()).toBe("中");
  receive(0, bytes.slice(5));
  expect(output()).toBe("中文");

  // End this session midway through a character. The next login starts clean.
  receive(0, bytes.slice(0, 1));
  clearAuthSession();
  terminal.connect();
  write.mockClear();
  receive(1, bytes);
  expect(output()).toBe("中文");
});

it("discards kept container shells and ignores events from the previous PTY", () => {
  const { sockets, terminal } = setupTerminal();
  const containers = useContainerShellStore();
  const previous = sockets[0];
  containers.openShell("id", "container");
  containers.sessions.id.keepAlive = true;
  containers.closeModal();
  expect(containers.keptCount).toBe(1);

  clearAuthSession();
  expect(previous.close).toHaveBeenCalled();
  expect(sockets[1].close).toHaveBeenCalled();
  expect(containers.keptCount).toBe(0);
  terminal.connect();
  previous.onopen();
  expect(terminal.isConnected).toBe(false);
  sockets[2].onopen();
  previous.onmessage(
    new MessageEvent("message", {
      data: JSON.stringify({ t: "data", data: [65] }),
    }),
  );
  previous.onerror();
  previous.onclose();
  expect(terminal.isConnected).toBe(true);
  expect(terminal.hasUnread).toBe(false);
});
