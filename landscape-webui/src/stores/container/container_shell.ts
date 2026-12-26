import { defineStore } from "pinia";
import { computed, reactive, ref } from "vue";
import { Terminal } from "@xterm/xterm";
import { SerializeAddon } from "@xterm/addon-serialize";
import type { FitAddon } from "@xterm/addon-fit";
import { LANDSCAPE_TOKEN_KEY } from "@/lib/common";
import type { PtyOutMessage } from "@landscape-router/types/api/schemas";

export interface ContainerShellSession {
  containerId: string;
  containerName: string;
  shell: string;
  connected: boolean;
  keepAlive: boolean;
  hasUnread: boolean;
  exited: boolean;
  error: string | null;
}

interface ContainerSessionRuntime {
  ws: WebSocket | null;
  master: Terminal;
  serialize: SerializeAddon;
  decoder: TextDecoder;
  activeTerm: Terminal | null;
  activeFit: FitAddon | null;
}

const DEFAULT_SHELL = "/bin/sh";

export const useContainerShellStore = defineStore("container_shell", () => {
  const sessions = reactive<Record<string, ContainerShellSession>>({});
  const runtimes = new Map<string, ContainerSessionRuntime>();

  const activeContainerId = ref<string | null>(null);
  const modalOpen = ref(false);

  let unloadBound = false;

  const sessionList = computed(() => Object.values(sessions));
  const keptCount = computed(() => sessionList.value.length);
  const unreadCount = computed(
    () => sessionList.value.filter((s) => s.hasUnread).length,
  );

  const activeSession = computed(() =>
    activeContainerId.value
      ? (sessions[activeContainerId.value] ?? null)
      : null,
  );

  function bindUnloadCleanup() {
    if (unloadBound || typeof window === "undefined") return;
    unloadBound = true;
    window.addEventListener("beforeunload", () => {
      closeAllSessions();
    });
  }

  function buildWsUrl(
    containerId: string,
    shell: string,
    cols: number,
    rows: number,
  ): string {
    const token = localStorage.getItem(LANDSCAPE_TOKEN_KEY) ?? "";
    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const params = new URLSearchParams({
      shell,
      cols: String(Math.max(cols, 80)),
      rows: String(Math.max(rows, 24)),
      token,
    });
    return `${protocol}//${window.location.host}/api/ws/container/containers/${encodeURIComponent(containerId)}/exec?${params.toString()}`;
  }

  function createMasterTerminal(): {
    master: Terminal;
    serialize: SerializeAddon;
  } {
    const master = new Terminal({
      cols: 100,
      rows: 30,
      allowProposedApi: true,
      scrollback: 5000,
    });
    const serialize = new SerializeAddon();
    master.loadAddon(serialize);
    return { master, serialize };
  }

  function sendSize(ws: WebSocket, cols: number, rows: number) {
    if (ws.readyState !== WebSocket.OPEN) return;
    ws.send(
      JSON.stringify({
        t: "size",
        size: { cols, rows, pixel_width: 0, pixel_height: 0 },
      }),
    );
  }

  function ensureSession(
    containerId: string,
    containerName: string,
    shell = DEFAULT_SHELL,
  ): ContainerShellSession {
    bindUnloadCleanup();
    let session = sessions[containerId];
    if (!session) {
      session = {
        containerId,
        containerName,
        shell,
        connected: false,
        keepAlive: false,
        hasUnread: false,
        exited: false,
        error: null,
      };
      sessions[containerId] = session;
      const { master, serialize } = createMasterTerminal();
      runtimes.set(containerId, {
        ws: null,
        master,
        serialize,
        decoder: new TextDecoder("utf-8"),
        activeTerm: null,
        activeFit: null,
      });
    } else {
      session.containerName = containerName;
    }
    return session;
  }

  function connectSession(containerId: string, shellOverride?: string) {
    const session = sessions[containerId];
    const rt = runtimes.get(containerId);
    if (!session || !rt) return;

    if (shellOverride && shellOverride.trim()) {
      session.shell = shellOverride.trim();
    }

    if (
      rt.ws &&
      (rt.ws.readyState === WebSocket.OPEN ||
        rt.ws.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }

    session.exited = false;
    session.error = null;

    const cols = rt.activeTerm?.cols ?? rt.master.cols;
    const rows = rt.activeTerm?.rows ?? rt.master.rows;
    const ws = new WebSocket(
      buildWsUrl(containerId, session.shell, cols, rows),
    );
    rt.ws = ws;

    ws.onopen = () => {
      if (rt.ws !== ws) return;
      session.connected = true;
      session.error = null;
      const term = rt.activeTerm;
      if (term) {
        sendSize(ws, term.cols, term.rows);
      }
    };

    ws.onmessage = (event) => {
      if (rt.ws !== ws) return;
      try {
        const msg = JSON.parse(event.data) as PtyOutMessage;
        if (msg.t === "data") {
          const text = rt.decoder.decode(new Uint8Array(msg.data), {
            stream: true,
          });
          rt.master.write(text);
          if (rt.activeTerm) {
            rt.activeTerm.write(text);
          } else {
            session.hasUnread = true;
          }
        } else if (msg.t === "exit") {
          session.exited = true;
          const notice = `\r\n[Process exited: ${msg.msg}]\r\n`;
          rt.master.write(notice);
          rt.activeTerm?.write(notice);
        }
      } catch (err) {
        console.error("Failed to parse container exec PTY message", err);
      }
    };

    ws.onerror = () => {
      if (rt.ws !== ws) return;
      session.error = "connection_error";
    };

    ws.onclose = () => {
      if (rt.ws !== ws) return;
      session.connected = false;
      rt.ws = null;
    };
  }

  function openShell(containerId: string, containerName: string) {
    const session = ensureSession(containerId, containerName);
    activeContainerId.value = containerId;
    session.hasUnread = false;
    modalOpen.value = true;
    connectSession(containerId);
  }

  function reconnectSession(containerId: string, shell?: string) {
    const rt = runtimes.get(containerId);
    const session = sessions[containerId];
    if (!rt || !session) return;
    if (rt.ws) {
      const old = rt.ws;
      rt.ws = null;
      old.close();
    }
    session.connected = false;
    rt.master.clear();
    rt.activeTerm?.clear();
    connectSession(containerId, shell);
  }

  function attachTerminal(containerId: string, term: Terminal, fit: FitAddon) {
    const rt = runtimes.get(containerId);
    const session = sessions[containerId];
    if (!rt || !session) return;

    rt.activeTerm = term;
    rt.activeFit = fit;
    session.hasUnread = false;

    const snapshot = rt.serialize.serialize();
    if (snapshot) {
      term.write(snapshot);
    }

    const encoder = new TextEncoder();
    term.onData((data) => {
      if (rt.ws && rt.ws.readyState === WebSocket.OPEN) {
        rt.ws.send(
          JSON.stringify({
            t: "data",
            data: Array.from(encoder.encode(data)),
          }),
        );
      }
    });

    term.onBinary((data) => {
      if (rt.ws && rt.ws.readyState === WebSocket.OPEN) {
        const bytes = new Array<number>(data.length);
        for (let i = 0; i < data.length; i++) {
          bytes[i] = data.charCodeAt(i) & 0xff;
        }
        rt.ws.send(JSON.stringify({ t: "data", data: bytes }));
      }
    });

    term.onResize(({ cols, rows }) => {
      rt.master.resize(cols, rows);
      if (rt.ws && rt.ws.readyState === WebSocket.OPEN) {
        sendSize(rt.ws, cols, rows);
      }
    });

    if (rt.ws && rt.ws.readyState === WebSocket.OPEN) {
      sendSize(rt.ws, term.cols, term.rows);
    }
  }

  function detachTerminal(containerId: string, term: Terminal) {
    const rt = runtimes.get(containerId);
    if (rt && rt.activeTerm === term) {
      rt.activeTerm = null;
      rt.activeFit = null;
    }
  }

  function clearTerminal(containerId: string) {
    const rt = runtimes.get(containerId);
    if (!rt) return;
    rt.master.clear();
    rt.activeTerm?.clear();
  }

  function closeSession(containerId: string) {
    const rt = runtimes.get(containerId);
    if (rt) {
      if (rt.ws) {
        const ws = rt.ws;
        rt.ws = null;
        if (ws.readyState === WebSocket.OPEN) {
          try {
            ws.send(JSON.stringify({ t: "exit" }));
          } catch {
            // ignore
          }
        }
        ws.close();
      }
      rt.master.dispose();
      runtimes.delete(containerId);
    }
    delete sessions[containerId];
    if (activeContainerId.value === containerId) {
      modalOpen.value = false;
      activeContainerId.value = null;
    }
  }

  function closeModal() {
    const id = activeContainerId.value;
    modalOpen.value = false;
    if (!id) return;
    const session = sessions[id];
    if (session && !session.keepAlive) {
      closeSession(id);
    }
  }

  function closeAllSessions() {
    for (const id of Object.keys(sessions)) {
      closeSession(id);
    }
  }

  return {
    sessions,
    sessionList,
    keptCount,
    unreadCount,
    activeContainerId,
    activeSession,
    modalOpen,
    openShell,
    reconnectSession,
    attachTerminal,
    detachTerminal,
    clearTerminal,
    closeSession,
    closeModal,
    closeAllSessions,
  };
});
