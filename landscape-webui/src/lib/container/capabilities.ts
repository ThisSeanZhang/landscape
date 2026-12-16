// Linux capabilities supported by the container runtime (oci-spec 0.10).
// Names are stored without the `CAP_` prefix, matching Docker convention;
// the backend accepts both forms.

export interface CapabilityGroup {
  key: string;
  caps: string[];
}

export const CAPABILITY_GROUPS: CapabilityGroup[] = [
  {
    key: "network",
    caps: ["NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "NET_BROADCAST"],
  },
  {
    key: "file",
    caps: [
      "CHOWN",
      "DAC_OVERRIDE",
      "DAC_READ_SEARCH",
      "FOWNER",
      "FSETID",
      "SETFCAP",
      "LINUX_IMMUTABLE",
      "MKNOD",
      "LEASE",
    ],
  },
  {
    key: "process",
    caps: [
      "SETUID",
      "SETGID",
      "SETPCAP",
      "KILL",
      "SYS_CHROOT",
      "SYS_PTRACE",
      "SYS_NICE",
      "SYS_RESOURCE",
      "IPC_LOCK",
      "IPC_OWNER",
    ],
  },
  {
    key: "system",
    caps: [
      "SYS_ADMIN",
      "SYS_MODULE",
      "SYS_RAWIO",
      "SYS_TIME",
      "SYS_BOOT",
      "SYS_TTY_CONFIG",
      "SYS_PACCT",
      "SYSLOG",
      "WAKE_ALARM",
      "BLOCK_SUSPEND",
      "BPF",
      "PERFMON",
      "CHECKPOINT_RESTORE",
    ],
  },
  {
    key: "audit",
    caps: [
      "AUDIT_WRITE",
      "AUDIT_CONTROL",
      "AUDIT_READ",
      "MAC_ADMIN",
      "MAC_OVERRIDE",
    ],
  },
];

export const ALL_CAPABILITIES = CAPABILITY_GROUPS.flatMap((g) => g.caps);

/** Granted to root containers by default (see `default_caps` in bundle.rs). */
export const DEFAULT_CAPABILITIES = [
  "CHOWN",
  "DAC_OVERRIDE",
  "FSETID",
  "FOWNER",
  "MKNOD",
  "NET_RAW",
  "SETGID",
  "SETUID",
  "SETFCAP",
  "SETPCAP",
  "NET_BIND_SERVICE",
  "SYS_CHROOT",
  "KILL",
  "AUDIT_WRITE",
];

/** Capabilities that effectively break container isolation. */
export const HIGH_RISK_CAPABILITIES = new Set([
  "SYS_ADMIN",
  "SYS_MODULE",
  "SYS_RAWIO",
  "SYS_PTRACE",
  "SYS_BOOT",
  "DAC_READ_SEARCH",
  "MAC_ADMIN",
  "MAC_OVERRIDE",
  "BPF",
]);

export function normalizeCapability(cap: string): string {
  const upper = cap.trim().toUpperCase();
  return upper.startsWith("CAP_") ? upper.slice(4) : upper;
}
