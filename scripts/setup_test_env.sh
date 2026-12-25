#!/usr/bin/env bash
#
# Prepare and verify the host/container environment for running Landscape tests.
#
# By default, checks required Linux/eBPF prerequisites and idempotently mounts
# bpffs at /sys/fs/bpf so parallel Rust test threads/processes never race on
# mounting it at runtime.
#
# Usage:
#   ./scripts/setup_test_env.sh          # check prerequisites and mount bpffs if missing
#   ./scripts/setup_test_env.sh --check  # read-only check without modifying the system
set -euo pipefail

BPFFS_MOUNT_POINT="/sys/fs/bpf"
BPFFS_LOCK_FILE="/tmp/landscape-bpffs.lock"
MIN_KERNEL_MAJOR=6
MIN_KERNEL_MINOR=12
MIN_CLANG_MAJOR=19

CHECK_ONLY=0

usage() {
    cat <<'EOF'
Usage: ./scripts/setup_test_env.sh [--check] [-h|--help]

Prepare and verify the Linux/eBPF test environment.

Options:
  --check     Only verify the environment; do not mount /sys/fs/bpf.
  -h, --help  Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --check)
            CHECK_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

FAILURES=0

ok() {
    echo "[ok]   $*"
}

warn() {
    echo "[warn] $*"
}

fail() {
    echo "[fail] $*" >&2
    FAILURES=$((FAILURES + 1))
}

clang_major() {
    "$1" --version 2>/dev/null | sed -n 's/.*clang version \([0-9][0-9]*\).*/\1/p' | head -n1
}

find_clang() {
    local candidate clang_ver
    local candidates=()
    if [[ -n "${CLANG:-}" ]]; then
        candidates+=("${CLANG}")
    fi
    candidates+=(clang-19 clang clang-22 clang-21 clang-20)

    for candidate in "${candidates[@]}"; do
        if ! command -v "${candidate}" >/dev/null 2>&1; then
            continue
        fi
        clang_ver="$(clang_major "${candidate}")"
        if [[ -n "${clang_ver}" && "${clang_ver}" -ge "${MIN_CLANG_MAJOR}" ]]; then
            command -v "${candidate}"
            return 0
        fi
    done
    return 1
}

is_bpffs_mounted() {
    awk -v mp="${BPFFS_MOUNT_POINT}" '$2 == mp && $3 == "bpf" { found = 1 } END { exit !found }' /proc/self/mounts 2>/dev/null
}

has_bpf_privilege() {
    if [[ "${EUID}" -eq 0 ]]; then
        return 0
    fi
    local cap_eff_hex
    cap_eff_hex="$(awk '/^CapEff:/ { print $2 }' /proc/self/status 2>/dev/null || true)"
    if [[ -z "${cap_eff_hex}" ]]; then
        return 1
    fi
    # CAP_SYS_ADMIN = 21, CAP_BPF = 39
    if (( (16#${cap_eff_hex} & (1 << 39)) != 0 )); then
        return 0
    fi
    return 1
}

check_kernel() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        fail "Linux is required (detected: $(uname -s))"
        return
    fi

    local rel major minor
    rel="$(uname -r)"
    major="${rel%%.*}"
    local rest="${rel#*.}"
    minor="${rest%%.*}"
    minor="${minor%%-*}"

    if [[ "${major}" =~ ^[0-9]+$ && "${minor}" =~ ^[0-9]+$ ]] &&
        { (( major > MIN_KERNEL_MAJOR )) || (( major == MIN_KERNEL_MAJOR && minor >= MIN_KERNEL_MINOR )); }; then
        ok "Linux kernel ${rel} (>= ${MIN_KERNEL_MAJOR}.${MIN_KERNEL_MINOR})"
    else
        fail "Linux kernel >= ${MIN_KERNEL_MAJOR}.${MIN_KERNEL_MINOR} is required (detected: ${rel})"
    fi
}

check_btf() {
    if [[ -r /sys/kernel/btf/vmlinux ]]; then
        ok "Kernel BTF available (/sys/kernel/btf/vmlinux)"
    else
        fail "Kernel BTF missing (/sys/kernel/btf/vmlinux not readable); CONFIG_DEBUG_INFO_BTF is required"
    fi
}

check_clang() {
    local clang_bin clang_ver
    clang_bin="$(find_clang || true)"
    if [[ -n "${clang_bin}" ]]; then
        clang_ver="$(clang_major "${clang_bin}")"
        ok "Clang ${clang_ver} found (${clang_bin})"
    else
        fail "Clang >= ${MIN_CLANG_MAJOR} not found (set CLANG=clang-19 or install clang-19; eBPF arena requires Clang 19+)"
    fi
}

check_privilege() {
    if has_bpf_privilege; then
        ok "BPF privileges available (root or CAP_BPF)"
    else
        warn "Current user lacks root/CAP_BPF; eBPF map/program tests require root (e.g. sudo)"
    fi
}

check_iproute2() {
    if command -v ip >/dev/null 2>&1; then
        ok "iproute2 found ($(command -v ip))"
    else
        warn "iproute2 ('ip') not found; ignored netns/veth eBPF tests require it"
    fi
}

ensure_bpffs() {
    if is_bpffs_mounted; then
        ok "bpffs mounted at ${BPFFS_MOUNT_POINT}"
        return
    fi

    if [[ "${CHECK_ONLY}" -eq 1 ]]; then
        fail "bpffs is not mounted at ${BPFFS_MOUNT_POINT}. Run ./scripts/setup_test_env.sh (or: sudo mount -t bpf bpf ${BPFFS_MOUNT_POINT})"
        return
    fi

    local sudo_cmd=()
    if [[ "${EUID}" -ne 0 ]]; then
        if command -v sudo >/dev/null 2>&1; then
            sudo_cmd=(sudo)
        else
            fail "bpffs is not mounted at ${BPFFS_MOUNT_POINT} and neither root nor sudo is available"
            return
        fi
    fi

    if command -v flock >/dev/null 2>&1; then
        if ! "${sudo_cmd[@]}" flock -x "${BPFFS_LOCK_FILE}" sh -eu -c '
            mp="$1"
            if awk -v mp="$mp" '\''$2 == mp && $3 == "bpf" { found = 1 } END { exit !found }'\'' /proc/self/mounts 2>/dev/null; then
                exit 0
            fi
            echo "Mounting bpffs at ${mp}..."
            mkdir -p "$mp"
            mount -t bpf bpf "$mp"
        ' _ "${BPFFS_MOUNT_POINT}"; then
            fail "Failed to mount bpffs at ${BPFFS_MOUNT_POINT}"
            return
        fi
    else
        echo "Mounting bpffs at ${BPFFS_MOUNT_POINT}..."
        if ! "${sudo_cmd[@]}" mkdir -p "${BPFFS_MOUNT_POINT}"; then
            fail "Failed to create ${BPFFS_MOUNT_POINT}"
            return
        fi
        if ! "${sudo_cmd[@]}" mount -t bpf bpf "${BPFFS_MOUNT_POINT}"; then
            fail "Failed to mount bpffs at ${BPFFS_MOUNT_POINT}"
            return
        fi
    fi

    if is_bpffs_mounted; then
        ok "bpffs mounted at ${BPFFS_MOUNT_POINT}"
    else
        fail "mount succeeded but ${BPFFS_MOUNT_POINT} is still not reported as bpffs in /proc/self/mounts"
    fi
}

check_kernel
check_btf
check_clang
check_privilege
check_iproute2
ensure_bpffs

if [[ "${FAILURES}" -gt 0 ]]; then
    echo "Test environment check failed with ${FAILURES} error(s)." >&2
    exit 1
fi

echo "Test environment is ready."
