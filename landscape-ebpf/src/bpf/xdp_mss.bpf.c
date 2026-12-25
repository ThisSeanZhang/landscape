#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "base/landscape.h"
#include "chain/xdp_meta.h"
#include "chain/xdp_wan_maps.h"
#include "chain/xdp_from_wan_exit_maps.h"
#include "chain/xdp_lan_maps.h"
#include "chain/xdp_from_lan_exit_maps.h"
#include "chain/xdp_stage.h"
#include "nat/xdp_csum_helpers.h"
#include "reader/xdp_mss4.h"
#include "reader/xdp_mss6.h"

char LICENSE[] SEC("license") = "GPL";

const volatile u16 mtu_size = 1492;

const volatile u32 current_l3_offset = sizeof(struct ethhdr);

#define TCP_OPT_EOL 0
#define TCP_OPT_NOP 1
#define TCP_OPT_MSS 2

static __always_inline void mss_clamp_tcp_opts(void *data, void *data_end, u32 l4_off, u8 tcp_doff,
                                               u16 fixed_ip_len) {
    struct tcphdr *tcph = data + l4_off;
    if ((void *)(tcph + 1) > data_end) return;

    // RFC 6691 §2 only deducts the fixed IP and TCP headers from the MTU.
    u16 mtu = mtu_size;
    if (mtu <= fixed_ip_len + TCP_HDR_MIN_LEN) return;
    u16 max_mss = mtu - fixed_ip_len - TCP_HDR_MIN_LEN;
    u32 tcp_len = tcp_doff * 4U;
    if (tcp_len < TCP_HDR_MIN_LEN + 4) return;
    // Precompute max_pos so 6.12's verifier bounds pos without a -4 delta.
    u32 max_pos = tcp_len - 4;
    // Keep pos full-width so the verifier retains its bounds across loop iterations.
    u64 pos = TCP_HDR_MIN_LEN;

#pragma clang loop unroll(disable)
    for (int i = 0; i < 40; i++) {
        if (pos > max_pos) return;

        u8 *opt = (u8 *)tcph + pos;
        if ((void *)(opt + 4) > data_end) return;
        u8 kind = opt[0];
        if (kind == TCP_OPT_EOL) return;
        if (kind == TCP_OPT_NOP) {
            pos++;
            continue;
        }

        u8 olen = opt[1];
        if (olen < 2 || pos + olen > tcp_len) return;
        if (kind != TCP_OPT_MSS) {
            pos += olen;
            continue;
        }
        if (olen != 4) return;

        __be16 old_mss;
        __builtin_memcpy(&old_mss, opt + 2, sizeof(old_mss));
        if (bpf_ntohs(old_mss) <= max_mss) return;

        __be16 new_mss = bpf_htons(max_mss);
        // The MSS value is at TCP offset pos + 2, with the same parity as pos.
        __be32 from = old_mss;
        __be32 to = new_mss;
        if (pos & 1) {
            from = __builtin_bswap16(old_mss);
            to = __builtin_bswap16(new_mss);
        }
        __s64 delta = bpf_csum_diff(&from, sizeof(from), &to, sizeof(to), 0);
        if (delta < 0) return;
        __builtin_memcpy(opt + 2, &new_mss, sizeof(new_mss));
        tcph->check = xdp_csum_apply(tcph->check, delta);
        return;
    }
}

static __always_inline void mss_clamp_v4(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct xdp_mss4_view view = {};

    if (!xdp_mss4_read(data, data_end, current_l3_offset, &view)) return;
    mss_clamp_tcp_opts(data, data_end, view.l4_off, view.doff, IPV4_HDR_MIN_LEN);
}

static __always_inline void mss_clamp_v6(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct xdp_mss6_view view = {};

    if (!xdp_mss6_read(data, data_end, current_l3_offset, &view)) return;
    mss_clamp_tcp_opts(data, data_end, view.l4_off, view.doff, IPV6_HDR_LEN);
}

SEC("xdp")
int xdp_mss_lan_v4(struct xdp_md *ctx) {
    mss_clamp_v4(ctx);

    XDP_FROM_LAN_CHAIN_NEXT_V4(ctx);
    XDP_FROM_LAN_CHAIN_EXIT(ctx);
    bpf_printk("[mss_lan] all tailcalls failed");
    return XDP_PASS;
}

SEC("xdp")
int xdp_mss_lan_v6(struct xdp_md *ctx) {
    mss_clamp_v6(ctx);

    XDP_FROM_LAN_CHAIN_NEXT_V6(ctx);
    XDP_FROM_LAN_CHAIN_EXIT(ctx);
    bpf_printk("[mss_lan] all tailcalls failed");
    return XDP_PASS;
}

SEC("xdp")
int xdp_mss_wan_v4(struct xdp_md *ctx) {
    mss_clamp_v4(ctx);

    XDP_FROM_WAN_CHAIN_NEXT_V4(ctx);
    XDP_FROM_WAN_CHAIN_EXIT(ctx);
    bpf_printk("[mss_wan] all tailcalls failed");
    return XDP_PASS;
}

SEC("xdp")
int xdp_mss_wan_v6(struct xdp_md *ctx) {
    mss_clamp_v6(ctx);

    XDP_FROM_WAN_CHAIN_NEXT_V6(ctx);
    XDP_FROM_WAN_CHAIN_EXIT(ctx);
    bpf_printk("[mss_wan] all tailcalls failed");
    return XDP_PASS;
}
