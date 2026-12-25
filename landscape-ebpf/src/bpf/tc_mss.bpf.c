#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "base/proto_def.h"
#include "chain/tc_stage.h"
#include "chain/tc_from_lan_exit_maps.h"
#include "chain/tc_from_wan_exit_maps.h"
#include "reader/tc_mss4.h"
#include "reader/tc_mss6.h"

char LICENSE[] SEC("license") = "GPL";

const volatile u16 mtu_size = 1492;

const volatile u32 current_l3_offset = 14;

#define TCP_OPT_EOL 0
#define TCP_OPT_NOP 1
#define TCP_OPT_MSS 2

static __always_inline int do_mss_clamp(struct __sk_buff *skb, u32 l4_off, u8 tcp_doff,
                                        u16 fixed_ip_len) {
    // RFC 6691 §2 only deducts the fixed IP and TCP headers from the MTU.
    u16 mtu = mtu_size;
    if (mtu <= fixed_ip_len + TCP_HDR_MIN_LEN) return TC_ACT_OK;
    u16 max_mss = mtu - fixed_ip_len - TCP_HDR_MIN_LEN;
    u32 tcp_len = tcp_doff * 4U;
    if (tcp_len < TCP_HDR_MIN_LEN + 4) return TC_ACT_OK;
    // Precompute max_pos so 6.12's verifier bounds pos without a -4 delta.
    u32 max_pos = tcp_len - 4;
    // Keep pos full-width so the verifier retains its bounds across loop iterations.
    u64 pos = TCP_HDR_MIN_LEN;

#pragma clang loop unroll(disable)
    for (int i = 0; i < 40; i++) {
        // No MSS can fit in fewer than four remaining bytes.
        if (pos > max_pos) break;

        u32 option_offset = l4_off + pos;
        u8 kind;
        if (bpf_skb_load_bytes(skb, option_offset, &kind, sizeof(kind))) break;
        if (kind == TCP_OPT_EOL) break;
        if (kind == TCP_OPT_NOP) {
            pos++;
            continue;
        }

        u8 olen;
        if (bpf_skb_load_bytes(skb, option_offset + 1, &olen, sizeof(olen))) break;
        if (olen < 2 || pos + olen > tcp_len) break;
        if (kind != TCP_OPT_MSS) {
            pos += olen;
            continue;
        }
        if (olen != 4) break;

        u32 mss_off = option_offset + 2;
        __be16 old_mss;
        if (bpf_skb_load_bytes(skb, mss_off, &old_mss, sizeof(old_mss))) break;
        if (bpf_ntohs(old_mss) <= max_mss) break;

        __be16 new_mss = bpf_htons(max_mss);
        // An odd MSS spans two checksum words. Swap just the delta operands (RFC 1071).
        __be16 from = old_mss;
        __be16 to = new_mss;
        if ((mss_off - l4_off) & 1) {
            from = __builtin_bswap16(old_mss);
            to = __builtin_bswap16(new_mss);
        }

        // Make the entire option writable before updating the earlier checksum field.
        if (bpf_skb_store_bytes(skb, mss_off, &new_mss, sizeof(new_mss), 0)) {
            ld_from_wan_log("modify mss error");
            break;
        }
        if (bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), from, to,
                                sizeof(__be16))) {
            ld_from_wan_log("modify checksum error");
            // Never forward a partially modified packet if restoring the MSS also fails.
            if (bpf_skb_store_bytes(skb, mss_off, &old_mss, sizeof(old_mss), 0)) return TC_ACT_SHOT;
        }
        break;
    }

    return TC_ACT_OK;
}

static __always_inline int clamp_tcp_v4(struct __sk_buff *skb) {
    struct tc_mss4_view view;
    if (!tc_mss4_read(skb, current_l3_offset, &view)) return TC_ACT_OK;
    return do_mss_clamp(skb, view.l4_off, view.doff, IPV4_HDR_MIN_LEN);
}

static __always_inline int clamp_tcp_v6(struct __sk_buff *skb) {
    struct tc_mss6_view view;
    if (!tc_mss6_read(skb, current_l3_offset, &view)) return TC_ACT_OK;
    return do_mss_clamp(skb, view.l4_off, view.doff, IPV6_HDR_LEN);
}

SEC("tc/ingress")
int tc_mss_wan_ingress_v4(struct __sk_buff *skb) {
    if (clamp_tcp_v4(skb) == TC_ACT_SHOT) return TC_ACT_SHOT;

    TC_FROM_WAN_CHAIN_NEXT(skb, TC_SLOT_V4);
    TC_FROM_WAN_CHAIN_EXIT(skb);
    return TC_ACT_OK;
}

SEC("tc/ingress")
int tc_mss_wan_ingress_v6(struct __sk_buff *skb) {
    if (clamp_tcp_v6(skb) == TC_ACT_SHOT) return TC_ACT_SHOT;

    TC_FROM_WAN_CHAIN_NEXT(skb, TC_SLOT_V6);
    TC_FROM_WAN_CHAIN_EXIT(skb);
    return TC_ACT_OK;
}

SEC("tc/egress")
int tc_mss_wan_egress_v4(struct __sk_buff *skb) {
    if (clamp_tcp_v4(skb) == TC_ACT_SHOT) return TC_ACT_SHOT;

    TC_FROM_LAN_CHAIN_NEXT(skb, TC_SLOT_V4);
    TC_FROM_LAN_CHAIN_EXIT(skb);
    return TC_ACT_UNSPEC;
}

SEC("tc/egress")
int tc_mss_wan_egress_v6(struct __sk_buff *skb) {
    if (clamp_tcp_v6(skb) == TC_ACT_SHOT) return TC_ACT_SHOT;

    TC_FROM_LAN_CHAIN_NEXT(skb, TC_SLOT_V6);
    TC_FROM_LAN_CHAIN_EXIT(skb);
    return TC_ACT_UNSPEC;
}
