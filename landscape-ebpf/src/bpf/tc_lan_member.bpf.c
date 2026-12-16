#include "lan/member.h"
#include "chain/tc_handoff.h"

char LICENSE[] SEC("license") = "GPL";
const volatile struct lan_member_config member_config = {};

// Rust wires both route workers into one PROG_ARRAY shared by all members.
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 2);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} ls_lan_ingress_tails SEC(".maps");

SEC("tc/ingress")
int tc_lan_member(struct __sk_buff *skb) {
    struct lan_member_frame frame = {};
    const volatile struct lan_member_context *ctx = lan_member_gateway(skb, &member_config, &frame);
    if (!ctx || (frame.proto != ETH_IPV4 && frame.proto != ETH_IPV6)) return TC_ACT_OK;

    // Keep both inline and metadata tags intact until the route is known.
    tc_cb_ingress_stamp(skb, frame.l3_offset, 0);
    int handoff = xdp_handoff_check_tagged(skb, true, frame.tagged);
    if (handoff != TC_ACT_OK) return handoff;
    skb->cb[3] = ctx->lan_vid | (frame.tagged ? TC_LAN_TAG_PRESENT : 0) |
                 (frame.tagged_member ? TC_LAN_TAGGED_MEMBER : 0);
    skb->cb[4] = ctx->svi_ifindex;
    if (frame.proto == ETH_IPV4)
        bpf_tail_call_static(skb, &ls_lan_ingress_tails, TC_SLOT_V4);
    else
        bpf_tail_call_static(skb, &ls_lan_ingress_tails, TC_SLOT_V6);

    // A missing worker must not bypass LAN policy.
    return TC_ACT_SHOT;
}
