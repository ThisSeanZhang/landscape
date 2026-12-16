#include "lan/member.h"

char LICENSE[] SEC("license") = "GPL";
const volatile struct lan_member_config member_config = {};

SEC("tc/ingress")
int test_tc_lan_member(struct __sk_buff *skb) {
    // PROG_TEST_RUN cannot populate vlan_tci directly. Push a real metadata
    // tag when requested by the test, then run the production classifier.
    if (skb->mark && bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), skb->mark)) return -1;
    struct lan_member_frame frame = {};
    const volatile struct lan_member_context *ctx = lan_member_gateway(skb, &member_config, &frame);
    return ctx ? ctx->svi_ifindex : 0;
}

// Isolated fixtures for the XDP metadata and raw TUN tests. Production
// member ports are Ethernet-only and do not accept XDP handoff metadata.
#include "chain/tc_handoff.h"

SEC("tc/ingress")
int test_lan_handoff(struct __sk_buff *skb) {
    int ret = xdp_handoff_check(skb, true);
    return ret == TC_ACT_OK ? TC_ACT_SHOT : ret;
}

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 2);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} ls_lan_ingress_tails SEC(".maps");

SEC("tc/ingress")
int test_lan_tun6(struct __sk_buff *skb) {
    tc_cb_ingress_stamp(skb, 0, 0);
    skb->cb[3] = 0;
    skb->cb[4] = skb->ingress_ifindex;
    bpf_tail_call_static(skb, &ls_lan_ingress_tails, TC_SLOT_V6);
    return TC_ACT_SHOT;
}

// Stamp the same L3 offset as the WAN root, or consume the actual XDP handoff.
SEC("tc/ingress")
int test_wan_member_exit(struct __sk_buff *skb) {
    if (xdp_handoff_enabled) {
        int ret = xdp_handoff_check(skb, false);
        return ret == TC_ACT_REDIRECT ? ret : TC_ACT_SHOT;
    }
    tc_cb_ingress_stamp(skb, sizeof(struct ethhdr), 0);
    bpf_tail_call_static(skb, &ls_lan_ingress_tails, TC_SLOT_V4);
    return TC_ACT_SHOT;
}
