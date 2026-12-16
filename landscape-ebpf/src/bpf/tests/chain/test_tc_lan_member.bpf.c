#include "lan/member.h"

char LICENSE[] SEC("license") = "GPL";
const volatile struct lan_member_config member_config = {};

SEC("tc/ingress")
int test_tc_lan_member(struct __sk_buff *skb) {
    // PROG_TEST_RUN cannot populate vlan_tci directly. Push a real metadata
    // tag when requested by the test, then run the production classifier.
    if (skb->mark && bpf_skb_vlan_push(skb, bpf_htons(ETH_P_8021Q), skb->mark)) return -1;
    const volatile struct lan_member_context *ctx = lan_member_gateway(skb, &member_config);
    return ctx ? ctx->svi_ifindex : 0;
}
