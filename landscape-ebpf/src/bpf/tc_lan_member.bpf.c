#include "lan/member.h"

char LICENSE[] SEC("license") = "GPL";
const volatile struct lan_member_config member_config = {};

SEC("tc/ingress")
int tc_lan_member(struct __sk_buff *skb) {
    const volatile struct lan_member_context *ctx = lan_member_gateway(skb, &member_config);
    if (!ctx) return TC_ACT_OK;

    // Routing remains on the SVI until the member lifecycle is wired up.
    return TC_ACT_OK;
}
