#include "vmlinux.h"

#include <bpf/bpf_helpers.h>

#include "chain/tc_exit_redirect.h"
#include "chain/vlan_encap.h"

char LICENSE[] SEC("license") = "GPL";

const volatile struct vlan_egress_cfg vlan_cfg = {};
// This link's chain id. Stamped into skb->mark on egress so the HTB
// dispatcher's fw filter routes the packet into this link's class.
const volatile u32 current_chain = 0;

// Default from-LAN chain exit. A native-PPPoE session swaps this program
// for tc_wan_pppoe_exit_redirect while it is active.
SEC("tc/egress")
int tc_wan_egress_exit_redirect(struct __sk_buff *skb) {
    skb->mark = current_chain;
    struct vlan_egress_cfg cfg = vlan_cfg;
    if (cfg.layers != 0 && tc_vlan_encap(skb, &cfg) != 0) {
        return TC_ACT_SHOT;
    }
    return tc_exit_neigh4(skb);
}
