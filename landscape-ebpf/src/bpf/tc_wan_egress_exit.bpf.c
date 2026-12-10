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
    // The rule path wrote the CAKE tin minor into the low bits of
    // skb->priority. Fold this link's cake handle (0x100 + chain id) into
    // the high half so the leaf cake selects the matching tin. Unclassified
    // (0 / out of range) defaults to Best Effort so the leaf cake never has
    // to fall back to DSCP, which native PPPoE cannot read reliably.
    u32 qos = skb->priority & 0xFu;
    if (qos < 1 || qos > 4) qos = 2;
    skb->priority = ((0x100u + current_chain) << 16) | qos;
    skb->mark = current_chain;
    struct vlan_egress_cfg cfg = vlan_cfg;
    if (cfg.layers != 0 && tc_vlan_encap(skb, &cfg) != 0) {
        return TC_ACT_SHOT;
    }
    return tc_exit_neigh4(skb);
}
