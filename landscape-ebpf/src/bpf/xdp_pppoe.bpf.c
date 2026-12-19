#include <vmlinux.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "base/pppoe_def.h"
#include "chain/xdp_stage.h"
#include "chain/xdp_wan_maps.h"
#include "chain/xdp_lan_maps.h"
#include "chain/xdp_from_lan_exit_maps.h"

char LICENSE[] SEC("license") = "GPL";

const volatile struct pppoe_egress_tmpl pppoe_tmpl = {};

// Family-agnostic PPPoE encap: the entry program passes the PPP
// protocol for its family (the chain root already forked on the L3
// protocol), and the hop slot likewise comes from the entry.
static __always_inline int xdp_pppoe_encap(struct xdp_md *ctx, u16 ppp_proto) {
    // The LAN header belongs to the client. Replace it with the negotiated
    // session header, even when the route was served from the flow cache.
    if (bpf_xdp_adjust_head(ctx, -(int)sizeof(struct pppoe_header))) return XDP_DROP;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct pppoe_egress_tmpl hdr = pppoe_tmpl;
    if (data + sizeof(hdr) > data_end) return XDP_DROP;

    hdr.length = bpf_htons((u16)(data_end - data - sizeof(hdr) + sizeof(hdr.protocol)));
    hdr.protocol = ppp_proto;
    __builtin_memcpy(data, &hdr, sizeof(hdr));
    return XDP_PASS;
}

SEC("xdp")
int xdp_pppoe_encap_lan_v4(struct xdp_md *ctx) {
    int ret = xdp_pppoe_encap(ctx, ETH_P_PPP_IPV4);
    if (ret != XDP_PASS) return ret;

    XDP_FROM_LAN_CHAIN_NEXT_V4(ctx);
    XDP_FROM_LAN_CHAIN_EXIT(ctx);

    return XDP_DROP;
}

SEC("xdp")
int xdp_pppoe_encap_lan_v6(struct xdp_md *ctx) {
    int ret = xdp_pppoe_encap(ctx, ETH_P_PPP_IPV6);
    if (ret != XDP_PASS) return ret;

    XDP_FROM_LAN_CHAIN_NEXT_V6(ctx);
    XDP_FROM_LAN_CHAIN_EXIT(ctx);

    return XDP_DROP;
}
