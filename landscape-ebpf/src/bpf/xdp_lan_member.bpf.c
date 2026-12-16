#include "lan/member.h"
#include "lan/xdp.h"

char LICENSE[] SEC("license") = "GPL";
const volatile struct lan_member_config member_config = {};

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 2);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} ls_xdp_lan_route SEC(".maps");

SEC("xdp")
int xdp_lan_member(struct xdp_md *ctx) {
    const struct ethhdr *eth = ctx_data(ctx);
    struct lan_member_frame frame = {};
    const volatile struct lan_member_context *member =
        lan_gateway(eth, ctx_data_end(ctx), false, 0, &member_config, &frame);
    if (!member || (frame.proto != ETH_IPV4 && frame.proto != ETH_IPV6)) return XDP_PASS;

    struct xdp_lan_ingress ingress = {
        .svi_ifindex = member->svi_ifindex,
        .lan_vid = member->lan_vid,
        .tagged = frame.tagged,
        .tagged_member = frame.tagged_member,
    };
    // Never remove the wire tag before a forwarding decision. A driver
    // without metadata support can still run the ordinary TC classifier.
    if (bpf_xdp_adjust_meta(ctx, -(int)sizeof(ingress))) return XDP_PASS;
    void *meta = ctx_data_meta(ctx);
    if (meta + sizeof(ingress) > ctx_data(ctx)) return XDP_PASS;
    __builtin_memcpy(meta, &ingress, sizeof(ingress));
    if (frame.proto == ETH_IPV4)
        bpf_tail_call_static(ctx, &ls_xdp_lan_route, XDP_LAN_SLOT_V4);
    else
        bpf_tail_call_static(ctx, &ls_xdp_lan_route, XDP_LAN_SLOT_V6);
    return XDP_PASS;
}
