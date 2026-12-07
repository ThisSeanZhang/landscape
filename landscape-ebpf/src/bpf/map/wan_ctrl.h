#ifndef __LD_MAP_WAN_CTRL_H__
#define __LD_MAP_WAN_CTRL_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* Maximum Ethernet frame length copied to the control-plane ringbuf.
 * Control frames (PPPoE Discovery/LCP/IPCP, DHCP, ARP, NDP) are well under
 * 1536 bytes; larger frames are truncated to this cap.
 */
#define WAN_CTRL_MAX_PKT_LEN 1536

/* Coarse control-plane classification tag written by BPF; Rust demuxes
 * primarily by (ifindex, vlan_layers, vid1, vid2) + inner EtherType.
 */
#define WAN_CTRL_KIND_OTHER 0
#define WAN_CTRL_KIND_PPPOE_DISC 1
#define WAN_CTRL_KIND_PPPOE_CTRL 2
#define WAN_CTRL_KIND_ARP 3
#define WAN_CTRL_KIND_IPV4_CTRL 4
#define WAN_CTRL_KIND_IPV6_CTRL 5

/* Wire header preceding the raw frame bytes in `wan_ctrl_ringbuf`.
 * Keep layout in exact sync with `WanCtrlEventHdr` in
 * `landscape-ebpf/src/chain/wan_ctrl.rs`.
 */
struct wan_ctrl_event_hdr {
    u32 ifindex;
    u16 vid1;       /* single VLAN ID or QinQ outer S-VID (0 if untagged) */
    u16 vid2;       /* QinQ inner C-VID (0 if not QinQ) */
    u8 vlan_layers; /* 0 = untagged, 1 = 802.1Q, 2 = QinQ */
    u8 kind;        /* WAN_CTRL_KIND_* */
    u16 l3_offset;  /* byte offset of inner L3/PPPoE payload in `data` */
    u32 pkt_len;    /* bytes of frame data following this header */
};

struct wan_ctrl_event {
    struct wan_ctrl_event_hdr hdr;
    u8 data[WAN_CTRL_MAX_PKT_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} wan_ctrl_ringbuf SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct wan_ctrl_event);
} wan_ctrl_scratch SEC(".maps");

static __noinline __attribute__((unused)) void __wan_ctrl_emit_xdp(struct xdp_md *ctx, u32 vids,
                                                                   u32 meta) {
    u32 zero = 0;
    struct wan_ctrl_event *ev = bpf_map_lookup_elem(&wan_ctrl_scratch, &zero);
    if (!ev) return;

    u64 frame_len = (u64)((long)ctx->data_end - (long)ctx->data);
    if (frame_len == 0) return;

    u64 copy_len = frame_len > WAN_CTRL_MAX_PKT_LEN ? WAN_CTRL_MAX_PKT_LEN : frame_len;
    barrier_var(copy_len);
    if (copy_len < 1 || copy_len > WAN_CTRL_MAX_PKT_LEN) return;

    if (bpf_xdp_load_bytes(ctx, 0, ev->data, copy_len) < 0) return;

    ev->hdr.ifindex = ctx->ingress_ifindex;
    ev->hdr.vid1 = (u16)(vids >> 16);
    ev->hdr.vid2 = (u16)(vids & 0xffff);
    ev->hdr.vlan_layers = (u8)(meta >> 24);
    ev->hdr.kind = (u8)((meta >> 16) & 0xff);
    ev->hdr.l3_offset = (u16)(meta & 0xffff);
    ev->hdr.pkt_len = (u32)copy_len;

    u64 total = sizeof(ev->hdr) + copy_len;
    barrier_var(total);
    if (total < sizeof(ev->hdr) || total > sizeof(*ev)) return;
    bpf_ringbuf_output(&wan_ctrl_ringbuf, ev, total, 0);
}

static __always_inline void wan_ctrl_emit_xdp(struct xdp_md *ctx, u8 vlan_layers, u16 vid1,
                                              u16 vid2, u16 l3_offset, u8 kind) {
    u32 vids = ((u32)vid1 << 16) | (u32)vid2;
    u32 meta = ((u32)vlan_layers << 24) | ((u32)kind << 16) | (u32)l3_offset;
    __wan_ctrl_emit_xdp(ctx, vids, meta);
}

static __noinline __attribute__((unused)) void __wan_ctrl_emit_tc(struct __sk_buff *skb, u32 vids,
                                                                  u32 meta) {
    u32 zero = 0;
    struct wan_ctrl_event *ev = bpf_map_lookup_elem(&wan_ctrl_scratch, &zero);
    if (!ev) return;

    u64 frame_len = skb->len;
    if (frame_len == 0) return;

    u64 copy_len = frame_len > WAN_CTRL_MAX_PKT_LEN ? WAN_CTRL_MAX_PKT_LEN : frame_len;
    barrier_var(copy_len);
    if (copy_len < 1 || copy_len > WAN_CTRL_MAX_PKT_LEN) return;

    if (bpf_skb_load_bytes(skb, 0, ev->data, copy_len) < 0) return;

    ev->hdr.ifindex = skb->ifindex;
    ev->hdr.vid1 = (u16)(vids >> 16);
    ev->hdr.vid2 = (u16)(vids & 0xffff);
    ev->hdr.vlan_layers = (u8)(meta >> 24);
    ev->hdr.kind = (u8)((meta >> 16) & 0xff);
    ev->hdr.l3_offset = (u16)(meta & 0xffff);
    ev->hdr.pkt_len = (u32)copy_len;

    u64 total = sizeof(ev->hdr) + copy_len;
    barrier_var(total);
    if (total < sizeof(ev->hdr) || total > sizeof(*ev)) return;
    bpf_ringbuf_output(&wan_ctrl_ringbuf, ev, total, 0);
}

static __always_inline void wan_ctrl_emit_tc(struct __sk_buff *skb, u8 vlan_layers, u16 vid1,
                                             u16 vid2, u16 l3_offset, u8 kind) {
    u32 vids = ((u32)vid1 << 16) | (u32)vid2;
    u32 meta = ((u32)vlan_layers << 24) | ((u32)kind << 16) | (u32)l3_offset;
    __wan_ctrl_emit_tc(skb, vids, meta);
}

#endif /* __LD_MAP_WAN_CTRL_H__ */
