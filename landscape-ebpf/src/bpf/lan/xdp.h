#ifndef __LD_LAN_XDP_H__
#define __LD_LAN_XDP_H__

#include "chain/xdp_meta.h"

#define XDP_LAN_SLOT_V4 0
#define XDP_LAN_SLOT_V6 1

// Private to the member -> route tail call. Reuse these same 12 bytes for
// the WAN pipeline, or grow them to 24 bytes for a TC handoff.
struct xdp_lan_ingress {
    u32 svi_ifindex;
    u16 lan_vid;
    u8 tagged;
    u8 tagged_member;
    u32 pad;
};
_Static_assert(sizeof(struct xdp_lan_ingress) == sizeof(struct xdp_pipe_meta),
               "LAN and WAN metadata must share the same headroom");

#endif
