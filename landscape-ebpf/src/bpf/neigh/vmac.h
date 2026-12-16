#ifndef __LD_VMAC_H__
#define __LD_VMAC_H__
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

// The first 14 bytes starting at mac form an Ethernet header for hairpin replies.
// The key selects the logical interface. Zero member_ifindex means use its SVI.
#define LD_MAC_SOURCE_NEIGH 0
#define LD_MAC_SOURCE_DAD 1
#define LD_MAC_SOURCE_TC 2
#define LD_MAC_SOURCE_SERVICE 3

struct vmac_value {
    u32 member_ifindex;
    u8 mac[6];
    u8 dev_mac[6];
    __be16 proto;
    u8 sourced;
    u8 tagged;
    // Monotonic seconds + 1. Zero means no time limit on the binding
    // or an exit supplied by the FDB, which must be withdrawn on deletion.
    u32 binding_sec;
    u32 member_sec;
};
#endif
