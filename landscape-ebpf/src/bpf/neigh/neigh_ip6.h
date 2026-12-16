#ifndef __LD_IP_NEIGH6_H__
#define __LD_IP_NEIGH6_H__
#include "neigh/vmac.h"

struct vmac6_key {
    struct in6_addr addr;
    u32 ifindex;  // L3 device owning the neighbour
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct vmac6_key);
    __type(value, struct vmac_value);
    __uint(max_entries, 4096);
} ip6_vmac SEC(".maps");

#endif
