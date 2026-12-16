#ifndef __LD_IP_NEIGH4_H__
#define __LD_IP_NEIGH4_H__
#include "neigh/vmac.h"

struct vmac4_key {
    __be32 addr;
    u32 ifindex;  // L3 device owning the neighbour
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct vmac4_key);
    __type(value, struct vmac_value);
    __uint(max_entries, 4096);
} ip4_vmac SEC(".maps");

#endif
