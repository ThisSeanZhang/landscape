/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LAND_DPI_TYPES_H
#define LAND_DPI_TYPES_H

#include <vmlinux.h>

/*
 * Per-connection DPI sampler state embedded in the NAT CT value.
 * Kept in its own header so CT users that never sample (XDP NAT) do not pull
 * in the sample ringbuf / rodata from `dpi_sample.h`.
 */

/* `isn` holds the originator's TCP initial sequence number. */
#define DPI_CT_HAS_ISN 0x01U

/* `pkts` value once sampling is over for this CT (checked by NAT call sites
 * before touching any packet header). */
#define DPI_CT_DONE 0xffU

struct dpi_ct_state {
    __u32 isn;  /* originator TCP ISN (valid when DPI_CT_HAS_ISN) */
    __u8 pkts;  /* samples emitted; DPI_CT_DONE = sampling finished */
    __u8 flags; /* DPI_CT_* */
    __u8 seen;  /* originator packets inspected (bounds header reads) */
    __u8 _pad;
};

_Static_assert(sizeof(struct dpi_ct_state) == 8, "dpi_ct_state must be 8 bytes");

/* Cheap pre-check for call sites: no packet access. */
static __always_inline bool dpi_ct_sampling(const struct dpi_ct_state *st) {
    return st->pkts != DPI_CT_DONE;
}

#endif /* LAND_DPI_TYPES_H */
