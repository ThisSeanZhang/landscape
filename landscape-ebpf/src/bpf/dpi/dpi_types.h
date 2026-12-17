/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LAND_DPI_TYPES_H
#define LAND_DPI_TYPES_H

#include <vmlinux.h>

/*
 * Per-connection DPI sampler state and load-time enable knob shared by TC
 * and XDP NAT4. Kept in its own header so CT users that never emit samples
 * (XDP NAT) do not pull in the sample ringbuf from `dpi_sample.h`.
 */
const volatile bool dpi_enabled = false;

/*
 * One atomic word shared by TC and XDP. From low to high: ISN (32),
 * anchored (1), samples (3), inspections (5), WAN opener on reopen (1),
 * generation (22). Commit against the pre-advance snapshot before emission.
 * The CT itself is private to a paired TC/XDP load.
 */
struct dpi_ct_state {
    __u64 word;
};

#define DPI_CT_HAS_ISN (1ULL << 32)
#define DPI_CT_PKT_SHIFT 33
#define DPI_CT_DONE 7ULL
#define DPI_CT_SEEN_SHIFT 36
#define DPI_CT_WAN (1ULL << 41)
#define DPI_CT_GEN_SHIFT 42
#define DPI_CT_GEN_MAX ((1ULL << (64 - DPI_CT_GEN_SHIFT)) - 1)

static __always_inline __u64 dpi_snapshot(const struct dpi_ct_state *st) {
    return *(const volatile __u64 *)&st->word;
}

static __always_inline __u8 dpi_packets(__u64 word) {
    return (word >> DPI_CT_PKT_SHIFT) & DPI_CT_DONE;
}

/* A static WAN-created CT can later be reopened from the LAN. Its
 * original accounting direction stays immutable. */
static __always_inline bool dpi_from_wan(__u64 word, bool created_from_wan) {
    return (word >> DPI_CT_GEN_SHIFT) ? (word & DPI_CT_WAN) != 0 : created_from_wan;
}

/* Only the winner of the TCP reopen CAS calls this. Never wrap into a
 * previous stream key, even for a pathological, indefinitely reused CT. */
static __always_inline __u64 dpi_reopen(struct dpi_ct_state *st, bool from_wan) {
    __u64 gen = dpi_snapshot(st) >> DPI_CT_GEN_SHIFT;
    __u64 next = gen == DPI_CT_GEN_MAX ? ~0ULL : (gen + 1) << DPI_CT_GEN_SHIFT;
    if (from_wan) next |= DPI_CT_WAN;
    __sync_lock_test_and_set(&st->word, next);
    return next;
}

#endif /* LAND_DPI_TYPES_H */
