// SPDX-License-Identifier: GPL-2.0-or-later
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include "nat_v4/tc_nat4.h"

#ifndef EBUSY
#define EBUSY 16
#endif

char LICENSE[] SEC("license") = "GPL";

struct napt_ct_timer_test_input {
    struct napt_ct_key key;
    __u64 observed_state_ref;
    __u8 force_queue_push_fail;
    __u8 pad[7];
};

struct napt_ct_timer_test_result {
    __u32 action;
    __s32 queue_push_ret;
    __u64 next_timeout;
    __u8 timer_exists;
    __u8 lan_exists;
    __u8 wan_exists;
    __u8 kind;
    __u64 state_ref;
    __u64 status;
    __u64 tcp_flags;
    __u32 gen;
    __u32 external_port;
};

struct napt_ct_advance_test_input {
    struct napt_ct_key key;
    __u8 tcp_phase;
    __u8 gress;
    __u8 pad[2];
};

struct napt_ct_resolve_test_input {
    struct napt_ct_key key;
    __u32 gen;
    __u8 kind;
    __u8 pad[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct napt_ct_timer_test_input);
    __uint(max_entries, 1);
} napt_ct_timer_test_input SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct napt_ct_timer_test_result);
    __uint(max_entries, 1);
} napt_ct_timer_test_result SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct napt_ct_advance_test_input);
    __uint(max_entries, 1);
} napt_ct_advance_test_input SEC(".maps");

static __always_inline struct napt_ct_timer_test_result *napt_test_result(void) {
    __u32 index = 0;
    return bpf_map_lookup_elem(&napt_ct_timer_test_result, &index);
}

SEC("tc")
int napt_ct_start_timer_test(struct __sk_buff *skb) {
    (void)skb;
    __u32 index = 0;
    struct napt_ct_timer_test_input *input = bpf_map_lookup_elem(&napt_ct_timer_test_input, &index);
    if (!input) return TC_ACT_SHOT;
    struct napt_ct_value *ct = bpf_map_lookup_elem(&napt_ct, &input->key);
    if (!ct || napt_ct_timer_init(ct) != 0) return TC_ACT_SHOT;
    return napt_ct_timer_start(ct, 0) ? TC_ACT_OK : TC_ACT_SHOT;
}

SEC("tc")
int napt_ct_packet_wakeup_test(struct __sk_buff *skb) {
    (void)skb;
    __u32 index = 0;
    struct napt_ct_advance_test_input *input =
        bpf_map_lookup_elem(&napt_ct_advance_test_input, &index);
    if (!input) return TC_ACT_SHOT;
    struct napt_ct_value *ct = bpf_map_lookup_elem(&napt_ct, &input->key);
    if (!ct) return TC_ACT_SHOT;
    /* Reusing an existing CT returns -EBUSY (-16) once its bpf_timer is initialized. */
    long init_ret = bpf_timer_init(&ct->timer, &napt_ct, 0);
    if (init_ret != 0 && init_ret != -EBUSY) return TC_ACT_SHOT;
    /* bpf_timer_cancel() clears callback_fn; always re-bind before running the test. */
    if (bpf_timer_set_callback(&ct->timer, napt_ct_timer_cb) != 0) return TC_ACT_SHOT;
    if (napt_ct_advance_pkt(input->key.proto, input->tcp_phase, input->gress, ct) != TC_ACT_OK)
        return TC_ACT_SHOT;
    /* The timer started disarmed. Used for non-arming and 1s re-arm checks
     * where bpf_timer_cancel() does not race with a 1us closing timer. */
    return bpf_timer_cancel(&ct->timer);
}

SEC("tc")
int napt_ct_packet_arm_test(struct __sk_buff *skb) {
    (void)skb;
    __u32 index = 0;
    struct napt_ct_advance_test_input *input =
        bpf_map_lookup_elem(&napt_ct_advance_test_input, &index);
    if (!input) return TC_ACT_SHOT;
    struct napt_ct_value *ct = bpf_map_lookup_elem(&napt_ct, &input->key);
    if (!ct) return TC_ACT_SHOT;
    long init_ret = bpf_timer_init(&ct->timer, &napt_ct, 0);
    if (init_ret != 0 && init_ret != -EBUSY) return TC_ACT_SHOT;
    if (bpf_timer_set_callback(&ct->timer, napt_ct_timer_cb) != 0) return TC_ACT_SHOT;
    if (napt_ct_advance_pkt(input->key.proto, input->tcp_phase, input->gress, ct) != TC_ACT_OK)
        return TC_ACT_SHOT;
    /* Leave the armed timer running so callers verify callback execution directly. */
    return TC_ACT_OK;
}

SEC("tc")
int napt_ct_rearm_idle_timer_test(struct __sk_buff *skb) {
    (void)skb;
    __u32 index = 0;
    struct napt_ct_timer_test_input *input = bpf_map_lookup_elem(&napt_ct_timer_test_input, &index);
    if (!input) return TC_ACT_SHOT;
    struct napt_ct_value *ct = bpf_map_lookup_elem(&napt_ct, &input->key);
    if (!ct) return TC_ACT_SHOT;
    /* Resume an idle callback that selected its timeout just before the closing packet. */
    if (ct->status == NAPT_CT_ACTIVE) napt_ct_timer_start(ct, NAPT_TCP_TIMEOUT_NS);
    return TC_ACT_OK;
}

SEC("tc")
int napt_ct_timer_step_test(struct __sk_buff *skb) {
    (void)skb;
    __u32 index = 0;
    struct napt_ct_timer_test_input *input = bpf_map_lookup_elem(&napt_ct_timer_test_input, &index);
    struct napt_ct_timer_test_result *result = napt_test_result();

    if (!input || !result) return TC_ACT_SHOT;

    __builtin_memset(result, 0, sizeof(*result));
    result->queue_push_ret = -2;

    struct napt_ct_value *value = bpf_map_lookup_elem(&napt_ct, &input->key);
    if (!value) return TC_ACT_OK;

    __u32 external_port = value->external_port;
    __u32 gen = value->from_wan_gen;
    int queue_push_ret = -2;
    __u64 next_timeout = 0;

    if (input->observed_state_ref) {
        /* Resume a release after another CT has changed the shared reference count. */
        struct napt_from_wan_value *wan = napt_wan_lookup(input->key.proto, external_port);
        if (value->status != NAPT_CT_RELEASE_REF || !wan || wan->generation != gen ||
            wan->kind != NAPT_MAPPING_DYNAMIC)
            return TC_ACT_SHOT;
        result->action =
            napt_ct_release_ref(&input->key, value, wan, input->observed_state_ref, &next_timeout);
    } else {
        result->action = napt_ct_timer_step(&input->key, value, input->force_queue_push_fail,
                                            &queue_push_ret, &next_timeout);
    }
    result->queue_push_ret = queue_push_ret;
    result->next_timeout = next_timeout;
    result->external_port = external_port;
    result->gen = gen;

    value = bpf_map_lookup_elem(&napt_ct, &input->key);
    result->timer_exists = value ? 1 : 0;
    if (value) {
        result->status = value->status;
        result->tcp_flags = value->tcp_flags;
    }

    struct napt_from_lan_value *lan =
        napt_lan_lookup(input->key.internal_addr, input->key.internal_port, input->key.proto);
    result->lan_exists = lan ? 1 : 0;

    struct napt_from_wan_value *wan = napt_wan_lookup(input->key.proto, external_port);
    result->wan_exists = wan ? 1 : 0;
    if (wan) {
        result->kind = wan->kind;
        result->state_ref = wan->state_ref;
        result->gen = wan->generation;
    }

    return TC_ACT_OK;
}

SEC("tc")
int napt_ct_advance_test(struct __sk_buff *skb) {
    (void)skb;
    __u32 index = 0;
    struct napt_ct_advance_test_input *input =
        bpf_map_lookup_elem(&napt_ct_advance_test_input, &index);
    struct napt_ct_timer_test_result *result = napt_test_result();

    if (!input || !result) return TC_ACT_SHOT;

    __builtin_memset(result, 0, sizeof(*result));

    struct napt_ct_value *value = bpf_map_lookup_elem(&napt_ct, &input->key);
    if (!value) return TC_ACT_SHOT;

    struct tc_nat_view view = {};
    view.l4_protocol = input->key.proto;
    view.tcp_phase = input->tcp_phase;

    result->action = napt_ct_advance(&view, input->gress, value);
    result->status = value->status;
    result->tcp_flags = value->tcp_flags;
    result->timer_exists = 1;
    return TC_ACT_OK;
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct napt_ct_resolve_test_input);
    __uint(max_entries, 1);
} napt_ct_resolve_test_input SEC(".maps");

SEC("tc")
int napt_ct_resolve_test(struct __sk_buff *skb) {
    (void)skb;
    __u32 index = 0;
    struct napt_ct_resolve_test_input *input =
        bpf_map_lookup_elem(&napt_ct_resolve_test_input, &index);
    struct napt_ct_timer_test_result *result = napt_test_result();

    if (!input || !result) return TC_ACT_SHOT;

    __builtin_memset(result, 0, sizeof(*result));

    struct napt_from_wan_value mapping = {};
    mapping.kind = input->kind;
    mapping.generation = input->gen;

    struct napt_ct_value *value = 0;
    int ret = napt_ct_resolve(&input->key, &mapping, &value);
    result->action = ret == 0 ? 1 : 0;

    value = bpf_map_lookup_elem(&napt_ct, &input->key);
    result->timer_exists = value ? 1 : 0;
    if (value) {
        result->status = value->status;
        result->gen = value->from_wan_gen;
    }
    return TC_ACT_OK;
}
