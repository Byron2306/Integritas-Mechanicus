#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define ARDA_QUORUM_ABI_VERSION 1U
#define FOEDUS_ABSOLUTE_DENY_MASK 0x2f800U
#define FOEDUS_EFFECT_NET_EGRESS_MODEL (1U << 18)

struct arda_quorum_state_v1 {
    uint64_t updated_boottime_ns;
    uint64_t expires_boottime_ns;
    uint64_t active_generation;
    uint64_t boot_id_lo;
    uint64_t boot_id_hi;
    uint32_t abi_version;
    uint32_t quorum_ok;
    uint32_t approvals_count;
    uint32_t max_vote_age_s;
};

_Static_assert(sizeof(struct arda_quorum_state_v1) == 56, "arda_quorum_state_v1 must be 56 bytes");
_Static_assert((FOEDUS_EFFECT_NET_EGRESS_MODEL & FOEDUS_ABSOLUTE_DENY_MASK) == 0, "no deny mask collision");

int verify_quorum_state_bytes(const uint8_t *buf, size_t len,
                              uint64_t now_ns, uint64_t expected_gen,
                              uint64_t host_boot_lo, uint64_t host_boot_hi) {
    if (!buf || len != 56) return -1;
    struct arda_quorum_state_v1 st;
    memcpy(&st, buf, 56);
    if (st.abi_version != ARDA_QUORUM_ABI_VERSION) return -2;
    if (st.quorum_ok != 1U) return -3;
    if (st.approvals_count < 2U) return -4;
    if (st.active_generation == 0 || st.active_generation != expected_gen) return -5;
    if (st.boot_id_lo != host_boot_lo || st.boot_id_hi != host_boot_hi) return -6;
    if (now_ns >= st.expires_boottime_ns || st.updated_boottime_ns > now_ns) return -7;
    return 0;
}
