// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure, freestanding policy helpers for QcomDwc3Xhci secondary interrupter polling and U3 guard rate limiting.
#ifndef QCOM_XHCI_POLL_H
#define QCOM_XHCI_POLL_H

#include <stdint.h>

static constexpr uint32_t QCOM_XHCI_SEC_POLL_DEFAULT_US = 1000u;
static constexpr uint32_t QCOM_XHCI_SEC_POLL_MIN_US = 100u;
static constexpr uint32_t QCOM_XHCI_SEC_POLL_MAX_US = 4000u;
static constexpr uint32_t QCOM_XHCI_SEC_IDLE_POLL_MS = 4u;
static constexpr uint64_t QCOM_XHCI_U3_GUARD_COOLDOWN_NS = 10000000ULL; // 10 ms

static inline uint32_t qcom_xhci_clamp_poll_us(uint32_t requested_us) {
    if (requested_us == 0u) return QCOM_XHCI_SEC_POLL_DEFAULT_US;
    if (requested_us < QCOM_XHCI_SEC_POLL_MIN_US) return QCOM_XHCI_SEC_POLL_MIN_US;
    if (requested_us > QCOM_XHCI_SEC_POLL_MAX_US) return QCOM_XHCI_SEC_POLL_MAX_US;
    return requested_us;
}

static inline uint32_t qcom_xhci_next_poll_us(
    uint64_t now_abs,
    uint64_t last_activity_abs,
    uint64_t last_doorbell_abs,
    uint64_t idle_window_abs,
    uint32_t fast_poll_us
) {
    const uint64_t latest = (last_doorbell_abs > last_activity_abs) ? last_doorbell_abs : last_activity_abs;
    const bool fast = (latest != 0ull) && (now_abs >= latest) && ((now_abs - latest) < idle_window_abs);
    if (fast) return qcom_xhci_clamp_poll_us(fast_poll_us);
    return QCOM_XHCI_SEC_IDLE_POLL_MS * 1000u;
}

// Drain loop continues ONLY when AppleUSBXHCI::ioInterrupt() actually moved ERDP.
// Prevents a 16-pass synchronous livelock on every timer tick when IMAN.IP stays stuck at 1.
static inline bool qcom_xhci_erdp_moved(uint64_t before_erdp, uint64_t after_erdp) {
    return ((before_erdp ^ after_erdp) & ~15ull) != 0ull;
}

// Service interrupter 2 (isochronous) only when IMAN.IP is asserted or its ERDP actually moved.
static inline bool qcom_xhci_should_service_iso(
    bool iso_ready,
    uint32_t iso_iman,
    uint64_t last_seen_erdp,
    uint64_t cur_erdp
) {
    if (!iso_ready) return false;
    if ((iso_iman & 1u) != 0u) return true;
    return qcom_xhci_erdp_moved(last_seen_erdp, cur_erdp);
}

// Rate-limit the U3 port recovery write + IODelay(200) inside ringDoorbell().
static inline bool qcom_xhci_should_run_u3_guard(
    uint64_t now_abs,
    uint64_t last_guard_abs,
    uint64_t cooldown_abs
) {
    if (last_guard_abs == 0ull || now_abs < last_guard_abs) return true;
    return (now_abs - last_guard_abs) >= cooldown_abs;
}

#endif // QCOM_XHCI_POLL_H
