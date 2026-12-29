// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host ASan+UBSan regression test for QcomXhciPoll.h (USB mouse secondary-timer flood, sticky IMAN.IP, iso gating, U3 cooldown).
// Build: clang++ -std=c++17 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -I. test_xhci_poll.cpp -o /tmp/test_xhci_poll && /tmp/test_xhci_poll
#include "QcomXhciPoll.h"
#include <assert.h>
#include <stddef.h>
#include <stdio.h>

static uint32_t run_drain_loop(const uint64_t *erdp_seq, size_t seq_len, uint32_t iman_sticky, uint32_t *out_drains) {
    uint64_t pass_before = erdp_seq[0];
    uint32_t calls = 0u;
    uint32_t drains = 0u;
    for (uint32_t pass = 0u; pass < 16u; ++pass) {
        ++calls;
        const size_t idx = (pass + 1u < seq_len) ? (pass + 1u) : (seq_len - 1u);
        const uint64_t pass_after = erdp_seq[idx];
        (void)iman_sticky; // Old code kept spinning when (iman_sticky & 1u) != 0.
        if (!qcom_xhci_erdp_moved(pass_before, pass_after)) break;
        ++drains;
        pass_before = pass_after;
    }
    if (out_drains) *out_drains = drains;
    return calls;
}

int main(void) {
    // 1. Poll clamping defaults and bounds
    assert(qcom_xhci_clamp_poll_us(0u) == 1000u);
    assert(qcom_xhci_clamp_poll_us(10u) == 100u);
    assert(qcom_xhci_clamp_poll_us(100u) == 100u);
    assert(qcom_xhci_clamp_poll_us(250u) == 250u);
    assert(qcom_xhci_clamp_poll_us(1000u) == 1000u);
    assert(qcom_xhci_clamp_poll_us(9999u) == 4000u);

    // 2. Simulate 100 ms of continuous 1 kHz USB mouse doorbell traffic (1 tick = 1 us)
    const uint64_t idle_window = 20000ull; // 20 ms
    uint64_t now = 1000ull;
    uint64_t last_db = 1000ull;
    uint64_t last_act = 0ull;
    uint32_t polls_new = 0u;
    while (now < 101000ull) {
        if ((now % 1000ull) == 0ull) last_db = now; // mouse report every 1 ms
        const uint32_t step = qcom_xhci_next_poll_us(now, last_act, last_db, idle_window, 1000u);
        assert(step == 1000u);
        now += step;
        ++polls_new;
    }
    // At 1000 us cadence over 100 ms => exactly 100 polls (vs 1000 polls at the old 100 us storm rate).
    assert(polls_new == 100u);

    // Custom A/B override usb-sec-poll-us=250 honored
    assert(qcom_xhci_next_poll_us(1500ull, 0ull, 1000ull, idle_window, 250u) == 250u);

    // Idle after 20 ms drops back to 4000 us (4 ms)
    assert(qcom_xhci_next_poll_us(21000ull, 0ull, 1000ull, idle_window, 1000u) == 4000u);
    assert(qcom_xhci_next_poll_us(50000ull, 0ull, 0ull, idle_window, 1000u) == 4000u);

    // 3. Sticky IMAN.IP=1 with zero ERDP movement must exit after 1 pass (NOT spin 16 passes!)
    const uint64_t stuck_seq[] = { 0x10000000ull, 0x10000000ull };
    uint32_t drains = 99u;
    const uint32_t stuck_calls = run_drain_loop(stuck_seq, 2, 1u, &drains);
    assert(stuck_calls == 1u);
    assert(drains == 0u);

    // EHB bit flip (low 4 bits) alone is NOT ERDP movement
    const uint64_t ehb_only[] = { 0x10000000ull, 0x10000008ull };
    assert(run_drain_loop(ehb_only, 2, 1u, &drains) == 1u && drains == 0u);

    // Real burst of 5 events drains all 5 and stops cleanly on pass 6
    const uint64_t burst_seq[] = {
        0x10000000ull, 0x10000010ull, 0x10000020ull,
        0x10000030ull, 0x10000040ull, 0x10000050ull,
        0x10000050ull,
    };
    const uint32_t burst_calls = run_drain_loop(burst_seq, 7, 1u, &drains);
    assert(burst_calls == 6u);
    assert(drains == 5u);

    // 4. Isochronous interrupter gating
    assert(!qcom_xhci_should_service_iso(false, 1u, 0x2000ull, 0x2010ull));
    assert(!qcom_xhci_should_service_iso(true, 0u, 0x2000ull, 0x2000ull));
    assert(!qcom_xhci_should_service_iso(true, 2u, 0x2000ull, 0x2008ull)); // IE=1, IP=0, low bits only
    assert(qcom_xhci_should_service_iso(true, 1u, 0x2000ull, 0x2000ull));  // IP=1
    assert(qcom_xhci_should_service_iso(true, 0u, 0x2000ull, 0x2010ull));  // ERDP moved

    // 5. U3 guard cooldown: 100 doorbells inside 1 ms trigger at most 1 guard (not 100 * 200 us = 20 ms spin!)
    const uint64_t cooldown = QCOM_XHCI_U3_GUARD_COOLDOWN_NS;
    uint64_t last_guard = 0ull;
    uint32_t fired = 0u;
    for (uint64_t i = 0; i < 100; ++i) {
        const uint64_t t = 50000000ull + i * 10000ull; // every 10 us for 1 ms
        if (qcom_xhci_should_run_u3_guard(t, last_guard, cooldown)) {
            last_guard = t;
            ++fired;
        }
    }
    assert(fired == 1u);
    assert(!qcom_xhci_should_run_u3_guard(50000000ull + cooldown - 1ull, last_guard, cooldown));
    assert(qcom_xhci_should_run_u3_guard(50000000ull + cooldown, last_guard, cooldown));

    puts("PASS test_xhci_poll: poll clamp, 1 kHz mouse 10x reduction, sticky IMAN.IP break, iso gating, U3 cooldown");
    return 0;
}
