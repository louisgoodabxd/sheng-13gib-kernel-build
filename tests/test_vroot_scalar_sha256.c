/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * Host verification test for the pure-scalar SHA-256 implementation in
 * VerifiedRoot's XNU adapter (adapters/xnu_crypto.c).
 *
 * Compile from the workspace root containing UniXNU/:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-parameter \
 *      -DVR_XNU_SHA256_HOST_TEST -I . tests/test_vroot_scalar_sha256.c \
 *      -o test_vroot_scalar_sha256
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef VR_XNU_SHA256_HOST_TEST
#define VR_XNU_SHA256_HOST_TEST 1
#endif
#include "UniXNU/kits/VerifiedRoot/adapters/xnu_crypto.c"

struct test_vector {
    const char *name;
    const void *data;
    size_t length;
    const char *expected;
};

static void hex_encode(const uint8_t digest[32], char out[65]) {
    static const char digits[] = "0123456789abcdef";
    for (unsigned i = 0; i < 32; ++i) {
        out[i * 2] = digits[(digest[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = digits[digest[i] & 0x0fu];
    }
    out[64] = '\0';
}

static int check_vector(const struct test_vector *v) {
    uint8_t guarded[40];
    uint8_t *const out = guarded + 4;
    char got[65];
    memset(guarded, 0xa5, sizeof(guarded));
    const int rc = hash(v->data, v->length, out);
    if (rc != 1) {
        printf("FAIL %s: hash() returned %d\n", v->name, rc);
        return 0;
    }
    for (unsigned i = 0; i < 4; ++i) {
        if (guarded[i] != 0xa5) {
            printf("FAIL %s: wrote before output buffer\n", v->name);
            return 0;
        }
    }
    for (unsigned i = 36; i < 40; ++i) {
        if (guarded[i] != 0xa5) {
            printf("FAIL %s: wrote past output buffer\n", v->name);
            return 0;
        }
    }
    hex_encode(out, got);
    if (strcmp(got, v->expected) != 0) {
        printf("FAIL %s (len=%zu)\n  expected %s\n  got      %s\n",
               v->name, v->length, v->expected, got);
        return 0;
    }
    printf("PASS %-16s len=%-8zu %s\n", v->name, v->length, got);
    return 1;
}

static void fill_pattern(uint8_t *buf, size_t n) {
    uint32_t x = 0x12345678u;
    for (size_t i = 0; i < n; ++i) {
        x = x * 1664525u + 1013904223u;
        buf[i] = (uint8_t)(x >> 24);
    }
}

int main(void) {
    int passed = 0;
    int failed = 0;

    static const char abc[] = "abc";
    static const char two_block[] =
        "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const char empty_expected[] =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    const struct test_vector fixed[] = {
        {"empty(NULL)", NULL, 0, empty_expected},
        {"abc", abc, 3,
         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"two_block", two_block, 56,
         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
    };
    for (size_t i = 0; i < sizeof(fixed) / sizeof(fixed[0]); ++i) {
        if (check_vector(&fixed[i])) ++passed;
        else ++failed;
    }

    const size_t max_length = (size_t)4 * 1024 * 1024 + 117;
    uint8_t *const buf = (uint8_t *)malloc(max_length);
    if (!buf) {
        printf("FAIL: malloc(%zu) failed\n", max_length);
        return 1;
    }
    fill_pattern(buf, max_length);

    const struct test_vector patterned[] = {
        {"empty(non-NULL)", buf, 0, empty_expected},
        {"len55", buf, 55,
         "13eb4480c03a102020e430341f50315f7ab0e2eab3a84c8c630e019c8baa68a0"},
        {"len56", buf, 56,
         "95879a336f9ac08995bd30220a50c60710b5e5712314c357dae0375596e7cdc7"},
        {"len63", buf, 63,
         "0fd92b28d7de02f75f5c140ffe00bc834a2911c50841b1d734868d30d17013be"},
        {"len64", buf, 64,
         "8509136a1d80b20158213ca1508c046646abdf827af2fc1f4023e557cb59ef61"},
        {"len65", buf, 65,
         "28ae167bf703e3582d77be270a09fd3b8c250a3125adc3b3b30ee4a883685ab1"},
        {"len112", buf, 112,
         "8bb20cd43a5340450eb131b40039934356efa5ca5ed27ff025a66af4833b2b44"},
        {"len4096", buf, 4096,
         "ae7f9d581c3caa0aefc9f00692563be4473478784d88a9a026d5377fea0efd8d"},
        {"len8192", buf, 8192,
         "b2ae19660f6cc3ba021156e1e34c728d293ea445ada8ed72acd4d31d8499d668"},
        {"len4MiB+117", buf, max_length,
         "69fa590876b947e986f612aab62f1069e64cbfbaa187c579662aa9597b2dd839"},
    };
    for (size_t i = 0; i < sizeof(patterned) / sizeof(patterned[0]); ++i) {
        if (check_vector(&patterned[i])) ++passed;
        else ++failed;
    }

    uint8_t first[32], second[32];
    const int rc1 = hash(buf, 4096, first);
    const int rc2 = hash(buf, 4096, second);
    if (rc1 == 1 && rc2 == 1 && memcmp(first, second, sizeof(first)) == 0) {
        printf("PASS repeat-call determinism\n");
        ++passed;
    } else {
        printf("FAIL repeat-call determinism (rc1=%d rc2=%d)\n", rc1, rc2);
        ++failed;
    }

    free(buf);
    printf("%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
