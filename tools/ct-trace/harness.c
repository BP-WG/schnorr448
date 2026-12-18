/*
 * Bare-metal constant-time trace harness for libschnorr448 (`zig build ct-check`).
 *
 * Executes every function of `include/schnorr448.h` with N_SECRETS varied secrets
 * and edge-case inputs while keeping all input/output pointers at fixed global
 * addresses. Between `ct_trace_begin()` and `ct_trace_end()`, the QEMU TCG plugin
 * (`cttrace.c`) hashes every executed instruction address and every memory access
 * (virtual address, load/store, size).
 */
#include <stddef.h>
#include <stdint.h>

#include "ct_marker.h"
#include "decaf448.h"
#include "schnorr448.h"

void plat_puts(const char *s);
void plat_exit(void);

int ct_zig_keypair_tweak(uint8_t *out_sk, uint8_t *out_pk, const uint8_t *sk, const uint8_t *tweak);
int ct_zig_bip32_zeroize(uint8_t *out_pk, uint8_t *out_tweak, const uint8_t *seed_ptr, size_t seed_len, uint32_t normal_idx);
int ct_zig_order_and_sort_pubkeys(uint8_t *out_lo, uint8_t *out_hi, uint8_t (*pubkeys_ptr)[56], size_t count);

#if defined(CT_HOST)
#define ct_trace_begin() ((void)0)
#define ct_trace_end() ((void)0)
#else
#if defined(__x86_64__)
#define CT_MARKER CT_MARKER_X86_64
#elif defined(__aarch64__)
#define CT_MARKER CT_MARKER_AARCH64
#elif defined(__arm__)
#define CT_MARKER CT_MARKER_CORTEX_M
#elif defined(__riscv) && __riscv_xlen == 64
#define CT_MARKER CT_MARKER_RISCV64
#else
#error "no trace marker defined for this target (see ct_marker.h)"
#endif
#define ct_trace_begin() (*(volatile uint32_t *)(uintptr_t)CT_MARKER = 1)
#define ct_trace_end() (*(volatile uint32_t *)(uintptr_t)(CT_MARKER + CT_MARKER_END_OFFSET) = 1)
#endif

#define N_SECRETS 12
#define SORT_LEN  5

/* ---- fixed global staging buffers (addresses never depend on secret index) ---- */
static decaf448_seckey_t g_sk;
static decaf448_pubkey_t g_pk, g_aggpk;
static decaf448_pubkey_t g_pks[SORT_LEN];
static decaf448_tweak_t g_tw, g_out_tw;
static schnorr448_digest_t g_digest;
static schnorr448_aux_rand_t g_aux;
static schnorr448_sig_t g_sig, g_out_sig;
static uint8_t g_seed[32];
static schnorr448_xprv_t g_xprv, g_out_xprv;
static schnorr448_xpub_t g_xpub, g_out_xpub;
static uint32_t g_index;
static uint64_t g_counter;
static schnorr448_musig2_keyagg_ctx_t g_ctx, g_out_ctx;
static schnorr448_musig2_session_rand_t g_rand;
static schnorr448_musig2_secnonce_t g_sn, g_out_sn;
static schnorr448_musig2_pubnonce_t g_pn, g_out_pn;
static schnorr448_musig2_pubnonce_t g_pns[2];
static schnorr448_musig2_aggnonce_t g_agg, g_out_agg;
static schnorr448_musig2_session_t g_ses, g_out_ses;
static schnorr448_musig2_psig_t g_psig, g_out_psig;
static schnorr448_musig2_psig_t g_psigs[3];
static const uint8_t g_extra[4] = { 'c', 't', '4', '8' };

static volatile uint8_t g_sink;
static const uint8_t g_table[16] = { 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3 };

/* ---- pre-generated test fixtures ---- */
static decaf448_seckey_t secrets[N_SECRETS];
static decaf448_pubkey_t pubkeys[N_SECRETS];
static decaf448_pubkey_t pubkeys2[N_SECRETS];
static decaf448_pubkey_t pubkeys3[N_SECRETS];
static decaf448_tweak_t tweaks[N_SECRETS];
static uint8_t seeds[N_SECRETS][32];
static schnorr448_aux_rand_t auxes[N_SECRETS];
static schnorr448_musig2_session_rand_t rands[N_SECRETS];
static schnorr448_digest_t digests[N_SECRETS];
static schnorr448_sig_t valid_sigs[N_SECRETS];
static schnorr448_xprv_t xprvs[N_SECRETS];
static schnorr448_xpub_t xpubs[N_SECRETS];
static uint32_t indices[N_SECRETS];
static uint64_t counters[N_SECRETS];
static decaf448_pubkey_t sort_cases[N_SECRETS][SORT_LEN];

/* 3-of-3 MuSig2 quorum fixtures (signer 1 is second_key, exercising a_1 = 1 vs H_coeff) */
static decaf448_seckey_t quorum_sk[3];
static decaf448_pubkey_t quorum_pk[3];
static decaf448_tweak_t quorum_tw;
static schnorr448_musig2_keyagg_ctx_t quorum_ctx;
static schnorr448_musig2_pubnonce_t pn_pairs[N_SECRETS][2];
static schnorr448_musig2_aggnonce_t aggnonces[N_SECRETS];
static schnorr448_musig2_aggnonce_t det_othernonces[N_SECRETS];
static schnorr448_musig2_session_t sessions[N_SECRETS];
static schnorr448_musig2_secnonce_t ps_secnonces[N_SECRETS];
static schnorr448_musig2_pubnonce_t ps_pubnonces[N_SECRETS];
static schnorr448_musig2_psig_t ps_sigs[N_SECRETS];
static schnorr448_musig2_psig_t agg_psigs[N_SECRETS][3];

/* ---- small libc-free helpers ---- */
static uint64_t rng_state = 0x0123456789ABCDEFull;
static uint64_t rng(void)
{
    uint64_t z = (rng_state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static void fill(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rng(); }
static void zero(uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = 0; }
static void copy(void *d, const void *s, size_t n)
{
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    for (size_t i = 0; i < n; i++) dp[i] = sp[i];
}

static char line[1024];
static void emit(const char *op, int idx, int rc, const void *out, size_t n)
{
    static const char hexd[] = "0123456789abcdef";
    const uint8_t *bytes = (const uint8_t *)out;
    char *q = line;
    *q++ = 'T'; *q++ = ' ';
    while (*op) *q++ = *op++;
    *q++ = ' ';
    *q++ = (char)('0' + idx / 10); *q++ = (char)('0' + idx % 10);
    *q++ = ' ';
    if (rc < 0) { *q++ = '-'; rc = -rc; }
    if (rc >= 100) { *q++ = (char)('0' + rc / 100); rc %= 100; *q++ = (char)('0' + rc / 10); }
    else if (rc >= 10) { *q++ = (char)('0' + rc / 10); }
    *q++ = (char)('0' + rc % 10);
    *q++ = ' ';
    for (size_t i = 0; i < n; i++) { *q++ = hexd[bytes[i] >> 4]; *q++ = hexd[bytes[i] & 15]; }
    *q++ = '\n'; *q = 0;
    plat_puts(line);
}

/* ---- deliberately leaky controls: the tracer must flag both ---- */
__attribute__((noinline)) static int leaky_branch(const uint8_t *secret)
{
    volatile int acc = 0;
    for (int i = 0; i < (secret[0] & 15); i++) acc += i;
    return acc;
}
__attribute__((noinline)) static uint8_t leaky_lookup(const uint8_t *secret)
{
    return g_table[secret[0] & 15];
}

static void make_scalar(decaf448_scalar_t *out)
{
    decaf448_wide_scalar_t w;
    fill(w.bytes, 112);
    decaf448_scalar_reduce_wide(out, &w);
    if (out->bytes[0] == 0) out->bytes[0] = 1;
}

static void make_secrets(void)
{
    decaf448_scalar_t one, tmp_s;
    zero(one.bytes, 56);
    one.bytes[0] = 1;

    for (int i = 0; i < N_SECRETS; i++) {
        make_scalar(&tmp_s);
        copy(secrets[i].bytes, tmp_s.bytes, 56);
        make_scalar(&tmp_s);
        copy(tweaks[i].bytes, tmp_s.bytes, 56);
        fill(seeds[i], 32);
        fill(auxes[i].bytes, 32);
        fill(rands[i].bytes, 32);
        fill(digests[i].bytes, 32);
        indices[i] = (uint32_t)rng();
        counters[i] = rng();
    }

    /* Edge-shaped secret keys (< l, non-zero) */
    zero(secrets[0].bytes, 56); secrets[0].bytes[0] = 1;                 /* 1 */
    zero(secrets[1].bytes, 56); secrets[1].bytes[0] = 2;                 /* 2 */
    decaf448_scalar_neg(&tmp_s, &one); copy(secrets[2].bytes, tmp_s.bytes, 56); /* l - 1 */
    zero(secrets[3].bytes, 56); secrets[3].bytes[55] = 0x20;             /* 2^445 */
    for (int i = 0; i < 56; i++) secrets[4].bytes[i] = 0x88;             /* all 4-bit windows = 8 */
    secrets[4].bytes[55] = 0x08;
    for (int i = 0; i < 56; i++) secrets[5].bytes[i] = 0x77;             /* all 4-bit windows = 7 */
    secrets[5].bytes[55] = 0x07;
    zero(secrets[6].bytes, 56); secrets[6].bytes[0] = 0x0F;              /* 15 */
    zero(secrets[7].bytes, 56); secrets[7].bytes[27] = 0x80;             /* 2^223 */
    for (int i = 0; i < 56; i++) secrets[8].bytes[i] = 0xFF;             /* 2^445 - 1 */
    secrets[8].bytes[55] = 0x1F;

    /* Edge-shaped tweaks, seeds, aux_rand, counters, and BIP-32 indices */
    zero(tweaks[0].bytes, 56);                                           /* tweak = 0 */
    zero(tweaks[1].bytes, 56); tweaks[1].bytes[0] = 1;                   /* tweak = 1 */
    decaf448_scalar_neg(&tmp_s, &one); copy(tweaks[2].bytes, tmp_s.bytes, 56); /* tweak = l - 1 */

    zero(seeds[0], 32);
    for (int i = 0; i < 32; i++) seeds[1][i] = 0xFF;
    zero(auxes[0].bytes, 32);
    for (int i = 0; i < 32; i++) auxes[1].bytes[i] = 0xFF;
    zero(rands[0].bytes, 32);
    for (int i = 0; i < 32; i++) rands[1].bytes[i] = 0xFF;

    indices[0] = 0;
    indices[1] = 0x7FFFFFFFu;
    counters[0] = 0;
    counters[1] = 1;
    counters[2] = ~0ull;

    for (int i = 0; i < N_SECRETS; i++) {
        decaf448_seckey_t tmp_sk;
        decaf448_pubkey_from_seckey(&pubkeys[i], &secrets[i]);
        make_scalar(&tmp_s);
        copy(tmp_sk.bytes, tmp_s.bytes, 56);
        decaf448_pubkey_from_seckey(&pubkeys2[i], &tmp_sk);
        make_scalar(&tmp_s);
        copy(tmp_sk.bytes, tmp_s.bytes, 56);
        decaf448_pubkey_from_seckey(&pubkeys3[i], &tmp_sk);

        schnorr448_sign(&valid_sigs[i], &secrets[i], &digests[i], &auxes[i]);
        schnorr448_bip32_master_from_seed(&xprvs[i], seeds[i], 32);
        schnorr448_bip32_xpub_from_xprv(&xpubs[i], &xprvs[i]);
    }

    /* Key-sort edge cases: sorted, reverse-sorted, all-equal, LSB-only, shared-prefix, random */
    for (int i = 0; i < N_SECRETS; i++) {
        for (int j = 0; j < SORT_LEN; j++) fill(sort_cases[i][j].bytes, 56);
    }
    for (int j = 0; j < SORT_LEN; j++) {
        zero(sort_cases[0][j].bytes, 56); sort_cases[0][j].bytes[0] = (uint8_t)(j + 1);
        zero(sort_cases[1][j].bytes, 56); sort_cases[1][j].bytes[0] = (uint8_t)(SORT_LEN - j);
        copy(sort_cases[2][j].bytes, pubkeys[0].bytes, 56);
        copy(sort_cases[3][j].bytes, pubkeys[1].bytes, 56);
        sort_cases[3][j].bytes[55] = (uint8_t)(SORT_LEN - j);
        copy(sort_cases[4][j].bytes, pubkeys[2].bytes, 56);
        sort_cases[4][j].bytes[54] = (uint8_t)((j * 3) & 7);
    }

    /* 3-of-3 quorum setup */
    for (int m = 0; m < 3; m++) {
        copy(quorum_sk[m].bytes, secrets[9 + m].bytes, 56);
        copy(quorum_pk[m].bytes, pubkeys[9 + m].bytes, 56);
    }
    copy(quorum_tw.bytes, tweaks[5].bytes, 56);
    schnorr448_musig2_key_agg(&quorum_ctx, quorum_pk, 3);
    schnorr448_musig2_apply_tweak(&quorum_ctx, &quorum_ctx, &quorum_tw);

    for (int i = 0; i < N_SECRETS; i++) {
        int signer = i % 3; /* 0, 1 (second_key), 2 */
        schnorr448_musig2_secnonce_t sns[3];
        schnorr448_musig2_pubnonce_t pns[3];
        for (int m = 0; m < 3; m++) {
            schnorr448_musig2_session_rand_t sr = rands[i];
            sr.bytes[0] ^= (uint8_t)(m * 0x55);
            schnorr448_musig2_nonce_gen(
                &sns[m], &pns[m], &sr, &quorum_sk[m], &quorum_pk[m],
                &quorum_ctx.agg_pubkey, &digests[i], g_extra, sizeof(g_extra)
            );
        }
        copy(&pn_pairs[i][0], &pns[0], sizeof(pns[0]));
        copy(&pn_pairs[i][1], &pns[1], sizeof(pns[1]));

        if (i == 0) {
            /* Exercise R1 + b * R2 == I -> constant-time fallback R = G */
            zero(aggnonces[i].bytes, 112);
            zero(det_othernonces[i].bytes, 112);
        } else {
            schnorr448_musig2_nonce_agg(&aggnonces[i], pns, 3);
            schnorr448_musig2_pubnonce_t others[2];
            int k = 0;
            for (int m = 0; m < 3; m++) {
                if (m != signer) copy(&others[k++], &pns[m], sizeof(pns[m]));
            }
            schnorr448_musig2_nonce_agg(&det_othernonces[i], others, 2);
        }

        schnorr448_musig2_session_init(&sessions[i], &quorum_ctx, &aggnonces[i], &digests[i]);
        copy(&ps_secnonces[i], &sns[signer], sizeof(sns[signer]));
        copy(&ps_pubnonces[i], &pns[signer], sizeof(pns[signer]));

        for (int m = 0; m < 3; m++) {
            schnorr448_musig2_secnonce_t sn_copy = sns[m];
            schnorr448_musig2_partial_sign(&agg_psigs[i][m], &sn_copy, &quorum_sk[m], &sessions[i]);
        }
        copy(&ps_sigs[i], &agg_psigs[i][signer], sizeof(ps_sigs[i]));
    }
}

int main(void)
{
    int rc;
    make_secrets();

    /* 1. Single-signer Schnorr: deterministic (aux_rand == NULL) */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_sk, &secrets[i], sizeof(g_sk));
        copy(&g_digest, &digests[i], sizeof(g_digest));
        ct_trace_begin();
        rc = schnorr448_sign(&g_out_sig, &g_sk, &g_digest, NULL);
        ct_trace_end();
        emit("sign_det", i, rc, g_out_sig.bytes, sizeof(g_out_sig.bytes));
    }

    /* 2. Single-signer Schnorr: hedged (non-NULL aux_rand, including all-zero) */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_sk, &secrets[i], sizeof(g_sk));
        copy(&g_digest, &digests[i], sizeof(g_digest));
        copy(&g_aux, &auxes[i], sizeof(g_aux));
        ct_trace_begin();
        rc = schnorr448_sign(&g_out_sig, &g_sk, &g_digest, &g_aux);
        ct_trace_end();
        emit("sign_hedged", i, rc, g_out_sig.bytes, sizeof(g_out_sig.bytes));
    }

    /* 3. Single-signer Schnorr verification across varied valid (pk, digest, sig) */
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t dummy = 0;
        copy(&g_pk, &pubkeys[i], sizeof(g_pk));
        copy(&g_digest, &digests[i], sizeof(g_digest));
        copy(&g_sig, &valid_sigs[i], sizeof(g_sig));
        ct_trace_begin();
        rc = schnorr448_verify(&g_pk, &g_digest, &g_sig);
        ct_trace_end();
        emit("verify", i, rc, &dummy, 1);
    }

    /* 4. BIP-32 master key derivation from secret 32-byte seed */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_seed, seeds[i], sizeof(g_seed));
        ct_trace_begin();
        rc = schnorr448_bip32_master_from_seed(&g_out_xprv, g_seed, sizeof(g_seed));
        ct_trace_end();
        emit("bip32_master", i, rc, &g_out_xprv, sizeof(g_out_xprv));
    }

    /* 5. BIP-32 xpub from xprv */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_xprv, &xprvs[i], sizeof(g_xprv));
        ct_trace_begin();
        rc = schnorr448_bip32_xpub_from_xprv(&g_out_xpub, &g_xprv);
        ct_trace_end();
        emit("bip32_xpub_from_xprv", i, rc, &g_out_xpub, sizeof(g_out_xpub));
    }

    /* 6. BIP-32 hardened child xprv derivation */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_xprv, &xprvs[i], sizeof(g_xprv));
        g_index = SCHNORR448_HARDENED_BIT | (indices[i] & 0x7FFFFFFFu);
        ct_trace_begin();
        rc = schnorr448_bip32_derive_xprv(&g_out_xprv, &g_xprv, g_index);
        ct_trace_end();
        emit("bip32_derive_xprv_hard", i, rc, &g_out_xprv, sizeof(g_out_xprv));
    }

    /* 7. BIP-32 non-hardened child xprv derivation */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_xprv, &xprvs[i], sizeof(g_xprv));
        g_index = indices[i] & 0x7FFFFFFFu;
        ct_trace_begin();
        rc = schnorr448_bip32_derive_xprv(&g_out_xprv, &g_xprv, g_index);
        ct_trace_end();
        emit("bip32_derive_xprv_norm", i, rc, &g_out_xprv, sizeof(g_out_xprv));
    }

    /* 8. BIP-32 non-hardened child xpub derivation */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_xpub, &xpubs[i], sizeof(g_xpub));
        g_index = indices[i] & 0x7FFFFFFFu;
        ct_trace_begin();
        rc = schnorr448_bip32_derive_xpub(&g_out_xpub, &g_xpub, g_index);
        ct_trace_end();
        emit("bip32_derive_xpub", i, rc, &g_out_xpub, sizeof(g_out_xpub));
    }

    /* 9. BIP-32 non-hardened child xpub + tweak derivation */
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t out_combined[sizeof(g_out_xpub) + sizeof(g_out_tw)];
        copy(&g_xpub, &xpubs[i], sizeof(g_xpub));
        g_index = indices[i] & 0x7FFFFFFFu;
        ct_trace_begin();
        rc = schnorr448_bip32_derive_xpub_tweak(&g_out_xpub, &g_out_tw, &g_xpub, g_index);
        ct_trace_end();
        copy(out_combined, &g_out_xpub, sizeof(g_out_xpub));
        copy(out_combined + sizeof(g_out_xpub), &g_out_tw, sizeof(g_out_tw));
        emit("bip32_derive_xpub_tweak", i, rc, out_combined, sizeof(out_combined));
    }

    /* 10. MuSig2* oblivious public-key sorting */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_pks, sort_cases[i], sizeof(g_pks));
        ct_trace_begin();
        rc = schnorr448_musig2_key_sort(g_pks, SORT_LEN);
        ct_trace_end();
        emit("musig2_key_sort", i, rc, g_pks, sizeof(g_pks));
    }

    /* 11. MuSig2* key aggregation across 3 distinct public keys */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_pks[0], &pubkeys[i], sizeof(decaf448_pubkey_t));
        copy(&g_pks[1], &pubkeys2[i], sizeof(decaf448_pubkey_t));
        copy(&g_pks[2], &pubkeys3[i], sizeof(decaf448_pubkey_t));
        ct_trace_begin();
        rc = schnorr448_musig2_key_agg(&g_out_ctx, g_pks, 3);
        ct_trace_end();
        emit("musig2_key_agg", i, rc, &g_out_ctx, sizeof(g_out_ctx));
    }

    /* 12. MuSig2* additive key tweaking (including zero, 1, l-1, random tweaks) */
    copy(&g_ctx, &quorum_ctx, sizeof(g_ctx));
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_tw, &tweaks[i], sizeof(g_tw));
        ct_trace_begin();
        rc = schnorr448_musig2_apply_tweak(&g_out_ctx, &g_ctx, &g_tw);
        ct_trace_end();
        emit("musig2_apply_tweak", i, rc, &g_out_ctx, sizeof(g_out_ctx));
    }

    /* 13. MuSig2* hedged nonce generation */
    copy(&g_aggpk, &quorum_ctx.agg_pubkey, sizeof(g_aggpk));
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_rand, &rands[i], sizeof(g_rand));
        copy(&g_sk, &secrets[i], sizeof(g_sk));
        copy(&g_pk, &pubkeys[i], sizeof(g_pk));
        copy(&g_digest, &digests[i], sizeof(g_digest));
        ct_trace_begin();
        rc = schnorr448_musig2_nonce_gen(
            &g_out_sn, &g_out_pn, &g_rand, &g_sk, &g_pk,
            &g_aggpk, &g_digest, g_extra, sizeof(g_extra)
        );
        ct_trace_end();
        emit("musig2_nonce_gen", i, rc, &g_out_pn, sizeof(g_out_pn));
    }

    /* 14. MuSig2* counter-mode nonce generation */
    for (int i = 0; i < N_SECRETS; i++) {
        g_counter = counters[i];
        copy(&g_sk, &secrets[i], sizeof(g_sk));
        copy(&g_pk, &pubkeys[i], sizeof(g_pk));
        copy(&g_digest, &digests[i], sizeof(g_digest));
        ct_trace_begin();
        rc = schnorr448_musig2_counter_nonce_gen(
            &g_out_sn, &g_out_pn, g_counter, &g_sk, &g_pk,
            &g_aggpk, &g_digest, g_extra, sizeof(g_extra)
        );
        ct_trace_end();
        emit("musig2_counter_nonce_gen", i, rc, &g_out_pn, sizeof(g_out_pn));
    }

    /* 15. MuSig2* public nonce aggregation */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_pns, pn_pairs[i], sizeof(g_pns));
        ct_trace_begin();
        rc = schnorr448_musig2_nonce_agg(&g_out_agg, g_pns, 2);
        ct_trace_end();
        emit("musig2_nonce_agg", i, rc, &g_out_agg, sizeof(g_out_agg));
    }

    /* 16. MuSig2* session init (including [0; 112] identity aggnonce -> R = G fallback) */
    copy(&g_ctx, &quorum_ctx, sizeof(g_ctx));
    for (int i = 0; i < N_SECRETS; i++) {
        copy(&g_agg, &aggnonces[i], sizeof(g_agg));
        copy(&g_digest, &digests[i], sizeof(g_digest));
        ct_trace_begin();
        rc = schnorr448_musig2_session_init(&g_out_ses, &g_ctx, &g_agg, &g_digest);
        ct_trace_end();
        emit("musig2_session_init", i, rc, &g_out_ses, sizeof(g_out_ses));
    }

    /* 17. MuSig2* partial signing (cycling signers 0, 1 [second_key], 2) */
    for (int i = 0; i < N_SECRETS; i++) {
        int signer = i % 3;
        copy(&g_sn, &ps_secnonces[i], sizeof(g_sn));
        copy(&g_sk, &quorum_sk[signer], sizeof(g_sk));
        copy(&g_ses, &sessions[i], sizeof(g_ses));
        ct_trace_begin();
        rc = schnorr448_musig2_partial_sign(&g_out_psig, &g_sn, &g_sk, &g_ses);
        ct_trace_end();
        emit("musig2_partial_sign", i, rc, &g_out_psig, sizeof(g_out_psig));
    }

    /* 18. MuSig2* partial verification (cycling signers 0, 1 [second_key], 2) */
    for (int i = 0; i < N_SECRETS; i++) {
        int signer = i % 3;
        uint8_t dummy = 0;
        copy(&g_psig, &ps_sigs[i], sizeof(g_psig));
        copy(&g_pn, &ps_pubnonces[i], sizeof(g_pn));
        copy(&g_pk, &quorum_pk[signer], sizeof(g_pk));
        copy(&g_ses, &sessions[i], sizeof(g_ses));
        ct_trace_begin();
        rc = schnorr448_musig2_partial_verify(&g_psig, &g_pn, &g_pk, &g_ses);
        ct_trace_end();
        emit("musig2_partial_verify", i, rc, &dummy, 1);
    }

    /* 19. MuSig2* partial signature aggregation */
    for (int i = 0; i < N_SECRETS; i++) {
        copy(g_psigs, agg_psigs[i], sizeof(g_psigs));
        copy(&g_ses, &sessions[i], sizeof(g_ses));
        ct_trace_begin();
        rc = schnorr448_musig2_partial_sig_agg(&g_out_sig, g_psigs, 3, &g_ses);
        ct_trace_end();
        emit("musig2_partial_sig_agg", i, rc, &g_out_sig, sizeof(g_out_sig));
    }

    /* 20. MuSig2* stateless deterministic signing (cycling signers 0, 1 [second_key], 2 + identity othernonce) */
    copy(g_pks, quorum_pk, 3 * sizeof(decaf448_pubkey_t));
    copy(&g_tw, &quorum_tw, sizeof(g_tw));
    for (int i = 0; i < N_SECRETS; i++) {
        int signer = i % 3;
        uint8_t out_combined[sizeof(g_out_pn) + sizeof(g_out_psig)];
        copy(&g_sk, &quorum_sk[signer], sizeof(g_sk));
        copy(&g_agg, &det_othernonces[i], sizeof(g_agg));
        copy(&g_digest, &digests[i], sizeof(g_digest));
        copy(&g_aux, &auxes[i], sizeof(g_aux));
        ct_trace_begin();
        rc = schnorr448_musig2_deterministic_sign(
            &g_out_pn, &g_out_psig, &g_sk, &g_agg,
            g_pks, 3, &g_tw, 1, &g_digest, &g_aux
        );
        ct_trace_end();
        copy(out_combined, &g_out_pn, sizeof(g_out_pn));
        copy(out_combined + sizeof(g_out_pn), &g_out_psig, sizeof(g_out_psig));
        emit("musig2_deterministic_sign", i, rc, out_combined, sizeof(out_combined));
    }

    /* 21. Pure-Zig entry points (`tools/ct-trace/zig_shim.zig`) */
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t out_combined[112];
        copy(&g_sk, &secrets[i], sizeof(g_sk));
        copy(&g_tw, &tweaks[i], sizeof(g_tw));
        ct_trace_begin();
        rc = ct_zig_keypair_tweak(out_combined, out_combined + 56, g_sk.bytes, g_tw.bytes);
        ct_trace_end();
        emit("zig_keypair_tweak", i, rc, out_combined, sizeof(out_combined));
    }
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t out_combined[112];
        uint32_t n_idx = indices[i] & 0x7FFFFFFFu;
        copy(g_seed, seeds[i], sizeof(g_seed));
        ct_trace_begin();
        rc = ct_zig_bip32_zeroize(out_combined, out_combined + 56, g_seed, sizeof(g_seed), n_idx);
        ct_trace_end();
        emit("zig_bip32_zeroize", i, rc, out_combined, sizeof(out_combined));
    }
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t out_combined[112 + sizeof(g_pks)];
        copy(g_pks, sort_cases[i], sizeof(g_pks));
        ct_trace_begin();
        rc = ct_zig_order_and_sort_pubkeys(out_combined, out_combined + 56, (uint8_t (*)[56])g_pks, SORT_LEN);
        ct_trace_end();
        copy(out_combined + 112, g_pks, sizeof(g_pks));
        emit("zig_order_and_sort_pubkeys", i, rc, out_combined, sizeof(out_combined));
    }

    /* 22. Deliberately leaky controls that MUST diverge */
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t r;
        copy(g_sk.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); r = (uint8_t)leaky_branch(g_sk.bytes); ct_trace_end();
        g_sink = r;
        emit("control_leaky_branch", i, 0, &r, 1);
    }
    for (int i = 0; i < N_SECRETS; i++) {
        uint8_t r;
        copy(g_sk.bytes, secrets[i].bytes, 56);
        ct_trace_begin(); r = leaky_lookup(g_sk.bytes); ct_trace_end();
        g_sink = r;
        emit("control_leaky_lookup", i, 0, &r, 1);
    }

    plat_puts("DONE\n");
    plat_exit();
    return 0;
}
