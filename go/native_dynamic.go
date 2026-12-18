//go:build !schnorr448_static

package schnorr448

/*
#cgo CFLAGS: -I${SRCDIR}/zig/include -I${SRCDIR}/zig/decaf448/include -I${SRCDIR}/include
#cgo linux LDFLAGS: -ldl

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "schnorr448.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static uintptr_t schnorr448_dlopen(const char *path, const char **err_out) {
    HMODULE h = LoadLibraryA(path);
    if (!h && err_out) {
        *err_out = "LoadLibraryA failed";
    }
    return (uintptr_t)h;
}

static void *schnorr448_dlsym(uintptr_t handle, const char *sym) {
    return (void *)GetProcAddress((HMODULE)handle, sym);
}
#else
#include <dlfcn.h>

static uintptr_t schnorr448_dlopen(const char *path, const char **err_out) {
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h && err_out) {
        *err_out = dlerror();
    }
    return (uintptr_t)h;
}

static void *schnorr448_dlsym(uintptr_t handle, const char *sym) {
    return dlsym((void *)handle, sym);
}
#endif

typedef struct {
    int (*sign)(schnorr448_sig_t *, const decaf448_seckey_t *, const schnorr448_digest_t *, const schnorr448_aux_rand_t *);
    int (*verify)(const decaf448_pubkey_t *, const schnorr448_digest_t *, const schnorr448_sig_t *);

    int (*bip32_master_from_seed)(schnorr448_xprv_t *, const uint8_t *, size_t);
    int (*bip32_xpub_from_xprv)(schnorr448_xpub_t *, const schnorr448_xprv_t *);
    int (*bip32_derive_xprv)(schnorr448_xprv_t *, const schnorr448_xprv_t *, uint32_t);
    int (*bip32_derive_xpub)(schnorr448_xpub_t *, const schnorr448_xpub_t *, uint32_t);
    int (*bip32_derive_xpub_tweak)(schnorr448_xpub_t *, decaf448_tweak_t *, const schnorr448_xpub_t *, uint32_t);

    int (*musig2_key_sort)(decaf448_pubkey_t *, size_t);
    int (*musig2_key_agg)(schnorr448_musig2_keyagg_ctx_t *, const decaf448_pubkey_t *, size_t);
    int (*musig2_apply_tweak)(schnorr448_musig2_keyagg_ctx_t *, const schnorr448_musig2_keyagg_ctx_t *, const decaf448_tweak_t *);
    int (*musig2_nonce_gen)(
        schnorr448_musig2_secnonce_t *, schnorr448_musig2_pubnonce_t *,
        const schnorr448_musig2_session_rand_t *, const decaf448_seckey_t *,
        const decaf448_pubkey_t *, const decaf448_pubkey_t *,
        const schnorr448_digest_t *, const uint8_t *, size_t
    );
    int (*musig2_counter_nonce_gen)(
        schnorr448_musig2_secnonce_t *, schnorr448_musig2_pubnonce_t *,
        uint64_t, const decaf448_seckey_t *, const decaf448_pubkey_t *,
        const decaf448_pubkey_t *, const schnorr448_digest_t *,
        const uint8_t *, size_t
    );
    int (*musig2_nonce_agg)(schnorr448_musig2_aggnonce_t *, const schnorr448_musig2_pubnonce_t *, size_t);
    int (*musig2_session_init)(
        schnorr448_musig2_session_t *, const schnorr448_musig2_keyagg_ctx_t *,
        const schnorr448_musig2_aggnonce_t *, const schnorr448_digest_t *
    );
    int (*musig2_partial_sign)(
        schnorr448_musig2_psig_t *, schnorr448_musig2_secnonce_t *,
        const decaf448_seckey_t *, const schnorr448_musig2_session_t *
    );
    int (*musig2_partial_verify)(
        const schnorr448_musig2_psig_t *, const schnorr448_musig2_pubnonce_t *,
        const decaf448_pubkey_t *, const schnorr448_musig2_session_t *
    );
    int (*musig2_partial_sig_agg)(
        schnorr448_sig_t *, const schnorr448_musig2_psig_t *,
        size_t, const schnorr448_musig2_session_t *
    );
    int (*musig2_deterministic_sign)(
        schnorr448_musig2_pubnonce_t *, schnorr448_musig2_psig_t *,
        const decaf448_seckey_t *, const schnorr448_musig2_aggnonce_t *,
        const decaf448_pubkey_t *, size_t,
        const decaf448_tweak_t *, size_t,
        const schnorr448_digest_t *, const schnorr448_aux_rand_t *
    );
} schnorr448_dispatch_t;

static schnorr448_dispatch_t g_schnorr448_fn;

#define BIND_SCHNORR_SYM(field, name) do { \
    void *p = schnorr448_dlsym(handle, name); \
    if (!p) { \
        if (missing_out) *missing_out = name; \
        return -1; \
    } \
    g_schnorr448_fn.field = p; \
} while (0)

static int schnorr448_bind_all(uintptr_t handle, const char **missing_out) {
    BIND_SCHNORR_SYM(sign, "schnorr448_sign");
    BIND_SCHNORR_SYM(verify, "schnorr448_verify");

    BIND_SCHNORR_SYM(bip32_master_from_seed, "schnorr448_bip32_master_from_seed");
    BIND_SCHNORR_SYM(bip32_xpub_from_xprv, "schnorr448_bip32_xpub_from_xprv");
    BIND_SCHNORR_SYM(bip32_derive_xprv, "schnorr448_bip32_derive_xprv");
    BIND_SCHNORR_SYM(bip32_derive_xpub, "schnorr448_bip32_derive_xpub");
    BIND_SCHNORR_SYM(bip32_derive_xpub_tweak, "schnorr448_bip32_derive_xpub_tweak");

    BIND_SCHNORR_SYM(musig2_key_sort, "schnorr448_musig2_key_sort");
    BIND_SCHNORR_SYM(musig2_key_agg, "schnorr448_musig2_key_agg");
    BIND_SCHNORR_SYM(musig2_apply_tweak, "schnorr448_musig2_apply_tweak");
    BIND_SCHNORR_SYM(musig2_nonce_gen, "schnorr448_musig2_nonce_gen");
    BIND_SCHNORR_SYM(musig2_counter_nonce_gen, "schnorr448_musig2_counter_nonce_gen");
    BIND_SCHNORR_SYM(musig2_nonce_agg, "schnorr448_musig2_nonce_agg");
    BIND_SCHNORR_SYM(musig2_session_init, "schnorr448_musig2_session_init");
    BIND_SCHNORR_SYM(musig2_partial_sign, "schnorr448_musig2_partial_sign");
    BIND_SCHNORR_SYM(musig2_partial_verify, "schnorr448_musig2_partial_verify");
    BIND_SCHNORR_SYM(musig2_partial_sig_agg, "schnorr448_musig2_partial_sig_agg");
    BIND_SCHNORR_SYM(musig2_deterministic_sign, "schnorr448_musig2_deterministic_sign");
    return 0;
}

static int c_sign(void *out_sig, const void *sk, const void *digest, const void *aux_rand) {
    return g_schnorr448_fn.sign(
        (schnorr448_sig_t *)out_sig,
        (const decaf448_seckey_t *)sk,
        (const schnorr448_digest_t *)digest,
        (const schnorr448_aux_rand_t *)aux_rand
    );
}
static int c_verify(const void *pk, const void *digest, const void *sig) {
    return g_schnorr448_fn.verify(
        (const decaf448_pubkey_t *)pk,
        (const schnorr448_digest_t *)digest,
        (const schnorr448_sig_t *)sig
    );
}
static int c_bip32_master_from_seed(void *out_xprv, const void *seed, size_t seed_len) {
    return g_schnorr448_fn.bip32_master_from_seed(
        (schnorr448_xprv_t *)out_xprv,
        (const uint8_t *)seed,
        seed_len
    );
}
static int c_bip32_xpub_from_xprv(void *out_xpub, const void *xprv) {
    return g_schnorr448_fn.bip32_xpub_from_xprv(
        (schnorr448_xpub_t *)out_xpub,
        (const schnorr448_xprv_t *)xprv
    );
}
static int c_bip32_derive_xprv(void *out_child, const void *parent, uint32_t index) {
    return g_schnorr448_fn.bip32_derive_xprv(
        (schnorr448_xprv_t *)out_child,
        (const schnorr448_xprv_t *)parent,
        index
    );
}
static int c_bip32_derive_xpub(void *out_child, const void *parent, uint32_t index) {
    return g_schnorr448_fn.bip32_derive_xpub(
        (schnorr448_xpub_t *)out_child,
        (const schnorr448_xpub_t *)parent,
        index
    );
}
static int c_bip32_derive_xpub_tweak(void *out_child, void *out_tweak, const void *parent, uint32_t index) {
    return g_schnorr448_fn.bip32_derive_xpub_tweak(
        (schnorr448_xpub_t *)out_child,
        (decaf448_tweak_t *)out_tweak,
        (const schnorr448_xpub_t *)parent,
        index
    );
}
static int c_musig2_key_sort(void *pubkeys, size_t count) {
    return g_schnorr448_fn.musig2_key_sort((decaf448_pubkey_t *)pubkeys, count);
}
static int c_musig2_key_agg(void *out_ctx, const void *pubkeys, size_t count) {
    return g_schnorr448_fn.musig2_key_agg(
        (schnorr448_musig2_keyagg_ctx_t *)out_ctx,
        (const decaf448_pubkey_t *)pubkeys,
        count
    );
}
static int c_musig2_apply_tweak(void *out_ctx, const void *ctx, const void *tweak) {
    return g_schnorr448_fn.musig2_apply_tweak(
        (schnorr448_musig2_keyagg_ctx_t *)out_ctx,
        (const schnorr448_musig2_keyagg_ctx_t *)ctx,
        (const decaf448_tweak_t *)tweak
    );
}
static int c_musig2_nonce_gen(
    void *out_secnonce, void *out_pubnonce, const void *session_rand,
    const void *sk, const void *pk, const void *aggpk,
    const void *digest, const void *extra_in, size_t extra_in_len
) {
    return g_schnorr448_fn.musig2_nonce_gen(
        (schnorr448_musig2_secnonce_t *)out_secnonce,
        (schnorr448_musig2_pubnonce_t *)out_pubnonce,
        (const schnorr448_musig2_session_rand_t *)session_rand,
        (const decaf448_seckey_t *)sk,
        (const decaf448_pubkey_t *)pk,
        (const decaf448_pubkey_t *)aggpk,
        (const schnorr448_digest_t *)digest,
        (const uint8_t *)extra_in,
        extra_in_len
    );
}
static int c_musig2_counter_nonce_gen(
    void *out_secnonce, void *out_pubnonce, uint64_t counter,
    const void *sk, const void *pk, const void *aggpk,
    const void *digest, const void *extra_in, size_t extra_in_len
) {
    return g_schnorr448_fn.musig2_counter_nonce_gen(
        (schnorr448_musig2_secnonce_t *)out_secnonce,
        (schnorr448_musig2_pubnonce_t *)out_pubnonce,
        counter,
        (const decaf448_seckey_t *)sk,
        (const decaf448_pubkey_t *)pk,
        (const decaf448_pubkey_t *)aggpk,
        (const schnorr448_digest_t *)digest,
        (const uint8_t *)extra_in,
        extra_in_len
    );
}
static int c_musig2_nonce_agg(void *out_aggnonce, const void *pubnonces, size_t count) {
    return g_schnorr448_fn.musig2_nonce_agg(
        (schnorr448_musig2_aggnonce_t *)out_aggnonce,
        (const schnorr448_musig2_pubnonce_t *)pubnonces,
        count
    );
}
static int c_musig2_session_init(void *out_session, const void *keyagg_ctx, const void *aggnonce, const void *digest) {
    return g_schnorr448_fn.musig2_session_init(
        (schnorr448_musig2_session_t *)out_session,
        (const schnorr448_musig2_keyagg_ctx_t *)keyagg_ctx,
        (const schnorr448_musig2_aggnonce_t *)aggnonce,
        (const schnorr448_digest_t *)digest
    );
}
static int c_musig2_partial_sign(void *out_psig, void *secnonce, const void *sk, const void *session) {
    return g_schnorr448_fn.musig2_partial_sign(
        (schnorr448_musig2_psig_t *)out_psig,
        (schnorr448_musig2_secnonce_t *)secnonce,
        (const decaf448_seckey_t *)sk,
        (const schnorr448_musig2_session_t *)session
    );
}
static int c_musig2_partial_verify(const void *psig, const void *pubnonce, const void *pk, const void *session) {
    return g_schnorr448_fn.musig2_partial_verify(
        (const schnorr448_musig2_psig_t *)psig,
        (const schnorr448_musig2_pubnonce_t *)pubnonce,
        (const decaf448_pubkey_t *)pk,
        (const schnorr448_musig2_session_t *)session
    );
}
static int c_musig2_partial_sig_agg(void *out_sig, const void *psigs, size_t count, const void *session) {
    return g_schnorr448_fn.musig2_partial_sig_agg(
        (schnorr448_sig_t *)out_sig,
        (const schnorr448_musig2_psig_t *)psigs,
        count,
        (const schnorr448_musig2_session_t *)session
    );
}
static int c_musig2_deterministic_sign(
    void *out_pubnonce, void *out_psig, const void *sk, const void *aggothernonce,
    const void *pubkeys, size_t pubkey_count,
    const void *tweaks, size_t tweak_count,
    const void *digest, const void *aux_rand
) {
    return g_schnorr448_fn.musig2_deterministic_sign(
        (schnorr448_musig2_pubnonce_t *)out_pubnonce,
        (schnorr448_musig2_psig_t *)out_psig,
        (const decaf448_seckey_t *)sk,
        (const schnorr448_musig2_aggnonce_t *)aggothernonce,
        (const decaf448_pubkey_t *)pubkeys,
        pubkey_count,
        (const decaf448_tweak_t *)tweaks,
        tweak_count,
        (const schnorr448_digest_t *)digest,
        (const schnorr448_aux_rand_t *)aux_rand
    );
}

#define SCHNORR_ALIGNOF(T) offsetof(struct { char c; T x; }, x)

static size_t c_sizeof_sig(void)          { return sizeof(schnorr448_sig_t); }
static size_t c_alignof_sig(void)         { return SCHNORR_ALIGNOF(schnorr448_sig_t); }
static size_t c_sizeof_digest(void)       { return sizeof(schnorr448_digest_t); }
static size_t c_alignof_digest(void)      { return SCHNORR_ALIGNOF(schnorr448_digest_t); }
static size_t c_sizeof_aux_rand(void)     { return sizeof(schnorr448_aux_rand_t); }
static size_t c_alignof_aux_rand(void)    { return SCHNORR_ALIGNOF(schnorr448_aux_rand_t); }
static size_t c_sizeof_chaincode(void)    { return sizeof(schnorr448_chaincode_t); }
static size_t c_alignof_chaincode(void)   { return SCHNORR_ALIGNOF(schnorr448_chaincode_t); }
static size_t c_sizeof_xprv(void)         { return sizeof(schnorr448_xprv_t); }
static size_t c_alignof_xprv(void)        { return SCHNORR_ALIGNOF(schnorr448_xprv_t); }
static size_t c_sizeof_xpub(void)         { return sizeof(schnorr448_xpub_t); }
static size_t c_alignof_xpub(void)        { return SCHNORR_ALIGNOF(schnorr448_xpub_t); }
static size_t c_sizeof_session_rand(void) { return sizeof(schnorr448_musig2_session_rand_t); }
static size_t c_alignof_session_rand(void){ return SCHNORR_ALIGNOF(schnorr448_musig2_session_rand_t); }
static size_t c_sizeof_pubnonce(void)     { return sizeof(schnorr448_musig2_pubnonce_t); }
static size_t c_alignof_pubnonce(void)    { return SCHNORR_ALIGNOF(schnorr448_musig2_pubnonce_t); }
static size_t c_sizeof_aggnonce(void)     { return sizeof(schnorr448_musig2_aggnonce_t); }
static size_t c_alignof_aggnonce(void)    { return SCHNORR_ALIGNOF(schnorr448_musig2_aggnonce_t); }
static size_t c_sizeof_psig(void)         { return sizeof(schnorr448_musig2_psig_t); }
static size_t c_alignof_psig(void)        { return SCHNORR_ALIGNOF(schnorr448_musig2_psig_t); }
static size_t c_sizeof_secnonce(void)     { return sizeof(schnorr448_musig2_secnonce_t); }
static size_t c_alignof_secnonce(void)    { return SCHNORR_ALIGNOF(schnorr448_musig2_secnonce_t); }
static size_t c_sizeof_keyagg_ctx(void)   { return sizeof(schnorr448_musig2_keyagg_ctx_t); }
static size_t c_alignof_keyagg_ctx(void)  { return SCHNORR_ALIGNOF(schnorr448_musig2_keyagg_ctx_t); }
static size_t c_sizeof_session(void)      { return sizeof(schnorr448_musig2_session_t); }
static size_t c_alignof_session(void)     { return SCHNORR_ALIGNOF(schnorr448_musig2_session_t); }

static size_t c_off_xprv_seckey(void)       { return offsetof(schnorr448_xprv_t, seckey); }
static size_t c_off_xprv_chain_code(void)   { return offsetof(schnorr448_xprv_t, chain_code); }
static size_t c_off_xpub_pubkey(void)       { return offsetof(schnorr448_xpub_t, pubkey); }
static size_t c_off_xpub_chain_code(void)   { return offsetof(schnorr448_xpub_t, chain_code); }
static size_t c_off_secnonce_k1(void)       { return offsetof(schnorr448_musig2_secnonce_t, k1); }
static size_t c_off_secnonce_k2(void)       { return offsetof(schnorr448_musig2_secnonce_t, k2); }
static size_t c_off_secnonce_pk(void)       { return offsetof(schnorr448_musig2_secnonce_t, pk); }
static size_t c_off_ctx_agg_pubkey(void)    { return offsetof(schnorr448_musig2_keyagg_ctx_t, agg_pubkey); }
static size_t c_off_ctx_tweak_acc(void)     { return offsetof(schnorr448_musig2_keyagg_ctx_t, tweak_acc); }
static size_t c_off_ctx_list_hash(void)     { return offsetof(schnorr448_musig2_keyagg_ctx_t, keyagg_list_hash); }
static size_t c_off_ctx_second_key(void)    { return offsetof(schnorr448_musig2_keyagg_ctx_t, second_key); }
static size_t c_off_ses_keyagg_ctx(void)    { return offsetof(schnorr448_musig2_session_t, keyagg_ctx); }
static size_t c_off_ses_nonce_coeff(void)   { return offsetof(schnorr448_musig2_session_t, nonce_coeff); }
static size_t c_off_ses_final_nonce(void)   { return offsetof(schnorr448_musig2_session_t, final_nonce); }
static size_t c_off_ses_challenge(void)     { return offsetof(schnorr448_musig2_session_t, challenge); }
*/
import "C"

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

type zigSourcePair struct {
	protoCApi    string
	decafRootZig string
}

func openSharedLib(path string) (uintptr, error) {
	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	var cErr *C.char
	handle := uintptr(C.schnorr448_dlopen(cPath, &cErr))
	if handle == 0 {
		msg := "unknown dlopen error"
		if cErr != nil {
			msg = C.GoString(cErr)
		}
		return 0, fmt.Errorf("schnorr448: failed to load native library %q: %s", path, msg)
	}
	return handle, nil
}

func locateZigSources(pkgDir, cwd string) (zigSourcePair, error) {
	var starts []string
	if envDir := strings.TrimSpace(os.Getenv("SCHNORR448_ZIG_DIR")); envDir != "" {
		starts = append(starts, envDir)
	}
	if pkgDir != "" {
		starts = append(starts, pkgDir)
	}
	if cwd != "" {
		starts = append(starts, cwd)
	}

	checkPair := func(protoSrcDir, decafRootDir string) (zigSourcePair, bool) {
		protoReal, err1 := filepath.EvalSymlinks(filepath.Join(protoSrcDir, "c_api.zig"))
		decafReal, err2 := filepath.EvalSymlinks(filepath.Join(decafRootDir, "src", "root.zig"))
		if err1 != nil || err2 != nil {
			return zigSourcePair{}, false
		}
		info1, err1 := os.Stat(protoReal)
		info2, err2 := os.Stat(decafReal)
		if err1 != nil || err2 != nil || info1.IsDir() || info2.IsDir() {
			return zigSourcePair{}, false
		}
		abs1, err1 := filepath.Abs(protoReal)
		abs2, err2 := filepath.Abs(decafReal)
		if err1 != nil || err2 != nil {
			return zigSourcePair{}, false
		}
		return zigSourcePair{protoCApi: abs1, decafRootZig: abs2}, true
	}

	for _, start := range starts {
		cur, err := filepath.Abs(start)
		if err != nil {
			continue
		}
		for {
			candidates := [][2]string{
				{filepath.Join(cur, "src"), filepath.Join(cur, "decaf448")},
				{filepath.Join(cur, "zig", "src"), filepath.Join(cur, "zig", "decaf448")},
				{filepath.Join(cur, "go", "zig", "src"), filepath.Join(cur, "go", "zig", "decaf448")},
				{filepath.Join(cur, "src"), filepath.Join(cur, "deps", "decaf448.zig")},
			}
			for _, pair := range candidates {
				if found, ok := checkPair(pair[0], pair[1]); ok {
					return found, nil
				}
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}

	return zigSourcePair{}, fmt.Errorf(
		"schnorr448: could not locate prebuilt libschnorr448 or Zig sources (set SCHNORR448_LIB_DIR or run ./go/scripts/package.sh)",
	)
}

func findZigExecutable() (string, error) {
	if envZig := strings.TrimSpace(os.Getenv("ZIG")); envZig != "" {
		if info, err := os.Stat(envZig); err == nil && !info.IsDir() {
			return envZig, nil
		}
	}
	if p, err := exec.LookPath("zig"); err == nil {
		return p, nil
	}
	exe := "zig"
	if runtime.GOOS == "windows" {
		exe = "zig.exe"
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"} {
		cand := filepath.Join(dir, exe)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand, nil
		}
	}
	return "", fmt.Errorf("schnorr448: failed to locate `zig` compiler (install Zig 0.17.1+ or set ZIG=/path/to/zig)")
}

func sourceFingerprint(sources zigSourcePair) string {
	protoSrc := filepath.Dir(sources.protoCApi)
	decafSrc := filepath.Dir(sources.decafRootZig)
	dirs := []string{
		protoSrc,
		filepath.Join(filepath.Dir(protoSrc), "include"),
		decafSrc,
		filepath.Join(filepath.Dir(decafSrc), "include"),
	}
	var parts []string
	for _, d := range dirs {
		realDir, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		entries, err := os.ReadDir(realDir)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".zig") || strings.HasSuffix(e.Name(), ".h")) {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, name := range names {
			info, err := os.Stat(filepath.Join(realDir, name))
			if err == nil {
				parts = append(parts, fmt.Sprintf("%s:%d:%d", name, info.Size(), info.ModTime().UnixNano()))
			}
		}
	}
	return strings.Join(parts, "|")
}

func fnv1a64Hex(s string) string {
	var hash uint64 = 0xcbf29ce484222325
	const prime uint64 = 0x100000001b3
	for i := 0; i < len(s); i++ {
		hash ^= uint64(s[i])
		hash *= prime
	}
	return fmt.Sprintf("%016x", hash)
}

func loadSchnorrLibrary(pkgDir, cwd string) (uintptr, error) {
	plat, err := decaf448.DetectPlatform()
	if err != nil {
		return 0, err
	}
	libFilename := plat.SharedLibName("schnorr448")

	if rawPath := strings.TrimSpace(os.Getenv("SCHNORR448_LIB_PATH")); rawPath != "" {
		if info, statErr := os.Stat(rawPath); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(rawPath)
			if err != nil {
				return 0, err
			}
			return openSharedLib(abs)
		}
	}

	if rawDir := strings.TrimSpace(os.Getenv("SCHNORR448_LIB_DIR")); rawDir != "" {
		cand := filepath.Join(rawDir, libFilename)
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(cand)
			if err != nil {
				return 0, err
			}
			return openSharedLib(abs)
		}
		return 0, fmt.Errorf("schnorr448: missing prebuilt %s in SCHNORR448_LIB_DIR=%q", libFilename, rawDir)
	}

	for _, dir := range []string{pkgDir, cwd} {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, "prebuilt", plat.TargetID, libFilename)
		if info, statErr := os.Stat(cand); statErr == nil && !info.IsDir() {
			abs, err := filepath.Abs(cand)
			if err != nil {
				return 0, err
			}
			return openSharedLib(abs)
		}
	}

	sources, err := locateZigSources(pkgDir, cwd)
	if err != nil {
		return 0, err
	}
	zigBin, err := findZigExecutable()
	if err != nil {
		return 0, err
	}
	optimize := strings.TrimSpace(os.Getenv("SCHNORR448_ZIG_OPTIMIZE"))
	if optimize == "" {
		optimize = "ReleaseFast"
	}

	fingerprint := sourceFingerprint(sources)
	hash := fnv1a64Hex(fmt.Sprintf("schnorr448-go-0.2.0|%s|%s|%s", plat.ZigTriple, optimize, fingerprint))
	cacheDir := filepath.Join(os.TempDir(), fmt.Sprintf("schnorr448-go-%s", hash))
	outLib := filepath.Join(cacheDir, libFilename)

	if info, statErr := os.Stat(outLib); statErr != nil || info.IsDir() {
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			return 0, err
		}
		localCache := filepath.Join(cacheDir, "zig-local-cache")
		globalCache := filepath.Join(cacheDir, "zig-global-cache")
		_ = os.MkdirAll(localCache, 0o755)
		_ = os.MkdirAll(globalCache, 0o755)

		tmpLib := filepath.Join(cacheDir, fmt.Sprintf("%s.%d.tmp", libFilename, os.Getpid()))
		var modFlags []string
		modFlags = append(modFlags, "-O"+optimize)
		if plat.UsePIC {
			modFlags = append(modFlags, "-fPIC")
		}
		modFlags = append(modFlags, "-target", plat.ZigTriple)

		args := []string{"build-lib", "-dynamic"}
		args = append(args, modFlags...)
		args = append(args, "-femit-bin="+tmpLib, "--dep", "decaf448", "-Mroot="+sources.protoCApi)
		args = append(args, modFlags...)
		args = append(args, "-Mdecaf448="+sources.decafRootZig)

		cmd := exec.Command(zigBin, args...)
		cmd.Env = append(
			os.Environ(),
			"ZIG_LOCAL_CACHE_DIR="+localCache,
			"ZIG_GLOBAL_CACHE_DIR="+globalCache,
		)
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			_ = os.Remove(tmpLib)
			return 0, fmt.Errorf("schnorr448: zig build-lib failed (%s): %v\n%s", plat.ZigTriple, runErr, string(out))
		}
		if err := os.Rename(tmpLib, outLib); err != nil {
			_ = os.Remove(tmpLib)
			return 0, err
		}
	}

	return openSharedLib(outLib)
}

var (
	initOnce   sync.Once
	initHandle uintptr
	initErr    error
)

func ensureNativeLoaded() {
	initOnce.Do(func() {
		var pkgDir string
		if _, file, _, ok := runtime.Caller(0); ok {
			pkgDir = filepath.Dir(file)
		}
		cwd, _ := os.Getwd()

		h, err := loadSchnorrLibrary(pkgDir, cwd)
		if err != nil {
			initErr = err
			return
		}

		var missing *C.char
		rc := C.schnorr448_bind_all(C.uintptr_t(h), &missing)
		if rc != 0 {
			sym := "<unknown>"
			if missing != nil {
				sym = C.GoString(missing)
			}
			initErr = fmt.Errorf("schnorr448: native library missing required C ABI symbol %q", sym)
			return
		}
		initHandle = h
	})
	if initErr != nil {
		panic(initErr)
	}
}

// NativeHandle returns the loaded libschnorr448 shared library handle (or 0 in static builds).
func NativeHandle() uintptr {
	ensureNativeLoaded()
	return initHandle
}

func cCalloc(size uintptr) unsafe.Pointer {
	if size == 0 {
		size = 1
	}
	ptr := C.calloc(1, C.size_t(size))
	if ptr == nil {
		panic("schnorr448: out of native memory in calloc")
	}
	return ptr
}

func cFree(ptr unsafe.Pointer) {
	if ptr != nil {
		C.free(ptr)
	}
}

func rawProtoStructLayouts() [13]struct{ size, align int } {
	return [13]struct{ size, align int }{
		{int(C.c_sizeof_sig()), int(C.c_alignof_sig())},
		{int(C.c_sizeof_digest()), int(C.c_alignof_digest())},
		{int(C.c_sizeof_aux_rand()), int(C.c_alignof_aux_rand())},
		{int(C.c_sizeof_chaincode()), int(C.c_alignof_chaincode())},
		{int(C.c_sizeof_xprv()), int(C.c_alignof_xprv())},
		{int(C.c_sizeof_xpub()), int(C.c_alignof_xpub())},
		{int(C.c_sizeof_session_rand()), int(C.c_alignof_session_rand())},
		{int(C.c_sizeof_pubnonce()), int(C.c_alignof_pubnonce())},
		{int(C.c_sizeof_aggnonce()), int(C.c_alignof_aggnonce())},
		{int(C.c_sizeof_psig()), int(C.c_alignof_psig())},
		{int(C.c_sizeof_secnonce()), int(C.c_alignof_secnonce())},
		{int(C.c_sizeof_keyagg_ctx()), int(C.c_alignof_keyagg_ctx())},
		{int(C.c_sizeof_session()), int(C.c_alignof_session())},
	}
}

func rawProtoFieldOffsets() [15]int {
	return [15]int{
		int(C.c_off_xprv_seckey()),
		int(C.c_off_xprv_chain_code()),
		int(C.c_off_xpub_pubkey()),
		int(C.c_off_xpub_chain_code()),
		int(C.c_off_secnonce_k1()),
		int(C.c_off_secnonce_k2()),
		int(C.c_off_secnonce_pk()),
		int(C.c_off_ctx_agg_pubkey()),
		int(C.c_off_ctx_tweak_acc()),
		int(C.c_off_ctx_list_hash()),
		int(C.c_off_ctx_second_key()),
		int(C.c_off_ses_keyagg_ctx()),
		int(C.c_off_ses_nonce_coeff()),
		int(C.c_off_ses_final_nonce()),
		int(C.c_off_ses_challenge()),
	}
}

func rawSign(outSig, sk, digest, auxRand unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_sign(outSig, sk, digest, auxRand))
}

func rawVerify(pk, digest, sig unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_verify(pk, digest, sig))
}

func rawBip32MasterFromSeed(outXprv, seed unsafe.Pointer, seedLen uintptr) int {
	ensureNativeLoaded()
	return int(C.c_bip32_master_from_seed(outXprv, seed, C.size_t(seedLen)))
}

func rawBip32XpubFromXprv(outXpub, xprv unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_bip32_xpub_from_xprv(outXpub, xprv))
}

func rawBip32DeriveXprv(outChild, parent unsafe.Pointer, index uint32) int {
	ensureNativeLoaded()
	return int(C.c_bip32_derive_xprv(outChild, parent, C.uint32_t(index)))
}

func rawBip32DeriveXpub(outChild, parent unsafe.Pointer, index uint32) int {
	ensureNativeLoaded()
	return int(C.c_bip32_derive_xpub(outChild, parent, C.uint32_t(index)))
}

func rawBip32DeriveXpubTweak(outChild, outTweak, parent unsafe.Pointer, index uint32) int {
	ensureNativeLoaded()
	return int(C.c_bip32_derive_xpub_tweak(outChild, outTweak, parent, C.uint32_t(index)))
}

func rawMusig2KeySort(pubkeys unsafe.Pointer, count uintptr) int {
	ensureNativeLoaded()
	return int(C.c_musig2_key_sort(pubkeys, C.size_t(count)))
}

func rawMusig2KeyAgg(outCtx, pubkeys unsafe.Pointer, count uintptr) int {
	ensureNativeLoaded()
	return int(C.c_musig2_key_agg(outCtx, pubkeys, C.size_t(count)))
}

func rawMusig2ApplyTweak(outCtx, ctx, tweak unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_musig2_apply_tweak(outCtx, ctx, tweak))
}

func rawMusig2NonceGen(
	outSecnonce, outPubnonce, sessionRand, sk, pk, aggpk, digest, extraIn unsafe.Pointer,
	extraInLen uintptr,
) int {
	ensureNativeLoaded()
	return int(C.c_musig2_nonce_gen(
		outSecnonce, outPubnonce, sessionRand, sk, pk, aggpk, digest, extraIn, C.size_t(extraInLen),
	))
}

func rawMusig2CounterNonceGen(
	outSecnonce, outPubnonce unsafe.Pointer,
	counter uint64,
	sk, pk, aggpk, digest, extraIn unsafe.Pointer,
	extraInLen uintptr,
) int {
	ensureNativeLoaded()
	return int(C.c_musig2_counter_nonce_gen(
		outSecnonce, outPubnonce, C.uint64_t(counter), sk, pk, aggpk, digest, extraIn, C.size_t(extraInLen),
	))
}

func rawMusig2NonceAgg(outAggnonce, pubnonces unsafe.Pointer, count uintptr) int {
	ensureNativeLoaded()
	return int(C.c_musig2_nonce_agg(outAggnonce, pubnonces, C.size_t(count)))
}

func rawMusig2SessionInit(outSession, keyaggCtx, aggnonce, digest unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_musig2_session_init(outSession, keyaggCtx, aggnonce, digest))
}

func rawMusig2PartialSign(outPsig, secnonce, sk, session unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_musig2_partial_sign(outPsig, secnonce, sk, session))
}

func rawMusig2PartialVerify(psig, pubnonce, pk, session unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_musig2_partial_verify(psig, pubnonce, pk, session))
}

func rawMusig2PartialSigAgg(outSig, psigs unsafe.Pointer, count uintptr, session unsafe.Pointer) int {
	ensureNativeLoaded()
	return int(C.c_musig2_partial_sig_agg(outSig, psigs, C.size_t(count), session))
}

func rawMusig2DeterministicSign(
	outPubnonce, outPsig, sk, aggOtherNonce, pubkeys unsafe.Pointer,
	pubkeyCount uintptr,
	tweaks unsafe.Pointer,
	tweakCount uintptr,
	digest, auxRand unsafe.Pointer,
) int {
	ensureNativeLoaded()
	return int(C.c_musig2_deterministic_sign(
		outPubnonce, outPsig, sk, aggOtherNonce,
		pubkeys, C.size_t(pubkeyCount),
		tweaks, C.size_t(tweakCount),
		digest, auxRand,
	))
}
