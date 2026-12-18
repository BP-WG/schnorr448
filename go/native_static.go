//go:build schnorr448_static

package schnorr448

/*
#cgo CFLAGS: -I${SRCDIR}/zig/include -I${SRCDIR}/zig/decaf448/include -I${SRCDIR}/include
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/prebuilt/darwin_arm64/libschnorr448.a
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/prebuilt/darwin_amd64/libschnorr448.a
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/prebuilt/linux_amd64/libschnorr448.a
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/prebuilt/linux_arm64/libschnorr448.a
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/prebuilt/windows_amd64/libschnorr448.a
#cgo windows,arm64 LDFLAGS: ${SRCDIR}/prebuilt/windows_arm64/libschnorr448.a

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "schnorr448.h"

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

import "unsafe"

// NativeHandle returns 0 when statically linked against prebuilt libschnorr448.a.
func NativeHandle() uintptr {
	return 0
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
	return int(C.schnorr448_sign(
		(*C.schnorr448_sig_t)(outSig),
		(*C.decaf448_seckey_t)(sk),
		(*C.schnorr448_digest_t)(digest),
		(*C.schnorr448_aux_rand_t)(auxRand),
	))
}

func rawVerify(pk, digest, sig unsafe.Pointer) int {
	return int(C.schnorr448_verify(
		(*C.decaf448_pubkey_t)(pk),
		(*C.schnorr448_digest_t)(digest),
		(*C.schnorr448_sig_t)(sig),
	))
}

func rawBip32MasterFromSeed(outXprv, seed unsafe.Pointer, seedLen uintptr) int {
	return int(C.schnorr448_bip32_master_from_seed(
		(*C.schnorr448_xprv_t)(outXprv),
		(*C.uint8_t)(seed),
		C.size_t(seedLen),
	))
}

func rawBip32XpubFromXprv(outXpub, xprv unsafe.Pointer) int {
	return int(C.schnorr448_bip32_xpub_from_xprv(
		(*C.schnorr448_xpub_t)(outXpub),
		(*C.schnorr448_xprv_t)(xprv),
	))
}

func rawBip32DeriveXprv(outChild, parent unsafe.Pointer, index uint32) int {
	return int(C.schnorr448_bip32_derive_xprv(
		(*C.schnorr448_xprv_t)(outChild),
		(*C.schnorr448_xprv_t)(parent),
		C.uint32_t(index),
	))
}

func rawBip32DeriveXpub(outChild, parent unsafe.Pointer, index uint32) int {
	return int(C.schnorr448_bip32_derive_xpub(
		(*C.schnorr448_xpub_t)(outChild),
		(*C.schnorr448_xpub_t)(parent),
		C.uint32_t(index),
	))
}

func rawBip32DeriveXpubTweak(outChild, outTweak, parent unsafe.Pointer, index uint32) int {
	return int(C.schnorr448_bip32_derive_xpub_tweak(
		(*C.schnorr448_xpub_t)(outChild),
		(*C.decaf448_tweak_t)(outTweak),
		(*C.schnorr448_xpub_t)(parent),
		C.uint32_t(index),
	))
}

func rawMusig2KeySort(pubkeys unsafe.Pointer, count uintptr) int {
	return int(C.schnorr448_musig2_key_sort(
		(*C.decaf448_pubkey_t)(pubkeys),
		C.size_t(count),
	))
}

func rawMusig2KeyAgg(outCtx, pubkeys unsafe.Pointer, count uintptr) int {
	return int(C.schnorr448_musig2_key_agg(
		(*C.schnorr448_musig2_keyagg_ctx_t)(outCtx),
		(*C.decaf448_pubkey_t)(pubkeys),
		C.size_t(count),
	))
}

func rawMusig2ApplyTweak(outCtx, ctx, tweak unsafe.Pointer) int {
	return int(C.schnorr448_musig2_apply_tweak(
		(*C.schnorr448_musig2_keyagg_ctx_t)(outCtx),
		(*C.schnorr448_musig2_keyagg_ctx_t)(ctx),
		(*C.decaf448_tweak_t)(tweak),
	))
}

func rawMusig2NonceGen(
	outSecnonce, outPubnonce, sessionRand, sk, pk, aggpk, digest, extraIn unsafe.Pointer,
	extraInLen uintptr,
) int {
	return int(C.schnorr448_musig2_nonce_gen(
		(*C.schnorr448_musig2_secnonce_t)(outSecnonce),
		(*C.schnorr448_musig2_pubnonce_t)(outPubnonce),
		(*C.schnorr448_musig2_session_rand_t)(sessionRand),
		(*C.decaf448_seckey_t)(sk),
		(*C.decaf448_pubkey_t)(pk),
		(*C.decaf448_pubkey_t)(aggpk),
		(*C.schnorr448_digest_t)(digest),
		(*C.uint8_t)(extraIn),
		C.size_t(extraInLen),
	))
}

func rawMusig2CounterNonceGen(
	outSecnonce, outPubnonce unsafe.Pointer,
	counter uint64,
	sk, pk, aggpk, digest, extraIn unsafe.Pointer,
	extraInLen uintptr,
) int {
	return int(C.schnorr448_musig2_counter_nonce_gen(
		(*C.schnorr448_musig2_secnonce_t)(outSecnonce),
		(*C.schnorr448_musig2_pubnonce_t)(outPubnonce),
		C.uint64_t(counter),
		(*C.decaf448_seckey_t)(sk),
		(*C.decaf448_pubkey_t)(pk),
		(*C.decaf448_pubkey_t)(aggpk),
		(*C.schnorr448_digest_t)(digest),
		(*C.uint8_t)(extraIn),
		C.size_t(extraInLen),
	))
}

func rawMusig2NonceAgg(outAggnonce, pubnonces unsafe.Pointer, count uintptr) int {
	return int(C.schnorr448_musig2_nonce_agg(
		(*C.schnorr448_musig2_aggnonce_t)(outAggnonce),
		(*C.schnorr448_musig2_pubnonce_t)(pubnonces),
		C.size_t(count),
	))
}

func rawMusig2SessionInit(outSession, keyaggCtx, aggnonce, digest unsafe.Pointer) int {
	return int(C.schnorr448_musig2_session_init(
		(*C.schnorr448_musig2_session_t)(outSession),
		(*C.schnorr448_musig2_keyagg_ctx_t)(keyagg_ctx_ptr(keyaggCtx)),
		(*C.schnorr448_musig2_aggnonce_t)(aggnonce),
		(*C.schnorr448_digest_t)(digest),
	))
}

func keyagg_ctx_ptr(p unsafe.Pointer) unsafe.Pointer { return p }

func rawMusig2PartialSign(outPsig, secnonce, sk, session unsafe.Pointer) int {
	return int(C.schnorr448_musig2_partial_sign(
		(*C.schnorr448_musig2_psig_t)(outPsig),
		(*C.schnorr448_musig2_secnonce_t)(secnonce),
		(*C.decaf448_seckey_t)(sk),
		(*C.schnorr448_musig2_session_t)(session),
	))
}

func rawMusig2PartialVerify(psig, pubnonce, pk, session unsafe.Pointer) int {
	return int(C.schnorr448_musig2_partial_verify(
		(*C.schnorr448_musig2_psig_t)(psig),
		(*C.schnorr448_musig2_pubnonce_t)(pubnonce),
		(*C.decaf448_pubkey_t)(pk),
		(*C.schnorr448_musig2_session_t)(session),
	))
}

func rawMusig2PartialSigAgg(outSig, psigs unsafe.Pointer, count uintptr, session unsafe.Pointer) int {
	return int(C.schnorr448_musig2_partial_sig_agg(
		(*C.schnorr448_sig_t)(outSig),
		(*C.schnorr448_musig2_psig_t)(psigs),
		C.size_t(count),
		(*C.schnorr448_musig2_session_t)(session),
	))
}

func rawMusig2DeterministicSign(
	outPubnonce, outPsig, sk, aggOtherNonce, pubkeys unsafe.Pointer,
	pubkeyCount uintptr,
	tweaks unsafe.Pointer,
	tweakCount uintptr,
	digest, auxRand unsafe.Pointer,
) int {
	return int(C.schnorr448_musig2_deterministic_sign(
		(*C.schnorr448_musig2_pubnonce_t)(outPubnonce),
		(*C.schnorr448_musig2_psig_t)(outPsig),
		(*C.decaf448_seckey_t)(sk),
		(*C.schnorr448_musig2_aggnonce_t)(aggOtherNonce),
		(*C.decaf448_pubkey_t)(pubkeys),
		C.size_t(pubkeyCount),
		(*C.decaf448_tweak_t)(tweaks),
		C.size_t(tweakCount),
		(*C.schnorr448_digest_t)(digest),
		(*C.schnorr448_aux_rand_t)(auxRand),
	))
}
