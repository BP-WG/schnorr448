package schnorr448

import (
	"fmt"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// Canonical protocol byte lengths and BIP-32 hardened derivation flag matching include/schnorr448.h.
const (
	SignatureLen   = 112
	DigestLen      = 32
	AuxRandLen     = 32
	ChainCodeLen   = 32
	ExtendedKeyLen = 88
	MinSeedLen     = 16
	HardenedBit    = uint32(0x80000000)

	SessionRandLen = 32
	SecNonceLen    = 168
	PubNonceLen    = 112
	AggNonceLen    = 112
	PartialSigLen  = 56
	KeyAggCtxLen   = 200
	SessionLen     = 368
)

// C ABI schnorr448_status_t and shared decaf448_status_t status codes matching include/schnorr448.h.
const (
	StatusOK                  = decaf448.StatusOK
	ErrCodeNullPtr            = decaf448.ErrCodeNullPtr
	ErrCodeInvalidScalar      = decaf448.ErrCodeInvalidScalar
	ErrCodeInvalidElement     = decaf448.ErrCodeInvalidElement
	ErrCodeInvalidKey         = decaf448.ErrCodeInvalidKey
	ErrCodeInvalidTweak       = decaf448.ErrCodeInvalidTweak
	ErrCodeNotEqual           = decaf448.ErrCodeNotEqual
	ErrCodeInvalidSig         = -100
	ErrCodeVerifyFailed       = -101
	ErrCodeInvalidSeed        = -102
	ErrCodeHardenedPub        = -103
	ErrCodeDerivation         = -104
	ErrCodeInvalidSignerCount = -105
	ErrCodeInvalidNonce       = -106
	ErrCodeInvalidContext     = -107
	ErrCodeInvalidPartialSig  = -108
	ErrCodeInvalidExtraIn     = -109
)

// StructLayout aliases decaf448.StructLayout for C ABI struct layout inspection.
type StructLayout = decaf448.StructLayout

// Re-exported decaf448 C ABI struct layouts alongside verified schnorr448 C ABI struct layouts.
var (
	ScalarLayout     = decaf448.ScalarLayout
	WideScalarLayout = decaf448.WideScalarLayout
	ElementLayout    = decaf448.ElementLayout
	SecKeyLayout     = decaf448.SecKeyLayout
	PubKeyLayout     = decaf448.PubKeyLayout
	TweakLayout      = decaf448.TweakLayout

	SigLayout         StructLayout
	DigestLayout      StructLayout
	AuxRandLayout     StructLayout
	ChainCodeLayout   StructLayout
	XprvLayout        StructLayout
	XpubLayout        StructLayout
	SessionRandLayout StructLayout
	PubNonceLayout    StructLayout
	AggNonceLayout    StructLayout
	PsigLayout        StructLayout
	SecNonceLayout    StructLayout
	KeyAggCtxLayout   StructLayout
	SessionLayout     StructLayout
)

func init() {
	raw := rawProtoStructLayouts()
	specs := []struct {
		dst          *StructLayout
		name         string
		expectedSize int
		actual       struct{ size, align int }
	}{
		{&SigLayout, "schnorr448_sig_t", SignatureLen, raw[0]},
		{&DigestLayout, "schnorr448_digest_t", DigestLen, raw[1]},
		{&AuxRandLayout, "schnorr448_aux_rand_t", AuxRandLen, raw[2]},
		{&ChainCodeLayout, "schnorr448_chaincode_t", ChainCodeLen, raw[3]},
		{&XprvLayout, "schnorr448_xprv_t", ExtendedKeyLen, raw[4]},
		{&XpubLayout, "schnorr448_xpub_t", ExtendedKeyLen, raw[5]},
		{&SessionRandLayout, "schnorr448_musig2_session_rand_t", SessionRandLen, raw[6]},
		{&PubNonceLayout, "schnorr448_musig2_pubnonce_t", PubNonceLen, raw[7]},
		{&AggNonceLayout, "schnorr448_musig2_aggnonce_t", AggNonceLen, raw[8]},
		{&PsigLayout, "schnorr448_musig2_psig_t", PartialSigLen, raw[9]},
		{&SecNonceLayout, "schnorr448_musig2_secnonce_t", SecNonceLen, raw[10]},
		{&KeyAggCtxLayout, "schnorr448_musig2_keyagg_ctx_t", KeyAggCtxLen, raw[11]},
		{&SessionLayout, "schnorr448_musig2_session_t", SessionLen, raw[12]},
	}

	for _, s := range specs {
		if s.actual.size != s.expectedSize || s.actual.align != 1 {
			panic(fmt.Sprintf(
				"schnorr448 ABI mismatch for %s: expected size=%d align=1, got size=%d align=%d",
				s.name, s.expectedSize, s.actual.size, s.actual.align,
			))
		}
		*s.dst = StructLayout{
			Name:      s.name,
			ByteSize:  s.actual.size,
			ByteAlign: s.actual.align,
		}
	}

	offsets := rawProtoFieldOffsets()
	expectedOffsets := [15]struct {
		name string
		want int
	}{
		{"xprv.seckey", 0},
		{"xprv.chain_code", 56},
		{"xpub.pubkey", 0},
		{"xpub.chain_code", 56},
		{"secnonce.k1", 0},
		{"secnonce.k2", 56},
		{"secnonce.pk", 112},
		{"keyagg_ctx.agg_pubkey", 0},
		{"keyagg_ctx.tweak_acc", 56},
		{"keyagg_ctx.keyagg_list_hash", 112},
		{"keyagg_ctx.second_key", 144},
		{"session.keyagg_ctx", 0},
		{"session.nonce_coeff", 200},
		{"session.final_nonce", 256},
		{"session.challenge", 312},
	}
	for i, exp := range expectedOffsets {
		if offsets[i] != exp.want {
			panic(fmt.Sprintf(
				"schnorr448 ABI offset mismatch for %s: expected %d, got %d",
				exp.name, exp.want, offsets[i],
			))
		}
	}
}

// Low-level C ABI wrappers over all 18 libschnorr448 exports.

func FfiSign(outSig, sk, digest, auxRand unsafe.Pointer) int {
	return rawSign(outSig, sk, digest, auxRand)
}

func FfiVerify(pk, digest, sig unsafe.Pointer) int {
	return rawVerify(pk, digest, sig)
}

func FfiBip32MasterFromSeed(outXprv, seed unsafe.Pointer, seedLen uintptr) int {
	return rawBip32MasterFromSeed(outXprv, seed, seedLen)
}

func FfiBip32XpubFromXprv(outXpub, xprv unsafe.Pointer) int {
	return rawBip32XpubFromXprv(outXpub, xprv)
}

func FfiBip32DeriveXprv(outChild, parent unsafe.Pointer, index uint32) int {
	return rawBip32DeriveXprv(outChild, parent, index)
}

func FfiBip32DeriveXpub(outChild, parent unsafe.Pointer, index uint32) int {
	return rawBip32DeriveXpub(outChild, parent, index)
}

func FfiBip32DeriveXpubTweak(outChild, outTweak, parent unsafe.Pointer, index uint32) int {
	return rawBip32DeriveXpubTweak(outChild, outTweak, parent, index)
}

func FfiMusig2KeySort(pubkeys unsafe.Pointer, count uintptr) int {
	return rawMusig2KeySort(pubkeys, count)
}

func FfiMusig2KeyAgg(outCtx, pubkeys unsafe.Pointer, count uintptr) int {
	return rawMusig2KeyAgg(outCtx, pubkeys, count)
}

func FfiMusig2ApplyTweak(outCtx, ctx, tweak unsafe.Pointer) int {
	return rawMusig2ApplyTweak(outCtx, ctx, tweak)
}

func FfiMusig2NonceGen(outSecnonce, outPubnonce, sessionRand, sk, pk, aggpk, digest, extraIn unsafe.Pointer, extraInLen uintptr) int {
	return rawMusig2NonceGen(outSecnonce, outPubnonce, sessionRand, sk, pk, aggpk, digest, extraIn, extraInLen)
}

func FfiMusig2CounterNonceGen(outSecnonce, outPubnonce unsafe.Pointer, counter uint64, sk, pk, aggpk, digest, extraIn unsafe.Pointer, extraInLen uintptr) int {
	return rawMusig2CounterNonceGen(outSecnonce, outPubnonce, counter, sk, pk, aggpk, digest, extraIn, extraInLen)
}

func FfiMusig2NonceAgg(outAggnonce, pubnonces unsafe.Pointer, count uintptr) int {
	return rawMusig2NonceAgg(outAggnonce, pubnonces, count)
}

func FfiMusig2SessionInit(outSession, keyaggCtx, aggnonce, digest unsafe.Pointer) int {
	return rawMusig2SessionInit(outSession, keyaggCtx, aggnonce, digest)
}

func FfiMusig2PartialSign(outPsig, secnonce, sk, session unsafe.Pointer) int {
	return rawMusig2PartialSign(outPsig, secnonce, sk, session)
}

func FfiMusig2PartialVerify(psig, pubnonce, pk, session unsafe.Pointer) int {
	return rawMusig2PartialVerify(psig, pubnonce, pk, session)
}

func FfiMusig2PartialSigAgg(outSig, psigs unsafe.Pointer, count uintptr, session unsafe.Pointer) int {
	return rawMusig2PartialSigAgg(outSig, psigs, count, session)
}

func FfiMusig2DeterministicSign(
	outPubnonce, outPsig, sk, aggOtherNonce, pubkeys unsafe.Pointer,
	pubkeyCount uintptr,
	tweaks unsafe.Pointer,
	tweakCount uintptr,
	digest, auxRand unsafe.Pointer,
) int {
	return rawMusig2DeterministicSign(
		outPubnonce, outPsig, sk, aggOtherNonce, pubkeys, pubkeyCount, tweaks, tweakCount, digest, auxRand,
	)
}
