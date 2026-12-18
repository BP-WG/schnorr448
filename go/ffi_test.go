package schnorr448

import (
	"bytes"
	"testing"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

func TestCAbiLayoutsConstantsAndFieldOffsetsMatchHeaders(t *testing.T) {
	if ScalarLen != 56 || WideScalarLen != 112 || ElementLen != 56 || SecretKeyLen != 56 || PublicKeyLen != 56 || TweakLen != 56 ||
		SignatureLen != 112 || DigestLen != 32 || AuxRandLen != 32 || ChainCodeLen != 32 || ExtendedKeyLen != 88 ||
		HardenedBit != 0x80000000 ||
		SessionRandLen != 32 || SecNonceLen != 168 || PubNonceLen != 112 || AggNonceLen != 112 ||
		PartialSigLen != 56 || KeyAggCtxLen != 200 || SessionLen != 368 {
		t.Fatalf("unexpected C ABI byte length constants")
	}

	if StatusOK != 0 || ErrCodeNullPtr != -1 || ErrCodeInvalidScalar != -2 || ErrCodeInvalidElement != -3 ||
		ErrCodeInvalidKey != -4 || ErrCodeInvalidTweak != -5 || ErrCodeNotEqual != -6 ||
		ErrCodeInvalidSig != -100 || ErrCodeVerifyFailed != -101 || ErrCodeInvalidSeed != -102 ||
		ErrCodeHardenedPub != -103 || ErrCodeDerivation != -104 || ErrCodeInvalidSignerCount != -105 ||
		ErrCodeInvalidNonce != -106 || ErrCodeInvalidContext != -107 || ErrCodeInvalidPartialSig != -108 ||
		ErrCodeInvalidExtraIn != -109 {
		t.Fatalf("unexpected C ABI status constants")
	}

	checks := []struct {
		layout StructLayout
		size   int
	}{
		{ScalarLayout, 56},
		{WideScalarLayout, 112},
		{ElementLayout, 56},
		{SecKeyLayout, 56},
		{PubKeyLayout, 56},
		{TweakLayout, 56},
		{SigLayout, 112},
		{DigestLayout, 32},
		{AuxRandLayout, 32},
		{ChainCodeLayout, 32},
		{XprvLayout, 88},
		{XpubLayout, 88},
		{SessionRandLayout, 32},
		{PubNonceLayout, 112},
		{AggNonceLayout, 112},
		{PsigLayout, 56},
		{SecNonceLayout, 168},
		{KeyAggCtxLayout, 200},
		{SessionLayout, 368},
	}
	for _, c := range checks {
		if c.layout.ByteSize != c.size || c.layout.ByteAlign != 1 {
			t.Fatalf("layout mismatch for %s: %+v", c.layout.Name, c.layout)
		}
	}
}

func TestFfiNullGuardsDualLibraryAndMuSig2EndToEnd(t *testing.T) {
	var nul unsafe.Pointer
	seedBytes := []byte("decaf448-rust-ffi-dual-library-seed-0123456789")

	seedPtr := cCalloc(uintptr(len(seedBytes)))
	defer cFree(seedPtr)
	copy(unsafe.Slice((*byte)(seedPtr), len(seedBytes)), seedBytes)

	master := cCalloc(ExtendedKeyLen)
	defer cFree(master)

	if rc := FfiBip32MasterFromSeed(nul, seedPtr, uintptr(len(seedBytes))); rc != ErrCodeNullPtr {
		t.Fatalf("expected ErrCodeNullPtr, got %d", rc)
	}
	if rc := FfiBip32MasterFromSeed(master, nul, 0); rc != ErrCodeNullPtr {
		t.Fatalf("expected ErrCodeNullPtr for nil seed, got %d", rc)
	}
	if rc := FfiBip32MasterFromSeed(master, seedPtr, 15); rc != ErrCodeInvalidSeed {
		t.Fatalf("expected ErrCodeInvalidSeed, got %d", rc)
	}
	if rc := FfiBip32MasterFromSeed(master, seedPtr, uintptr(len(seedBytes))); rc != StatusOK {
		t.Fatalf("FfiBip32MasterFromSeed: %d", rc)
	}
	if rc := decaf448.FfiSeckeyValidate(master); rc != StatusOK {
		t.Fatalf("decaf448.FfiSeckeyValidate: %d", rc)
	}

	// In-place hardened + non-hardened derivation.
	acct := cCalloc(ExtendedKeyLen)
	defer cFree(acct)
	copy(unsafe.Slice((*byte)(acct), ExtendedKeyLen), unsafe.Slice((*byte)(master), ExtendedKeyLen))
	if rc := FfiBip32DeriveXprv(acct, acct, HardenedBit|44); rc != StatusOK {
		t.Fatalf("FfiBip32DeriveXprv(hardened): %d", rc)
	}

	acctXpub := cCalloc(ExtendedKeyLen)
	defer cFree(acctXpub)
	if rc := FfiBip32XpubFromXprv(acctXpub, acct); rc != StatusOK {
		t.Fatalf("FfiBip32XpubFromXprv: %d", rc)
	}
	if rc := decaf448.FfiPubkeyValidate(acctXpub); rc != StatusOK {
		t.Fatalf("decaf448.FfiPubkeyValidate: %d", rc)
	}
	if rc := FfiBip32DeriveXpub(acctXpub, acctXpub, HardenedBit); rc != ErrCodeHardenedPub {
		t.Fatalf("expected ErrCodeHardenedPub, got %d", rc)
	}

	childXprv := cCalloc(ExtendedKeyLen)
	defer cFree(childXprv)
	copy(unsafe.Slice((*byte)(childXprv), ExtendedKeyLen), unsafe.Slice((*byte)(acct), ExtendedKeyLen))
	childXpub := cCalloc(ExtendedKeyLen)
	defer cFree(childXpub)
	copy(unsafe.Slice((*byte)(childXpub), ExtendedKeyLen), unsafe.Slice((*byte)(acctXpub), ExtendedKeyLen))

	if rc := FfiBip32DeriveXprv(childXprv, childXprv, 7); rc != StatusOK {
		t.Fatalf("FfiBip32DeriveXprv(7): %d", rc)
	}
	if rc := FfiBip32DeriveXpub(childXpub, childXpub, 7); rc != StatusOK {
		t.Fatalf("FfiBip32DeriveXpub(7): %d", rc)
	}

	directPk := cCalloc(PublicKeyLen)
	defer cFree(directPk)
	if rc := decaf448.FfiPubkeyFromSeckey(directPk, childXprv); rc != StatusOK {
		t.Fatalf("decaf448.FfiPubkeyFromSeckey: %d", rc)
	}
	if !bytes.Equal(unsafe.Slice((*byte)(directPk), 56), unsafe.Slice((*byte)(childXpub), 56)) {
		t.Fatalf("derived pubkey mismatch")
	}

	digest := cCalloc(DigestLen)
	defer cFree(digest)
	copy(unsafe.Slice((*byte)(digest), DigestLen), bytes.Repeat([]byte{0x42}, DigestLen))

	zeroAux := cCalloc(AuxRandLen)
	defer cFree(zeroAux)
	aux := cCalloc(AuxRandLen)
	defer cFree(aux)
	copy(unsafe.Slice((*byte)(aux), AuxRandLen), bytes.Repeat([]byte{0xa5}, AuxRandLen))

	sigNull := cCalloc(SignatureLen)
	defer cFree(sigNull)
	sigZero := cCalloc(SignatureLen)
	defer cFree(sigZero)
	sigHedged := cCalloc(SignatureLen)
	defer cFree(sigHedged)

	if rc := FfiSign(sigNull, childXprv, digest, nul); rc != StatusOK {
		t.Fatalf("FfiSign(nil): %d", rc)
	}
	if rc := FfiSign(sigZero, childXprv, digest, zeroAux); rc != StatusOK {
		t.Fatalf("FfiSign(zero): %d", rc)
	}
	if rc := FfiSign(sigHedged, childXprv, digest, aux); rc != StatusOK {
		t.Fatalf("FfiSign(hedged): %d", rc)
	}
	if !bytes.Equal(unsafe.Slice((*byte)(sigNull), SignatureLen), unsafe.Slice((*byte)(sigZero), SignatureLen)) {
		t.Fatalf("sigNull != sigZero")
	}
	if rc := FfiVerify(childXpub, digest, sigNull); rc != StatusOK {
		t.Fatalf("FfiVerify(sigNull): %d", rc)
	}
	if rc := FfiVerify(childXpub, digest, sigHedged); rc != StatusOK {
		t.Fatalf("FfiVerify(sigHedged): %d", rc)
	}

	// Verify unconditional secnonce zeroization on NULL required pointer in FfiMusig2PartialSign.
	snWipe := cCalloc(SecNonceLen)
	defer cFree(snWipe)
	copy(unsafe.Slice((*byte)(snWipe), SecNonceLen), bytes.Repeat([]byte{0xaa}, SecNonceLen))
	sessionBuf := cCalloc(SessionLen)
	defer cFree(sessionBuf)

	if rc := FfiMusig2PartialSign(nul, snWipe, childXprv, sessionBuf); rc != ErrCodeNullPtr {
		t.Fatalf("expected ErrCodeNullPtr, got %d", rc)
	}
	if !bytes.Equal(make([]byte, SecNonceLen), unsafe.Slice((*byte)(snWipe), SecNonceLen)) {
		t.Fatalf("FfiMusig2PartialSign failed to unconditionally wipe secnonce on NULL out_psig")
	}

	decaf448.FfiZeroize(master, ExtendedKeyLen)
	decaf448.FfiZeroize(acct, ExtendedKeyLen)
	decaf448.FfiZeroize(childXprv, ExtendedKeyLen)
	if !bytes.Equal(make([]byte, ExtendedKeyLen), unsafe.Slice((*byte)(master), ExtendedKeyLen)) {
		t.Fatalf("decaf448.FfiZeroize failed")
	}
}
