package schnorr448

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

func decodeHexClean(t *testing.T, s string, expectedLen int) []byte {
	t.Helper()
	var clean strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			clean.WriteByte(c)
		}
	}
	if clean.Len() != expectedLen*2 {
		t.Fatalf("expected %d hex chars, got %d", expectedLen*2, clean.Len())
	}
	out, err := hex.DecodeString(clean.String())
	if err != nil {
		t.Fatalf("hex.DecodeString: %v", err)
	}
	return out
}

func fillPattern(n, mul, bias int) []byte {
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte((i*mul + bias) & 0xff)
	}
	return out
}

func deterministicSkBytes(mulStep, addBias, msb int) []byte {
	out := make([]byte, 56)
	for i := 0; i < 55; i++ {
		out[i] = byte((i*mulStep + addBias) & 0xff)
	}
	out[55] = byte(msb)
	return out
}

func addBytes56(t *testing.T, a, b []byte) []byte {
	t.Helper()
	out := make([]byte, 56)
	carry := 0
	for i := 0; i < 56; i++ {
		sum := int(a[i]) + int(b[i]) + carry
		out[i] = byte(sum & 0xff)
		carry = sum >> 8
	}
	if carry != 0 {
		t.Fatalf("unexpected 56-byte carry: %d", carry)
	}
	return out
}

func scalarLMinus1(t *testing.T) []byte {
	return decodeHexClean(t,
		"f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c "+
			"ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
		56,
	)
}

func scalarL(t *testing.T) []byte {
	return decodeHexClean(t,
		"f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c "+
			"ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
		56,
	)
}

func scalarLPlus1(t *testing.T) []byte {
	return decodeHexClean(t,
		"f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c "+
			"ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f",
		56,
	)
}

func scalarPow446(t *testing.T) []byte {
	return decodeHexClean(t,
		"00000000 00000000 00000000 00000000 00000000 00000000 00000000 "+
			"00000000 00000000 00000000 00000000 00000000 00000000 00000040",
		56,
	)
}

func fieldP(t *testing.T) []byte {
	return decodeHexClean(t,
		"ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff "+
			"feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
		56,
	)
}

func fieldPPlus1(t *testing.T) []byte {
	return decodeHexClean(t,
		"00000000 00000000 00000000 00000000 00000000 00000000 00000000 "+
			"ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
		56,
	)
}

func invalidElemNonCanonical(t *testing.T) []byte {
	return decodeHexClean(t,
		"8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e "+
			"ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
		56,
	)
}

func invalidElemNegativeLsb(t *testing.T) []byte {
	return decodeHexClean(t,
		"15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f "+
			"d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
		56,
	)
}

func invalidElemNonSquare(t *testing.T) []byte {
	return decodeHexClean(t,
		"58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f "+
			"d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
		56,
	)
}

func TestDirectDecaf448TypeAndErrorUnification(t *testing.T) {
	if reflect.TypeFor[SecretKey]() != reflect.TypeFor[decaf448.SecretKey]() ||
		reflect.TypeFor[PublicKey]() != reflect.TypeFor[decaf448.PublicKey]() ||
		reflect.TypeFor[Tweak]() != reflect.TypeFor[decaf448.Tweak]() ||
		reflect.TypeFor[Scalar]() != reflect.TypeFor[decaf448.Scalar]() ||
		reflect.TypeFor[Element]() != reflect.TypeFor[decaf448.Element]() ||
		reflect.TypeFor[KeyPair]() != reflect.TypeFor[decaf448.KeyPair]() ||
		reflect.TypeFor[Keypair]() != reflect.TypeFor[decaf448.KeyPair]() ||
		reflect.TypeFor[Error]() != reflect.TypeFor[decaf448.Error]() {
		t.Fatalf("expected direct Go type aliases to decaf448 types")
	}
	if !errors.Is(ErrInvalidPublicKey, decaf448.ErrInvalidPublicKey) {
		t.Fatalf("ErrInvalidPublicKey does not match decaf448.ErrInvalidPublicKey")
	}
}

func TestMatchesIndependentPythonRfc9496Bip32SchnorrOracle(t *testing.T) {
	seed := sequenceBytes(32, 0)
	master, err := MasterFromSeed(seed)
	if err != nil {
		t.Fatalf("MasterFromSeed: %v", err)
	}
	defer master.Close()

	child, err := master.DerivePathStr("m/44'/7")
	if err != nil {
		t.Fatalf("DerivePathStr: %v", err)
	}
	defer child.Close()

	childXpub, err := child.ToExtendedPublic()
	if err != nil {
		t.Fatalf("ToExtendedPublic: %v", err)
	}

	expectedSk := decodeHexClean(t,
		"690daa824dd6feec608b2c83bdadefc0999b06404e277dbe40779049b3f1e373"+
			"5f922bef6e4042d7971eaf875f6941afdd179151c6738925",
		56,
	)
	expectedPk := decodeHexClean(t,
		"2cae703a07e5630f22ea37dfc7faf0198cdb88c6e780a088b47b173dbef35546"+
			"1ec210a275b7e4739a66c3ec41e7a89ee77879e7feca17c5",
		56,
	)
	expectedCc := decodeHexClean(t,
		"54f4dfd4ea5b8fb1af315694ed01a41ebb14760e1cc748a73197b385ab061c65",
		32,
	)
	digest := decodeHexClean(t,
		"6a946b351b37bd7b8ca6800318de5ae6a5a21372fc93c83814b38467590fbff8",
		32,
	)
	expectedSigHedged := decodeHexClean(t,
		"7eef5118ce5fabfbdb190620de236b4f5a4b8dc0119020ae929696caad127c6e"+
			"973062ffb1f7bdbf4e357ea40bf8b884603e5f071215eeb0669dd619ce8179a9"+
			"b638c7f7c5942be857348eb1e7a0bbdf28bf8823647763bf98a01ea7ecbe5580"+
			"6a8236791fbeee2defd0f8b44934111a",
		112,
	)
	expectedSigDet := decodeHexClean(t,
		"d4d610a8f24f02cc78acf029128a09ee1422f9d1d3a2b6590c66557cb3691510"+
			"ca552332fb9b5162b7c16741f8854f6964aed4e41d98e2a42f76a6e7daf15ce1"+
			"51d888afd304d78bc110e2eef0831765685b495505db2a542507d273dc7358ed"+
			"7592a071ae280213a6adc2bf86e24300",
		112,
	)

	skBytes, err := child.SecretKeyBytes()
	if err != nil {
		t.Fatalf("SecretKeyBytes: %v", err)
	}
	defer Zeroize(skBytes)
	cc, err := child.ChainCode()
	if err != nil {
		t.Fatalf("ChainCode: %v", err)
	}

	if !bytes.Equal(expectedSk, skBytes) ||
		!bytes.Equal(expectedCc, cc.Bytes()) ||
		!bytes.Equal(expectedPk, childXpub.PublicKeyBytes()) ||
		!bytes.Equal(expectedCc, childXpub.ChainCode().Bytes()) {
		t.Fatalf("derived BIP-32 keys/chaincode do not match Python oracle")
	}

	sigHedged, err := child.SignHedged(digest, bytes.Repeat([]byte{0xa5}, 32))
	if err != nil {
		t.Fatalf("SignHedged: %v", err)
	}
	sigDet, err := child.SignDeterministic(digest)
	if err != nil {
		t.Fatalf("SignDeterministic: %v", err)
	}
	sigZeroAux, err := child.SignHedged(digest, make([]byte, 32))
	if err != nil {
		t.Fatalf("SignHedged(zero): %v", err)
	}

	if !bytes.Equal(expectedSigHedged, sigHedged.Bytes()) ||
		!bytes.Equal(expectedSigDet, sigDet.Bytes()) ||
		!sigDet.Equal(sigZeroAux) {
		t.Fatalf("Schnorr signatures do not match Python oracle")
	}
	if err := childXpub.Verify(digest, sigHedged); err != nil {
		t.Fatalf("Verify(hedged): %v", err)
	}
	if err := childXpub.Verify(digest, sigDet); err != nil {
		t.Fatalf("Verify(det): %v", err)
	}
}

func TestSchnorrDeterminismHedgingAndKeypairRoundtrip(t *testing.T) {
	sk, err := SecretKeyFromBytes(deterministicSkBytes(37, 13, 0x2a))
	if err != nil {
		t.Fatalf("SecretKeyFromBytes: %v", err)
	}
	defer sk.Close()

	kp, err := KeyPairFromSecretKey(sk)
	if err != nil {
		t.Fatalf("KeyPairFromSecretKey: %v", err)
	}
	defer kp.Close()

	kpSk, err := kp.SecretKey()
	if err != nil {
		t.Fatalf("kp.SecretKey: %v", err)
	}
	defer kpSk.Close()
	if !sk.Equal(kpSk) || !sk.PublicKey().Equal(kp.PublicKey()) {
		t.Fatalf("KeyPair mismatch")
	}

	digest := fillPattern(32, 29, 7)
	auxA := fillPattern(32, 17, 5)
	auxB := fillPattern(32, 89, 23)

	sDet1, err := Sign(sk, digest, nil)
	if err != nil {
		t.Fatalf("Sign(nil): %v", err)
	}
	sDet2, err := SignKeyPairDeterministic(kp, digest)
	if err != nil {
		t.Fatalf("SignKeyPairDeterministic: %v", err)
	}
	sZero, err := SignKeyPairHedged(kp, digest, make([]byte, 32))
	if err != nil {
		t.Fatalf("SignKeyPairHedged(zero): %v", err)
	}
	if !sDet1.Equal(sDet2) || !sDet1.Equal(sZero) {
		t.Fatalf("deterministic / zero-aux mismatch")
	}

	sA1, err := SignKeyPairHedged(kp, digest, auxA)
	if err != nil {
		t.Fatalf("SignKeyPairHedged(A): %v", err)
	}
	sA2, err := Sign(sk, digest, auxA)
	if err != nil {
		t.Fatalf("Sign(sk, A): %v", err)
	}
	sB, err := SignKeyPairHedged(kp, digest, auxB)
	if err != nil {
		t.Fatalf("SignKeyPairHedged(B): %v", err)
	}
	if !sA1.Equal(sA2) || sDet1.Equal(sA1) || sDet1.Equal(sB) || sA1.Equal(sB) {
		t.Fatalf("hedged signature distinctness failure")
	}
	if bytes.Equal(sA1.RBytes(), sB.RBytes()) {
		t.Fatalf("expected distinct R nonces for distinct aux_rand")
	}

	for _, sig := range []Signature{sDet1, sA1, sB} {
		if err := VerifyKeyPair(kp, digest, sig); err != nil {
			t.Fatalf("VerifyKeyPair: %v", err)
		}
		if err := Verify(kp.PublicKey(), digest, sig); err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if err := VerifyRaw(kp.PublicKey().Bytes(), digest, sig.Bytes()); err != nil {
			t.Fatalf("VerifyRaw: %v", err)
		}
	}
}

func TestSchnorrBoundaryKeysMalleabilityAndBitFlips(t *testing.T) {
	digest := fillPattern(32, 41, 9)
	aux := fillPattern(32, 53, 11)

	for _, badSk := range [][]byte{
		make([]byte, 56),
		scalarL(t),
		scalarLPlus1(t),
		scalarPow446(t),
		bytes.Repeat([]byte{0xff}, 56),
	} {
		if _, err := SecretKeyFromBytes(badSk); !errors.Is(err, ErrInvalidSecretKey) {
			t.Fatalf("expected ErrInvalidSecretKey, got %v", err)
		}
		if _, err := KeyPairFromBytes(badSk); !errors.Is(err, ErrInvalidSecretKey) {
			t.Fatalf("expected ErrInvalidSecretKey from KeyPairFromBytes, got %v", err)
		}
	}

	oneBytes := make([]byte, 56)
	oneBytes[0] = 1
	for _, extreme := range [][]byte{oneBytes, scalarLMinus1(t)} {
		sk, err := SecretKeyFromBytes(extreme)
		if err != nil {
			t.Fatalf("SecretKeyFromBytes(extreme): %v", err)
		}
		pk := sk.PublicKey()
		sigD, err := SignDeterministic(sk, digest)
		if err != nil {
			t.Fatalf("SignDeterministic(extreme): %v", err)
		}
		sigH, err := SignHedged(sk, digest, aux)
		if err != nil {
			t.Fatalf("SignHedged(extreme): %v", err)
		}
		if err := Verify(pk, digest, sigD); err != nil {
			t.Fatalf("Verify(sigD): %v", err)
		}
		if err := Verify(pk, digest, sigH); err != nil {
			t.Fatalf("Verify(sigH): %v", err)
		}
		sk.Close()
	}

	sk, err := SecretKeyFromBytes(deterministicSkBytes(71, 19, 0x2e))
	if err != nil {
		t.Fatalf("sk: %v", err)
	}
	defer sk.Close()
	pk := sk.PublicKey()

	otherSk, err := SecretKeyFromBytes(deterministicSkBytes(89, 47, 0x2c))
	if err != nil {
		t.Fatalf("otherSk: %v", err)
	}
	otherPk := otherSk.PublicKey()
	otherSk.Close()

	sig, err := SignHedged(sk, digest, aux)
	if err != nil {
		t.Fatalf("SignHedged: %v", err)
	}

	genNegLsb := ElementGenerator().Bytes()
	genNegLsb[0] |= 1
	for _, badPk := range [][]byte{
		make([]byte, 56),
		fieldP(t),
		fieldPPlus1(t),
		bytes.Repeat([]byte{0xff}, 56),
		invalidElemNonCanonical(t),
		invalidElemNegativeLsb(t),
		genNegLsb,
		invalidElemNonSquare(t),
	} {
		if _, err := PublicKeyFromBytes(badPk); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("PublicKeyFromBytes(badPk): got %v", err)
		}
		if err := VerifyRaw(badPk, digest, sig.Bytes()); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("VerifyRaw(badPk): got %v", err)
		}
	}

	rNegLsb := sig.RBytes()
	rNegLsb[0] |= 1
	for _, badR := range [][]byte{
		fieldP(t),
		fieldPPlus1(t),
		bytes.Repeat([]byte{0xff}, 56),
		invalidElemNonCanonical(t),
		invalidElemNegativeLsb(t),
		rNegLsb,
		invalidElemNonSquare(t),
	} {
		if _, err := SignatureFromComponents(badR, sig.SBytes()); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("SignatureFromComponents(badR): got %v", err)
		}
		raw := sig.Bytes()
		copy(raw[:56], badR)
		if err := VerifyRaw(pk.Bytes(), digest, raw); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("VerifyRaw(badR): got %v", err)
		}
	}

	sPlusL := addBytes56(t, sig.SBytes(), scalarL(t))
	for _, badS := range [][]byte{
		scalarL(t),
		scalarLPlus1(t),
		sPlusL,
		scalarPow446(t),
		bytes.Repeat([]byte{0xff}, 56),
	} {
		if _, err := SignatureFromComponents(sig.RBytes(), badS); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("SignatureFromComponents(badS): got %v", err)
		}
		raw := sig.Bytes()
		copy(raw[56:], badS)
		if err := VerifyRaw(pk.Bytes(), digest, raw); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("VerifyRaw(badS): got %v", err)
		}
	}

	sScalar, err := sig.SScalar()
	if err != nil {
		t.Fatalf("SScalar: %v", err)
	}
	negS := sScalar.Neg()
	negSBytes := negS.Bytes()
	negS.Close()
	sScalar.Close()

	negSSig, err := SignatureFromComponents(sig.RBytes(), negSBytes)
	if err != nil {
		t.Fatalf("SignatureFromComponents(negS): %v", err)
	}
	if err := Verify(pk, digest, negSSig); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed for -s, got %v", err)
	}
	if err := Verify(otherPk, digest, sig); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed for wrong pk, got %v", err)
	}

	for i := 0; i < 56; i++ {
		flippedPk := pk.Bytes()
		flippedPk[i] ^= byte(1 << (i & 7))
		want := ErrInvalidPublicKey
		if ValidatePublicKey(flippedPk) == nil {
			want = ErrVerificationFailed
		}
		if got := VerifyRaw(flippedPk, digest, sig.Bytes()); !errors.Is(got, want) {
			t.Fatalf("pk bit flip %d: got %v, want %v", i, got, want)
		}
	}

	for i := 0; i < 32; i++ {
		flippedDigest := append([]byte(nil), digest...)
		flippedDigest[i] ^= byte(1 << (i & 7))
		if got := Verify(pk, flippedDigest, sig); !errors.Is(got, ErrVerificationFailed) {
			t.Fatalf("digest bit flip %d: got %v", i, got)
		}
	}

	for i := 0; i < 112; i++ {
		flippedSig := sig.Bytes()
		flippedSig[i] ^= byte(1 << (i & 7))
		want := ErrInvalidSignature
		if ValidateSignature(flippedSig) == nil {
			want = ErrVerificationFailed
		}
		if got := VerifyRaw(pk.Bytes(), digest, flippedSig); !errors.Is(got, want) {
			t.Fatalf("sig bit flip %d: got %v, want %v", i, got, want)
		}
	}
}

func TestBip32SeedBoundsChildIndexParsingAndHomomorphism(t *testing.T) {
	seed := fillPattern(128, 67, 13)
	for _, shortLen := range []int{0, 1, 15} {
		if _, err := MasterFromSeed(seed[:shortLen]); !errors.Is(err, ErrInvalidSeed) {
			t.Fatalf("seed len %d: got %v, want ErrInvalidSeed", shortLen, err)
		}
	}

	m16, err := MasterFromSeed(seed[:16])
	if err != nil {
		t.Fatalf("m16: %v", err)
	}
	defer m16.Close()
	m32, err := MasterFromSeed(seed[:32])
	if err != nil {
		t.Fatalf("m32: %v", err)
	}
	defer m32.Close()
	m64, err := MasterFromSeed(seed[:64])
	if err != nil {
		t.Fatalf("m64: %v", err)
	}
	defer m64.Close()
	m128, err := MasterFromSeed(seed[:128])
	if err != nil {
		t.Fatalf("m128: %v", err)
	}
	defer m128.Close()

	if m16.Equal(m32) || m32.Equal(m64) || m64.Equal(m128) {
		t.Fatalf("distinct seed lengths produced equal master keys")
	}

	if _, err := NormalChildIndex(HardenedBit); !errors.Is(err, ErrInvalidChildIndex) {
		t.Fatalf("expected ErrInvalidChildIndex")
	}
	if _, err := HardenedChildIndex(HardenedBit); !errors.Is(err, ErrInvalidChildIndex) {
		t.Fatalf("expected ErrInvalidChildIndex")
	}

	h44, err := HardenedChildIndex(44)
	if err != nil {
		t.Fatalf("HardenedChildIndex(44): %v", err)
	}
	if !h44.IsHardened() || h44.IsNormal() || h44.Index() != 44 || h44.ToRaw() != (HardenedBit|44) || h44.String() != "44'" {
		t.Fatalf("unexpected h44 properties")
	}
	for _, s := range []string{"44'", "44h", "44H"} {
		parsed, err := ParseChildIndex(s)
		if err != nil || !parsed.Equal(h44) {
			t.Fatalf("ParseChildIndex(%q): %v / %v", s, parsed, err)
		}
	}

	n7, err := NormalChildIndex(7)
	if err != nil {
		t.Fatalf("NormalChildIndex(7): %v", err)
	}
	if !n7.IsNormal() || n7.IsHardened() || n7.Index() != 7 || n7.String() != "7" {
		t.Fatalf("unexpected n7 properties")
	}

	for _, badIdx := range []string{"", "'", "h", "+7", "-1", "2147483648", "2147483648'", "44x"} {
		if _, err := ParseChildIndex(badIdx); !errors.Is(err, ErrInvalidChildIndex) {
			t.Fatalf("ParseChildIndex(%q): got %v", badIdx, err)
		}
	}

	acctXprv, err := m64.DerivePathStr("m/44'/0'/0'")
	if err != nil {
		t.Fatalf("acctXprv: %v", err)
	}
	defer acctXprv.Close()

	acctXprvIter, err := m64.DerivePathRaw([]uint32{HardenedBit | 44, HardenedBit, HardenedBit})
	if err != nil {
		t.Fatalf("acctXprvIter: %v", err)
	}
	defer acctXprvIter.Close()
	if !acctXprv.Equal(acctXprvIter) {
		t.Fatalf("acctXprv != acctXprvIter")
	}

	mSelf, err := m64.DerivePathStr("m")
	if err != nil {
		t.Fatalf("DerivePathStr(m): %v", err)
	}
	defer mSelf.Close()
	if !m64.Equal(mSelf) {
		t.Fatalf("m != mSelf")
	}

	acctXpub, err := ToExtendedPublic(acctXprv)
	if err != nil {
		t.Fatalf("ToExtendedPublic: %v", err)
	}
	mPubSelf, err := acctXpub.DerivePathStr("M")
	if err != nil || !acctXpub.Equal(mPubSelf) {
		t.Fatalf("DerivePathStr(M) mismatch")
	}
	if _, err := DeriveChildPublicRaw(acctXpub, HardenedBit); !errors.Is(err, ErrHardenedPublicDerivation) {
		t.Fatalf("expected ErrHardenedPublicDerivation")
	}
	if _, err := acctXpub.DerivePathStr("0'/7"); !errors.Is(err, ErrHardenedPublicDerivation) {
		t.Fatalf("expected ErrHardenedPublicDerivation on path")
	}

	for _, badPath := range []string{"", "m/", "M/", "m//0", "0/7/", "/0/7"} {
		if _, err := acctXprv.DerivePathStr(badPath); !errors.Is(err, ErrInvalidChildIndex) {
			t.Fatalf("xprv DerivePathStr(%q): got %v", badPath, err)
		}
		if _, err := acctXpub.DerivePathStr(badPath); !errors.Is(err, ErrInvalidChildIndex) {
			t.Fatalf("xpub DerivePathStr(%q): got %v", badPath, err)
		}
	}

	leafXprv1, err := acctXprv.DerivePathStr("0/7/42")
	if err != nil {
		t.Fatalf("leafXprv1: %v", err)
	}
	defer leafXprv1.Close()
	leafXprv2, err := m64.DerivePathStr("m/44'/0'/0'/0/7/42")
	if err != nil {
		t.Fatalf("leafXprv2: %v", err)
	}
	defer leafXprv2.Close()

	leafXpub1, err := acctXpub.DerivePathStr("0/7/42")
	if err != nil {
		t.Fatalf("leafXpub1: %v", err)
	}
	leafXpub2, err := acctXpub.DerivePathStr("M/0/7/42")
	if err != nil {
		t.Fatalf("leafXpub2: %v", err)
	}
	leafXpub3, err := acctXpub.DerivePathRaw([]uint32{0, 7, 42})
	if err != nil {
		t.Fatalf("leafXpub3: %v", err)
	}
	leafXprv1Pub, err := leafXprv1.ToExtendedPublic()
	if err != nil {
		t.Fatalf("leafXprv1Pub: %v", err)
	}
	if !leafXprv1.Equal(leafXprv2) || !leafXpub1.Equal(leafXprv1Pub) || !leafXpub1.Equal(leafXpub2) || !leafXpub1.Equal(leafXpub3) {
		t.Fatalf("leaf derivation mismatch")
	}

	maxNorm := HardenedBit - 1
	maxPrv, err := DeriveChildSecretRaw(acctXprv, maxNorm)
	if err != nil {
		t.Fatalf("maxPrv: %v", err)
	}
	defer maxPrv.Close()
	maxPub, err := DeriveChildPublicRaw(acctXpub, maxNorm)
	if err != nil {
		t.Fatalf("maxPub: %v", err)
	}
	maxPrvPub, err := maxPrv.ToExtendedPublic()
	if err != nil || !maxPub.Equal(maxPrvPub) {
		t.Fatalf("maxNorm homomorphism mismatch")
	}
}

func TestHomomorphicTweakingGroupLawsRedactionAndClose(t *testing.T) {
	sk, err := SecretKeyFromBytes(deterministicSkBytes(43, 17, 0x2d))
	if err != nil {
		t.Fatalf("sk: %v", err)
	}
	defer sk.Close()
	pk := sk.PublicKey()

	zeroTw := TweakZero()
	defer zeroTw.Close()
	skZ, err := sk.TweakAdd(zeroTw)
	if err != nil {
		t.Fatalf("sk.TweakAdd(0): %v", err)
	}
	defer skZ.Close()
	pkZ, err := pk.TweakAdd(zeroTw)
	if err != nil {
		t.Fatalf("pk.TweakAdd(0): %v", err)
	}
	if !sk.Equal(skZ) || !pk.Equal(pkZ) {
		t.Fatalf("zero tweak did not preserve key")
	}

	tw, err := TweakFromWideBytes(fillPattern(112, 73, 19))
	if err != nil {
		t.Fatalf("TweakFromWideBytes: %v", err)
	}
	defer tw.Close()
	tweakedSk, err := sk.TweakAdd(tw)
	if err != nil {
		t.Fatalf("sk.TweakAdd: %v", err)
	}
	defer tweakedSk.Close()
	tweakedPk, err := pk.TweakAdd(tw)
	if err != nil {
		t.Fatalf("pk.TweakAdd: %v", err)
	}
	if !tweakedPk.Equal(tweakedSk.PublicKey()) {
		t.Fatalf("tweaked pk != tweakedSk.PublicKey")
	}

	skScalar, err := sk.ToScalar()
	if err != nil {
		t.Fatalf("ToScalar: %v", err)
	}
	negSkScalar := skScalar.Neg()
	cancelTw, err := TweakFromScalar(negSkScalar)
	if err != nil {
		t.Fatalf("TweakFromScalar: %v", err)
	}
	skScalar.Close()
	negSkScalar.Close()
	defer cancelTw.Close()

	if _, err := sk.TweakAdd(cancelTw); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey on cancellation, got %v", err)
	}
	if _, err := pk.TweakAdd(cancelTw); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("expected ErrInvalidPublicKey on cancellation, got %v", err)
	}

	// Redaction, hex round-trips, and Close() invalidation.
	xprv, err := MasterFromSeed(fillPattern(32, 97, 29))
	if err != nil {
		t.Fatalf("xprv: %v", err)
	}
	kp, err := sk.Keypair()
	if err != nil {
		t.Fatalf("kp: %v", err)
	}
	defer kp.Close()

	for _, dbg := range []string{sk.String(), xprv.String(), kp.String(), tw.String()} {
		if !strings.Contains(dbg, "[REDACTED]") {
			t.Fatalf("unredacted secret String(): %q", dbg)
		}
	}

	xpub, err := xprv.ToExtendedPublic()
	if err != nil {
		t.Fatalf("xpub: %v", err)
	}
	sig, err := SignDeterministic(sk, bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatalf("SignDeterministic: %v", err)
	}
	sigFromHex, err := SignatureFromHex(sig.UpperHex())
	if err != nil || !sig.Equal(sigFromHex) {
		t.Fatalf("SignatureFromHex round-trip failed")
	}
	xpubFromHex, err := ExtendedPublicKeyFromHex(xpub.UpperHex())
	if err != nil || !xpub.Equal(xpubFromHex) {
		t.Fatalf("ExtendedPublicKeyFromHex round-trip failed")
	}
	xprvFromHex, err := ExtendedSecretKeyFromHex(xprv.UpperHex())
	if err != nil || !xprv.Equal(xprvFromHex) {
		t.Fatalf("ExtendedSecretKeyFromHex round-trip failed")
	}
	xprvFromHex.Close()

	xprv.Close()
	if !xprv.IsClosed() || xprv.String() != "ExtendedSecretKey([ZEROIZED])" {
		t.Fatalf("expected zeroized xprv state")
	}
	if _, err := xprv.ToBytes(); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey after Close(), got %v", err)
	}
	if _, err := xprv.SignDeterministic(make([]byte, 32)); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey signing with closed xprv, got %v", err)
	}
}
