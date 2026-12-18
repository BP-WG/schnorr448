package schnorr448

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func decafOrder() *big.Int {
	two446 := new(big.Int).Lsh(big.NewInt(1), 446)
	sub, ok := new(big.Int).SetString("13818066809895115352007386748515426880336692474882178609894547503885", 10)
	if !ok {
		panic("invalid order constant")
	}
	return new(big.Int).Sub(two446, sub)
}

func le56Big(n *big.Int) []byte {
	if n.Sign() < 0 {
		panic("negative scalar")
	}
	be := n.Bytes()
	if len(be) > 56 {
		panic("scalar exceeds 56 bytes")
	}
	out := make([]byte, 56)
	for i := 0; i < len(be); i++ {
		out[i] = be[len(be)-1-i]
	}
	return out
}

func le56Uint(n uint64) []byte {
	return le56Big(new(big.Int).SetUint64(n))
}

func sequenceBytes(n, start int) []byte {
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = byte((start + i) & 0xff)
	}
	return out
}

func locateTestFile(t *testing.T, candidates ...string) string {
	t.Helper()
	for _, rel := range candidates {
		if info, err := os.Stat(rel); err == nil && !info.IsDir() {
			return rel
		}
	}
	cur, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	for {
		for _, rel := range candidates {
			cand := filepath.Join(cur, rel)
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return cand
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	t.Fatalf("unable to locate test fixture among %v", candidates)
	return ""
}

func loadProfileFixtures(t *testing.T) map[string][]byte {
	t.Helper()
	path := locateTestFile(t, filepath.Join("testdata", "profile.txt"), filepath.Join("tests", "profile.txt"))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	fixtures := make(map[string][]byte)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sep := strings.IndexByte(line, ' ')
		if sep <= 0 {
			t.Fatalf("malformed profile.txt line: %q", line)
		}
		name := line[:sep]
		hexStr := strings.TrimSpace(line[sep+1:])
		if _, dup := fixtures[name]; dup {
			t.Fatalf("duplicate fixture %q", name)
		}
		b, err := hex.DecodeString(hexStr)
		if err != nil {
			t.Fatalf("hex decode %q: %v", name, err)
		}
		fixtures[name] = b
	}
	if len(fixtures) != 33 {
		t.Fatalf("expected 33 fixtures in profile.txt, got %d", len(fixtures))
	}
	return fixtures
}

func TestAll33ProfileFixturesMatchZigAndPythonReference(t *testing.T) {
	fixtures := loadProfileFixtures(t)
	verified := make(map[string]bool)
	order := decafOrder()

	fixture := func(wantLen int, name string) []byte {
		t.Helper()
		b, ok := fixtures[name]
		if !ok {
			t.Fatalf("missing fixture %q", name)
		}
		if len(b) != wantLen {
			t.Fatalf("fixture %q: got %d bytes, want %d", name, len(b), wantLen)
		}
		verified[name] = true
		return b
	}

	// 1..5 + 10: BIP-32 master, child0..child3, derived_pk
	node, err := MasterFromSeed(sequenceBytes(16, 0))
	if err != nil {
		t.Fatalf("MasterFromSeed: %v", err)
	}
	defer func() {
		if node != nil {
			node.Close()
		}
	}()

	if !bytes.Equal(fixture(88, "master"), node.Bytes()) {
		t.Fatalf("master mismatch")
	}

	path := []uint32{0x80000000, 0xffffffff, 0, 0x7fffffff}
	for i, index := range path {
		parentPub, err := ToExtendedPublic(node)
		if err != nil {
			t.Fatalf("ToExtendedPublic(%d): %v", i, err)
		}
		nextNode, err := DeriveChildSecretRaw(node, index)
		if err != nil {
			t.Fatalf("DeriveChildSecretRaw(%d): %v", i, err)
		}
		node.Close()
		node = nextNode

		if !bytes.Equal(fixture(88, "child"+string(rune('0'+i))), node.Bytes()) {
			t.Fatalf("child%d mismatch", i)
		}
		if index < HardenedBit {
			childPub, err := DeriveChildPublicRaw(parentPub, index)
			if err != nil {
				t.Fatalf("DeriveChildPublicRaw(%d): %v", i, err)
			}
			nodePub, err := ToExtendedPublic(node)
			if err != nil {
				t.Fatalf("ToExtendedPublic(child%d): %v", i, err)
			}
			if !nodePub.Equal(childPub) {
				t.Fatalf("public/private homomorphism mismatch at step %d", i)
			}
		} else {
			if _, err := DeriveChildPublicRaw(parentPub, index); !errors.Is(err, ErrHardenedPublicDerivation) {
				t.Fatalf("expected ErrHardenedPublicDerivation, got %v", err)
			}
		}
	}
	finalXpub, err := ToExtendedPublic(node)
	if err != nil {
		t.Fatalf("ToExtendedPublic(final): %v", err)
	}
	if !bytes.Equal(fixture(56, "derived_pk"), finalXpub.PublicKeyBytes()) {
		t.Fatalf("derived_pk mismatch")
	}

	// 6..11: Schnorr known-answer vectors (`one`, `maximum`, `derived`)
	expectSignature := func(name string, skBytes, digest, aux []byte) {
		t.Helper()
		expectedPk := fixture(56, name+"_pk")
		expectedSig := fixture(112, name+"_sig")
		sk, err := SecretKeyFromBytes(skBytes)
		if err != nil {
			t.Fatalf("SecretKeyFromBytes(%s): %v", name, err)
		}
		defer sk.Close()

		pk := sk.PublicKey()
		if !bytes.Equal(expectedPk, pk.Bytes()) {
			t.Fatalf("%s_pk mismatch", name)
		}
		sig, err := Sign(sk, digest, aux)
		if err != nil {
			t.Fatalf("Sign(%s): %v", name, err)
		}
		if !bytes.Equal(expectedSig, sig.Bytes()) {
			t.Fatalf("%s_sig mismatch", name)
		}
		if err := Verify(pk, digest, sig); err != nil {
			t.Fatalf("Verify(%s): %v", name, err)
		}
		if err := VerifyRaw(expectedPk, digest, expectedSig); err != nil {
			t.Fatalf("VerifyRaw(%s): %v", name, err)
		}
	}

	expectSignature("one", le56Uint(1), make([]byte, 32), nil)
	expectSignature("one", le56Uint(1), make([]byte, 32), make([]byte, 32))
	expectSignature(
		"maximum",
		le56Big(new(big.Int).Sub(order, big.NewInt(1))),
		sequenceBytes(32, 0),
		sequenceBytes(32, 32),
	)
	child3Sk := append([]byte(nil), fixture(88, "child3")[:56]...)
	expectSignature(
		"derived",
		child3Sk,
		bytes.Repeat([]byte{0xa5}, 32),
		bytes.Repeat([]byte{0x5a}, 32),
	)
	Zeroize(child3Sk)

	// 12..33: MuSig2* key aggregation, multi-tweak BIP-32 derivation, all nonce modes, partial & aggregate sigs
	signerSecretBytes := [][]byte{
		le56Uint(3),
		le56Uint(3),
		le56Big(new(big.Int).Lsh(big.NewInt(1), 445)),
		le56Uint(11),
	}
	signerKeys := make([]*SecretKey, len(signerSecretBytes))
	keys := make([]PublicKey, len(signerSecretBytes))
	for i, rawSk := range signerSecretBytes {
		sk, err := SecretKeyFromBytes(rawSk)
		if err != nil {
			t.Fatalf("SecretKeyFromBytes(signer %d): %v", i, err)
		}
		signerKeys[i] = sk
		keys[i] = sk.PublicKey()
	}
	defer func() {
		for _, sk := range signerKeys {
			sk.Close()
		}
	}()

	allEqual, err := KeyAgg([]PublicKey{keys[0], keys[0], keys[0]})
	if err != nil {
		t.Fatalf("KeyAgg(allEqual): %v", err)
	}
	if !bytes.Equal(le56Uint(0), allEqual.SecondKeyBytes()) {
		t.Fatalf("allEqual second_key not zero")
	}
	if !bytes.Equal(fixture(56, "equal_keys"), allEqual.AggregatePublicKey().Bytes()) {
		t.Fatalf("equal_keys mismatch")
	}

	repeated, err := KeyAgg([]PublicKey{keys[0], keys[3], keys[3]})
	if err != nil {
		t.Fatalf("KeyAgg(repeated): %v", err)
	}
	if !bytes.Equal(keys[3].Bytes(), repeated.SecondKeyBytes()) {
		t.Fatalf("repeated second_key mismatch")
	}
	if !bytes.Equal(fixture(56, "repeated_second"), repeated.AggregatePublicKey().Bytes()) {
		t.Fatalf("repeated_second mismatch")
	}

	ctx, err := KeyAgg(keys)
	if err != nil {
		t.Fatalf("KeyAgg(keys): %v", err)
	}
	if !bytes.Equal(keys[2].Bytes(), ctx.SecondKeyBytes()) {
		t.Fatalf("ctx second_key mismatch")
	}
	if !bytes.Equal(fixture(32, "keys_hash"), ctx.KeyAggListHash()) {
		t.Fatalf("keys_hash mismatch")
	}
	if !bytes.Equal(fixture(56, "untweaked"), ctx.AggregatePublicKey().Bytes()) {
		t.Fatalf("untweaked mismatch")
	}

	t1, err := TweakFromBytes(le56Big(new(big.Int).Sub(order, big.NewInt(1))))
	if err != nil {
		t.Fatalf("t1: %v", err)
	}
	defer t1.Close()
	t2, err := TweakFromBytes(le56Uint(8))
	if err != nil {
		t.Fatalf("t2: %v", err)
	}
	defer t2.Close()

	ctx, err = ctx.ApplyTweak(t1)
	if err != nil {
		t.Fatalf("ApplyTweak(t1): %v", err)
	}
	ctx, err = ctx.ApplyTweak(t2)
	if err != nil {
		t.Fatalf("ApplyTweak(t2): %v", err)
	}
	tacc, err := ctx.TweakAcc()
	if err != nil {
		t.Fatalf("TweakAcc: %v", err)
	}
	if !bytes.Equal(le56Uint(7), tacc.Bytes()) {
		t.Fatalf("tweak_acc expected 7")
	}
	tacc.Close()

	cc, err := ChainCodeFromBytes(bytes.Repeat([]byte{0x5a}, 32))
	if err != nil {
		t.Fatalf("ChainCodeFromBytes: %v", err)
	}
	parentXpub := ExtendedPublicKeyFromParts(ctx.AggregatePublicKey(), cc)
	childXpub, childTweak, err := DeriveChildPublicRawWithTweak(parentXpub, 0x01020304)
	if err != nil {
		t.Fatalf("DeriveChildPublicRawWithTweak: %v", err)
	}
	defer childTweak.Close()

	if !bytes.Equal(fixture(56, "child_tweak"), childTweak.Bytes()) {
		t.Fatalf("child_tweak mismatch")
	}
	if !bytes.Equal(fixture(32, "child_chain"), childXpub.ChainCode().Bytes()) {
		t.Fatalf("child_chain mismatch")
	}
	ctx, err = ctx.ApplyTweak(childTweak)
	if err != nil {
		t.Fatalf("ApplyTweak(childTweak): %v", err)
	}

	tacc2, err := ctx.TweakAcc()
	if err != nil {
		t.Fatalf("TweakAcc(2): %v", err)
	}
	if !bytes.Equal(fixture(56, "tweak_sum"), tacc2.Bytes()) {
		t.Fatalf("tweak_sum mismatch")
	}
	tacc2.Close()

	if !bytes.Equal(fixture(56, "aggregate"), ctx.AggregatePublicKey().Bytes()) {
		t.Fatalf("aggregate mismatch")
	}
	if !childXpub.PublicKey().Equal(ctx.AggregatePublicKey()) {
		t.Fatalf("childXpub.PublicKey != ctx.AggregatePublicKey")
	}

	digest := sequenceBytes(32, 0)
	extra257 := sequenceBytes(257, 0)
	extraCtxNul := []byte{'c', 't', 'x', 0}
	aggPk := ctx.AggregatePublicKey()

	sn0, pn0, err := NonceGen(sequenceBytes(32, 0), keys[0], nil)
	if err != nil {
		t.Fatalf("NonceGen(0): %v", err)
	}
	defer sn0.Close()

	sn1, pn1, err := NonceGen(sequenceBytes(32, 32), keys[1], &NonceGenOptions{
		SecKey:    signerKeys[1],
		AggPubKey: &aggPk,
		Digest:    digest,
		ExtraIn:   extra257,
	})
	if err != nil {
		t.Fatalf("NonceGen(1): %v", err)
	}
	defer sn1.Close()

	sn2, pn2, err := CounterNonceGen(0x0102030405060708, signerKeys[2], keys[2], &aggPk, digest, extraCtxNul)
	if err != nil {
		t.Fatalf("CounterNonceGen(2): %v", err)
	}
	defer sn2.Close()

	others, err := NonceAgg([]PubNonce{pn0, pn1, pn2})
	if err != nil {
		t.Fatalf("NonceAgg(others): %v", err)
	}
	if !bytes.Equal(fixture(112, "others"), others.Bytes()) {
		t.Fatalf("others mismatch")
	}

	t3, err := TweakFromBytes(fixture(56, "child_tweak"))
	if err != nil {
		t.Fatalf("t3: %v", err)
	}
	defer t3.Close()

	pn3, psig3, err := DeterministicSign(signerKeys[3], others, keys, []*Tweak{t1, t2, t3}, digest, nil)
	if err != nil {
		t.Fatalf("DeterministicSign: %v", err)
	}

	nonces := []PubNonce{pn0, pn1, pn2, pn3}
	for i := 0; i < 4; i++ {
		if !bytes.Equal(fixture(112, "pubnonce"+string(rune('0'+i))), nonces[i].Bytes()) {
			t.Fatalf("pubnonce%d mismatch", i)
		}
	}

	agg, err := NonceAgg(nonces)
	if err != nil {
		t.Fatalf("NonceAgg(all): %v", err)
	}
	if !bytes.Equal(fixture(112, "aggnonce"), agg.Bytes()) {
		t.Fatalf("aggnonce mismatch")
	}

	session, err := SessionInit(ctx, agg, digest)
	if err != nil {
		t.Fatalf("SessionInit: %v", err)
	}
	if !bytes.Equal(fixture(56, "nonce_coeff"), session.NonceCoeffBytes()) {
		t.Fatalf("nonce_coeff mismatch")
	}
	if !bytes.Equal(fixture(56, "final_nonce"), session.FinalNonce().Bytes()) {
		t.Fatalf("final_nonce mismatch")
	}
	if !bytes.Equal(fixture(56, "challenge"), session.ChallengeBytes()) {
		t.Fatalf("challenge mismatch")
	}

	psig0, err := session.PartialSign(sn0, signerKeys[0])
	if err != nil {
		t.Fatalf("PartialSign(0): %v", err)
	}
	psig1, err := session.PartialSign(sn1, signerKeys[1])
	if err != nil {
		t.Fatalf("PartialSign(1): %v", err)
	}
	psig2, err := session.PartialSign(sn2, signerKeys[2])
	if err != nil {
		t.Fatalf("PartialSign(2): %v", err)
	}

	parts := []PartialSignature{psig0, psig1, psig2, psig3}
	for i := 0; i < 4; i++ {
		if !bytes.Equal(fixture(56, "partial"+string(rune('0'+i))), parts[i].Bytes()) {
			t.Fatalf("partial%d mismatch", i)
		}
		if err := session.PartialVerify(parts[i], nonces[i], keys[i]); err != nil {
			t.Fatalf("PartialVerify(%d): %v", i, err)
		}
	}

	sig, err := session.AggregatePartialSigs(parts)
	if err != nil {
		t.Fatalf("AggregatePartialSigs: %v", err)
	}
	if !bytes.Equal(fixture(112, "aggregate_sig"), sig.Bytes()) {
		t.Fatalf("aggregate_sig mismatch")
	}
	if err := Verify(ctx.AggregatePublicKey(), digest, sig); err != nil {
		t.Fatalf("Verify(aggregate_sig): %v", err)
	}

	if len(verified) != 33 {
		t.Fatalf("expected all 33 fixtures verified, got %d", len(verified))
	}
}
