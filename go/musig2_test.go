package schnorr448

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
	"testing"
)

type signerPair struct {
	sk *SecretKey
	pk PublicKey
}

func makeSigners(t *testing.T, count, tag int) []signerPair {
	t.Helper()
	out := make([]signerPair, count)
	for i := 0; i < count; i++ {
		seed := make([]byte, 32)
		for j := 0; j < 32; j++ {
			seed[j] = byte((j*37 + i*13 + tag) & 0xff)
		}
		xprv, err := MasterFromSeed(seed)
		if err != nil {
			t.Fatalf("MasterFromSeed: %v", err)
		}
		sk, err := xprv.SecretKey()
		xprv.Close()
		if err != nil {
			t.Fatalf("xprv.SecretKey: %v", err)
		}
		out[i] = signerPair{sk: sk, pk: sk.PublicKey()}
	}
	return out
}

func closeSigners(signers []signerPair) {
	for _, sp := range signers {
		sp.sk.Close()
	}
}

func sortSigners(signers []signerPair) {
	sort.Slice(signers, func(i, j int) bool {
		return signers[i].pk.Compare(signers[j].pk) < 0
	})
}

func runStandardSession(t *testing.T, signers []signerPair, ctx KeyAggContext, digest []byte, sessionTag int) Signature {
	t.Helper()
	secnonces := make([]*SecNonce, len(signers))
	pubnonces := make([]PubNonce, len(signers))
	aggPk := ctx.AggregatePublicKey()

	for i, sp := range signers {
		rand := fillPattern(32, (23+i)&0xff, sessionTag)
		sn, pn, err := NonceGen(rand, sp.pk, &NonceGenOptions{
			SecKey:    sp.sk,
			AggPubKey: &aggPk,
			Digest:    digest,
			ExtraIn:   []byte{byte(sessionTag), byte(i)},
		})
		if err != nil {
			t.Fatalf("NonceGen(%d): %v", i, err)
		}
		secnonces[i] = sn
		pubnonces[i] = pn
	}
	defer func() {
		for _, sn := range secnonces {
			sn.Close()
		}
	}()

	aggnonce, err := NonceAgg(pubnonces)
	if err != nil {
		t.Fatalf("NonceAgg: %v", err)
	}
	session, err := SessionInit(ctx, aggnonce, digest)
	if err != nil {
		t.Fatalf("SessionInit: %v", err)
	}

	psigs := make([]PartialSignature, len(signers))
	for i, sp := range signers {
		psig, err := session.PartialSign(secnonces[i], sp.sk)
		if err != nil {
			t.Fatalf("PartialSign(%d): %v", i, err)
		}
		if err := session.PartialVerify(psig, pubnonces[i], sp.pk); err != nil {
			t.Fatalf("PartialVerify(%d): %v", i, err)
		}
		psigs[i] = psig
	}

	sig, err := session.AggregatePartialSigs(psigs)
	if err != nil {
		t.Fatalf("AggregatePartialSigs: %v", err)
	}
	if err := Verify(ctx.AggregatePublicKey(), digest, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return sig
}

func TestUnitTwoOfTwoRoundtripAndSecNonceRedaction(t *testing.T) {
	x0, err := MasterFromSeed([]byte("unit-musig2-signer-0-seed-0001"))
	if err != nil {
		t.Fatalf("x0: %v", err)
	}
	sk0, _ := x0.SecretKey()
	x0.Close()
	defer sk0.Close()

	x1, err := MasterFromSeed([]byte("unit-musig2-signer-1-seed-0002"))
	if err != nil {
		t.Fatalf("x1: %v", err)
	}
	sk1, _ := x1.SecretKey()
	x1.Close()
	defer sk1.Close()

	pks := []PublicKey{sk0.PublicKey(), sk1.PublicKey()}
	ctx, err := AggregatePublicKeys(pks)
	if err != nil {
		t.Fatalf("AggregatePublicKeys: %v", err)
	}
	digest := bytes.Repeat([]byte{0x5a}, 32)
	aggPk := ctx.AggregatePublicKey()

	sn0, pn0, err := NonceGen(bytes.Repeat([]byte{0x11}, 32), pks[0], &NonceGenOptions{
		SecKey:    sk0,
		AggPubKey: &aggPk,
		Digest:    digest,
		ExtraIn:   []byte("unit"),
	})
	if err != nil {
		t.Fatalf("NonceGen: %v", err)
	}
	defer sn0.Close()
	if !pks[0].Equal(sn0.PublicKey()) || sn0.String() != "SecNonce([REDACTED])" {
		t.Fatalf("unexpected SecNonce bound pk or String(): %q", sn0.String())
	}

	sn1, pn1, err := CounterNonceGen(1, sk1, pks[1], &aggPk, digest, nil)
	if err != nil {
		t.Fatalf("CounterNonceGen: %v", err)
	}
	defer sn1.Close()

	aggnonce, err := NonceAgg([]PubNonce{pn0, pn1})
	if err != nil {
		t.Fatalf("NonceAgg: %v", err)
	}
	session, err := ctx.StartSession(aggnonce, digest)
	if err != nil {
		t.Fatalf("StartSession: %v", err)
	}

	psig0, err := session.PartialSign(sn0, sk0)
	if err != nil {
		t.Fatalf("PartialSign(0): %v", err)
	}
	psig1, err := session.PartialSign(sn1, sk1)
	if err != nil {
		t.Fatalf("PartialSign(1): %v", err)
	}
	if !sn0.IsClosed() || sn0.String() != "SecNonce([ZEROIZED])" {
		t.Fatalf("expected sn0 consumed and zeroized")
	}

	if err := session.PartialVerify(psig0, pn0, pks[0]); err != nil {
		t.Fatalf("PartialVerify(0): %v", err)
	}
	if err := session.PartialVerify(psig1, pn1, pks[1]); err != nil {
		t.Fatalf("PartialVerify(1): %v", err)
	}
	sig, err := session.AggregatePartialSigs([]PartialSignature{psig0, psig1})
	if err != nil {
		t.Fatalf("AggregatePartialSigs: %v", err)
	}
	if err := Verify(ctx.AggregatePublicKey(), digest, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestMuSig2NOfNFlowsAndKeySorting(t *testing.T) {
	digest := fillPattern(32, 41, 7)

	for _, n := range []int{1, 2, 3, 5} {
		signers := makeSigners(t, n, n*11)
		pks := make([]PublicKey, n)
		for i, sp := range signers {
			pks[i] = sp.pk
		}
		if err := SortPubkeys(pks); err != nil {
			closeSigners(signers)
			t.Fatalf("SortPubkeys(%d): %v", n, err)
		}
		for i := 0; i < len(pks)-1; i++ {
			if pks[i].Compare(pks[i+1]) > 0 {
				closeSigners(signers)
				t.Fatalf("pks not sorted")
			}
		}

		sortSigners(signers)
		ctx, err := KeyAgg(pks)
		if err != nil {
			closeSigners(signers)
			t.Fatalf("KeyAgg: %v", err)
		}
		runStandardSession(t, signers, ctx, digest, n)

		revPks := make([]PublicKey, n)
		for i := 0; i < n; i++ {
			revPks[i] = pks[n-1-i]
		}
		if n >= 2 {
			ctxRev, err := KeyAgg(revPks)
			if err != nil {
				closeSigners(signers)
				t.Fatalf("KeyAgg(rev): %v", err)
			}
			if ctx.AggregatePublicKey().Equal(ctxRev.AggregatePublicKey()) {
				closeSigners(signers)
				t.Fatalf("expected order-dependent KeyAgg")
			}
		}
		if err := SortPubkeys(revPks); err != nil {
			closeSigners(signers)
			t.Fatalf("SortPubkeys(rev): %v", err)
		}
		ctxSortedRev, err := KeyAgg(revPks)
		if err != nil || !ctx.Equal(ctxSortedRev) {
			closeSigners(signers)
			t.Fatalf("sorted revPks context mismatch")
		}
		closeSigners(signers)
	}
}

func TestMuSig2Bip32WatchOnlyAggregateKeyTweaking(t *testing.T) {
	signers := makeSigners(t, 3, 0x31)
	defer closeSigners(signers)
	sortSigners(signers)

	pks := []PublicKey{signers[0].pk, signers[1].pk, signers[2].pk}
	ctx0, err := AggregatePublicKeys(pks)
	if err != nil {
		t.Fatalf("AggregatePublicKeys: %v", err)
	}
	z := TweakZero()
	tacc0, _ := ctx0.TweakAcc()
	if !z.Equal(tacc0) {
		t.Fatalf("initial tweak_acc != 0")
	}
	z.Close()
	tacc0.Close()

	sharedCc, _ := ChainCodeFromBytes(fillPattern(32, 53, 19))
	xpub0 := ExtendedPublicKeyFromParts(ctx0.AggregatePublicKey(), sharedCc)

	if _, _, err := xpub0.DeriveChildRawWithTweak(HardenedBit); !errors.Is(err, ErrHardenedPublicDerivation) {
		t.Fatalf("expected ErrHardenedPublicDerivation")
	}

	curXpub := xpub0
	curCtx := ctx0
	var levelXpubs []ExtendedPublicKey
	for _, idx := range []uint32{0, 7, 42} {
		plainChild, err := curXpub.DeriveChildRaw(idx)
		if err != nil {
			t.Fatalf("DeriveChildRaw: %v", err)
		}
		childXpub, tw, err := DeriveChildPublicRawWithTweak(curXpub, idx)
		if err != nil {
			t.Fatalf("DeriveChildPublicRawWithTweak: %v", err)
		}
		tweakedPk, err := curXpub.PublicKey().TweakAdd(tw)
		if err != nil {
			tw.Close()
			t.Fatalf("TweakAdd: %v", err)
		}
		if !plainChild.Equal(childXpub) || !childXpub.PublicKey().Equal(tweakedPk) {
			tw.Close()
			t.Fatalf("watch-only tweak mismatch")
		}
		curCtx, err = curCtx.ApplyTweak(tw)
		tw.Close()
		if err != nil || !childXpub.PublicKey().Equal(curCtx.AggregatePublicKey()) {
			t.Fatalf("ApplyTweak mismatch")
		}
		curXpub = childXpub
		levelXpubs = append(levelXpubs, curXpub)
	}

	digest := fillPattern(32, 73, 5)
	sig := runStandardSession(t, signers, curCtx, digest, 0x99)
	if err := curXpub.Verify(digest, sig); err != nil {
		t.Fatalf("curXpub.Verify: %v", err)
	}
	if err := xpub0.Verify(digest, sig); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on xpub0")
	}
	if err := levelXpubs[0].Verify(digest, sig); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on level 0")
	}
	if err := levelXpubs[1].Verify(digest, sig); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on level 1")
	}
	sibling, _ := levelXpubs[1].DeriveChildRaw(43)
	if err := sibling.Verify(digest, sig); !errors.Is(err, ErrVerificationFailed) {
		t.Fatalf("expected ErrVerificationFailed on sibling")
	}
}

func TestMuSig2DuplicateKeysCounterNonceDeterministicSignAndEdgeCases(t *testing.T) {
	base := makeSigners(t, 2, 0x61)
	defer closeSigners(base)
	digest := fillPattern(32, 29, 3)

	tw, err := TweakFromWideBytes(fillPattern(112, 67, 17))
	if err != nil {
		t.Fatalf("TweakFromWideBytes: %v", err)
	}
	defer tw.Close()

	dupCases := [][]signerPair{
		{base[0], base[0], base[1]},
		{base[0], base[1], base[1]},
		{base[0], base[0]},
	}
	for idx, signers := range dupCases {
		pks := make([]PublicKey, len(signers))
		for i, sp := range signers {
			pks[i] = sp.pk
		}
		ctx, err := AggregatePublicKeys(pks)
		if err != nil {
			t.Fatalf("AggregatePublicKeys(dup %d): %v", idx, err)
		}
		runStandardSession(t, signers, ctx, digest, idx+1)
		tweaked, err := ctx.ApplyTweak(tw)
		if err != nil {
			t.Fatalf("ApplyTweak(dup %d): %v", idx, err)
		}
		runStandardSession(t, signers, tweaked, digest, idx+10)
	}

	// CounterNonceGen == NonceGen with [0; 24] || be64(ctr), plus DeterministicSign.
	s3 := makeSigners(t, 3, 0x77)
	defer closeSigners(s3)
	sortSigners(s3)
	pks3 := []PublicKey{s3[0].pk, s3[1].pk, s3[2].pk}
	ctx3, _ := AggregatePublicKeys(pks3)
	aggPk3 := ctx3.AggregatePublicKey()

	const ctr uint64 = 0x0102030405060708
	expectedRand := make([]byte, 32)
	binary.BigEndian.PutUint64(expectedRand[24:], ctr)

	snCtr, pnCtr, err := CounterNonceGen(ctr, s3[0].sk, s3[0].pk, &aggPk3, digest, []byte("ctr"))
	if err != nil {
		t.Fatalf("CounterNonceGen: %v", err)
	}
	defer snCtr.Close()
	snRef, pnRef, err := NonceGen(expectedRand, s3[0].pk, &NonceGenOptions{
		SecKey:    s3[0].sk,
		AggPubKey: &aggPk3,
		Digest:    digest,
		ExtraIn:   []byte("ctr"),
	})
	if err != nil {
		t.Fatalf("NonceGen(ref): %v", err)
	}
	snRef.Close()
	if !pnRef.Equal(pnCtr) {
		t.Fatalf("CounterNonceGen != NonceGen(be64)")
	}

	sn1, pn1, err := CounterNonceGen(ctr+1, s3[1].sk, s3[1].pk, &aggPk3, digest, nil)
	if err != nil {
		t.Fatalf("CounterNonceGen(1): %v", err)
	}
	defer sn1.Close()

	aggOther, _ := NonceAgg([]PubNonce{pnCtr, pn1})
	pn2Null, psig2Null, err := DeterministicSign(s3[2].sk, aggOther, pks3, nil, digest, nil)
	if err != nil {
		t.Fatalf("DeterministicSign(nil): %v", err)
	}
	pn2Zero, psig2Zero, err := DeterministicSign(s3[2].sk, aggOther, pks3, nil, digest, make([]byte, 32))
	if err != nil {
		t.Fatalf("DeterministicSign(zero): %v", err)
	}
	if !pn2Zero.Equal(pn2Null) || !psig2Zero.Equal(psig2Null) {
		t.Fatalf("DeterministicSign nil vs zero aux mismatch")
	}

	if _, _, err := DeterministicSign(s3[2].sk, aggOther, nil, nil, digest, nil); !errors.Is(err, ErrInvalidSignerCount) {
		t.Fatalf("expected ErrInvalidSignerCount")
	}
	if _, _, err := DeterministicSign(s3[2].sk, aggOther, pks3[:2], nil, digest, nil); !errors.Is(err, ErrInvalidSecretKey) {
		t.Fatalf("expected ErrInvalidSecretKey for non-member signer")
	}

	pn2Hedged, psig2Hedged, err := DeterministicSign(s3[2].sk, aggOther, pks3, nil, digest, fillPattern(32, 59, 9))
	if err != nil {
		t.Fatalf("DeterministicSign(hedged): %v", err)
	}
	aggnonce, _ := NonceAgg([]PubNonce{pnCtr, pn1, pn2Hedged})
	ses3, _ := ctx3.StartSession(aggnonce, digest)
	psig0, _ := ses3.PartialSign(snCtr, s3[0].sk)
	psig1, _ := ses3.PartialSign(sn1, s3[1].sk)
	sig3, err := ses3.AggregatePartialSigs([]PartialSignature{psig0, psig1, psig2Hedged})
	if err != nil {
		t.Fatalf("AggregatePartialSigs: %v", err)
	}
	if err := Verify(aggPk3, digest, sig3); err != nil {
		t.Fatalf("Verify(3-of-3): %v", err)
	}

	// Single-signer DeterministicSign with all-zero identity AggNonce (cpoint_ext) + infinity fallback + single-use SecNonce.
	idAgg, err := AggNonceFromBytes(make([]byte, AggNonceLen))
	if err != nil {
		t.Fatalf("AggNonceFromBytes(zeros): %v", err)
	}
	singleCtx, _ := AggregatePublicKeys([]PublicKey{s3[0].pk})
	singleCtx, _ = singleCtx.ApplyTweak(tw)
	pnSingle, psigSingle, err := DeterministicSign(s3[0].sk, idAgg, []PublicKey{s3[0].pk}, []*Tweak{tw}, digest, nil)
	if err != nil {
		t.Fatalf("DeterministicSign(single): %v", err)
	}
	singleAgg, _ := NonceAgg([]PubNonce{pnSingle})
	singleSes, _ := singleCtx.StartSession(singleAgg, digest)
	singleSig, _ := singleSes.AggregatePartialSigs([]PartialSignature{psigSingle})
	if err := Verify(singleCtx.AggregatePublicKey(), digest, singleSig); err != nil {
		t.Fatalf("Verify(single): %v", err)
	}

	// Cancelling PubNonces -> identity AggNonce -> final_nonce falls back to G.
	pnBytes := pnSingle.Bytes()
	r1, _ := ElementFromBytes(pnBytes[:56])
	r2, _ := ElementFromBytes(pnBytes[56:])
	negPnBytes := make([]byte, PubNonceLen)
	copy(negPnBytes[:56], r1.Neg().Bytes())
	copy(negPnBytes[56:], r2.Neg().Bytes())
	negPn, err := PubNonceFromBytes(negPnBytes)
	if err != nil {
		t.Fatalf("PubNonceFromBytes(neg): %v", err)
	}
	cancelledAgg, err := NonceAgg([]PubNonce{pnSingle, negPn})
	if err != nil || !bytes.Equal(make([]byte, AggNonceLen), cancelledAgg.Bytes()) {
		t.Fatalf("expected all-zero cancelled AggNonce")
	}
	infSession, err := ctx3.StartSession(cancelledAgg, digest)
	if err != nil || !bytes.Equal(ElementGenerator().Bytes(), infSession.FinalNonce().Bytes()) {
		t.Fatalf("expected final_nonce fallback to generator G")
	}

	// SecNonce single-use on success, error, and explicit Close().
	snUse, pnUse, _ := NonceGen(bytes.Repeat([]byte{0x51}, 32), s3[0].pk, nil)
	snOther, pnOther, _ := NonceGen(bytes.Repeat([]byte{0x52}, 32), s3[1].pk, nil)
	defer snOther.Close()
	aggUse, _ := NonceAgg([]PubNonce{pnUse, pnOther})
	sesUse, _ := AggregatePublicKeys([]PublicKey{s3[0].pk, s3[1].pk})
	sessionUse, _ := sesUse.StartSession(aggUse, digest)

	if _, err := sessionUse.PartialSign(snUse, s3[0].sk); err != nil {
		t.Fatalf("first PartialSign failed: %v", err)
	}
	if _, err := sessionUse.PartialSign(snUse, s3[0].sk); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce on reuse after success, got %v", err)
	}

	snMismatch, _, _ := NonceGen(bytes.Repeat([]byte{0x53}, 32), s3[0].pk, nil)
	if _, err := sessionUse.PartialSign(snMismatch, s3[1].sk); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce on key mismatch, got %v", err)
	}
	if _, err := sessionUse.PartialSign(snMismatch, s3[0].sk); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce on reuse after failed sign, got %v", err)
	}

	snClosed, _, _ := NonceGen(bytes.Repeat([]byte{0x54}, 32), s3[0].pk, nil)
	_ = snClosed.Close()
	_ = snClosed.Close()
	if _, err := sessionUse.PartialSign(snClosed, s3[0].sk); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("expected ErrInvalidNonce after explicit Close(), got %v", err)
	}
}
