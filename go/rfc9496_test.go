package schnorr448

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadRfc9496Vectors(t *testing.T, section string, expectedCount int) [][]byte {
	t.Helper()
	path := locateTestFile(
		t,
		filepath.Join("testdata", "rfc9496.txt"),
		filepath.Join("rust", "schnorr448", "tests", "rfc9496.txt"),
		filepath.Join("deps", "decaf448.zig", "tests", "rfc9496.txt"),
	)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rows [][]byte
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ' ')
		if idx <= 0 {
			t.Fatalf("malformed vector row: %q", line)
		}
		label := line[:idx]
		hexStr := strings.TrimSpace(line[idx+1:])
		if label != section {
			continue
		}
		if len(hexStr) != 112 {
			t.Fatalf("unexpected hex length %d in section %s", len(hexStr), section)
		}
		b, err := hex.DecodeString(hexStr)
		if err != nil {
			t.Fatalf("hex decode: %v", err)
		}
		rows = append(rows, b)
	}
	if len(rows) != expectedCount {
		t.Fatalf("section %s: expected %d rows, got %d", section, expectedCount, len(rows))
	}
	return rows
}

func rfcNonceEncodings(point []byte) [][]byte {
	g := ElementGenerator().Bytes()
	first := make([]byte, 112)
	copy(first[:56], point)
	copy(first[56:], g)

	second := make([]byte, 112)
	copy(second[:56], g)
	copy(second[56:], point)
	return [][]byte{first, second}
}

func TestRfc9496B1MultiplesOfGeneratorAndIdentityRules(t *testing.T) {
	g := ElementGenerator()
	sum := ElementIdentity()

	for i, b := range loadRfc9496Vectors(t, "B.1", 16) {
		point, err := ElementFromBytes(b)
		if err != nil {
			t.Fatalf("ElementFromBytes(B.1[%d]): %v", i, err)
		}
		scalar := ScalarFromUint64(uint64(i))
		multiple := ScalarMulBase(scalar)
		scalar.Close()

		if !sum.Equal(point) {
			t.Fatalf("B.1[%d] running sum mismatch", i)
		}
		if !bytes.Equal(b, multiple.Bytes()) {
			t.Fatalf("B.1[%d] ScalarMulBase mismatch", i)
		}
		if point.IsIdentity() != (i == 0) {
			t.Fatalf("B.1[%d] IsIdentity mismatch", i)
		}
		if i == 0 {
			if _, err := PublicKeyFromBytes(b); !errors.Is(err, ErrInvalidPublicKey) {
				t.Fatalf("expected ErrInvalidPublicKey for identity, got %v", err)
			}
		} else {
			pk, err := PublicKeyFromBytes(b)
			if err != nil || !bytes.Equal(b, pk.Bytes()) {
				t.Fatalf("PublicKeyFromBytes(B.1[%d]): %v", i, err)
			}
		}

		for _, pair := range rfcNonceEncodings(b) {
			an, err := AggNonceFromBytes(pair)
			if err != nil || !bytes.Equal(pair, an.Bytes()) {
				t.Fatalf("AggNonceFromBytes(B.1[%d]): %v", i, err)
			}
			if i == 0 {
				if _, err := PubNonceFromBytes(pair); !errors.Is(err, ErrInvalidNonce) {
					t.Fatalf("expected ErrInvalidNonce for identity PubNonce, got %v", err)
				}
			} else {
				pn, err := PubNonceFromBytes(pair)
				if err != nil || !bytes.Equal(pair, pn.Bytes()) {
					t.Fatalf("PubNonceFromBytes(B.1[%d]): %v", i, err)
				}
			}
		}
		sum = sum.Add(g)
	}
}

func TestRfc9496B2InvalidEncodingsInEachProtocolRole(t *testing.T) {
	zero56 := make([]byte, 56)
	for i, bad := range loadRfc9496Vectors(t, "B.2", 21) {
		if _, err := ElementFromBytes(bad); !errors.Is(err, ErrInvalidElement) {
			t.Fatalf("B.2[%d] ElementFromBytes: got %v", i, err)
		}
		if _, err := PublicKeyFromBytes(bad); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("B.2[%d] PublicKeyFromBytes: got %v", i, err)
		}
		if _, err := SignatureFromComponents(bad, zero56); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("B.2[%d] SignatureFromComponents: got %v", i, err)
		}
		for _, pair := range rfcNonceEncodings(bad) {
			if _, err := PubNonceFromBytes(pair); !errors.Is(err, ErrInvalidNonce) {
				t.Fatalf("B.2[%d] PubNonceFromBytes: got %v", i, err)
			}
			if _, err := AggNonceFromBytes(pair); !errors.Is(err, ErrInvalidNonce) {
				t.Fatalf("B.2[%d] AggNonceFromBytes: got %v", i, err)
			}
		}
	}
}

func TestRfc9496B3EncodedOutputsRoundTripThroughGroupOperations(t *testing.T) {
	g := ElementGenerator()
	one := ScalarOne()
	defer one.Close()

	for i, b := range loadRfc9496Vectors(t, "B.3", 7) {
		point, err := ElementFromBytes(b)
		if err != nil {
			t.Fatalf("B.3[%d] ElementFromBytes: %v", i, err)
		}
		if !bytes.Equal(b, point.Add(g).Sub(g).Bytes()) {
			t.Fatalf("B.3[%d] (P+G)-G mismatch", i)
		}
		if !bytes.Equal(b, point.ScalarMul(one).Bytes()) {
			t.Fatalf("B.3[%d] P*1 mismatch", i)
		}
		pk, err := PublicKeyFromBytes(b)
		if err != nil || !bytes.Equal(b, pk.Bytes()) {
			t.Fatalf("B.3[%d] PublicKeyFromBytes: %v", i, err)
		}
	}
}

func TestDecafRequiresExactly56Bytes(t *testing.T) {
	for _, length := range []int{0, 32, 55, 57, 112} {
		input := make([]byte, length)

		checkLenErr := func(err error) {
			t.Helper()
			if !errors.Is(err, ErrInvalidLength) {
				t.Fatalf("expected ErrInvalidLength, got %v", err)
			}
			var typed *Error
			if !errors.As(err, &typed) || typed.Expected != 56 || typed.Actual != length {
				t.Fatalf("unexpected length metadata: %+v", typed)
			}
		}

		_, errElem := ElementFromBytes(input)
		checkLenErr(errElem)

		_, errScalar := ScalarFromBytes(input)
		checkLenErr(errScalar)

		_, errPk := PublicKeyFromBytes(input)
		checkLenErr(errPk)
	}
}
