package keccak

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/cyphrme/coz"
)

// TestVectors checks Keccak-256 against Ethereum reference digests through
// [coz.Hash], and checks its Params, size, and parsing.
func TestVectors(t *testing.T) {
	for _, v := range []struct{ msg, want string }{
		{"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
	} {
		got, err := coz.Hash(Keccak256, []byte(v.msg))
		if err != nil || hex.EncodeToString(got) != v.want {
			t.Errorf("Keccak-256(%q) = %x, %v; want %s", v.msg, got, err, v.want)
		}
	}
	p := coz.Alg(Keccak256).Params()
	if p.Name != "Keccak-256" || p.Genus != Keccak || p.Family != KeccakFam ||
		p.Hash != Keccak256 || p.HashSize != 32 || Keccak256.Size() != 32 {
		t.Errorf("Keccak-256 Params = %+v, size %d", p, Keccak256.Size())
	}
	if got := coz.ParseHashAlg("Keccak-256"); got != Keccak256 {
		t.Errorf("ParseHashAlg(Keccak-256) = %s", got)
	}
}

// TestStreamHash checks that [coz.HshAlg.NewStreamHash] streams the same
// digest as [coz.Hash] for each registered alg.
func TestStreamHash(t *testing.T) {
	msg := []byte("The quick brown fox jumps over the lazy dog")
	for _, alg := range []coz.HshAlg{Keccak256} {
		h := alg.NewStreamHash()
		if h == nil {
			t.Fatalf("%s.NewStreamHash() = nil", alg)
		}
		h.Write(msg[:10])
		h.Write(msg[10:])
		want, err := coz.Hash(alg, msg)
		got := h.Sum(nil)
		if err != nil || !bytes.Equal(got, want) || !bytes.Equal(h.Sum(nil), want) {
			t.Errorf("%s.NewStreamHash() = %x, want %x (%v)", alg, got, want, err)
		}
		if h.Size() != alg.Size() {
			t.Errorf("%s.NewStreamHash().Size() = %d, want %d", alg, h.Size(), alg.Size())
		}
		h.Reset()
		h.Write(msg)
		if !bytes.Equal(h.Sum(nil), want) {
			t.Errorf("%s.NewStreamHash() after Reset = %x, want %x", alg, h.Sum(nil), want)
		}
	}
}
