package ripemd160

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/cyphrme/coz"
)

// TestVectors checks RIPEMD-160 against its reference digests through
// [coz.Hash], and checks its Params, size, and parsing.
func TestVectors(t *testing.T) {
	for _, v := range []struct{ msg, want string }{
		{"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
		{"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
	} {
		got, err := coz.Hash(RIPEMD160, []byte(v.msg))
		if err != nil || hex.EncodeToString(got) != v.want {
			t.Errorf("RIPEMD-160(%q) = %x, %v; want %s", v.msg, got, err, v.want)
		}
	}
	p := coz.Alg(RIPEMD160).Params()
	if p.Name != "RIPEMD-160" || p.Genus != RIPEMD || p.Family != RIPEMDFam ||
		p.Hash != RIPEMD160 || p.HashSize != 20 || RIPEMD160.Size() != 20 {
		t.Errorf("RIPEMD-160 Params = %+v, size %d", p, RIPEMD160.Size())
	}
	if got := coz.ParseHashAlg("RIPEMD-160"); got != RIPEMD160 {
		t.Errorf("ParseHashAlg(RIPEMD-160) = %s", got)
	}
}

// TestStreamHash checks that [coz.HshAlg.NewStreamHash] streams the same
// digest as [coz.Hash] for each registered alg.
func TestStreamHash(t *testing.T) {
	msg := []byte("The quick brown fox jumps over the lazy dog")
	for _, alg := range []coz.HshAlg{RIPEMD160} {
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
