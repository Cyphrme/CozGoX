package ripemd160

import (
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
