package blake2

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/cyphrme/coz"
)

// TestVectors checks the BLAKE2 algs against reference digests
// through [coz.Hash], and checks their Params, size, and parsing.
func TestVectors(t *testing.T) {
	for _, c := range []struct {
		alg        coz.HshAlg
		genus      coz.GenAlg
		size       int
		empty, abc string
	}{
		{BLAKE2b256, BLAKE2, 32,
			"0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
			"bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"},
		{BLAKE2b512, BLAKE2, 64,
			"786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
			"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"},
		{BLAKE2s256, BLAKE2, 32,
			"69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
			"508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"},
	} {
		for _, v := range []struct{ msg, want string }{{"", c.empty}, {"abc", c.abc}} {
			got, err := coz.Hash(c.alg, []byte(v.msg))
			if err != nil || hex.EncodeToString(got) != v.want {
				t.Errorf("%s(%q) = %x, %v; want %s", c.alg, v.msg, got, err, v.want)
			}
		}
		p := coz.Alg(c.alg).Params()
		if p.Name != string(c.alg) || p.Genus != c.genus || p.Family != coz.BLAKE ||
			p.Hash != c.alg || p.HashSize != c.size || c.alg.Size() != c.size {
			t.Errorf("%s Params = %+v, size %d", c.alg, p, c.alg.Size())
		}
		if got := coz.ParseHashAlg(string(c.alg)); got != c.alg {
			t.Errorf("ParseHashAlg(%s) = %s", c.alg, got)
		}
	}
}

// TestStreamHash checks that [coz.HshAlg.NewStreamHash] streams the same
// digest as [coz.Hash] for each registered alg.
func TestStreamHash(t *testing.T) {
	msg := []byte("The quick brown fox jumps over the lazy dog")
	for _, alg := range []coz.HshAlg{BLAKE2b256, BLAKE2b512, BLAKE2s256} {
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
