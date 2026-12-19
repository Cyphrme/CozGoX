package hmac

import (
	"bytes"
	cryptohmac "crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"hash"
	"testing"

	"github.com/cyphrme/coz"
)

// cases lists the HMAC algs with their secret and MAC size and partner hash.
var cases = []struct {
	alg     coz.SigAlg
	size    int
	hash    coz.HshAlg
	newHash func() hash.Hash
}{
	{HS256, 32, coz.SHA256, sha256.New},
	{HS512, 64, coz.SHA512, sha512.New},
}

// TestSignVerify checks [NewKey], [SignPay] and [VerifyCoz], tampered `sig`
// and `pay` rejection, non-empty `pub` and `tmb` rejection, wrong-size `prv`
// and `sig` rejection, and `pay.alg` mismatch rejection.
func TestSignVerify(t *testing.T) {
	for _, c := range cases {
		k, err := NewKey(c.alg)
		if err != nil {
			t.Fatalf("%s NewKey: %v", c.alg, err)
		}
		if len(k.Prv) != c.size || len(k.Pub) != 0 || len(k.Tmb) != 0 || k.Alg != coz.SEAlg(c.alg) {
			t.Errorf("%s key: `prv` %d bytes, `pub` %d, `tmb` %d", c.alg, len(k.Prv), len(k.Pub), len(k.Tmb))
		}

		cz, err := SignPay(k, &coz.Pay{Alg: coz.SEAlg(c.alg), Typ: "cyphr.me/test/create"})
		if err != nil {
			t.Fatalf("%s SignPay: %v", c.alg, err)
		}
		if len(cz.Sig) != c.size {
			t.Errorf("%s `sig` size %d", c.alg, len(cz.Sig))
		}
		if ok, err := VerifyCoz(k, cz); !ok || err != nil {
			t.Errorf("%s VerifyCoz: %v %v", c.alg, ok, err)
		}

		bad := &coz.Coz{Pay: cz.Pay, Sig: bytes.Clone(cz.Sig)}
		bad.Sig[0] ^= 1
		if ok, _ := VerifyCoz(k, bad); ok {
			t.Errorf("%s accepted a tampered `sig`", c.alg)
		}
		var tampered coz.Coz
		b, _ := json.Marshal(cz)
		if err := json.Unmarshal(bytes.Replace(b, []byte("create"), []byte("update"), 1), &tampered); err != nil {
			t.Fatal(err)
		}
		if ok, _ := VerifyCoz(k, &tampered); ok {
			t.Errorf("%s accepted a tampered `pay`", c.alg)
		}
		if ok, _ := VerifyCoz(k, &coz.Coz{Pay: cz.Pay, Sig: cz.Sig[:c.size-1]}); ok {
			t.Errorf("%s accepted a short `sig`", c.alg)
		}

		for _, bad := range []struct {
			name string
			key  coz.Key
		}{
			{"pub set", coz.Key{Alg: k.Alg, Prv: k.Prv, Pub: k.Prv}},
			{"tmb set", coz.Key{Alg: k.Alg, Prv: k.Prv, Tmb: make([]byte, 32)}},
			{"short prv", coz.Key{Alg: k.Alg, Prv: k.Prv[:c.size-1]}},
			{"unknown alg", coz.Key{Alg: "HS384", Prv: k.Prv}},
		} {
			if _, err := Sign(&bad.key, []byte("cad")); err == nil {
				t.Errorf("%s signed with %s", c.alg, bad.name)
			}
			if Verify(&bad.key, []byte("cad"), cz.Sig) {
				t.Errorf("%s verified with %s", c.alg, bad.name)
			}
		}

		other := coz.SEAlg(HS512)
		if c.alg == HS512 {
			other = coz.SEAlg(HS256)
		}
		if _, err := SignPay(k, &coz.Pay{Alg: other}); err == nil {
			t.Errorf("%s signed a `pay` with `alg` %s", c.alg, other)
		}
		mismatch := &coz.Coz{Pay: []byte(`{"alg":"` + other + `"}`), Sig: cz.Sig}
		if ok, err := VerifyCoz(k, mismatch); ok || err == nil {
			t.Errorf("%s verified a `pay` with `alg` %s", c.alg, other)
		}
	}
	if _, err := NewKey("HS384"); err == nil {
		t.Error("NewKey accepted HS384")
	}
}

// TestMAC checks that `sig` is the HMAC of `cad` under [coz.Key.Prv], computed
// independently with crypto/hmac.
func TestMAC(t *testing.T) {
	for _, c := range cases {
		k, err := NewKey(c.alg)
		if err != nil {
			t.Fatal(err)
		}
		cz, err := SignPay(k, &coz.Pay{Typ: "cyphr.me/test/create"})
		if err != nil {
			t.Fatal(err)
		}
		cad, err := coz.Hash(c.hash, cz.Pay)
		if err != nil {
			t.Fatal(err)
		}
		m := cryptohmac.New(c.newHash, k.Prv)
		m.Write(cad)
		if !cryptohmac.Equal(cz.Sig, m.Sum(nil)) || !Verify(k, cad, cz.Sig) {
			t.Errorf("%s `sig` is not HMAC of `cad`", c.alg)
		}
	}
}
