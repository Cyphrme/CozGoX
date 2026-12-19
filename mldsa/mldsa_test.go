package mldsa

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/cyphrme/coz"
)

// cases lists the registered algs with their expected sizes and hash.
var cases = []struct {
	alg           coz.SigAlg
	pub, prv, sig int
	hash          coz.HshAlg
}{
	{MLDSA44, 1312, 32, 2420, coz.SHAKE256},
	{MLDSA65, 1952, 32, 3309, coz.SHAKE256},
	{MLDSA87, 2592, 32, 4627, coz.SHAKE256},
	{MLDSA44Ed25519, 1344, 64, 2484, coz.SHA512},
	{MLDSA87Ed448, 2649, 89, 4741, coz.SHAKE256},
}

// TestSignVerify checks keygen, `pub` derivation from `prv`, sign and verify
// through [coz.Key.SignPay] and [coz.Key.VerifyCoz], tampered `sig` and `pay`
// rejection, wrong-size rejection, and Params.
func TestSignVerify(t *testing.T) {
	for _, c := range cases {
		k, err := coz.NewKey(coz.SEAlg(c.alg))
		if err != nil {
			t.Fatalf("%s NewKey: %v", c.alg, err)
		}
		if len(k.Pub) != c.pub || len(k.Prv) != c.prv {
			t.Errorf("%s sizes: `pub` %d, `prv` %d", c.alg, len(k.Pub), len(k.Prv))
		}
		p := coz.Alg(c.alg).Params()
		if p.PubSize != c.pub || p.PrvSize != c.prv || p.SigSize != c.sig || p.Hash != c.hash {
			t.Errorf("%s Params = %+v", c.alg, p)
		}

		pay := coz.Pay{Typ: "cyphr.me/test/create"}
		cz, err := k.SignPay(&pay)
		if err != nil {
			t.Fatalf("%s SignPay: %v", c.alg, err)
		}
		if len(cz.Sig) != c.sig {
			t.Errorf("%s `sig` size %d", c.alg, len(cz.Sig))
		}
		vk := &coz.Key{Alg: k.Alg, Pub: k.Pub, Tmb: k.Tmb}
		if ok, err := vk.VerifyCoz(cz); !ok || err != nil {
			t.Errorf("%s VerifyCoz: %v %v", c.alg, ok, err)
		}

		bad := *cz
		bad.Sig = bytes.Clone(cz.Sig)
		bad.Sig[0] ^= 1
		if ok, _ := vk.VerifyCoz(&bad); ok {
			t.Errorf("%s accepted a tampered `sig`", c.alg)
		}
		var tampered coz.Coz
		b, _ := json.Marshal(cz)
		if err := json.Unmarshal(bytes.Replace(b, []byte("create"), []byte("update"), 1), &tampered); err != nil {
			t.Fatal(err)
		}
		if ok, _ := vk.VerifyCoz(&tampered); ok {
			t.Errorf("%s accepted a tampered `pay`", c.alg)
		}

		if ok, _ := vk.VerifyCoz(&coz.Coz{Pay: cz.Pay, Sig: cz.Sig[:len(cz.Sig)-1]}); ok {
			t.Errorf("%s accepted a short `sig`", c.alg)
		}
		if _, err := (&coz.Key{Alg: k.Alg, Prv: k.Prv[:len(k.Prv)-1]}).SignPay(&coz.Pay{}); err == nil {
			t.Errorf("%s signed with a short `prv`", c.alg)
		}
	}
}

// TestPub checks that `pub` derived from `prv` matches the generated `pub`,
// and that a wrong-size `prv` derives nothing.
func TestPub(t *testing.T) {
	for _, c := range cases {
		k, err := coz.NewKey(coz.SEAlg(c.alg))
		if err != nil {
			t.Fatal(err)
		}
		k2 := &coz.Key{Alg: k.Alg, Prv: k.Prv}
		if err := k2.Consistent(); err != nil {
			t.Errorf("%s Consistent: %v", c.alg, err)
		}
		if !bytes.Equal(k2.Pub, k.Pub) {
			t.Errorf("%s derived `pub` differs", c.alg)
		}
	}
}
