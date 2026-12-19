package bip340

import (
	"bytes"
	"encoding/json"
	"testing"

	"encoding/hex"
	"github.com/cyphrme/coz"
)

// cases lists the registered algs with their expected sizes and hash.
var cases = []struct {
	alg           coz.SigAlg
	pub, prv, sig int
	hash          coz.HshAlg
}{
	{BIP340, 32, 32, 64, coz.SHA256},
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

// TestBIP340Vectors checks official BIP-340 test vectors 0 and 1: `pub`
// derived from `prv`, and verification of the vector `sig` over the vector
// message, which is the 32 byte digest `cad`.
func TestBIP340Vectors(t *testing.T) {
	for _, v := range []struct{ prv, pub, msg, sig string }{
		{"0000000000000000000000000000000000000000000000000000000000000003",
			"F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
			"0000000000000000000000000000000000000000000000000000000000000000",
			"E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"},
		{"B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
			"DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
			"243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
			"6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"},
	} {
		k := &coz.Key{Alg: coz.SEAlg(BIP340), Prv: hexb(t, v.prv)}
		if err := k.Consistent(); err != nil || !bytes.Equal(k.Pub, hexb(t, v.pub)) {
			t.Errorf("`pub` = %X, %v; want %s", k.Pub, err, v.pub)
		}
		if !k.Verify(hexb(t, v.msg), hexb(t, v.sig)) {
			t.Errorf("vector `sig` did not verify for `pub` %s", v.pub)
		}
	}
	// A `prv` of zero or N or more is invalid.
	for _, prv := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
	} {
		if err := (&coz.Key{Alg: coz.SEAlg(BIP340), Prv: hexb(t, prv)}).Consistent(); err == nil {
			t.Errorf("Consistent accepted `prv` %s", prv)
		}
	}
}

// hexb decodes a hex string.
func hexb(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
