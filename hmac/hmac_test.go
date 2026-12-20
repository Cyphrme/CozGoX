package hmac

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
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

// TestKey checks registration, [coz.NewKey], symmetric `tmb`,
// [coz.Key.Consistent], and rejections for `pub` set, a short `prv`,
// and a wrong `tmb`.
func TestKey(t *testing.T) {
	for _, c := range cases {
		alg := coz.SEAlg(c.alg)
		k, err := coz.NewKey(alg)
		if err != nil {
			t.Fatalf("%s NewKey: %v", c.alg, err)
		}
		if len(k.Prv) != c.size || len(k.Pub) != 0 || len(k.Tmb) != c.hash.Size() {
			t.Fatalf("%s key: `prv` %d, `pub` %d, `tmb` %d bytes", c.alg, len(k.Prv), len(k.Pub), len(k.Tmb))
		}
		m := hmac.New(c.newHash, k.Prv)
		m.Write([]byte(`{"alg":"` + string(c.alg) + `"}`))
		if !bytes.Equal(k.Tmb, m.Sum(nil)) {
			t.Errorf("%s `tmb` = %x, want HMAC(prv, {alg})", c.alg, k.Tmb)
		}
		if alg.PubSize() != 0 || alg.PrvSize() != c.size || alg.Hash() != c.hash ||
			alg.SigAlg() != c.alg || coz.Alg(alg).Genus() != HMAC || coz.Alg(alg).Use() != coz.SigUse {
			t.Errorf("%s params wrong", c.alg)
		}

		pub := *k
		pub.Pub = k.Prv
		if err := pub.Consistent(); err == nil {
			t.Errorf("%s Consistent accepted `pub` set", c.alg)
		}
		if _, err := coz.Thumbprint(&pub); err == nil {
			t.Errorf("%s Thumbprint accepted `pub` set", c.alg)
		}
		short := *k
		short.Prv = k.Prv[:c.size-1]
		if err := short.Consistent(); err == nil {
			t.Errorf("%s Consistent accepted a short `prv`", c.alg)
		}
		badTmb := *k
		badTmb.Tmb = bytes.Clone(k.Tmb)
		badTmb.Tmb[0] ^= 1
		if err := badTmb.Consistent(); !errors.Is(err, coz.ErrTmbMismatch) {
			t.Errorf("%s wrong `tmb`: %v", c.alg, err)
		}
	}
}

// TestSignVerify checks [coz.Key.SignPay] and [coz.Key.VerifyCoz] for HMAC
// keys, including `pay.tmb`, and rejects a tampered `sig`, a short
// `sig`, another key, `pub` set, a wrong `prv`, and a
// `pay.alg` mismatch.
func TestSignVerify(t *testing.T) {
	for _, c := range cases {
		k, err := coz.NewSigningKey(c.alg)
		if err != nil {
			t.Fatalf("%s NewSigningKey: %v", c.alg, err)
		}
		cz, err := k.SignPay(&coz.Pay{Alg: k.Alg, Tmb: k.Tmb, Typ: "cyphr.me/test/create"})
		if err != nil {
			t.Fatalf("%s SignPay: %v", c.alg, err)
		}
		if len(cz.Sig) != c.size {
			t.Errorf("%s `sig` size %d", c.alg, len(cz.Sig))
		}
		if ok, err := k.VerifyCoz(cz); !ok || err != nil {
			t.Errorf("%s VerifyCoz: %v %v", c.alg, ok, err)
		}

		// `sig` is the HMAC of `cad` keyed with `prv`.
		cad, err := coz.Hash(c.hash, cz.Pay)
		if err != nil {
			t.Fatal(err)
		}
		m := hmac.New(c.newHash, k.Prv)
		m.Write(cad)
		if !hmac.Equal(cz.Sig, m.Sum(nil)) {
			t.Errorf("%s `sig` is not HMAC of `cad`", c.alg)
		}

		bad := &coz.Coz{Pay: cz.Pay, Sig: bytes.Clone(cz.Sig)}
		bad.Sig[0] ^= 1
		if ok, _ := k.VerifyCoz(bad); ok {
			t.Errorf("%s accepted a tampered `sig`", c.alg)
		}
		if ok, _ := k.VerifyCoz(&coz.Coz{Pay: cz.Pay, Sig: cz.Sig[:c.size-1]}); ok {
			t.Errorf("%s accepted a short `sig`", c.alg)
		}
		other, _ := coz.NewSigningKey(c.alg)
		if ok, _ := other.VerifyCoz(cz); ok {
			t.Errorf("%s verified with another key", c.alg)
		}

		withPub := *k
		withPub.Pub = k.Prv
		if _, err := withPub.Sign(cad); err == nil || withPub.Verify(cad, cz.Sig) {
			t.Errorf("%s Sign/Verify accepted `pub` set", c.alg)
		}
		wrongPrv := *k
		wrongPrv.Prv = bytes.Clone(k.Prv)
		wrongPrv.Prv[0] ^= 1
		if wrongPrv.Verify(cad, cz.Sig) {
			t.Errorf("%s verified with a wrong `prv`", c.alg)
		}

		o := coz.SEAlg(HS512)
		if c.alg == HS512 {
			o = coz.SEAlg(HS256)
		}
		if _, err := k.SignPay(&coz.Pay{Alg: o}); err == nil {
			t.Errorf("%s signed a `pay` with `alg` %s", c.alg, o)
		}
		mismatch := &coz.Coz{Pay: []byte(`{"alg":"` + o + `"}`), Sig: cz.Sig}
		if ok, err := k.VerifyCoz(mismatch); ok || err == nil {
			t.Errorf("%s verified a `pay` with `alg` %s", c.alg, o)
		}
	}
}

// TestRFC4231 checks HMAC-SHA-512 RFC 4231 test case 2 through [coz.Key.Sign]
// and [coz.Key.Verify]. Its key is 4 bytes, so it is zero-padded to the 64
// byte HS512 `prv`, which HMAC does internally for short keys. RFC 4231
// has no case with a 32 byte key, so HS256 is covered by the crypto/hmac
// comparison in [TestSignVerify].
func TestRFC4231(t *testing.T) {
	prv := make(coz.B64, 64)
	copy(prv, "Jefe")
	want, _ := hex.DecodeString("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554" +
		"9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
	k := &coz.Key{Alg: coz.SEAlg(HS512), Prv: prv}
	sig, err := k.Sign([]byte("what do ya want for nothing?"))
	if err != nil || !bytes.Equal(sig, want) {
		t.Errorf("HS512 RFC 4231 case 2: %x, %v", sig, err)
	}
	if !k.Verify([]byte("what do ya want for nothing?"), want) {
		t.Error("HS512 RFC 4231 case 2 did not verify")
	}
}

// TestRevoke checks that [coz.Key.Revoke] on an HMAC key leaves `pub` out
// of `pay`, that the revoke verifies, and that the revoked key cannot sign.
func TestRevoke(t *testing.T) {
	for _, c := range cases {
		k, err := coz.NewSigningKey(c.alg)
		if err != nil {
			t.Fatal(err)
		}
		rvk, err := k.Revoke()
		if err != nil {
			t.Fatalf("%s Revoke: %v", c.alg, err)
		}
		if bytes.Contains(rvk.Pay, []byte(`"pub"`)) || k.Rvk == 0 {
			t.Errorf("%s revoke `pay` = %s", c.alg, rvk.Pay)
		}
		holder := &coz.Key{Alg: k.Alg, Prv: k.Prv}
		if ok, err := holder.VerifyCoz(rvk); !ok || err != nil {
			t.Errorf("%s VerifyCoz(revoke) = %v, %v", c.alg, ok, err)
		}
		if _, err := k.SignPay(&coz.Pay{}); !errors.Is(err, coz.ErrRevoked) {
			t.Errorf("%s revoked key signed: %v", c.alg, err)
		}
	}
}
