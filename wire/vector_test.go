package wire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// The signed greeting vector: identity key 0x05, one-time key 0x06,
// challenge 0x07 repeated, max age 144, sealed only. The signature is
// deterministic (RFC 6979), and the test checks it with go-sdk's key
// deriver and ECDSA alone.
func TestGreetingVector(t *testing.T) {
	id, _ := ec.PrivateKeyFromBytes(append(make([]byte, 31), 5))
	ot, _ := ec.PrivateKeyFromBytes(append(make([]byte, 31), 6))
	w, _ := wallet.NewCompletedProtoWallet(id)
	g := Greeting{SealedOnly: true, MaxAge: 144}
	for i := range g.Challenge {
		g.Challenge[i] = 7
	}
	g, err := SignGreeting(context.Background(), w, "test", g, ot.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	got := hex.EncodeToString(g.Append(nil))
	if os.Getenv("BEEFCAT_WRITE_VECTORS") != "" {
		_ = os.WriteFile("testdata/greeting-v2.hex", []byte(got+"\n"), 0o644)
	}
	want, err := os.ReadFile("testdata/greeting-v2.hex")
	if err != nil {
		t.Fatal(err)
	}
	if got != strings.TrimSpace(string(want)) {
		t.Fatalf("greeting\n got %s\nwant %s", got, want)
	}

	// go-sdk alone: the key the identity signs under, as anyone derives it.
	b, _ := hex.DecodeString(strings.TrimSpace(string(want)))
	key, err := wallet.NewKeyDeriver(nil).DerivePublicKey(GreetingProtocol, strings.Repeat("07", 32),
		wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: id.PubKey()}, false)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ec.ParseDERSignature(b[GreetingSignedLen:])
	h := sha256.Sum256(b[:GreetingSignedLen-1])
	if err != nil || !sig.Verify(h[:], key) {
		t.Fatal("the vector's signature does not verify with go-sdk alone")
	}
}

// The per-connection cost a listener adds (sign) and a sender adds
// (verify).
func BenchmarkGreeting(b *testing.B) {
	id, _ := ec.PrivateKeyFromBytes(append(make([]byte, 31), 5))
	ot, _ := ec.NewPrivateKey()
	w, _ := wallet.NewCompletedProtoWallet(id)
	var g Greeting
	b.Run("sign", func(b *testing.B) {
		for range b.N {
			g, _ = SignGreeting(context.Background(), w, "b", Greeting{}, ot.PubKey())
		}
	})
	b.Run("verify", func(b *testing.B) {
		for range b.N {
			if err := g.Verify(); err != nil {
				b.Fatal(err)
			}
		}
	})
}
