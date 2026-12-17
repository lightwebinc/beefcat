package wire

import (
	"context"
	"crypto/rand"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// SignGreetingForTest signs g as a listener with identity key 0x05, a
// fresh one-time key and a random challenge.
func SignGreetingForTest(t *testing.T, g Greeting) Greeting {
	t.Helper()
	k, _ := ec.PrivateKeyFromBytes(append(make([]byte, 31), 5))
	w, err := wallet.NewCompletedProtoWallet(k)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rand.Read(g.Challenge[:])
	ot, _ := ec.NewPrivateKey()
	g, err = SignGreeting(context.Background(), w, "test", g, ot.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	return g
}
