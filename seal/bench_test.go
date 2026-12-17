package seal

import (
	"context"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// The per-stream cost of sealing to one reader and opening: with its
// identity wrap (a wallet Encrypt and Decrypt), and with a one-time wrap
// (an ECDH each side, no wallet call).
func BenchmarkSealOpen(b *testing.B) {
	ctx := context.Background()
	t := &testing.T{}
	s, r := person(t), person(t)
	b.Run("identity", func(b *testing.B) {
		for range b.N {
			k, _ := New(ctx, s, "b", [16]byte{}, s.id, [][33]byte{r.id}, nil)
			if _, err := Open(ctx, r, "b", s.id, [16]byte{}, k.Block); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("one-time", func(b *testing.B) {
		for range b.N {
			ot, _ := ec.NewPrivateKey()
			k, _ := New(ctx, s, "b", [16]byte{}, s.id, [][33]byte{r.id}, &Live{Listener: r.id, OneTime: ot.PubKey()})
			if _, err := OpenOneTime(ot, s.id, [16]byte{}, k.Block); err != nil {
				b.Fatal(err)
			}
		}
	})
}
