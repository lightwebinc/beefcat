package seal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/keyed"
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
			k, _ := New(ctx, s, "b", [16]byte{}, s.id, [][33]byte{r.id}, nil, nil, false)
			if _, err := Open(ctx, r, "b", s.id, [16]byte{}, k.Block); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("one-time", func(b *testing.B) {
		for range b.N {
			ot, _ := ec.NewPrivateKey()
			k, _ := New(ctx, s, "b", [16]byte{}, s.id, [][33]byte{r.id}, nil, &Live{Listener: r.id, OneTime: ot.PubKey()}, false)
			if _, err := OpenOneTime(ot, s.id, [16]byte{}, [32]byte{}, k.Block); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// One 4 MiB carrier sealed and opened through keyed's segment calls, and
// the same with one AES-GCM kept for the stream (the code before keyed
// took segments at any index), to show what the shared call costs.
func BenchmarkSegment4MiB(b *testing.B) {
	k := &Key{k: [32]byte{1}}
	data := make([]byte, 4<<20)
	b.Run("keyed", func(b *testing.B) {
		b.SetBytes(4 << 20)
		dst := make([]byte, 0, 4<<20+64)
		for i := range b.N {
			ct, _ := k.Seal(dst[:0], uint64(i), data)
			if _, err := k.Open(uint64(i), ct); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("one-aead", func(b *testing.B) {
		b.SetBytes(4 << 20)
		sym := keyed.SymmetricKey(k.k)
		blk, _ := aes.NewCipher(sym[:])
		g, _ := cipher.NewGCMWithNonceSize(blk, keyed.SegmentIVLen)
		dst := make([]byte, 0, 4<<20+64)
		for i := range b.N {
			iv := keyed.SegmentIV(k.Block.Salt, uint64(i))
			ct := g.Seal(dst[:0], iv[:], data, nil)
			if _, err := g.Open(nil, iv[:], ct, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}
