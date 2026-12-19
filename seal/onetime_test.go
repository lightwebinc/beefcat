package seal

import (
	"context"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/beefcat/wire"
)

// A live listener's one-time wrap opens with its one-time key alone: not
// with its identity key (the wallet opener), not with another
// connection's one-time key, not for a stream re-signed by another sender
// or under another stream id. Other readers keep identity wraps.
func TestOneTimeWrap(t *testing.T) {
	ctx := context.Background()
	sender, listener, other, copier := person(t), person(t), person(t), person(t)
	ot, _ := ec.NewPrivateKey()
	stream := [16]byte{9}
	live := &Live{Listener: listener.id, OneTime: ot.PubKey(), Challenge: [32]byte{7}}
	k, err := New(ctx, sender, "test", stream, sender.id, [][33]byte{listener.id, other.id}, nil, live, false)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Block.HasOneTime || len(k.Block.Wraps) != 2 {
		t.Fatalf("block %+v", k.Block)
	}
	c0, _ := k.Seal(nil, 0, []byte("secret"))
	enc := append(k.Block.Append(nil), c0...)
	b, ct, err := wire.ParseSealBlock(enc)
	if err != nil || !b.HasOneTime || b.OneTime != k.Block.OneTime {
		t.Fatalf("%+v %v", b, err)
	}
	got, err := OpenOneTime(ot, sender.id, stream, live.Challenge, b)
	if err != nil || !got.OneTime {
		t.Fatal(err)
	}
	if p, err := got.Open(0, ct); err != nil || string(p) != "secret" {
		t.Fatalf("%q %v", p, err)
	}
	// The listener's identity key does not open it: forward secrecy.
	if _, err := Open(ctx, listener, "test", sender.id, stream, b); !errors.Is(err, ErrNotForYou) {
		t.Fatalf("identity opened the one-time wrap: %v", err)
	}
	// The other reader keeps its identity wrap.
	if _, err := Open(ctx, other, "test", sender.id, stream, b); err != nil {
		t.Fatal(err)
	}
	ot2, _ := ec.NewPrivateKey()
	for name, try := range map[string]func() error{
		"another connection's key":     func() error { _, err := OpenOneTime(ot2, sender.id, stream, live.Challenge, b); return err },
		"re-signed by a copier":        func() error { _, err := OpenOneTime(ot, copier.id, stream, live.Challenge, b); return err },
		"another stream id":            func() error { _, err := OpenOneTime(ot, sender.id, [16]byte{8}, live.Challenge, b); return err },
		"another greeting's challenge": func() error { _, err := OpenOneTime(ot, sender.id, stream, [32]byte{8}, b); return err },
		"no one-time key":              func() error { _, err := OpenOneTime(nil, sender.id, stream, live.Challenge, b); return err },
		"block without one-time": func() error {
			c := b
			c.HasOneTime = false
			_, err := OpenOneTime(ot, sender.id, stream, live.Challenge, c)
			return err
		},
		"sender one-time key changed": func() error {
			c := b
			c.OneTime[5] ^= 1
			_, err := OpenOneTime(ot, sender.id, stream, live.Challenge, c)
			return err
		},
	} {
		if err := try(); !errors.Is(err, ErrNotForYou) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The listener must be a reader.
	if _, err := New(ctx, sender, "test", stream, sender.id, [][33]byte{other.id}, nil, live, false); err == nil {
		t.Error("a live listener outside the readers was taken")
	}
}

// An anonymous seal's wraps open with the reader's wallet and the
// one-time key as the sender, not with the sender's identity.
func TestAnonymousWraps(t *testing.T) {
	ctx := context.Background()
	sender, reader := person(t), person(t)
	stream := [16]byte{4}
	k, err := New(ctx, sender, "test", stream, sender.id, [][33]byte{reader.id}, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Block.HasOneTime {
		t.Fatal("no one-time key in an anonymous block")
	}
	if _, err := Open(ctx, reader, "test", k.Block.OneTime, stream, k.Block); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, reader, "test", sender.id, stream, k.Block); !errors.Is(err, ErrNotForYou) {
		t.Fatalf("opened as from the sender's identity: %v", err)
	}
}
