package seal

import (
	"bytes"
	"context"
	"errors"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/groupseal"

	"github.com/lightwebinc/beefcat/wire"
)

// A group's wrap sits among the people's: 80 bytes, through the same
// seal block encoding, and opens with the group's receiving key for the
// sender and stream it was made for, and for nothing else.
func TestGroupWrap(t *testing.T) {
	ctx := context.Background()
	sender, grace := person(t), person(t)
	d, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	gc := groupseal.Context{Hall: "test_hall_abcdefghij", Group: [16]byte{7}, Epoch: 3}
	stream := [16]byte{9}
	k, err := New(ctx, sender, "test", stream, sender.id, [][33]byte{grace.id}, []Group{{Key: d.PubKey(), Context: gc}}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := wire.ParseSealBlock(append(k.Block.Append(nil), make([]byte, 16)...))
	if err != nil || len(b.Wraps) != 2 || len(b.Wraps[1]) != wire.WrapLen {
		t.Fatalf("%d wraps: %v", len(b.Wraps), err)
	}
	open := func(sender [33]byte, stream [16]byte, gc groupseal.Context) (*Key, error) {
		for _, w := range b.Wraps {
			pt, err := groupseal.Open(d, gc, GroupAAD(sender, stream), w)
			if err != nil {
				continue
			}
			return FromGroup(pt, b)
		}
		return nil, ErrNotForYou
	}
	got, err := open(sender.id, stream, gc)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := k.Seal(nil, 0, []byte("hello"))
	if p, err := got.Open(0, ct); err != nil || !bytes.Equal(p, []byte("hello")) {
		t.Fatalf("%q %v", p, err)
	}
	// Another sender, stream or epoch opens nothing.
	other := gc
	other.Epoch++
	for _, c := range []struct {
		s  [33]byte
		st [16]byte
		gc groupseal.Context
	}{{grace.id, stream, gc}, {sender.id, [16]byte{8}, gc}, {sender.id, stream, other}} {
		if _, err := open(c.s, c.st, c.gc); !errors.Is(err, ErrNotForYou) {
			t.Fatalf("opened: %v", err)
		}
	}
	// A key that is not the committed one is refused.
	if _, err := FromGroup(make([]byte, 32), b); !errors.Is(err, ErrNotForYou) {
		t.Fatalf("%v", err)
	}
	// Groups count toward the readers, and a bound stream takes none.
	many := make([]Group, wire.MaxReaders)
	for i := range many {
		many[i] = Group{Key: d.PubKey(), Context: gc}
	}
	if _, err := New(ctx, sender, "test", stream, sender.id, [][33]byte{grace.id}, many, nil, false); err == nil {
		t.Fatal("sealed to 17")
	}
	if _, err := New(ctx, sender, "test", stream, sender.id, [][33]byte{grace.id}, many[:1], nil, true); err == nil {
		t.Fatal("a bound stream sealed to a group")
	}
}
