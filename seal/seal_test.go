package seal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/beefcat/wire"
)

// pw is a key as a wallet: go-sdk's ProtoWallet does the BRC-42 and BRC-2
// work, as every BRC-100 wallet does.
type pw struct {
	wallet.Interface
	p  *wallet.ProtoWallet
	id [33]byte
}

func (w pw) Encrypt(ctx context.Context, a wallet.EncryptArgs, o string) (*wallet.EncryptResult, error) {
	return w.p.Encrypt(ctx, a, o)
}

func (w pw) Decrypt(ctx context.Context, a wallet.DecryptArgs, o string) (*wallet.DecryptResult, error) {
	return w.p.Decrypt(ctx, a, o)
}

func (w pw) GetPublicKey(ctx context.Context, a wallet.GetPublicKeyArgs, o string) (*wallet.GetPublicKeyResult, error) {
	return w.p.GetPublicKey(ctx, a, o)
}

func person(t *testing.T) pw {
	t.Helper()
	k, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: k})
	if err != nil {
		t.Fatal(err)
	}
	w := pw{p: p}
	copy(w.id[:], k.PubKey().Compressed())
	return w
}

func TestSealAndOpen(t *testing.T) {
	ctx := context.Background()
	sender, grace, danny, stranger := person(t), person(t), person(t), person(t)
	stream := [16]byte{1, 2, 3}
	k, err := New(ctx, sender, "test", stream, sender.id, [][33]byte{grace.id, danny.id}, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Block.Wraps) != 2 {
		t.Fatalf("%d wraps", len(k.Block.Wraps))
	}
	// The block survives its own encoding.
	enc := k.Block.Append(nil)
	c0, _ := k.Seal(nil, 0, []byte("dose 1.8"))
	b, rest, err := wire.ParseSealBlock(append(enc, c0...))
	if err != nil {
		t.Fatal(err)
	}
	for _, reader := range []pw{grace, danny} {
		got, err := Open(ctx, reader, "test", sender.id, stream, b)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := got.Open(0, rest); err != nil || string(p) != "dose 1.8" {
			t.Fatalf("%q %v", p, err)
		}
		// Each carrier is its own segment: a ciphertext moved to another
		// position does not open.
		c1, _ := k.Seal(nil, 1, []byte("second"))
		if _, err := got.Open(2, c1); !errors.Is(err, ErrOpen) {
			t.Fatalf("a segment opened at another position: %v", err)
		}
		if p, err := got.Open(1, c1); err != nil || string(p) != "second" {
			t.Fatalf("%q %v", p, err)
		}
		// The empty last carrier of a stream sent line by line.
		c9, _ := k.Seal(nil, 9, nil)
		if p, err := got.Open(9, c9); err != nil || len(p) != 0 {
			t.Fatalf("%q %v", p, err)
		}
	}
	if _, err := Open(ctx, stranger, "test", sender.id, stream, b); !errors.Is(err, ErrNotForYou) {
		t.Fatalf("a stranger: %v", err)
	}
	// A copy signed again by someone else names another sender: the wraps
	// were made with the real sender's key, and do not open.
	if _, err := Open(ctx, grace, "test", stranger.id, stream, b); !errors.Is(err, ErrNotForYou) {
		t.Fatalf("another sender: %v", err)
	}
	// Moved to another stream, they do not open either.
	if _, err := Open(ctx, grace, "test", sender.id, [16]byte{9}, b); !errors.Is(err, ErrNotForYou) {
		t.Fatalf("another stream: %v", err)
	}
	// A wrap that opens to a key that is not the committed one is not a key.
	bad := b
	bad.Commitment[0] ^= 1
	if _, err := Open(ctx, grace, "test", sender.id, stream, bad); !errors.Is(err, ErrNotForYou) {
		t.Fatalf("another commitment: %v", err)
	}
	if !bytes.Equal(k.Block.Wraps[0], b.Wraps[0]) {
		t.Fatal("the block changed in encoding")
	}
}

func TestReaderBounds(t *testing.T) {
	ctx := context.Background()
	s := person(t)
	if _, err := New(ctx, s, "test", [16]byte{}, s.id, nil, nil, nil, false); err == nil {
		t.Fatal("sealed to nobody")
	}
	if _, err := New(ctx, s, "test", [16]byte{}, s.id, make([][33]byte, wire.MaxReaders+1), nil, nil, false); err == nil {
		t.Fatal("sealed to too many")
	}
}

// A wallet that does not answer decides nothing: it is not "not for you".
type down struct{ pw }

func (down) GetPublicKey(context.Context, wallet.GetPublicKeyArgs, string) (*wallet.GetPublicKeyResult, error) {
	return nil, errors.New("connection refused")
}

// A wallet that answers who it is, then times out on a decryption (left
// waiting on its user), has not said the stream is not for its reader.
type stalls struct{ pw }

func (stalls) Decrypt(context.Context, wallet.DecryptArgs, string) (*wallet.DecryptResult, error) {
	return nil, fmt.Errorf("failed to make HTTP request: %w", &url.Error{Op: "Post", URL: "http://127.0.0.1:3321/decrypt", Err: context.DeadlineExceeded})
}

func TestAWalletThatStallsIsNotARefusal(t *testing.T) {
	ctx := context.Background()
	s, r := person(t), person(t)
	k, err := New(ctx, s, "test", [16]byte{}, s.id, [][33]byte{r.id}, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, stalls{r}, "test", s.id, [16]byte{}, k.Block); err == nil || errors.Is(err, ErrNotForYou) {
		t.Fatalf("%v", err)
	}
}

func TestAWalletDownIsNotARefusal(t *testing.T) {
	ctx := context.Background()
	s, r := person(t), person(t)
	k, err := New(ctx, s, "test", [16]byte{}, s.id, [][33]byte{r.id}, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, down{r}, "test", s.id, [16]byte{}, k.Block); err == nil || errors.Is(err, ErrNotForYou) {
		t.Fatalf("%v", err)
	}
}
