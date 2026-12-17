// Package seal is a sealed stream's cryptography: one content key per
// stream, wrapped for each reader, and each carrier's data encrypted under
// it as one BRC-369 segment.
//
// Script cannot keep data private: everyone who runs a script sees what it
// produces. So the ciphertext is the carrier's data, signed like any other,
// and only a reader decrypts. A relay with no key still checks the
// signature, the order and the postage.
//
//   - The content key is a scalar sampled per stream, never derived
//     (BRC-369 section 2.1), committed to in the first carrier (section
//     2.2).
//   - Carrier n's data is AES-256-GCM under the key's symmetric key, with
//     the IV the stream's salt followed by n (section 2.3), no associated
//     data: the carrier's signature covers the header around it.
//   - Each reader's wrap is the key encrypted by the sender's wallet (BRC-2)
//     under the key the sender's and the reader's identities derive (BRC-42)
//     for protocol "beefcat seal", security level 2, and the stream id in
//     hex. Only that reader derives it, and only from that sender: a copy
//     of the stream signed again by someone else names another sender, and
//     its wraps do not open.
package seal

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/keyed"

	"github.com/lightwebinc/beefcat/wire"
)

// Protocol is the BRC-43 protocol every wrap is made under.
var Protocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryAppAndCounterparty, Protocol: wire.SealProtocol}

// The refusals.
var (
	// ErrNotForYou is a sealed stream with no wrap the reader's key opens.
	ErrNotForYou = errors.New("seal: no wrap opens under your key: the stream is not sealed to you")
	// ErrOpen is a carrier whose ciphertext does not open under the key.
	ErrOpen = errors.New("seal: the sealed data does not open under the stream's key")
)

// Key is one stream's content key, ready to seal or open its carriers.
type Key struct {
	// Block is what the first carrier carries.
	Block wire.SealBlock
	aead  cipher.AEAD
}

func keyID(stream [16]byte) string { return hex.EncodeToString(stream[:]) }

func newKey(k [32]byte, b wire.SealBlock) (*Key, error) {
	sym := keyed.SymmetricKey(k)
	blk, err := aes.NewCipher(sym[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithNonceSize(blk, keyed.SegmentIVLen)
	if err != nil {
		return nil, err
	}
	return &Key{Block: b, aead: aead}, nil
}

// New samples a stream's content key and wraps it for each reader, through
// the sender's wallet.
func New(ctx context.Context, w wallet.Interface, originator string, stream [16]byte, readers [][33]byte) (*Key, error) {
	if len(readers) < 1 || len(readers) > wire.MaxReaders {
		return nil, fmt.Errorf("seal: %d readers, 1 to %d", len(readers), wire.MaxReaders)
	}
	k, err := keyed.SampleKey(nil)
	if err != nil {
		return nil, err
	}
	b := wire.SealBlock{Commitment: keyed.Commitment(k)}
	if b.Salt, err = keyed.SampleSalt(nil); err != nil {
		return nil, err
	}
	for _, r := range readers {
		pub, err := ec.PublicKeyFromBytes(r[:])
		if err != nil {
			return nil, fmt.Errorf("seal: reader %x: %w", r, err)
		}
		res, err := w.Encrypt(ctx, wallet.EncryptArgs{
			EncryptionArgs: wallet.EncryptionArgs{ProtocolID: Protocol, KeyID: keyID(stream),
				Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: pub}},
			Plaintext: k[:],
		}, originator)
		if err != nil {
			return nil, fmt.Errorf("seal: wrapping for %x: %w", r, err)
		}
		if len(res.Ciphertext) != wire.WrapLen {
			return nil, fmt.Errorf("seal: the wallet wrapped the key in %d bytes, not %d", len(res.Ciphertext), wire.WrapLen)
		}
		b.Wraps = append(b.Wraps, res.Ciphertext)
	}
	return newKey(k, b)
}

// Open finds the wrap the reader's wallet opens, for a stream from sender,
// and checks the key against the commitment. ErrNotForYou is a stream with
// no such wrap; any other error is the wallet's, which decides nothing.
func Open(ctx context.Context, w wallet.Interface, originator string, sender [33]byte, stream [16]byte, b wire.SealBlock) (*Key, error) {
	pub, err := ec.PublicKeyFromBytes(sender[:])
	if err != nil {
		return nil, err
	}
	// A wallet that cannot be reached must not read as a stream that is
	// not for you: one that answers this is one whose failed decryptions
	// mean what they say.
	if _, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator); err != nil {
		return nil, fmt.Errorf("seal: the reader's wallet did not answer: %w", err)
	}
	args := wallet.EncryptionArgs{ProtocolID: Protocol, KeyID: keyID(stream),
		Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: pub}}
	for _, wrap := range b.Wraps {
		res, err := w.Decrypt(ctx, wallet.DecryptArgs{EncryptionArgs: args, Ciphertext: wrap}, originator)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if unreached(err) {
				return nil, fmt.Errorf("seal: the reader's wallet did not answer: %w", err)
			}
			// A wrap for another reader does not open: try the next.
			continue
		}
		k, err := keyed.CheckOpened(res.Plaintext, b.Commitment)
		if err != nil {
			continue
		}
		return newKey(k, b)
	}
	return nil, ErrNotForYou
}

// unreached says a wallet call failed on the way, a timeout or a broken
// connection, rather than with the wallet's own answer: a wallet left
// waiting on its user's approval, or gone, has not said the wrap is not
// the reader's.
func unreached(err error) bool {
	var ue *url.Error
	var ne net.Error
	return errors.As(err, &ue) || errors.As(err, &ne) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// Seal appends carrier seq's ciphertext of plaintext to dst.
func (k *Key) Seal(dst []byte, seq uint64, plaintext []byte) []byte {
	iv := keyed.SegmentIV(k.Block.Salt, seq)
	return k.aead.Seal(dst, iv[:], plaintext, nil)
}

// Open returns carrier seq's plaintext, or ErrOpen.
func (k *Key) Open(seq uint64, ciphertext []byte) ([]byte, error) {
	iv := keyed.SegmentIV(k.Block.Salt, seq)
	p, err := k.aead.Open(nil, iv[:], ciphertext, nil)
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}
