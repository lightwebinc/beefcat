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
//   - A live listener that signed its greeting gets a one-time wrap in
//     place of its identity wrap (forward secrecy): the key is wrapped
//     under SHA-256 of OneTimeDomain, the point the sender's one-time key
//     and the listener's one-time key agree on (ECDH), both one-time
//     public keys, the sender's identity key and the stream id. Both
//     one-time private keys live in memory only and are dropped when the
//     stream ends, so nothing later, the identity keys included, opens
//     the wrap. The sender's identity is bound in, so a copy signed again
//     by someone else does not open either.
package seal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/groupseal"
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

// OneTimeDomain is the domain string of a one-time wrap's key.
const OneTimeDomain = "beefcat one-time wrap v1"

// GroupDomain opens the associated data of a group's wrap.
const GroupDomain = "beefcat group wrap v1"

// Group is a group reader: the receiving key of its current epoch and the
// epoch it names (borg's [hall, origin], the group and the epoch).
type Group struct {
	Key     *ec.PublicKey
	Context groupseal.Context
}

// GroupAAD is the associated data of a group's wrap for a stream from
// sender (the key the header names): a copy of the stream signed again by
// someone else names another sender, and its group wraps do not open.
func GroupAAD(sender [33]byte, stream [16]byte) []byte {
	b := make([]byte, 0, len(GroupDomain)+33+16)
	b = append(b, GroupDomain...)
	b = append(b, sender[:]...)
	return append(b, stream[:]...)
}

// groupWrap wraps k for group g with the randomness rnd (crypto/rand when
// nil; fixed only in a vector).
func groupWrap(rnd io.Reader, g Group, sender [33]byte, stream [16]byte, k [32]byte) ([]byte, error) {
	wrap, err := groupseal.Seal(rnd, g.Key, g.Context, GroupAAD(sender, stream), k[:])
	if err != nil {
		return nil, fmt.Errorf("seal: wrapping for the group: %w", err)
	}
	if len(wrap) != wire.WrapLen {
		return nil, fmt.Errorf("seal: a group wrap of %d bytes, not %d", len(wrap), wire.WrapLen)
	}
	return wrap, nil
}

// FromGroup is the stream key a member's borg client opened from a group
// wrap, checked against the block's commitment: the group envelope does
// not commit to its key, so the commitment is what says the key is the
// stream's.
func FromGroup(k []byte, b wire.SealBlock) (*Key, error) {
	key, err := keyed.CheckOpened(k, b.Commitment)
	if err != nil {
		return nil, ErrNotForYou
	}
	return newKey(key, b)
}

// Key is one stream's content key, ready to seal or open its carriers.
type Key struct {
	// Block is what the first carrier carries.
	Block wire.SealBlock
	// OneTime reports a key opened from a one-time wrap.
	OneTime bool
	k       [32]byte
}

// Live names the listener of a live stream and the one-time key its signed
// greeting carried (wire.Greeting.Verify checked).
type Live struct {
	Listener [33]byte
	OneTime  *ec.PublicKey
	// Challenge is the greeting's: the wrap key binds it, so a wrap made
	// for one greeting opens under no other.
	Challenge [32]byte
}

// oneTimeWrapKey is the key a one-time wrap is made under.
func oneTimeWrapKey(shared *ec.PublicKey, senderOT, listenerOT, sender [33]byte, stream [16]byte, challenge [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(OneTimeDomain))
	h.Write(shared.Compressed())
	h.Write(senderOT[:])
	h.Write(listenerOT[:])
	h.Write(sender[:])
	h.Write(stream[:])
	h.Write(challenge[:])
	var k [32]byte
	h.Sum(k[:0])
	return k
}

func keyID(stream [16]byte) string { return hex.EncodeToString(stream[:]) }

func newKey(k [32]byte, b wire.SealBlock) (*Key, error) {
	if err := keyed.CheckScalar(k); err != nil {
		return nil, err
	}
	return &Key{Block: b, k: k}, nil
}

// Forget zeroes the stream key, best effort: Go may have copied it.
func (k *Key) Forget() { clear(k.k[:]) }

// New samples a stream's content key and wraps it for each reader, through
// the sender's wallet. With live, the listener (one of readers) gets a
// one-time wrap and no identity wrap; sender is the key the header names
// (the identity, or a bound stream's stream key), bound into that wrap.
//
// With anonymous (a bound stream) the identity wraps are made from the
// sender's one-time key and not its identity (BRC-2 with the one-time key
// as the sender), so a reader opens them without knowing who sent the
// stream: the identity travels inside. The one-time key is in the seal
// block either way it is used, and dropped when New returns.
func New(ctx context.Context, w wallet.Interface, originator string, stream [16]byte, sender [33]byte, readers [][33]byte, groups []Group, live *Live, anonymous bool) (*Key, error) {
	if n := len(readers) + len(groups); n < 1 || n > wire.MaxReaders {
		return nil, fmt.Errorf("seal: %d readers, 1 to %d", n, wire.MaxReaders)
	}
	if anonymous && len(groups) > 0 {
		return nil, errors.New("seal: a bound stream is sealed to one person, not to a group")
	}
	k, err := keyed.SampleKey(nil)
	if err != nil {
		return nil, err
	}
	b := wire.SealBlock{Commitment: keyed.Commitment(k)}
	if b.Salt, err = keyed.SampleSalt(nil); err != nil {
		return nil, err
	}
	encrypt := w.Encrypt
	if live != nil || anonymous {
		ot, err := ec.NewPrivateKey()
		if err != nil {
			return nil, err
		}
		defer Zero(ot)
		b.HasOneTime = true
		copy(b.OneTime[:], ot.PubKey().Compressed())
		if anonymous {
			pw, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: ot})
			if err != nil {
				return nil, err
			}
			encrypt = pw.Encrypt
		}
		if live != nil {
			if !slices.Contains(readers, live.Listener) {
				return nil, errors.New("seal: the live listener is not one of the readers")
			}
			if live.OneTime == nil {
				return nil, errors.New("seal: no listener one-time key")
			}
			var iv [keyed.IVLen]byte
			if _, err := rand.Read(iv[:]); err != nil {
				return nil, err
			}
			wrap, _, err := oneTimeWrapWith(k, sender, stream, live.Challenge, live.OneTime, ot, iv)
			if err != nil {
				return nil, err
			}
			b.Wraps = append(b.Wraps, wrap)
		}
	}
	for _, r := range readers {
		if live != nil && r == live.Listener {
			continue
		}
		pub, err := ec.PublicKeyFromBytes(r[:])
		if err != nil {
			return nil, fmt.Errorf("seal: reader %x: %w", r, err)
		}
		res, err := encrypt(ctx, wallet.EncryptArgs{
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
	for _, g := range groups {
		wrap, err := groupWrap(nil, g, sender, stream, k)
		if err != nil {
			return nil, err
		}
		b.Wraps = append(b.Wraps, wrap)
	}
	return newKey(k, b)
}

// Zero overwrites a private key's scalar, best effort: the words of its
// big.Int are cleared in place, and Go may have copied them before. A
// one-time key is zeroed when its stream ends.
func Zero(p *ec.PrivateKey) {
	if p != nil && p.D != nil {
		clear(p.D.Bits())
		p.D.SetInt64(0)
	}
}

// oneTimeWrapWith wraps k for the listener's one-time key under the
// sender's one-time key ot and the IV iv (random, except in a vector).
func oneTimeWrapWith(k [32]byte, sender [33]byte, stream [16]byte, challenge [32]byte, listener *ec.PublicKey, ot *ec.PrivateKey, iv [keyed.IVLen]byte) ([]byte, [33]byte, error) {
	var otPub [33]byte
	shared, err := ot.DeriveSharedSecret(listener)
	if err != nil {
		return nil, otPub, err
	}
	copy(otPub[:], ot.PubKey().Compressed())
	var lis [33]byte
	copy(lis[:], listener.Compressed())
	wk := oneTimeWrapKey(shared, otPub, lis, sender, stream, challenge)
	defer clear(wk[:])
	wrap, err := keyed.SymmetricSeal(wk[:], iv, k[:])
	if err != nil {
		return nil, otPub, err
	}
	if len(wrap) != wire.WrapLen {
		return nil, otPub, fmt.Errorf("seal: a one-time wrap of %d bytes", len(wrap))
	}
	return wrap, otPub, nil
}

// OpenOneTime is a live listener's side: it opens the one-time wrap with
// its one-time private key for this connection, for a stream from sender,
// with no wallet call; challenge is the one its greeting sent. ErrNotForYou is a block with no one-time wrap or
// none that opens.
func OpenOneTime(listener *ec.PrivateKey, sender [33]byte, stream [16]byte, challenge [32]byte, b wire.SealBlock) (*Key, error) {
	if listener == nil || !b.HasOneTime {
		return nil, ErrNotForYou
	}
	sot, err := ec.PublicKeyFromBytes(b.OneTime[:])
	if err != nil {
		return nil, ErrNotForYou
	}
	shared, err := listener.DeriveSharedSecret(sot)
	if err != nil {
		return nil, ErrNotForYou
	}
	var lis [33]byte
	copy(lis[:], listener.PubKey().Compressed())
	wk := oneTimeWrapKey(shared, b.OneTime, lis, sender, stream, challenge)
	defer clear(wk[:])
	for _, wrap := range b.Wraps {
		pt, err := keyed.SymmetricOpen(wk[:], wrap)
		if err != nil {
			continue
		}
		k, err := keyed.CheckOpened(pt, b.Commitment)
		if err != nil {
			continue
		}
		key, err := newKey(k, b)
		if err != nil {
			return nil, err
		}
		key.OneTime = true
		return key, nil
	}
	return nil, ErrNotForYou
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
func (k *Key) Seal(dst []byte, seq uint64, plaintext []byte) ([]byte, error) {
	return keyed.AppendSegmentAt(dst, k.k, k.Block.Salt, seq, plaintext)
}

// Open returns carrier seq's plaintext, or ErrOpen.
func (k *Key) Open(seq uint64, ciphertext []byte) ([]byte, error) {
	p, err := keyed.OpenSegmentAt(k.k, k.Block.Salt, seq, ciphertext)
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}
