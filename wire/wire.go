// Package wire is everything beefcat freezes: the key derivation, the
// funding tag, the signed payload header every carrier holds, the sealed
// form of its data, the listener's greeting, and the framing of a stream of
// carriers (docs/frozen.md).
//
// A stream is a preamble followed by frames. Each frame is one carrier in
// Atomic BEEF (BRC-95): an unmineable transaction whose output holds a
// signed payload and whose one input spends a mined funding output
// (bcommon's carrier package). The payload is a fixed header followed by the
// sender's bytes. The header numbers every carrier within its stream and
// marks the last, and the sender signs it with the data, so order and the
// end of the stream are signed and a reader can refuse a stream that was
// reordered, spliced or cut short. No carrier depends on another's bytes,
// so a sender signs them, and a reader checks them, on as many cores as it
// has.
package wire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/pushdrop"
)

// The derivation and the funding tag. Both are hashed into or matched
// against every key and funding output, so they never change.
const (
	ProtocolName = "beefcat carrier"
	KeyCarrier   = "1"
	KeyFund      = "fund"
)

var (
	// Protocol is the BRC-43 protocol every beefcat key derives under.
	Protocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: ProtocolName}
	// Derivation locks carriers and funding outputs.
	Derivation = pushdrop.Derivation{Protocol: Protocol, KeyID: KeyCarrier}
	// FundingTag is the one field of a funding output.
	FundingTag = []byte("beefcat fund")
	// Profile is the embedded wallet's profile.
	Profile = bwallet.Profile{
		FundProtocol:   Protocol,
		FundKeyID:      KeyFund,
		FundBasket:     "beefcat fund",
		Version:        "beefcat-1",
		LegacyPoolFile: "beefcat-pool.json",
	}
)

// The payload header, 95 bytes, every integer big-endian:
//
//	offset  size  field
//	0       4     magic "BCAT"
//	4       1     version, 2
//	5       1     flags; bit 0 set on the last carrier of a stream,
//	              bit 1 on every carrier of a sealed stream, bit 2 on
//	              every carrier of a bound stream (sealed, its sender
//	              hidden, its postage made out to its one reader)
//	6       16    stream id, random per stream
//	22      8     sequence, from 0
//	30      33    the sender's identity key, compressed; in a bound
//	              stream the stream key in its place (BoundPrefix)
//	63      32    the challenge the listener sent, or zero for a stream
//	              made ahead of time
//	95      ...   data, 0 to MaxData bytes; or, sealed, the seal block on
//	              the first carrier and then the ciphertext (SealBlock)
const (
	Magic      = "BCAT"
	Version    = 2
	FlagLast   = 0x01
	FlagSealed = 0x02
	FlagBound  = 0x04
	HeaderLen  = 95
	// MaxData is the most data one carrier holds.
	MaxData = 4 << 20
	// MaxFrame bounds one frame: the data, its header and seal, its
	// transaction, and the largest funding tree with its proof.
	MaxFrame = MaxData + 64<<10
)

// Preamble opens every stream: seven letters and the framing version.
var Preamble = []byte("BEEFCAT\x02")

// Header is a decoded payload header.
type Header struct {
	Last      bool
	Sealed    bool
	Bound     bool
	Stream    [16]byte
	Seq       uint64
	Identity  [33]byte
	Challenge [32]byte
}

// The payload refusals. Their texts are what readers print.
var (
	ErrPayload = errors.New("beefcat: payload is not a beefcat record")
	ErrVersion = errors.New("beefcat: payload version is not 2")
)

// Append appends the header to dst.
func (h Header) Append(dst []byte) []byte {
	dst = append(dst, Magic...)
	flags := byte(0)
	if h.Last {
		flags |= FlagLast
	}
	if h.Bound {
		flags |= FlagBound
	}
	if h.Sealed {
		flags |= FlagSealed
	}
	dst = append(dst, Version, flags)
	dst = append(dst, h.Stream[:]...)
	dst = binary.BigEndian.AppendUint64(dst, h.Seq)
	dst = append(dst, h.Identity[:]...)
	return append(dst, h.Challenge[:]...)
}

// Parse reads a payload's header and returns it with the data that follows.
// It applies the payload's own rules, in a fixed order, so a payload that
// breaks two is refused for the first.
func Parse(payload []byte) (Header, []byte, error) {
	var h Header
	if len(payload) < HeaderLen || string(payload[:4]) != Magic {
		return h, nil, ErrPayload
	}
	if payload[4] != Version {
		return h, nil, fmt.Errorf("%w (it is %d)", ErrVersion, payload[4])
	}
	if payload[5]&^(FlagLast|FlagSealed|FlagBound) != 0 {
		return h, nil, fmt.Errorf("%w: unknown flags 0x%02x", ErrPayload, payload[5])
	}
	h.Last = payload[5]&FlagLast != 0
	h.Sealed = payload[5]&FlagSealed != 0
	h.Bound = payload[5]&FlagBound != 0
	if h.Bound && !h.Sealed {
		return h, nil, fmt.Errorf("%w: a bound carrier that is not sealed", ErrPayload)
	}
	copy(h.Stream[:], payload[6:22])
	h.Seq = binary.BigEndian.Uint64(payload[22:30])
	copy(h.Identity[:], payload[30:63])
	copy(h.Challenge[:], payload[63:95])
	data := payload[HeaderLen:]
	if !h.Sealed {
		if len(data) > MaxData {
			return h, nil, fmt.Errorf("%w: %d bytes of data, more than %d", ErrPayload, len(data), MaxData)
		}
		return h, data, nil
	}
	if h.Seq == 0 {
		if _, _, err := ParseSealBlock(data); err != nil {
			return h, nil, err
		}
		return h, data, nil
	}
	if len(data) < TagLen || len(data) > MaxData+TagLen {
		return h, nil, fmt.Errorf("%w: %d bytes of sealed data, outside %d to %d", ErrPayload, len(data), TagLen, MaxData+TagLen)
	}
	return h, data, nil
}

// The sealed form. A sealed stream's data is BRC-369 keyed content: one
// content key per stream, sampled, never derived; each carrier one segment,
// AES-256-GCM under the key's symmetric key with the IV the salt followed
// by the carrier's sequence number (BRC-369 section 2.3), the 16-byte tag
// after the ciphertext. The first carrier carries, before its ciphertext,
// the seal block:
//
//	offset  size    field
//	0       4       salt, random per stream
//	4       32      the content key's commitment (BRC-369 section 2.2)
//	36      1       flags; bit 0: a one-time wrap is present
//	37      33      with bit 0, the sender's one-time key, compressed
//	        1       readers, 1 to MaxReaders
//	        80 * n  the content key wrapped for each reader, in no order:
//	                a reader tries its own key on each
//
// A reader's wrap is under the key its identity and the sender's derive
// (BRC-42) for SealProtocol and the stream id in hex (BRC-2). A one-time
// wrap, for a live listener that signed its greeting, is under a key the
// sender's one-time key and the listener's one-time key agree on (package
// seal), and nothing else opens it: both one-time keys are forgotten when
// the stream ends.
const (
	SaltLen      = 4
	CommitLen    = 32
	WrapLen      = 80
	TagLen       = 16
	MaxReaders   = 16
	SealProtocol = "beefcat seal"
)

// A bound stream hides its sender and spends postage made out to its one
// reader. The header names a stream key in place of the identity: the key
// the sender's wallet derives under Protocol, the stream key id (16 random
// bytes in lowercase hex) and the reader as counterparty, which locks and
// signs every carrier. Each carrier's plaintext opens with:
//
//	carrier 0   33  the sender's identity key, compressed
//	            16  the stream key id
//	every one   16  the key id of the funding tree it spends, whose
//	                outputs the same derivation locks (counterparty the
//	                reader)
//
// then the data. The reader recomputes both keys from the identity with
// its own wallet; no one else can, so the identity and the trees stay
// hidden from everyone on the path.
const (
	KeyIDLen      = 16
	BoundFirstLen = 33 + KeyIDLen + KeyIDLen
	BoundLen      = KeyIDLen
	MaxBoundData  = MaxData - BoundFirstLen
)

// BoundPrefix is a bound carrier's plaintext prefix.
type BoundPrefix struct {
	// Identity and Stream are set on carrier 0 only.
	Identity [33]byte
	Stream   [KeyIDLen]byte
	Tree     [KeyIDLen]byte
}

// Append appends the prefix of carrier seq to dst.
func (p BoundPrefix) Append(dst []byte, seq uint64) []byte {
	if seq == 0 {
		dst = append(dst, p.Identity[:]...)
		dst = append(dst, p.Stream[:]...)
	}
	return append(dst, p.Tree[:]...)
}

// ParseBoundPrefix reads carrier seq's prefix and returns it with the
// data that follows.
func ParseBoundPrefix(seq uint64, plain []byte) (BoundPrefix, []byte, error) {
	var p BoundPrefix
	need := BoundLen
	if seq == 0 {
		need = BoundFirstLen
	}
	if len(plain) < need {
		return p, nil, fmt.Errorf("%w: a bound carrier's %d bytes hold no prefix of %d", ErrPayload, len(plain), need)
	}
	if seq == 0 {
		copy(p.Identity[:], plain)
		copy(p.Stream[:], plain[33:])
		plain = plain[33+KeyIDLen:]
	}
	copy(p.Tree[:], plain)
	return p, plain[KeyIDLen:], nil
}

// KeyID is a key id's hex form, as derivations name it.
func KeyID(id [KeyIDLen]byte) string { return hex.EncodeToString(id[:]) }

// BoundParams are the carrier parameters of one bound carrier: the record
// under the stream key id, the funding output under the tree's, both with
// the reader as counterparty.
func BoundParams(reader *ec.PublicKey, stream, tree [KeyIDLen]byte) carrier.Params {
	p := Params
	p.Derivation = pushdrop.Derivation{Protocol: Protocol, KeyID: KeyID(stream), Counterparty: reader}
	fd := pushdrop.Derivation{Protocol: Protocol, KeyID: KeyID(tree), Counterparty: reader}
	p.Funding = &fd
	return p
}

// BoundFunding are the parameters a bound tree is minted and swept under.
func BoundFunding(reader *ec.PublicKey, tree [KeyIDLen]byte) carrier.Params {
	p := Params
	fd := pushdrop.Derivation{Protocol: Protocol, KeyID: KeyID(tree), Counterparty: reader}
	p.Funding = &fd
	return p
}

// SealOneTime is the seal block's flag for a one-time wrap.
const SealOneTime = 0x01

// SealBlock is the first sealed carrier's seal block.
type SealBlock struct {
	Salt       [SaltLen]byte
	Commitment [CommitLen]byte
	// OneTime is the sender's one-time key when HasOneTime: one of the
	// wraps is for the listener's one-time key.
	HasOneTime bool
	OneTime    [33]byte
	Wraps      [][]byte
}

// Append appends the block to dst.
func (b SealBlock) Append(dst []byte) []byte {
	dst = append(dst, b.Salt[:]...)
	dst = append(dst, b.Commitment[:]...)
	if b.HasOneTime {
		dst = append(dst, SealOneTime)
		dst = append(dst, b.OneTime[:]...)
	} else {
		dst = append(dst, 0)
	}
	dst = append(dst, byte(len(b.Wraps)))
	for _, w := range b.Wraps {
		dst = append(dst, w...)
	}
	return dst
}

// ParseSealBlock reads the seal block at the start of a first sealed
// carrier's data and returns it with the ciphertext that follows.
func ParseSealBlock(data []byte) (SealBlock, []byte, error) {
	var b SealBlock
	if len(data) < SaltLen+CommitLen+2 {
		return b, nil, fmt.Errorf("%w: a sealed stream's first carrier has no seal block", ErrPayload)
	}
	copy(b.Salt[:], data)
	copy(b.Commitment[:], data[SaltLen:])
	flags := data[SaltLen+CommitLen]
	rest := data[SaltLen+CommitLen+1:]
	switch flags {
	case 0:
	case SealOneTime:
		if len(rest) < 33+1 {
			return b, nil, fmt.Errorf("%w: a seal block cut short in its one-time key", ErrPayload)
		}
		b.HasOneTime = true
		copy(b.OneTime[:], rest)
		rest = rest[33:]
	default:
		return b, nil, fmt.Errorf("%w: seal block with unknown flags 0x%02x", ErrPayload, flags)
	}
	n := int(rest[0])
	rest = rest[1:]
	if n < 1 || n > MaxReaders || len(rest) < n*WrapLen {
		return b, nil, fmt.Errorf("%w: a seal block for %d reader(s) in %d bytes", ErrPayload, n, len(rest))
	}
	for i := 0; i < n; i++ {
		b.Wraps = append(b.Wraps, rest[i*WrapLen:(i+1)*WrapLen])
	}
	ct := rest[n*WrapLen:]
	if len(ct) < TagLen || len(ct) > MaxData+TagLen {
		return b, nil, fmt.Errorf("%w: %d bytes of sealed data, outside %d to %d", ErrPayload, len(ct), TagLen, MaxData+TagLen)
	}
	return b, ct, nil
}

// The greeting: the first bytes a listener writes on a connection, before
// the sender writes anything, integers big-endian:
//
//	offset  size  field
//	0       8     magic "BCATHELO"
//	8       1     version, 2
//	9       1     flags; bit 0: the listener takes only sealed streams;
//	              bit 1: the greeting is signed (the fields below follow)
//	10      32    the challenge, random per connection, which the sender
//	              signs into every carrier
//	42      4     the listener's -max-age in blocks, 0 for none
//	46      33    signed: the listener's identity key, compressed
//	79      33    signed: the listener's one-time key for this
//	              connection, compressed
//	112     1     signed: the signature's length, 8 to MaxGreetingSig
//	113     ...   signed: the identity's signature over bytes 0 to 111
//
// A listener with no identity greets unsigned, in 46 bytes. A signed
// greeting is signed under GreetingProtocol with the challenge in hex as
// the key id, counterparty anyone, so any sender checks it from the
// identity key alone (GreetingKey). Changing an unsigned greeting on the
// path can stop a stream and cannot get one accepted: the listener checks
// its own challenge. A sender that names its listener refuses a greeting
// not signed by it, so a relay cannot pass a challenge through.
const (
	GreetingMagic   = "BCATHELO"
	GreetingVersion = 2
	GreetingLen     = 46
	// GreetingSignedLen is the signed greeting's length before its
	// signature: the 112 bytes the signature covers (0 to 111) and the
	// signature's length byte, which it does not cover.
	GreetingSignedLen = 113
	GreetSealedOnly   = 0x01
	GreetSigned       = 0x02
	// MaxGreetingSig bounds a DER signature.
	MaxGreetingSig = 72
	// GreetingProtocolName names the BRC-43 protocol a greeting is
	// signed under.
	GreetingProtocolName = "beefcat greeting"
)

// GreetingProtocol is the BRC-43 protocol a greeting is signed under.
var GreetingProtocol = wallet.Protocol{SecurityLevel: wallet.SecurityLevelEveryApp, Protocol: GreetingProtocolName}

// Greeting is a listener's greeting.
type Greeting struct {
	SealedOnly bool
	Challenge  [32]byte
	MaxAge     uint32
	// Signed greetings carry the listener's identity, its one-time key
	// for this connection, and the identity's signature.
	Signed    bool
	Identity  [33]byte
	OneTime   [33]byte
	Signature []byte
}

// Append appends the greeting to dst: through the signature's length when
// signed, then the signature.
func (g Greeting) Append(dst []byte) []byte {
	dst = append(dst, g.head()...)
	if g.Signed {
		dst = append(dst, g.Signature...)
	}
	return dst
}

// head is the greeting through the signature's length (all of it,
// unsigned): everything before the signature.
func (g Greeting) head() []byte {
	dst := make([]byte, 0, GreetingSignedLen+MaxGreetingSig)
	dst = append(dst, GreetingMagic...)
	flags := byte(0)
	if g.SealedOnly {
		flags |= GreetSealedOnly
	}
	if g.Signed {
		flags |= GreetSigned
	}
	dst = append(dst, GreetingVersion, flags)
	dst = append(dst, g.Challenge[:]...)
	dst = binary.BigEndian.AppendUint32(dst, g.MaxAge)
	if g.Signed {
		dst = append(dst, g.Identity[:]...)
		dst = append(dst, g.OneTime[:]...)
		dst = append(dst, byte(len(g.Signature)))
	}
	return dst
}

// GreetingKeyID is the key id a greeting is signed under: the challenge in
// hex.
func GreetingKeyID(challenge [32]byte) string { return hex.EncodeToString(challenge[:]) }

// GreetingSigned is the payload a listener signs: every byte before the
// signature, the signature's length included. The sender's check and the
// listener's signing both go through it.
func (g Greeting) GreetingSigned() []byte {
	b := g.head()
	return b[:len(b)-1]
}

// ErrGreeting is a signed greeting whose signature does not verify.
var ErrGreeting = errors.New("beefcat: the greeting's signature does not verify under its identity key")

// Verify checks a signed greeting's signature under its identity key.
func (g Greeting) Verify() error {
	if !g.Signed {
		return fmt.Errorf("%w: it is not signed", ErrGreeting)
	}
	id, err := ec.PublicKeyFromBytes(g.Identity[:])
	if err != nil {
		return fmt.Errorf("%w: identity key: %v", ErrGreeting, err)
	}
	if _, err := ec.PublicKeyFromBytes(g.OneTime[:]); err != nil {
		return fmt.Errorf("%w: one-time key: %v", ErrGreeting, err)
	}
	d := pushdrop.Derivation{Protocol: GreetingProtocol, KeyID: GreetingKeyID(g.Challenge)}
	key, err := d.ExpectedLockingKey(id)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrGreeting, err)
	}
	sig, err := ec.ParseDERSignature(g.Signature)
	if err != nil || !sig.Verify(sha256Sum(g.GreetingSigned()), key) {
		return ErrGreeting
	}
	return nil
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// ReadGreeting reads and checks a listener's greeting. A signed greeting's
// signature is read, not checked: Verify checks it.
func ReadGreeting(r io.Reader) (Greeting, error) {
	var g Greeting
	b := make([]byte, GreetingLen)
	if _, err := io.ReadFull(r, b); err != nil {
		return g, fmt.Errorf("%w: no greeting from the far end (%v): it is not a beefcat listener, or an older one", ErrFrame, err)
	}
	switch {
	case string(b[:8]) != GreetingMagic:
		return g, fmt.Errorf("%w: the far end did not greet as a beefcat listener (it sent %q)", ErrFrame, b[:8])
	case b[8] != GreetingVersion:
		return g, fmt.Errorf("%w: greeting version %d, not %d", ErrFrame, b[8], GreetingVersion)
	case b[9]&^(GreetSealedOnly|GreetSigned) != 0:
		return g, fmt.Errorf("%w: greeting with unknown flags 0x%02x", ErrFrame, b[9])
	}
	g.SealedOnly = b[9]&GreetSealedOnly != 0
	g.Signed = b[9]&GreetSigned != 0
	copy(g.Challenge[:], b[10:42])
	g.MaxAge = binary.BigEndian.Uint32(b[42:46])
	if !g.Signed {
		return g, nil
	}
	s := make([]byte, GreetingSignedLen-GreetingLen)
	if _, err := io.ReadFull(r, s); err != nil {
		return g, fmt.Errorf("%w: a signed greeting cut short (%v)", ErrFrame, err)
	}
	copy(g.Identity[:], s[0:33])
	copy(g.OneTime[:], s[33:66])
	n := int(s[66])
	if n < 8 || n > MaxGreetingSig {
		return g, fmt.Errorf("%w: a greeting signature of %d bytes", ErrFrame, n)
	}
	g.Signature = make([]byte, n)
	if _, err := io.ReadFull(r, g.Signature); err != nil {
		return g, fmt.Errorf("%w: a signed greeting cut short in its signature (%v)", ErrFrame, err)
	}
	return g, nil
}

// Classify takes a PushDrop field that opens with the magic as a beefcat
// payload.
func Classify(payload []byte) (bool, error) {
	return bytes.HasPrefix(payload, []byte(Magic)), nil
}

// Params are the carrier parameters of every beefcat carrier.
var Params = carrier.Params{
	Derivation: Derivation,
	FundingTag: FundingTag,
	ValidatePayload: func(p []byte) error {
		_, _, err := Parse(p)
		return err
	},
}

// ErrFrame is a frame a reader does not take.
var ErrFrame = errors.New("beefcat: bad frame")

// IsAtomic reports whether a frame opens as Atomic BEEF (BRC-95): the
// prefix 0x01010101 and the subject's transaction id.
func IsAtomic(frame []byte) bool {
	return len(frame) > 36 && bytes.Equal(frame[:4], []byte{1, 1, 1, 1})
}

// WritePreamble opens a stream.
func WritePreamble(w io.Writer) error {
	_, err := w.Write(Preamble)
	return err
}

// ReadPreamble reads and checks a stream's opening.
func ReadPreamble(r io.Reader) error {
	b := make([]byte, len(Preamble))
	if _, err := io.ReadFull(r, b); err != nil {
		if err == io.EOF {
			return fmt.Errorf("%w: empty stream", ErrFrame)
		}
		return fmt.Errorf("%w: stream opening: %v", ErrFrame, err)
	}
	if !bytes.Equal(b, Preamble) {
		return fmt.Errorf("%w: not a beefcat stream (it opens %q)", ErrFrame, b)
	}
	return nil
}

// WriteFrame writes one carrier's BEEF as a frame: a four-byte length and
// the bytes.
func WriteFrame(w io.Writer, beef []byte) error {
	if len(beef) == 0 || len(beef) > MaxFrame {
		return fmt.Errorf("%w: %d bytes", ErrFrame, len(beef))
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(beef))) //nolint:gosec // bounded above
	if _, err := w.Write(n[:]); err != nil {
		return err
	}
	_, err := w.Write(beef)
	return err
}

// ReadFrame reads one frame. It answers io.EOF only at a clean frame
// boundary; a stream that ends inside a frame is io.ErrUnexpectedEOF, and a
// length out of bounds is ErrFrame, before anything is allocated for it.
func ReadFrame(r io.Reader) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n[:])
	if size == 0 || size > MaxFrame {
		return nil, fmt.Errorf("%w: length %d, outside 1 to %d", ErrFrame, size, MaxFrame)
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return b, nil
}

// SignGreeting makes g a signed greeting from the listener's wallet w: its
// identity key, the one-time public key oneTime, and the identity's
// signature over the greeting's signed bytes.
func SignGreeting(ctx context.Context, w wallet.Interface, originator string, g Greeting, oneTime *ec.PublicKey) (Greeting, error) {
	id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, originator)
	if err != nil {
		return g, err
	}
	g.Signed = true
	copy(g.Identity[:], id.PublicKey.Compressed())
	copy(g.OneTime[:], oneTime.Compressed())
	res, err := w.CreateSignature(ctx, wallet.CreateSignatureArgs{
		EncryptionArgs: wallet.EncryptionArgs{ProtocolID: GreetingProtocol, KeyID: GreetingKeyID(g.Challenge), Counterparty: pushdrop.Anyone()},
		Data:           g.GreetingSigned(),
	}, originator)
	if err != nil {
		return g, err
	}
	g.Signature = res.Signature.Serialize()
	if len(g.Signature) > MaxGreetingSig {
		return g, fmt.Errorf("beefcat: a greeting signature of %d bytes", len(g.Signature))
	}
	return g, nil
}
