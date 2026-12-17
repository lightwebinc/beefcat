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
	"encoding/binary"
	"errors"
	"fmt"
	"io"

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
//	              bit 1 on every carrier of a sealed stream
//	6       16    stream id, random per stream
//	22      8     sequence, from 0
//	30      33    the sender's identity key, compressed
//	63      32    the challenge the listener sent, or zero for a stream
//	              made ahead of time
//	95      ...   data, 0 to MaxData bytes; or, sealed, the seal block on
//	              the first carrier and then the ciphertext (SealBlock)
const (
	Magic      = "BCAT"
	Version    = 2
	FlagLast   = 0x01
	FlagSealed = 0x02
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
	if payload[5]&^(FlagLast|FlagSealed) != 0 {
		return h, nil, fmt.Errorf("%w: unknown flags 0x%02x", ErrPayload, payload[5])
	}
	h.Last = payload[5]&FlagLast != 0
	h.Sealed = payload[5]&FlagSealed != 0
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
//	36      1       readers, 1 to MaxReaders
//	37      80 * n  the content key wrapped for each reader (BRC-2), in no
//	                order: a reader tries its own key on each
//
// A reader's wrap is under the key its identity and the sender's derive
// (BRC-42) for SealProtocol and the stream id in hex.
const (
	SaltLen      = 4
	CommitLen    = 32
	WrapLen      = 80
	TagLen       = 16
	MaxReaders   = 16
	SealProtocol = "beefcat seal"
)

// SealBlock is the first sealed carrier's seal block.
type SealBlock struct {
	Salt       [SaltLen]byte
	Commitment [CommitLen]byte
	Wraps      [][]byte
}

// Append appends the block to dst.
func (b SealBlock) Append(dst []byte) []byte {
	dst = append(dst, b.Salt[:]...)
	dst = append(dst, b.Commitment[:]...)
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
	if len(data) < SaltLen+CommitLen+1 {
		return b, nil, fmt.Errorf("%w: a sealed stream's first carrier has no seal block", ErrPayload)
	}
	copy(b.Salt[:], data)
	copy(b.Commitment[:], data[SaltLen:])
	n := int(data[SaltLen+CommitLen])
	rest := data[SaltLen+CommitLen+1:]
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
// the sender writes anything, 46 bytes, integers big-endian:
//
//	offset  size  field
//	0       8     magic "BCATHELO"
//	8       1     version, 1
//	9       1     flags; bit 0: the listener takes only sealed streams
//	10      32    the challenge, random per connection, which the sender
//	              signs into every carrier
//	42      4     the listener's -max-age in blocks, 0 for none
//
// The greeting is not signed. Changing it on the path can stop a stream
// and cannot get one accepted: the listener checks its own challenge.
const (
	GreetingMagic   = "BCATHELO"
	GreetingVersion = 1
	GreetingLen     = 46
	GreetSealedOnly = 0x01
)

// Greeting is a listener's greeting.
type Greeting struct {
	SealedOnly bool
	Challenge  [32]byte
	MaxAge     uint32
}

// Append appends the greeting to dst.
func (g Greeting) Append(dst []byte) []byte {
	dst = append(dst, GreetingMagic...)
	flags := byte(0)
	if g.SealedOnly {
		flags = GreetSealedOnly
	}
	dst = append(dst, GreetingVersion, flags)
	dst = append(dst, g.Challenge[:]...)
	return binary.BigEndian.AppendUint32(dst, g.MaxAge)
}

// ReadGreeting reads and checks a listener's greeting.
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
	case b[9]&^GreetSealedOnly != 0:
		return g, fmt.Errorf("%w: greeting with unknown flags 0x%02x", ErrFrame, b[9])
	}
	g.SealedOnly = b[9]&GreetSealedOnly != 0
	copy(g.Challenge[:], b[10:42])
	g.MaxAge = binary.BigEndian.Uint32(b[42:46])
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
