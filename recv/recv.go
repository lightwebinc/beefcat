// Package recv is beefcat's far end: it reads a stream of carriers and
// writes a carrier's data only after that carrier has passed every check.
//
// The checks, in order, for each carrier:
//
//  1. the frame is within bounds, is Atomic BEEF holding no more than a
//     carrier and what it spends, and parses (package guard);
//  2. the transaction comes with no proof of its own, and is a carrier
//     with one beefcat record;
//  3. the payload follows its rules, the carrier cannot be mined, its input
//     is one canonical signature, its lock is the key the named identity
//     derives, and the field signature verifies over the payload;
//  4. the carrier continues the stream: same sender, same stream, the next
//     sequence;
//  5. it spends a beefcat funding output of a transaction that carries its
//     own Merkle path, a path that leads from that transaction, and an
//     output no earlier carrier of the stream spent;
//  6. SPV: the input satisfies that output, and the path leads to a root
//     the reader's own header source holds;
//  7. when asked, the funding output was mined deep enough, and not longer
//     ago than the reader allows, counted in blocks below the header
//     source's tip;
//  8. when asked, the funding output is not spent by another transaction,
//     which is how a sender retracts;
//  9. when the reader keeps a record of the funding outputs it has
//     accepted carriers on, this output is not in it;
//  10. the sender is one the reader trusts, when the reader pinned any.
//
// Everything but 6, 7 and 8 is arithmetic on the bytes received, and 9 on
// what the reader itself recorded. A carrier
// that fails is refused with a code from bcommon's verify vocabulary and
// nothing of it is written; a stream that ends before its signed last
// carrier is refused as truncated.
package recv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	sdkhash "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/verify"

	"github.com/lightwebinc/beefcat/seal"
	"github.com/lightwebinc/beefcat/wire"
)

// Codes beefcat adds to bcommon's vocabulary.
const (
	// RefusedTruncated is a stream that ended before its last carrier.
	RefusedTruncated verify.Code = "REFUSED-TRUNCATED"
	// RefusedRetracted is a carrier whose funding output another
	// transaction spent: the sender retracted it, or it was never the
	// output's one spender.
	RefusedRetracted verify.Code = "REFUSED-RETRACTED"
	// RefusedUntrusted is a sender the reader did not pin.
	RefusedUntrusted verify.Code = "REFUSED-UNTRUSTED"
	// RefusedStale is a carrier whose funding output was mined longer ago
	// than the reader allows, or not deep enough yet.
	RefusedStale verify.Code = "REFUSED-STALE"
	// RefusedReplay is a carrier the reader accepted before: the same
	// carrier, on a funding output in the reader's record; or, at a
	// listener, a stream that does not answer the challenge it sent.
	RefusedReplay verify.Code = "REFUSED-REPLAY"
	// RefusedSealed is a stream that verified and is sealed to nobody the
	// reader holds a key for; or a plain stream where the reader takes
	// only sealed ones.
	RefusedSealed verify.Code = "REFUSED-SEALED"
	// RefusedUnbound is a bound stream whose stream key or postage is not
	// made out to this reader by the sender inside it; or a stream that
	// is not bound where the reader takes only bound ones.
	RefusedUnbound verify.Code = "REFUSED-UNBOUND"
	// RefusedNotForwardSecret is a stream with no one-time wrap for this
	// listener's connection, where the listener takes only forward secret
	// streams (Options.ForwardSecretOnly).
	RefusedNotForwardSecret verify.Code = "REFUSED-NOT-FS"
)

// Senders answers one question: may this identity send here? false is
// REFUSED-UNTRUSTED. An error is no verdict: the reader stops without
// one, and writes nothing more.
type Senders interface {
	May(ctx context.Context, identity [33]byte) (bool, error)
}

// Keys is the plainest Senders: a list of identity keys (-k).
type Keys [][33]byte

// May reports whether identity is one of the keys.
func (k Keys) May(_ context.Context, identity [33]byte) (bool, error) {
	for _, x := range k {
		if x == identity {
			return true, nil
		}
	}
	return false, nil
}

// Binder recomputes, with the reader's own wallet, the key a sender's
// identity derives under wire.Protocol and keyID with this reader as
// counterparty: a bound stream's stream key and its trees' funding keys.
type Binder func(ctx context.Context, identity [33]byte, keyID string) (*ec.PublicKey, error)

// Opener finds a sealed stream's key: the reader's own wrap among those
// in the seal block. It answers seal.ErrNotForYou when there is none; any
// other error decides nothing.
type Opener func(ctx context.Context, sender [33]byte, stream [16]byte, b wire.SealBlock) (*seal.Key, error)

// openOneTime opens b's one-time wrap with the listener's one-time key,
// into *key. A wrap for another listener does not open, and the wallet
// opener is asked next.
func openOneTime(ot *ec.PrivateKey, h wire.Header, b wire.SealBlock, key **seal.Key) bool {
	k, err := seal.OpenOneTime(ot, h.Identity, h.Stream, h.Challenge, b)
	if err != nil {
		return false
	}
	*key = k
	return true
}

// Outpoint names a funding output: its transaction id, as the chain hashes
// it, and its output index, big-endian.
type Outpoint = [36]byte

// Seen is a reader's record of the funding outputs it has accepted
// carriers on, kept across streams (bcommon postage.Log keeps one in a file).
// Receive calls it from one goroutine.
type Seen interface {
	// Lookup reports the carrier recorded on an output, if any.
	Lookup(o Outpoint) (carrier [32]byte, ok bool)
	// Add records a carrier accepted on an output mined at height. It
	// refuses a height below Floor at the moment of the record, as
	// postage.Log does, so a prune during a check admits nothing.
	Add(o Outpoint, carrier [32]byte, height uint32) error
	// Sync makes every record added so far durable.
	Sync() error
	// Floor is the height below which the record no longer holds outputs:
	// one mined below it may have been seen and forgotten.
	Floor() uint32
}

// TipRange is a header source that reports more than one tip: several
// sources that need not stand at the same height. A reader measures
// -max-age from the highest and confirmations from the lowest, so a
// source that misreports its tip can refuse postage and never admit it.
type TipRange interface {
	TipRange(ctx context.Context) (lo, hi uint32, err error)
}

// Options are a reader's choices.
type Options struct {
	// Headers is the reader's own header source. Required.
	Headers chaintracker.ChainTracker
	// Senders decides who may send here. Nil takes any sender whose
	// carriers verify, and Summary.Pinned is false.
	Senders Senders
	// SendersFresh, when not zero, is how long Senders' answer for a
	// stream's sender stands: a carrier checked after it asks again, so a
	// permission revoked during a long stream (-lines) is refused from
	// then on. Zero asks once per stream, for a list that cannot change.
	SendersFresh time.Duration
	// Now is the clock SendersFresh is measured by; nil is time.Now.
	Now func() time.Time
	// Spends, when set, is asked whether each funding output is spent by
	// another transaction.
	Spends nodeapi.SpendSource
	// MaxAge, when not zero, refuses a carrier whose funding output was
	// mined more than that many blocks below the header source's tip.
	MaxAge uint32
	// MinConf, when above one, refuses a carrier whose funding output has
	// fewer confirmations: the block that mined it counts as the first.
	MinConf uint32
	// Seen, when set, is asked whether each funding output was accepted
	// before, and records each one accepted, durably, before that
	// carrier's data is written.
	Seen Seen
	// Live requires every carrier to carry Challenge: the one a listener
	// sent on this connection. With Recorded, a stream made ahead of time
	// (a zero challenge) is taken as well.
	Live      bool
	Recorded  bool
	Challenge [32]byte
	// Opener opens sealed streams. Without one a sealed stream is refused
	// as REFUSED-SEALED, unless SealedOK: then it is verified and none of
	// its data is written.
	Opener   Opener
	SealedOK bool
	// Binder checks a bound stream's keys once it is opened. Without one a
	// bound stream that opens is refused: its sender cannot be told.
	Binder Binder
	// BoundOnly refuses a stream that is not bound to this reader.
	BoundOnly bool
	// OneTime is a live listener's one-time private key for this
	// connection, the one its signed greeting carried. A stream sealed to
	// it with a one-time wrap opens with it and no wallet call; it is held
	// by the caller only for the connection.
	OneTime *ec.PrivateKey
	// SealedOnly refuses a stream that is not sealed.
	SealedOnly bool
	// ForwardSecretOnly refuses a stream that OneTime does not open: one
	// with no one-time wrap for this connection, sealed or not.
	ForwardSecretOnly bool
	// Workers is how many carriers are checked at once; zero is one per
	// core, at most 16. Each holds one carrier, so it also bounds memory.
	// With Seen set, as many verified carriers again may be held while
	// their records are made durable together.
	Workers int
}

// Summary is what was verified and written.
type Summary struct {
	// Identity is the sender's identity key, once a carrier named one that
	// its signatures bear out.
	Identity     [33]byte
	HaveIdentity bool
	// Pinned reports that Options.Senders let Identity send.
	Pinned bool
	Stream [16]byte
	// Carriers and Bytes count what was verified and written.
	Carriers int
	Bytes    int64
	// Tree and Height are the funding transaction and block of the last
	// carrier verified.
	Tree   string
	Height uint32
	// Unspent reports that every funding output was checked unspent.
	Unspent bool
	// AgeChecked reports that the postage's depth was held to MaxAge or
	// MinConf. Tip is then the header source's tip the stream was measured
	// against, and Age the most blocks any carrier's funding output lay
	// below it.
	AgeChecked bool
	Tip, Age   uint32
	// Replay reports that every funding output was checked against, and
	// recorded in, the reader's record of outputs seen.
	Replay bool
	// Live reports that every carrier carried this listener's challenge.
	Live bool
	// Sealed reports a sealed stream, Opened that it was opened and its
	// data written, and Readers how many it was sealed to.
	Sealed, Opened bool
	Readers        int
	// OneTime reports a stream opened from its one-time wrap: forward
	// secret, nothing kept opens it again.
	OneTime bool
	// Bound reports a bound stream; BoundChecked that its stream key and
	// every carrier's postage were found made out to this reader by the
	// sender inside, Identity then being that sender.
	Bound, BoundChecked bool
}

// Refusal is a verdict: the stream did not verify. Carrier is the index of
// the carrier refused, from 0.
type Refusal struct {
	Code    verify.Code
	Reason  string
	Carrier int
}

func (r *Refusal) Error() string {
	return fmt.Sprintf("%s: carrier %d: %s", r.Code, r.Carrier, r.Reason)
}

// Receive reads a stream from r and writes its data to w. It returns what
// it verified and wrote, and nil only when the whole stream verified
// through its signed last carrier. A *Refusal is a verdict; any other
// error means the reader could not decide (the header source did not
// answer, or reading or writing failed), which is never a verdict.
//
// A carrier's own checks need nothing of the carriers around it, so they
// run on several cores, a few carriers ahead of the one being written. What
// ties carriers together (the sender, the stream, the sequence, the funding
// outputs already spent) is checked in order, by the one goroutine that
// writes, so the verdict is the one a reader working a carrier at a time
// would reach: the first carrier that fails, for the first check it fails.
//
// Receive reads ahead of what it has written, and a read cannot be called
// off: when it returns early, on a refusal or an error, a read of r may
// still be in flight and may take bytes that arrive later. So r is spent
// once Receive is called. A caller does not read it again, and does not
// hand it to another reader, though it may close it.
func Receive(ctx context.Context, r io.Reader, w io.Writer, o Options) (Summary, error) {
	var s Summary
	if o.Headers == nil {
		return s, verify.ErrNoTracker
	}
	workers := o.Workers
	if workers <= 0 {
		workers = min(runtime.GOMAXPROCS(0), 16)
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	headers := &memoTracker{t: o.Headers, roots: map[rootKey]*rootAnswer{}}

	// Verified carriers wait in a batch for their records to be made
	// durable together, and are written as soon as the next carrier is not
	// ready: nothing verified waits on a carrier still being checked or
	// still to arrive. Without a record there is nothing to wait for, and
	// each is written as it is verified.
	batchMax := 1
	if o.Seen != nil {
		batchMax = workers
	}
	var batch [][]byte
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if o.Seen != nil {
			if err := o.Seen.Sync(); err != nil {
				return fmt.Errorf("recording the funding outputs seen: %w", err)
			}
		}
		for i, data := range batch {
			if _, err := w.Write(data); err != nil {
				return fmt.Errorf("writing carrier %d: %w", s.Carriers, err)
			}
			s.Carriers++
			s.Bytes += int64(len(data))
			batch[i] = nil
		}
		batch = batch[:0]
		return nil
	}
	// The tip is asked once, of the reader's own header source, and only
	// by a reader that holds postage to a depth.
	var tip, lowTip uint32
	haveTip := false

	// n counts the carriers accepted: those written and those in the batch.
	n := 0
	spent := map[string]bool{}
	last := false
	var key *seal.Key
	// The stream key is zeroed when the stream ends (best effort).
	defer func() {
		if key != nil {
			key.Forget()
		}
	}()
	var zero, firstChallenge [32]byte
	// A bound stream's sender, once opened, and the keys recomputed for it.
	var sender, headKey [33]byte
	bound := map[string]*ec.PublicKey{}
	// mayVerdict is Options.Senders' answer for the stream's sender, asked
	// once (every carrier names the same one), and again once it is older
	// than Options.SendersFresh.
	now := o.Now
	if now == nil {
		now = time.Now
	}
	var asked [33]byte
	var askedAt time.Time
	var mayAsked, mayVerdict bool
	may := func(id [33]byte) (bool, error) {
		t := now()
		if mayAsked && asked == id && (o.SendersFresh <= 0 || t.Sub(askedAt) < o.SendersFresh) {
			return mayVerdict, nil
		}
		ok, err := o.Senders.May(ctx, id)
		if err != nil {
			return false, err
		}
		asked, askedAt, mayAsked, mayVerdict = id, t, true, ok
		return ok, nil
	}
	// A verdict is given only once everything accepted before it is
	// recorded and written, so what it says was written, was.
	refuse := func(code verify.Code, format string, args ...any) (Summary, error) {
		if err := flush(); err != nil {
			return s, err
		}
		return s, &Refusal{Code: code, Reason: fmt.Sprintf(format, args...), Carrier: n}
	}
	failed := func(f *fail) (Summary, error) {
		if err := flush(); err != nil {
			return s, err
		}
		if f.err != nil {
			return s, fmt.Errorf("carrier %d: %w", n, f.err)
		}
		return s, &Refusal{Code: f.code, Reason: f.reason, Carrier: n}
	}
	if err := wire.ReadPreamble(r); err != nil {
		return refuse(verify.RefusedDecode, "%v", err)
	}

	// The frames are read in order by one goroutine, which hands each to a
	// worker and queues its answer, so the answers come out in the order
	// the frames went in. The queue's length bounds what is held ahead.
	type item struct {
		checked chan *checked // one carrier's answer
		readErr error         // or how reading ended
	}
	queue := make(chan item, workers)
	go func() {
		defer close(queue)
		slots := make(chan struct{}, workers)
		for {
			frame, err := wire.ReadFrame(r)
			if err != nil {
				select {
				case queue <- item{readErr: err}:
				case <-ctx.Done():
				}
				return
			}
			it := item{checked: make(chan *checked, 1)}
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			go func() {
				defer func() { <-slots }()
				it.checked <- check(ctx, frame, o, headers)
			}()
			select {
			case queue <- it:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		var it item
		var ok bool
		select {
		case it, ok = <-queue:
		default:
			if err := flush(); err != nil {
				return s, err
			}
			it, ok = <-queue
		}
		if !ok {
			break
		}
		if last {
			// Anything after the signed last carrier is not part of the
			// stream: only its clean end may follow.
			if it.readErr == io.EOF {
				return s, flush()
			}
			if it.readErr != nil && !errors.Is(it.readErr, io.ErrUnexpectedEOF) && !errors.Is(it.readErr, wire.ErrFrame) {
				if err := flush(); err != nil {
					return s, err
				}
				return s, fmt.Errorf("reading the end of the stream: %w", it.readErr)
			}
			return refuse(verify.RefusedSeq, "bytes follow the signed last carrier: something was appended to the stream")
		}
		switch err := it.readErr; {
		case err == io.EOF:
			return refuse(RefusedTruncated, "the stream ended after %d carrier(s) with no signed last carrier: it was cut short", n)
		case errors.Is(err, io.ErrUnexpectedEOF):
			return refuse(RefusedTruncated, "the stream ended inside a frame: it was cut short")
		case errors.Is(err, wire.ErrFrame):
			return refuse(verify.RefusedDecode, "%v", err)
		case err != nil:
			if ferr := flush(); ferr != nil {
				return s, ferr
			}
			return s, fmt.Errorf("reading carrier %d: %w", n, err)
		}
		var c *checked
		select {
		case c = <-it.checked:
		default:
			if err := flush(); err != nil {
				return s, err
			}
			c = <-it.checked
		}
		if c.own != nil {
			return failed(c.own)
		}
		h := c.header
		first := n == 0
		if first {
			s.Stream = h.Stream
		}
		switch {
		case first && h.Seq != 0:
			return refuse(verify.RefusedSeq, "the stream begins at sequence %d, not 0: carriers before it are missing", h.Seq)
		case first:
		case h.Identity != headKey:
			return refuse(verify.RefusedKey, "signed by %x, but the stream began under %x", h.Identity, headKey)
		case h.Stream != s.Stream:
			return refuse(verify.RefusedSeq, "belongs to stream %x, not %x: carriers of another stream were spliced in", h.Stream, s.Stream)
		case h.Seq != uint64(n): //nolint:gosec // a count
			return refuse(verify.RefusedSeq, "sequence %d where %d was due: carriers are missing, repeated or out of order", h.Seq, n)
		case h.Sealed != s.Sealed || h.Bound != s.Bound:
			return refuse(verify.RefusedDecode, "a stream's carriers are all sealed or none are, and all bound or none are: carrier %d is not like the first", n)
		case h.Challenge != firstChallenge:
			return refuse(verify.RefusedSeq, "carrier %d answers another challenge than the first: carriers of another stream were spliced in", n)
		}
		if first {
			s.Sealed, s.Bound, firstChallenge = h.Sealed, h.Bound, h.Challenge
			headKey = h.Identity
			if o.BoundOnly && !h.Bound {
				return refuse(RefusedUnbound, "this stream is not bound to you, and you take only bound streams (-bound)")
			}
			takenRecorded := o.Recorded && h.Challenge == zero
			if o.Live && h.Challenge != o.Challenge && !takenRecorded {
				if h.Challenge == zero {
					return refuse(RefusedReplay, "this stream was made ahead of time (beefcat -o) and answers no challenge: it may be a copy of one sent before. Take such streams with -recorded")
				}
				return refuse(RefusedReplay, "this stream answers another challenge than the one this listener sent: it was recorded and sent again, not sent to you now")
			}
			if o.SealedOnly && !h.Sealed {
				return refuse(RefusedSealed, "this stream is not sealed, and you take only sealed streams")
			}
			if o.ForwardSecretOnly && !h.Sealed {
				return refuse(RefusedNotForwardSecret, "this stream is not sealed at all: anyone who records it can read it. This listener takes only streams that a recording cannot open later (-fs-only)")
			}
		}
		if c.funding != nil {
			return failed(c.funding)
		}
		if spent[c.outpoint] {
			return refuse(verify.RefusedFork, "funding output %s is spent by an earlier carrier of this stream", c.outpoint)
		}
		if c.proof != nil {
			return failed(c.proof)
		}
		// The height is believed only now: the proof placed the funding
		// transaction in a block the header source holds at that height.
		age := uint32(0)
		if o.MaxAge > 0 || o.MinConf > 1 {
			if !haveTip {
				lo, t, err := tipRange(ctx, o.Headers)
				if err != nil {
					if ferr := flush(); ferr != nil {
						return s, ferr
					}
					return s, fmt.Errorf("carrier %d: could not ask the header source for its tip, to tell how old the postage is: %w", n, err)
				}
				tip, lowTip, haveTip = t, lo, true
			}
			// A block the source proved and does not yet count in its tip
			// is taken as the tip.
			ageAt := func(t uint32) uint32 {
				if t > c.height {
					return t - c.height
				}
				return 0
			}
			age = ageAt(tip)
			// Sources whose tips put the postage on both sides of a limit
			// disagree, and that is no verdict: a lagging source must not
			// refuse postage, and a lying one must not admit it.
			split := func(what string) (Summary, error) {
				if err := flush(); err != nil {
					return s, err
				}
				return s, fmt.Errorf("carrier %d: the header sources' tips differ, %d to %d, and funding transaction %s mined at height %d is %s at one and not at the other: no verdict", n, lowTip, tip, c.tree, c.height, what)
			}
			if o.MinConf > 1 && uint64(ageAt(lowTip))+1 < uint64(o.MinConf) {
				if uint64(age)+1 >= uint64(o.MinConf) {
					return split(fmt.Sprintf("%d confirmation(s) deep", o.MinConf))
				}
				return refuse(RefusedStale, "funding transaction %s was mined at height %d and has %d confirmation(s) at tip %d, fewer than the %d you require: its postage is not deep enough yet", c.tree, c.height, age+1, tip, o.MinConf)
			}
			if o.MaxAge > 0 && age > o.MaxAge {
				if ageAt(lowTip) <= o.MaxAge {
					return split(fmt.Sprintf("within %d block(s) of the tip", o.MaxAge))
				}
				return refuse(RefusedStale, "funding transaction %s was mined at height %d, %d block(s) below tip %d, and you take postage no older than %d: its postage is too old", c.tree, c.height, ageAt(lowTip), lowTip, o.MaxAge)
			}
		}
		if c.retracted != nil {
			return failed(c.retracted)
		}
		if o.Seen != nil {
			// What the record forgot it cannot vouch for, whatever the
			// tip says today.
			if floor := o.Seen.Floor(); c.height < floor {
				return refuse(RefusedStale, "funding transaction %s was mined at height %d, below height %d, from which your record of outputs seen was cleared of older ones: its postage is too old", c.tree, c.height, floor)
			}
			if by, ok := o.Seen.Lookup(c.op); ok {
				if by == c.txid {
					return refuse(RefusedReplay, "this carrier was accepted before: funding output %s is in your record of outputs seen, under this same carrier", c.outpoint)
				}
				return refuse(verify.RefusedFork, "funding output %s is in your record of outputs seen under another carrier, %x: the sender signed two carriers on one output", c.outpoint, reversed(by))
			}
		}
		// Trust is asked last, of a carrier that verified in full, so
		// "untrusted" always means: genuine, and not from a sender you
		// pinned.
		if !h.Bound && o.Senders != nil {
			ok, err := may(h.Identity)
			if err != nil {
				if ferr := flush(); ferr != nil {
					return s, ferr
				}
				return s, fmt.Errorf("carrier %d: asking whether %x may send here: %w", n, h.Identity, err)
			}
			if !ok {
				return refuse(RefusedUntrusted, "this data verified, but its sender %x may not send here: not a key you pinned, nor one holding the permission you named", h.Identity)
			}
		}
		data := c.data
		if h.Sealed {
			ct := data
			if first {
				b, rest, err := wire.ParseSealBlock(data)
				if err != nil {
					return refuse(verify.RefusedDecode, "%v", err)
				}
				s.Readers, ct = len(b.Wraps), rest
				switch {
				case o.ForwardSecretOnly && (o.OneTime == nil || !b.HasOneTime || !openOneTime(o.OneTime, h, b, &key)):
					return refuse(RefusedNotForwardSecret, "the sender did not seal this stream with the one-time key this connection offered, only with long-term identity keys (yours or another reader's), so anyone who records it and later gets such a key could open it. This listener takes only streams that a recording cannot open later (-fs-only). The sender can send again naming this listener (-listener KEY, or this listener as its only -to reader); a relay between you and the sender also causes this")
				case o.ForwardSecretOnly:
					s.Opened, s.OneTime = true, true
				case o.SealedOK:
				case o.OneTime != nil && b.HasOneTime && openOneTime(o.OneTime, h, b, &key):
					s.Opened, s.OneTime = true, true
				case o.Opener == nil:
					return refuse(RefusedSealed, "this data verified and is sealed to %d reader(s); you gave no key to open it with (-home with an identity, or -wallet), or -sealed-ok to check it without opening", len(b.Wraps))
				default:
					from := h.Identity
					if h.Bound {
						// A bound stream's wraps are from its one-time key.
						if !b.HasOneTime {
							return refuse(verify.RefusedDecode, "a bound stream's seal block has no one-time key")
						}
						from = b.OneTime
					}
					k, err := o.Opener(ctx, from, h.Stream, b)
					switch {
					case errors.Is(err, seal.ErrNotForYou):
						return refuse(RefusedSealed, "this data verified and is sealed to %d reader(s), none of them you (or your wallet would not decrypt for beefcat)", len(b.Wraps))
					case err != nil:
						if ferr := flush(); ferr != nil {
							return s, ferr
						}
						return s, fmt.Errorf("carrier %d: opening the sealed stream: %w", n, err)
					}
					key, s.Opened = k, true
				}
			}
			data = nil
			if key != nil {
				p, err := key.Open(h.Seq, ct)
				if err != nil {
					return refuse(verify.RefusedDecode, "%v: the sender sealed it under another key", err)
				}
				data = p
			}
		}
		if h.Bound {
			if key == nil {
				switch {
				case o.BoundOnly:
					return refuse(RefusedUnbound, "this bound stream was not opened, so its postage cannot be found made out to you")
				case o.Senders != nil:
					return refuse(RefusedUntrusted, "this bound stream hides its sender inside, and it was not opened: no sender to compare with the keys you pinned")
				}
			} else {
				pre, rest, err := wire.ParseBoundPrefix(h.Seq, data)
				if err != nil {
					return refuse(verify.RefusedDecode, "%v", err)
				}
				data = rest
				if o.Binder == nil {
					if ferr := flush(); ferr != nil {
						return s, ferr
					}
					return s, errors.New("a bound stream opened with no way to check its keys")
				}
				bind := func(kid [wire.KeyIDLen]byte) (*ec.PublicKey, error) {
					id := wire.KeyID(kid)
					if k, ok := bound[id]; ok {
						return k, nil
					}
					k, err := o.Binder(ctx, sender, id)
					if err == nil {
						bound[id] = k
					}
					return k, err
				}
				if first {
					sender = pre.Identity
					k, err := bind(pre.Stream)
					if err != nil {
						if ferr := flush(); ferr != nil {
							return s, ferr
						}
						return s, fmt.Errorf("carrier %d: recomputing the stream key: %w", n, err)
					}
					var hk [33]byte
					copy(hk[:], k.Compressed())
					if hk != h.Identity {
						return refuse(RefusedUnbound, "the stream key %x is not the one %x makes out to you: the sender inside is not the one who signed", h.Identity, sender)
					}
					if o.Senders != nil {
						ok, err := may(sender)
						if err != nil {
							if ferr := flush(); ferr != nil {
								return s, ferr
							}
							return s, fmt.Errorf("carrier %d: asking whether %x may send here: %w", n, sender, err)
						}
						if !ok {
							return refuse(RefusedUntrusted, "this data verified, but its sender %x may not send here: not a key you pinned, nor one holding the permission you named", sender)
						}
					}
				}
				fk, err := bind(pre.Tree)
				if err != nil {
					if ferr := flush(); ferr != nil {
						return s, ferr
					}
					return s, fmt.Errorf("carrier %d: recomputing the funding key: %w", n, err)
				}
				if !fk.IsEqual(c.fundKey) {
					return refuse(RefusedUnbound, "funding output %s is not postage %x made out to you", c.outpoint, sender)
				}
				// The sender inside, asked again as the plain one is.
				if !first && o.Senders != nil {
					ok, err := may(sender)
					if err != nil {
						if ferr := flush(); ferr != nil {
							return s, ferr
						}
						return s, fmt.Errorf("carrier %d: asking whether %x may send here: %w", n, sender, err)
					}
					if !ok {
						return refuse(RefusedUntrusted, "this data verified, but its sender %x may not send here: not a key you pinned, nor one holding the permission you named", sender)
					}
				}
			}
		}
		if first {
			s.Identity, s.HaveIdentity, s.Pinned = h.Identity, true, o.Senders != nil
			if h.Bound {
				s.BoundChecked = key != nil
				if key != nil {
					s.Identity = sender
				} else {
					s.Pinned = false
				}
			}
		}
		// The output is recorded before the data is written, and stays
		// recorded whatever becomes of the rest of the stream.
		if o.Seen != nil {
			if err := o.Seen.Add(c.op, c.txid, c.height); err != nil {
				if ferr := flush(); ferr != nil {
					return s, ferr
				}
				return s, fmt.Errorf("carrier %d: recording the funding output seen: %w", n, err)
			}
		}
		spent[c.outpoint] = true
		n++
		batch = append(batch, data)
		s.Tree, s.Height = c.tree, c.height
		s.Unspent = o.Spends != nil
		s.Replay = o.Seen != nil
		s.Live = o.Live && h.Challenge == o.Challenge
		if haveTip {
			s.AgeChecked, s.Tip, s.Age = true, tip, max(s.Age, age)
		}
		last = h.Last
		if len(batch) >= batchMax {
			if err := flush(); err != nil {
				return s, err
			}
		}
	}
	if err := flush(); err != nil {
		return s, err
	}
	if err := ctx.Err(); err != nil {
		return s, err
	}
	return s, errors.New("the reader stopped without an answer")
}

// tipRange is the lowest and highest tip of a source that reports several,
// and the one tip twice of any other.
func tipRange(ctx context.Context, t chaintracker.ChainTracker) (uint32, uint32, error) {
	if r, ok := t.(TipRange); ok {
		return r.TipRange(ctx)
	}
	h, err := t.CurrentHeight(ctx)
	return h, h, err
}

// reversed is a transaction id in the order it is written.
func reversed(id [32]byte) []byte {
	out := make([]byte, 32)
	for i, b := range id {
		out[31-i] = b
	}
	return out
}

// fail is one check that did not pass: a refusal, or with err set, a check
// that could not be made.
type fail struct {
	code   verify.Code
	reason string
	err    error
}

func refusal(code verify.Code, format string, args ...any) *fail {
	return &fail{code: code, reason: fmt.Sprintf(format, args...)}
}

// checked is what one carrier's own checks found, kept apart by where each
// stands in the order of the checks, so the goroutine that works in order
// can put the checks between carriers where they belong.
type checked struct {
	// own is a failure of the carrier as it stands: frame, shape, payload,
	// finality, unlocking script, lock, signature.
	own    *fail
	header wire.Header
	data   []byte
	// funding is a failure of what the carrier spends, before SPV.
	funding *fail
	// fundKey is a bound carrier's funding key, checked after opening.
	fundKey  *ec.PublicKey
	outpoint string
	// op and txid are the funding output and this carrier's id, as a
	// reader's record of outputs seen keeps them.
	op     Outpoint
	txid   [32]byte
	tree   string
	height uint32
	// proof is SPV's failure, retracted the spend check's.
	proof, retracted *fail
}

// check runs every check one carrier needs nothing else for.
func check(ctx context.Context, frame []byte, o Options, headers chaintracker.ChainTracker) *checked {
	c := &checked{}
	// A frame is Atomic BEEF and nothing else, holding a carrier and the
	// transaction it spends. Both are checked before the SDK parses a
	// byte: a BEEF of many chained transactions costs its reader time
	// that doubles with each one.
	if !wire.IsAtomic(frame) {
		c.own = refusal(verify.RefusedDecode, "the frame is not Atomic BEEF")
		return c
	}
	_, tx, txid, err := guard.ParseBEEFWithin(frame, wire.MaxFrame, frameLimits)
	if err != nil || tx == nil || txid == nil {
		c.own = refusal(verify.RefusedDecode, "BEEF does not parse: %v", err)
		return c
	}
	if tx.MerklePath != nil {
		c.own = refusal(verify.RefusedBump, "the carrier comes with a Merkle path of its own: a carrier is never mined, so the proof is forged")
		return c
	}
	car, err := carrier.Decode(tx, wire.Classify)
	if err != nil {
		c.own = refusal(verify.RefusedDecode, "not a carrier: %v", err)
		return c
	}
	h, data, err := wire.Parse(car.Payload)
	if err != nil {
		c.own = refusal(verify.RefusedDecode, "%v", err)
		return c
	}
	c.header, c.data = h, data
	validate := func() error { return car.Validate(wire.Params, h.Identity[:]) }
	if h.Bound {
		validate = func() error { return validateBound(car, h.Identity) }
	}
	if err := validate(); err != nil {
		switch {
		case errors.Is(err, carrier.ErrMineable):
			c.own = refusal(verify.RefusedMineable, "%v", err)
		case errors.Is(err, carrier.ErrUnlocking):
			c.own = refusal(verify.RefusedUnlocking, "%v", err)
		case errors.Is(err, carrier.ErrLock):
			c.own = refusal(verify.RefusedKeyDerive, "%v: the carrier is not locked by the identity it names", err)
		case errors.Is(err, carrier.ErrSignature):
			c.own = refusal(verify.RefusedSig, "%v: the data is not what the sender signed", err)
		default:
			c.own = refusal(verify.RefusedDecode, "%v", err)
		}
		return c
	}
	in := tx.Inputs[0]
	src := in.SourceTransaction
	if src == nil || uint64(in.SourceTxOutIndex) >= uint64(len(src.Outputs)) {
		c.funding = refusal(verify.RefusedBump, "the funding transaction is not in the BEEF")
		return c
	}
	tree := src.TxID()
	if src.MerklePath == nil {
		c.funding = refusal(verify.RefusedBump, "the funding transaction %s carries no Merkle path: its postage was never mined", tree)
		return c
	}
	key, ok := carrier.DecodeFunding(src.Outputs[in.SourceTxOutIndex].LockingScript, wire.FundingTag)
	switch {
	case !ok:
		c.funding = refusal(verify.RefusedDecode, "the input does not spend a beefcat funding output")
		return c
	case h.Bound:
		// A bound tree is locked to a key only the reader can tie to the
		// sender: checked once the stream is opened. SPV still checks the
		// carrier's signature satisfies it.
		c.fundKey = key
	case !key.IsEqual(car.LockingKey):
		c.funding = refusal(verify.RefusedDecode, "the input does not spend a beefcat funding output of the sender's")
		return c
	}
	// A path that does not lead from the funding transaction to a root
	// is a forged proof, and is refused here by arithmetic. Left to
	// SPV it would surface as an error with no verdict, as if the
	// header source had failed.
	if _, err := src.MerklePath.ComputeRoot(tree); err != nil {
		c.funding = refusal(verify.RefusedBump, "the Merkle path given for the funding transaction %s does not lead from it: %v", tree, err)
		return c
	}
	c.tree, c.height = tree.String(), src.MerklePath.BlockHeight
	c.outpoint = fmt.Sprintf("%s.%d", c.tree, in.SourceTxOutIndex)
	copy(c.op[:32], tree[:])
	binary.BigEndian.PutUint32(c.op[32:], in.SourceTxOutIndex)
	c.txid = *txid
	switch k, err := verify.Check(ctx, tx, headers); k {
	case verify.Passed:
	case verify.ProofRefused, verify.AncestryMissing:
		c.proof = refusal(verify.RefusedBump, "the funding transaction %s is not in the chain your header source serves: %v", c.tree, err)
		return c
	case verify.ScriptRefused:
		c.proof = refusal(verify.RefusedSig, "the input does not satisfy its funding output: %v", err)
		return c
	default:
		c.proof = &fail{err: fmt.Errorf("could not verify against the header source: %w", err)}
		return c
	}
	if o.Spends != nil {
		by, err := o.Spends.Spender(ctx, c.tree, in.SourceTxOutIndex)
		switch {
		case err != nil:
			c.retracted = &fail{err: fmt.Errorf("could not ask whether funding output %s is spent: %w", c.outpoint, err)}
		case by != "" && by != txid.String():
			c.retracted = refusal(RefusedRetracted, "funding output %s is spent by %s: the sender retracted this data", c.outpoint, by)
		}
	}
	return c
}

// validateBound is carrier.Validate for a bound carrier: its record is
// locked to the stream key the header names itself, not to a key derived
// from it. The checks and their order are Validate's (the payload was
// parsed already).
func validateBound(c *carrier.Carrier, key [33]byte) error {
	if c.Tx.LockTime < carrier.LockTime {
		return fmt.Errorf("%w: nLockTime %d", carrier.ErrMineable, c.Tx.LockTime)
	}
	if len(c.Tx.Inputs) == 0 {
		return fmt.Errorf("%w: no inputs", carrier.ErrNotCarrier)
	}
	for i, in := range c.Tx.Inputs {
		if in.SequenceNumber == transaction.MaxTxInSequenceNum {
			return fmt.Errorf("%w: input %d is final", carrier.ErrMineable, i)
		}
	}
	if err := carrier.CheckUnlocking(c.Tx); err != nil {
		return err
	}
	k, err := guard.ParsePubKey(key[:])
	if err != nil {
		return fmt.Errorf("%w: stream key: %v", carrier.ErrIdentity, err)
	}
	if !k.IsEqual(c.LockingKey) {
		return carrier.ErrLock
	}
	sig, err := ec.ParseDERSignature(c.Signature)
	if err != nil || !sig.Verify(sdkhash.Sha256(c.Payload), c.LockingKey) {
		return carrier.ErrSignature
	}
	return nil
}

// memoTracker asks the header source about a root once, however many
// carriers rest on it and however many are being checked at the same time.
type memoTracker struct {
	t     chaintracker.ChainTracker
	mu    sync.Mutex
	roots map[rootKey]*rootAnswer
}

type rootKey struct {
	root   [32]byte
	height uint32
}

type rootAnswer struct {
	done chan struct{}
	ok   bool
	err  error
}

func (m *memoTracker) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return m.t.IsValidRootForHeight(ctx, root, height)
	}
	k := rootKey{root: *root, height: height}
	m.mu.Lock()
	a, asked := m.roots[k]
	if !asked {
		a = &rootAnswer{done: make(chan struct{})}
		m.roots[k] = a
	}
	m.mu.Unlock()
	if !asked {
		a.ok, a.err = m.t.IsValidRootForHeight(ctx, root, height)
		close(a.done)
	}
	select {
	case <-a.done:
		return a.ok, a.err
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func (m *memoTracker) CurrentHeight(ctx context.Context) (uint32, error) {
	return m.t.CurrentHeight(ctx)
}

// frameLimits hold a frame to little more than a carrier needs: itself,
// the funding transaction, and that transaction's proof. The slack lets a
// carrier on unmined postage parse, so it is refused for what it is.
var frameLimits = func() guard.Limits {
	l := guard.DefaultLimits()
	l.Transactions, l.BUMPs = 4, 4
	return l
}()
