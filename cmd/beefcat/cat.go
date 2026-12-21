package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/postage"
	"github.com/lightwebinc/bcommon/termsafe"
	"github.com/lightwebinc/bcommon/verify"

	"github.com/lightwebinc/beefcat/internal/home"
	"github.com/lightwebinc/beefcat/recv"
	"github.com/lightwebinc/beefcat/seal"
	"github.com/lightwebinc/beefcat/send"
	"github.com/lightwebinc/beefcat/wire"
)

const catHelp = `usage: beefcat [flags] HOST PORT        send standard input to HOST:PORT
       beefcat [flags] -o FILE          write the stream to FILE (- is standard output)
       beefcat [flags] -l [ADDR:]PORT   receive one stream and verify it

Sending cuts standard input into chunks and signs each into one carrier,
spending one funding output of the home's (beefcat fund). It asks nothing
of the chain, unless -max-age has it ask the header source for its tip. Over TCP it then waits for the far end's verdict and exits
with it.

Receiving writes a carrier's data to standard output only after that
carrier verified against your own header source. Pin the sender with -k:
without it, data from any sender whose carriers verify is written, and
beefcat says so loudly. A stream that fails part way leaves the data of
the carriers verified before it on standard output; with -save FILE,
nothing is kept unless the whole stream verified.

A stream that verified once verifies again, so a receiver that must not
take one twice keeps a record of the funding outputs it has accepted
(-seen FILE) and refuses postage older than a limit (-max-age), which
also keeps that record from growing forever.`

// keyList is the -k flag: one or more sender keys.
type keyList [][33]byte

func (k *keyList) String() string { return fmt.Sprintf("%d key(s)", len(*k)) }

func (k *keyList) Set(s string) error {
	for _, part := range strings.Split(s, ",") {
		key, err := parseKey(part)
		if err != nil {
			return err
		}
		*k = append(*k, key)
	}
	return nil
}

// keysOrBorg is a flag of identity keys and, where parse is set, borg
// names (borg:HALL:ORIGIN:NAME).
type keysOrBorg struct {
	keys  keyList
	borg  []borgRef
	parse func(string) (borgRef, error)
}

func (k *keysOrBorg) String() string {
	return fmt.Sprintf("%d key(s), %d borg name(s)", len(k.keys), len(k.borg))
}

func (k *keysOrBorg) Set(s string) error {
	for _, part := range strings.Split(s, ",") {
		if isBorg(part) {
			r, err := k.parse(part)
			if err != nil {
				return err
			}
			k.borg = append(k.borg, r)
			continue
		}
		if err := k.keys.Set(part); err != nil {
			return err
		}
	}
	return nil
}

// borgList is a flag of borg names only.
type borgList struct {
	refs  []borgRef
	parse func(string) (borgRef, error)
}

func (b *borgList) String() string { return fmt.Sprintf("%d borg name(s)", len(b.refs)) }

func (b *borgList) Set(s string) error {
	r, err := b.parse(s)
	if err != nil {
		return err
	}
	b.refs = append(b.refs, r)
	return nil
}

// borgFlags are where borg is read from, and how fresh its answers are.
type borgFlags struct {
	hosts        specList
	fresh, stale time.Duration
}

// blockSpan is a count of blocks: a number, or a duration taken at ten
// minutes a block and rounded up.
type blockSpan uint32

const blockTime = 10 * time.Minute

func (b *blockSpan) String() string { return strconv.FormatUint(uint64(*b), 10) }

func (b *blockSpan) Set(s string) error {
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		*b = blockSpan(n)
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d > time.Duration(1<<31)*time.Second {
		return fmt.Errorf("%q is not a count of blocks, or a duration such as 24h", s)
	}
	*b = blockSpan((d + blockTime - 1) / blockTime)
	return nil
}

const maxAgeUsage = "postage older than this is not used: a count of blocks below the header source's tip, or a duration such as 24h, taken at ten minutes a block; 0 is no limit"

// recvFlags are the flags of a reader.
type recvFlags struct {
	senders keysOrBorg
	// groups are the borg groups a member opens sealed streams as.
	groups  borgList
	borg    borgFlags
	unspent bool
	save    string
	maxAge  blockSpan
	minConf uint
	seen    string
	// sealedOK verifies a sealed stream without opening it; wallet opens
	// sealed streams with a BRC-100 wallet instead of the home's identity.
	sealedOK bool
	wallet   string
	// bound: receiving, take only streams bound to this reader; sending,
	// send a bound stream (cmdCat).
	bound bool
}

func (rf *recvFlags) any() bool {
	return len(rf.senders.keys) > 0 || len(rf.senders.borg) > 0 || len(rf.groups.refs) > 0 || rf.unspent || rf.save != "" || rf.minConf > 1 || rf.seen != "" || rf.sealedOK || rf.wallet != ""
}

func addRecvFlags(fs *flag.FlagSet, rf *recvFlags) {
	rf.senders.parse, rf.groups.parse = parseBorgPermission, parseBorgGroup
	fs.Var(&rf.senders, "k", "receive: who may send: a sender's identity key (66 hex characters), or borg:HALL:ORIGIN:PERMISSION for whoever holds that permission in a borg organization (such as beefcat/send/NAME); repeat or separate with commas for several. Data from any other sender is refused")
	fs.Var(&rf.groups, "group", "receive: open sealed streams also as a member of this borg group, borg:HALL:ORIGIN:GROUP (the group's id in hex, or its name); repeat for several")
	fs.Var(&rf.borg.hosts, "borg-hosts", "the borg hosts of the hall, for borg names in -k, -to and -group; repeat, or separate with commas: two or more, so that one withholding is covered")
	fs.DurationVar(&rf.borg.fresh, "borg-fresh", defaultBorgFresh, "receive: how long a borg permission's answer is reused: a permission revoked is refused within this")
	fs.DurationVar(&rf.borg.stale, "borg-stale", 10*time.Minute, "receive: how long an allow stands when the organization cannot be read; 0 refuses to decide then")
	fs.BoolVar(&rf.unspent, "unspent", false, "receive: also ask the chain view whether each funding output is spent by another transaction, and refuse data its sender retracted")
	fs.StringVar(&rf.save, "save", "", "receive: write the data to FILE only if the whole stream verified, instead of standard output")
	fs.UintVar(&rf.minConf, "min-conf", 1, "receive: refuse postage with fewer confirmations than this; the block that mined it is the first")
	fs.StringVar(&rf.seen, "seen", "", "receive: keep a record in FILE of the funding outputs accepted, and refuse a carrier on one already there: a stream is taken once. Use it with -max-age, or FILE grows forever")
	fs.BoolVar(&rf.sealedOK, "sealed-ok", false, "receive: verify a sealed stream without opening it, and write none of its data")
	fs.BoolVar(&rf.bound, "bound", false, "receive: take only bound streams: sealed to you, the sender hidden inside, on postage made out to you (beefcat fund -to); send: send one, to the one -to reader, on postage made out to it")
	fs.StringVar(&rf.wallet, "wallet", "", "receive: open sealed streams with this BRC-100 wallet (BSV Desktop: json+http://127.0.0.1:3321) instead of the home's identity; loopback only")
}

func cmdCat(ctx context.Context, g *global, args []string) (int, error) {
	fs := g.flagSet("beefcat", catHelp)
	var rf recvFlags
	addRecvFlags(fs, &rf)
	fs.Var(&rf.maxAge, "max-age", "receive: refuse a carrier whose postage is older than this; send: use only postage no older. "+maxAgeUsage)
	listen := fs.String("l", "", "receive: listen on [ADDR:]PORT until one stream verifies")
	once := fs.Bool("once", false, "receive: take one connection and exit with its verdict, whatever it is")
	recorded := fs.Bool("recorded", false, "receive: also take a stream made ahead of time (beefcat -o), which answers no challenge")
	sealedOnly := fs.Bool("sealed", false, "receive: take only sealed streams, and tell senders so")
	showAll := fs.Bool("v", false, "receive: with -l, show every caller, also those that sent no beefcat stream at all (REFUSED-DECODE), which are otherwise only counted")
	fsOnly := fs.Bool("fs-only", false, "receive: take only forward secret streams, sealed with a one-time wrap for this connection; implies -sealed")
	var listener keyList
	to := keysOrBorg{parse: parseBorgGroup}
	var groupAge blockSpan = defaultGroupAge
	fs.Var(&listener, "listener", "send: the far end's identity key (66 hex characters); refuse a far end whose greeting this key did not sign, so a relay cannot pass its challenge through. One -to key is taken as the listener unless -any-listener")
	anyListener := fs.Bool("any-listener", false, "send: with one -to key, take a far end that is not that reader: one with no identity (an unsigned greeting) or another key; the stream is then not forward secret")
	fs.Var(&to, "to", "send: seal the stream to this reader's identity key (66 hex characters), or to a borg group, borg:HALL:ORIGIN:GROUP (its id in hex, or its name), whose current key is looked up on its organization's chain before the send; repeat or separate with commas, up to 16")
	fs.Var(&groupAge, "group-max-age", "send: refuse a group key whose epoch began more than this long ago: a count of blocks, or a duration such as 720h; 0 leaves only the organization's own limit")
	groupCached := fs.Bool("group-cached", false, "send: when a group's current key cannot be confirmed on its chain, seal to the key this home last confirmed for it, instead of stopping (a member removed since may open the stream)")
	out := fs.String("o", "", "send: write the stream to FILE (- is standard output) instead of a connection")
	chunk := fs.String("chunk", "4M", "send: data per carrier, at most 4M (bytes, or with K or M)")
	lines := fs.Bool("lines", false, "send: one carrier per line of input, sent as it arrives")
	wait := fs.Duration("w", 2*time.Minute, "send: how long to wait for the far end's verdict; receive: how long a silent connection is kept")
	pos, err := g.parse(fs, args)
	if err != nil {
		return 0, err
	}
	if *listen != "" {
		if err := noLease(fs, "receiving (-l)"); err != nil {
			return 0, err
		}
		if len(pos) > 0 || *out != "" {
			return 0, usage("-l takes no HOST PORT and no -o")
		}
		if len(to.keys)+len(to.borg) > 0 || len(listener) > 0 || *groupCached {
			return 0, usage("-to, -listener and -group-cached are for sending")
		}
		if rf.sealedOK && len(rf.groups.refs) > 0 {
			return 0, usage("-sealed-ok opens nothing: it takes no -group")
		}
		if *fsOnly && (*recorded || rf.sealedOK) {
			return 0, usage("-fs-only takes no -recorded or -sealed-ok: a recorded stream has no one-time wrap, and -sealed-ok opens nothing")
		}
		return g.listen(ctx, *listen, rf, *wait, listenOpts{once: *once, verbose: *showAll, recorded: *recorded, sealedOnly: *sealedOnly || *fsOnly, fsOnly: *fsOnly})
	}
	if *once || *showAll || *recorded || *sealedOnly || *fsOnly {
		return 0, usage("-once, -v, -recorded, -sealed and -fs-only are for listening (-l)")
	}
	if *groupCached {
		// The home keeps a group's key under its id: a name could have
		// moved to another group since.
		for _, ref := range to.borg {
			if _, ok := groupIDHex(ref.what); !ok {
				return 0, usage("-group-cached: name the group %q by its id (32 hex digits), not by its name: a name is read from the chain, which -group-cached does without", ref.what)
			}
		}
	}
	if n := len(to.keys) + len(to.borg); n > wire.MaxReaders {
		return 0, usage("-to: %d readers, at most %d", n, wire.MaxReaders)
	}
	if len(listener) > 1 {
		return 0, usage("-listener names one key")
	}
	if *anyListener && len(listener) > 0 {
		return 0, usage("-any-listener and -listener contradict each other")
	}
	if rf.bound && (len(to.keys) != 1 || len(to.borg) > 0) {
		return 0, usage("-bound sends to one reader: give its key with -to, once (postage is made out to a person, not a group)")
	}
	if rf.any() {
		return 0, usage("-k, -group, -unspent, -save, -min-conf, -seen, -sealed-ok and -wallet are for receiving (-l, or beefcat verify)")
	}
	size, err := parseSize(*chunk)
	if err != nil || size > wire.MaxData {
		return 0, usage("-chunk %s: a size of at most 4M", *chunk)
	}
	switch {
	case *out != "" && len(pos) == 0:
		if len(listener) > 0 {
			return 0, usage("-listener is for sending to a listener, not to a file")
		}
		return g.sendTo(ctx, "", *out, size, *lines, *wait, uint32(rf.maxAge), to.keys, nil, rf.bound, groupSend{to.borg, uint32(groupAge), *groupCached, rf.borg})
	case *out == "" && len(pos) == 2:
		var lk *[33]byte
		switch {
		case len(listener) == 1:
			lk = &listener[0]
		case len(to.keys) == 1 && len(to.borg) == 0 && !*anyListener:
			// One reader over a connection names the listener.
			lk = &to.keys[0]
		}
		return g.sendTo(ctx, net.JoinHostPort(pos[0], pos[1]), "", size, *lines, *wait, uint32(rf.maxAge), to.keys, lk, rf.bound, groupSend{to.borg, uint32(groupAge), *groupCached, rf.borg})
	}
	return 0, usage("beefcat HOST PORT, beefcat -o FILE, or beefcat -l PORT (beefcat help)")
}

// errRelay is a greeting a sender refuses: signed badly, or not signed by
// the listener it named.
var errRelay = errors.New("refused the far end")

// greetedBy checks a listener's greeting against the listener the sender
// named (-listener), and returns the one-time wrap to make: for a signed
// greeting from one of the readers. A signed greeting that does not
// verify is refused whatever was named: it was changed on the path.
func greetedBy(greet wire.Greeting, listener *[33]byte, to keyList) (*seal.Live, error) {
	if greet.Signed {
		if err := greet.Verify(); err != nil {
			return nil, fmt.Errorf("%w: %v. Nothing was sent", errRelay, err)
		}
	}
	if listener != nil {
		if !greet.Signed {
			return nil, fmt.Errorf("%w: you named the listener %x (with -listener, or as the one -to reader) and the far end did not sign its greeting: it is not that listener, or a relay is between you. A far end with no identity takes the stream with -any-listener, not forward secret. Nothing was sent", errRelay, *listener)
		}
		if greet.Identity != *listener {
			return nil, fmt.Errorf("%w: you named the listener %x (with -listener, or as the one -to reader) and the greeting is signed by %x: a relay or another listener. To send through another listener, use -any-listener. Nothing was sent", errRelay, *listener, greet.Identity)
		}
	}
	if !greet.Signed || !slices.Contains(to, greet.Identity) {
		return nil, nil
	}
	ot, err := ec.PublicKeyFromBytes(greet.OneTime[:])
	if err != nil {
		return nil, fmt.Errorf("%w: one-time key: %v", errRelay, err)
	}
	return &seal.Live{Listener: greet.Identity, OneTime: ot, Challenge: greet.Challenge}, nil
}

// defaultGroupAge is the age past which a group's key is not sealed to,
// unless -group-max-age says otherwise: 30 days, at ten minutes a block
// (plan rule 4).
const defaultGroupAge = 4320

// defaultBorgFresh is how long a borg permission's answer is reused by default.
const defaultBorgFresh = 30 * time.Second

// groupSend is a send's borg groups (-to borg:...), and how their keys
// are looked up.
type groupSend struct {
	refs   []borgRef
	maxAge uint32
	cached bool
	borg   borgFlags
}

// sendTo sends standard input to addr, or to the file out. With maxAge it
// spends only postage mined no more than that many blocks below the tip.
func (g *global) sendTo(ctx context.Context, addr, out string, chunk int, lines bool, wait time.Duration, maxAge uint32, to keyList, listener *[33]byte, bound bool, gs groupSend) (int, error) {
	// A bound stream spends only postage made out to its reader.
	reader, readerPub := "", (*ec.PublicKey)(nil)
	if bound {
		var err error
		if readerPub, err = ec.PublicKeyFromBytes(to[0][:]); err != nil {
			return 0, usage("-to %x: %v", to[0], err)
		}
		reader = hex.EncodeToString(to[0][:])
		chunk = min(chunk, wire.MaxBoundData)
	}
	madeOut, toFlag := "", ""
	if bound {
		madeOut, toFlag = " made out to "+reader, " -to "+reader
	}
	h, err := g.openHome()
	if err != nil {
		return 0, err
	}
	defer h.close()
	// Each group's current key is looked up on its organization's chain
	// before anything is sent or spent: a key kept from an earlier send
	// would still seal to members removed since.
	var groups []seal.Group
	if len(gs.refs) > 0 {
		rec, err := home.LoadGroups(g.home)
		if err != nil {
			return 0, err
		}
		c, err := g.borg(ctx, gs.borg, rec)
		if err != nil {
			return 0, err
		}
		for _, ref := range gs.refs {
			sg, err := c.receiving(ctx, ref, gs.maxAge, gs.cached, g.warn)
			if err != nil {
				return 0, err
			}
			g.say("sealing to %s: epoch %d", ref, sg.Context.Epoch)
			groups = append(groups, sg)
		}
	}
	// A listener speaks first: its challenge, which every carrier signs,
	// and its limits, which are met here before anything is spent.
	var conn *net.TCPConn
	var greet wire.Greeting
	var live *seal.Live
	if addr != "" {
		d := net.Dialer{Timeout: 30 * time.Second}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return 0, err
		}
		defer func() { _ = c.Close() }()
		conn = c.(*net.TCPConn)
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		if greet, err = wire.ReadGreeting(conn); err != nil {
			return 0, err
		}
		_ = conn.SetReadDeadline(time.Time{})
		if live, err = greetedBy(greet, listener, to); err != nil {
			return 0, err
		}
		switch {
		case live != nil:
			g.say("the far end signed its greeting as %x: the stream is sealed to it with a one-time key (forward secret)", greet.Identity)
		case len(to)+len(groups) > 0 && greet.Signed:
			g.say("the far end signed its greeting as %x, which is not one of -to: no reader gets a one-time key", greet.Identity)
		case len(to)+len(groups) > 0:
			g.say("the far end did not sign its greeting: the stream is sealed to identity keys only (not forward secret)")
		}
		if greet.SealedOnly && len(to)+len(groups) == 0 {
			return 0, fmt.Errorf("the far end takes only sealed streams: seal this one to its identity key with -to KEY. Nothing was sent")
		}
		if greet.MaxAge > 0 && (maxAge == 0 || greet.MaxAge < maxAge) {
			g.say("the far end takes postage no older than %d block(s)", greet.MaxAge)
			maxAge = greet.MaxAge
		}
	}
	// A send asks nothing of the chain, but for this: how old the home's
	// postage is, is told against the header source's tip.
	minHeight, old := uint32(0), ""
	if maxAge > 0 {
		hc, err := g.headerClient(ctx)
		if err != nil {
			return 0, err
		}
		tip, err := hc.CurrentHeight(ctx)
		if err != nil {
			return 0, fmt.Errorf("-max-age: the header source %s did not give its tip: %w", g.cfg.Headers, err)
		}
		if tip > maxAge {
			minHeight = tip - maxAge
		}
		old = fmt.Sprintf(" no more than %d block(s) old at tip %d", maxAge, tip)
		if h.st.RemainingFor(reader, minHeight) == 0 && h.st.RemainingFor(reader, 0) > 0 {
			return 0, fmt.Errorf("the home has postage for %d carrier(s), all of it more than %d block(s) below tip %d: nothing was sent. Mint fresh postage with `beefcat fund -max-age %d`", h.st.RemainingFor(reader, 0), maxAge, tip, maxAge)
		}
	}
	// A file's size is known, so a send that cannot finish is refused
	// before a carrier is spent on it.
	if f, ok := g.stdin.(*os.File); ok && !lines {
		if st, err := f.Stat(); err == nil && st.Mode().IsRegular() {
			if need, have := send.Need(st.Size(), chunk), h.st.RemainingFor(reader, minHeight); need > have {
				if maxAge > 0 {
					return 0, fmt.Errorf("this input takes %d carrier(s) and the home has postage%s for %d%s: run `beefcat fund%s -n %d -max-age %d`", need, madeOut, have, old, toFlag, need, maxAge)
				}
				return 0, fmt.Errorf("this input takes %d carrier(s) and the home has postage%s for %d: run `beefcat fund%s -n %d`", need, madeOut, have, toFlag, need)
			}
		}
	}
	if h.st.NextTreeFor(reader, minHeight) == nil {
		if bound {
			return 0, fmt.Errorf("the home has no postage made out to %s: run `beefcat fund -to %s -wallet URL`", reader, reader)
		}
		return 0, send.ErrNoPostage
	}
	var w io.Writer
	switch {
	case out == "-":
		w = g.stdout
	case out != "":
		f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return 0, err
		}
		defer func() { _ = f.Close() }()
		w = f
	default:
		// A far end that stops reading does not hold the send forever.
		w = deadlineWriter{conn, wait}
	}
	// The far end answers with one line: after it has read to the end, or
	// as soon as it refuses a carrier. A refusal stops the send at once,
	// so no more postage is spent on a stream already refused.
	verdict := make(chan string, 1)
	sctx, stopSend := context.WithCancel(ctx)
	defer stopSend()
	if conn != nil {
		go func() {
			line, _ := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
			verdict <- strings.TrimSpace(line)
			stopSend()
		}()
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	if lines {
		// A line is on the wire as soon as it is signed.
		w = flushWriter{bw}
	} else {
		w = bw
	}
	sg := h.e.Signer()
	s := &send.Sender{Wallet: sg, Originator: sg.Originator, State: h.st, Chunk: chunk, Lines: lines, MinHeight: minHeight,
		Challenge: greet.Challenge, Readers: to, Groups: groups, Live: live, Bound: readerPub}
	copy(s.Identity[:], sg.IdentityKey().Compressed())
	start := time.Now()
	st, err := s.Stream(sctx, g.stdin, w)
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	if err != nil {
		if conn != nil && ctx.Err() == nil {
			// The far end may have said why it stopped reading.
			select {
			case line := <-verdict:
				if line != "" {
					g.say("the send stopped after %d carrier(s), %d bytes, on the far end's verdict", st.Carriers, st.Bytes)
					return g.farEnd(line), nil
				}
			case <-time.After(5 * time.Second):
			}
		}
		if st.Carriers > 0 {
			g.banner(red, "BEEFCAT: THE SEND STOPPED PART WAY",
				fmt.Sprintf("%d carrier(s), %d bytes went out before: %v", st.Carriers, st.Bytes, err),
				"The stream has no signed last carrier, so the far end refuses it as cut short.")
			return exitError, nil
		}
		return 0, err
	}
	el := time.Since(start)
	g.say("sent %d carrier(s), %d bytes of data (%d on the wire) in %s; stream %x; postage left for %d carrier(s)",
		st.Carriers, st.Bytes, st.Wire, el.Round(time.Millisecond), st.Stream, h.st.RemainingFrom(minHeight))
	if conn == nil {
		return exitOK, nil
	}
	_ = conn.CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	return g.farEnd(<-verdict), nil
}

// farEnd reports the far end's one-line verdict and returns the exit
// status it stands for.
func (g *global) farEnd(line string) int {
	word, rest, _ := strings.Cut(strings.TrimPrefix(line, "beefcat "), " ")
	switch {
	case line == "":
		g.banner(yellow, "THE FAR END CLOSED WITHOUT A VERDICT",
			"It may not be beefcat, or it stopped. This data is not known to be verified there.")
		return exitError
	case word == string(verify.Verified):
		g.say("the far end says: VERIFIED %s", termsafe.Text(rest))
		return exitOK
	case word == string(recv.RefusedUntrusted):
		g.banner(red, "THE FAR END REFUSED THIS DATA: IT DOES NOT TRUST THIS SENDER", line,
			"Give the far end this home's identity key (beefcat status) to pin with -k, or ask for the borg permission it names.")
		return exitUntrusted
	case word == string(recv.RefusedSealed):
		g.banner(red, "THE FAR END REFUSED THIS DATA: IT IS NOT SEALED TO THE FAR END", line,
			"Seal it to the far end's identity key with -to KEY, or send it plain if the far end takes that.")
		return exitUntrusted
	case strings.HasPrefix(word, "REFUSED-"):
		g.banner(red, "THE FAR END REFUSED THIS DATA: "+headline(verify.Code(word)), line)
		return exitRefused
	}
	g.banner(yellow, "THE FAR END REACHED NO VERDICT", line)
	return exitError
}

// deadlineWriter fails a write the far end does not take in time.
type deadlineWriter struct {
	c    net.Conn
	wait time.Duration
}

func (w deadlineWriter) Write(p []byte) (int, error) {
	if w.wait > 0 {
		_ = w.c.SetWriteDeadline(time.Now().Add(w.wait))
	}
	return w.c.Write(p)
}

type flushWriter struct{ *bufio.Writer }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.Writer.Write(p)
	if err == nil && f.Buffered() > 0 && len(p) > 4 {
		// After a frame's body, not after its four-byte length.
		err = f.Flush()
	}
	return n, err
}

// listenOpts are a listener's own flags.
type listenOpts struct {
	once, recorded, sealedOnly, fsOnly bool
	// verbose shows every caller; without it a caller that sent no
	// beefcat stream is only counted (see reader.hideNoise).
	verbose bool
}

// listen takes connections until one stream verifies, and answers each
// with its verdict. Each connection is greeted with a challenge of its own,
// which every carrier must carry, so a stream recorded on its way to
// someone and sent again is refused. A caller that fails (a port scanner, a
// stream that does not verify) ends nothing, unless -once, or unless data
// of it already reached standard output: what follows it would read as one
// output.
func (g *global) listen(ctx context.Context, addr string, rf recvFlags, idle time.Duration, lo listenOpts) (int, error) {
	if !strings.Contains(addr, ":") {
		addr = ":" + addr
	}
	// Everything that can be refused is refused before the port opens.
	rd, err := g.reader(ctx, rf)
	if err != nil {
		return 0, err
	}
	defer rd.close()
	rd.opts.Live, rd.opts.Recorded, rd.opts.SealedOnly, rd.opts.ForwardSecretOnly = true, lo.recorded, lo.sealedOnly, lo.fsOnly
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	defer func() { _ = ln.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	// The header sources are checked while the socket is bound, so a
	// listener that could reach no verdict says so before anyone sends.
	if err := rd.src.usable(ctx); err != nil {
		return 0, err
	}
	// So is the identity that signs greetings. A BRC-100 wallet asks once
	// to grant the protocol "beefcat greeting"; that prompt is answered
	// here, before anyone connects, and not by a caller's timeout.
	if rd.signer != nil {
		_, ot, err := rd.signGreetingWithin(ctx, wire.Greeting{}, openTimeout)
		if err != nil {
			return 0, fmt.Errorf("the identity that signs this listener's greetings did not sign (allow the protocol \"beefcat greeting\" in the wallet): %w", err)
		}
		seal.Zero(ot)
	}
	g.say("listening on %s; proofs are checked against %s", ln.Addr(), rd.src)
	// A port open to the Internet is probed by scanners, which send data
	// that is not a beefcat stream at all. Each such caller is answered as
	// any other, but without -v it is only counted: a line is printed at
	// the 1st, 10th, 100th ... of them, not one banner each.
	rd.hideNoise = !lo.verbose && !lo.once
	var noise uint64
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, err
		}
		code, wrote := g.serve(ctx, conn, rd, idle)
		if rd.noise {
			noise++
			if isPowerOf10(noise) {
				g.say("%d caller(s) so far sent no beefcat stream (%s) and were turned away; -v shows each", noise, verify.RefusedDecode)
			}
		}
		if code == exitOK || lo.once || wrote {
			return code, nil
		}
		if !rd.noise {
			g.say("still listening on %s: that caller ended nothing", ln.Addr())
		}
	}
}

// serve greets one connection, verifies its stream and answers with the
// verdict. It reports the exit status and whether any data was written.
func (g *global) serve(ctx context.Context, conn net.Conn, rd *reader, idle time.Duration) (int, bool) {
	defer func() { _ = conn.Close() }()
	stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopConn()
	if !rd.hideNoise {
		g.say("connection from %s", conn.RemoteAddr())
	}
	greet := wire.Greeting{SealedOnly: rd.opts.SealedOnly, MaxAge: rd.opts.MaxAge}
	if _, err := rand.Read(greet.Challenge[:]); err != nil {
		g.say("%v", err)
		return exitError, false
	}
	rd.opts.Challenge = greet.Challenge
	// A listener with an identity signs its greeting and offers a
	// one-time key for this connection only: a stream sealed to it opens
	// with that key, which is dropped when the connection ends.
	// A listener that has an identity never greets unsigned: a wallet
	// that fails to sign closes the connection, so an outage cannot
	// downgrade a stream to one without forward secrecy.
	rd.opts.OneTime = nil
	defer func() {
		seal.Zero(rd.opts.OneTime)
		rd.opts.OneTime = nil
	}()
	if rd.signer != nil {
		signed, ot, err := rd.signGreeting(ctx, greet)
		if err != nil {
			g.say("signing the greeting for %s: %v; connection closed", conn.RemoteAddr(), err)
			return exitError, false
		}
		greet, rd.opts.OneTime = signed, ot
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(greet.Append(nil)); err != nil {
		g.say("greeting %s: %v", conn.RemoteAddr(), err)
		return exitError, false
	}
	code, verdict := rd.run(ctx, idleReader{conn, idle})
	if rd.hideNoise && !rd.noise {
		g.say("that stream came from %s", conn.RemoteAddr())
	}
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "beefcat "+verdict+"\n")
	// Closing with unread bytes resets the connection, and a reset can
	// destroy the verdict before the far end reads it. So the write side
	// is closed and what is still arriving is discarded, briefly.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, conn)
	return code, rd.wrote
}

// signGreeting signs greet with the reader's identity and a one-time key
// made for this connection.
//
// Signing happens before the caller has proven anything, and the listener
// serves one connection at a time, so each signature is bounded by
// greetTimeout: a slow or absent wallet costs a caller at most that.
func (rd *reader) signGreeting(ctx context.Context, greet wire.Greeting) (wire.Greeting, *ec.PrivateKey, error) {
	return rd.signGreetingWithin(ctx, greet, greetTimeout)
}

// greetTimeout bounds one greeting's signature. A BRC-100 wallet that has
// granted the protocol signs in about a quarter of a second (BSV Desktop
// 3.3.1, lab 2026-12-17).
const greetTimeout = 10 * time.Second

func (rd *reader) signGreetingWithin(ctx context.Context, greet wire.Greeting, d time.Duration) (wire.Greeting, *ec.PrivateKey, error) {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	w, err := rd.signer(ctx)
	if err != nil {
		return greet, nil, err
	}
	ot, err := ec.NewPrivateKey()
	if err != nil {
		return greet, nil, err
	}
	signed, err := wire.SignGreeting(ctx, w, "beefcat", greet, ot.PubKey())
	if err != nil {
		seal.Zero(ot)
		return greet, nil, err
	}
	return signed, ot, nil
}

// idleReader fails a read the far end leaves silent for too long.
type idleReader struct {
	c    net.Conn
	idle time.Duration
}

func (r idleReader) Read(p []byte) (int, error) {
	if r.idle > 0 {
		_ = r.c.SetReadDeadline(time.Now().Add(r.idle))
	}
	return r.c.Read(p)
}

const verifyHelp = `usage: beefcat verify [flags] [FILE]

Verify a stream written by "beefcat -o FILE", from FILE or standard input,
exactly as a listener verifies one, and write its data to standard output
(or, with -save, to a file only if the whole stream verified).`

func cmdVerify(ctx context.Context, g *global, args []string) (int, error) {
	fs := g.flagSet("verify", verifyHelp)
	var rf recvFlags
	addRecvFlags(fs, &rf)
	fs.Var(&rf.maxAge, "max-age", "refuse a carrier whose postage is older than this. "+maxAgeUsage)
	pos, err := g.parse(fs, args)
	if err != nil {
		return 0, err
	}
	if err := noLease(fs, "verify"); err != nil {
		return 0, err
	}
	in := g.stdin
	switch {
	case len(pos) > 1:
		return 0, usage("verify takes one FILE, or standard input")
	case len(pos) == 1 && pos[0] != "-":
		f, err := os.Open(pos[0])
		if err != nil {
			return 0, err
		}
		defer func() { _ = f.Close() }()
		in = f
	}
	rd, err := g.reader(ctx, rf)
	if err != nil {
		return 0, err
	}
	defer rd.close()
	code, _ := rd.run(ctx, in)
	return code, nil
}

// reader is a configured reader: its header source, the keys it trusts,
// and where verified data goes.
type reader struct {
	g    *global
	src  *sources
	opts recv.Options
	save string
	seen *postage.Log
	// wrote is set once a run has written data to standard output.
	wrote bool
	// hideNoise makes run say nothing of a stream refused REFUSED-DECODE
	// before any of it verified (a caller that sent no beefcat stream at
	// all); run sets noise when it did so.
	hideNoise, noise bool
	// signer, when set, signs a listener's greetings: the reader's
	// identity, so a sender can seal to this connection's one-time key.
	signer func(ctx context.Context) (wallet.Interface, error)
}

// close releases the reader's record of outputs seen.
func (rd *reader) close() {
	if rd.seen != nil {
		if err := rd.seen.Close(); err != nil {
			_, _ = fmt.Fprintf(rd.g.stderr, "beefcat: closing the seen-output file: %v\n", err)
		}
	}
}

func (g *global) reader(ctx context.Context, rf recvFlags) (*reader, error) {
	hc, err := g.tracker(ctx)
	if err != nil {
		return nil, err
	}
	if rf.save != "" {
		// A file left by an earlier run would read as this run's output
		// to a script that checks only that it exists.
		if _, err := os.Lstat(rf.save); err == nil {
			return nil, usage("-save %s: the file exists; -save does not overwrite", rf.save)
		}
	}
	if rf.minConf > 1<<31 {
		return nil, usage("-min-conf %d: too many", rf.minConf)
	}
	rd := &reader{g: g, src: hc, opts: recv.Options{Headers: hc, MaxAge: uint32(rf.maxAge), MinConf: uint32(rf.minConf), SealedOK: rf.sealedOK, BoundOnly: rf.bound}, save: rf.save} //nolint:gosec // bounded above
	if rf.sealedOK && rf.wallet != "" {
		return nil, usage("-sealed-ok opens nothing: it takes no -wallet")
	}
	var bc *borgClient
	if len(rf.senders.borg) > 0 || len(rf.groups.refs) > 0 {
		if bc, err = g.borg(ctx, rf.borg, nil); err != nil {
			return nil, err
		}
	}
	switch {
	case len(rf.senders.borg) > 0:
		rd.opts.Senders = senders{keys: recv.Keys(rf.senders.keys), perms: rf.senders.borg, c: bc, say: g.warn}
		// A borg answer can change: asked again past -borg-fresh, even
		// within one stream.
		rd.opts.SendersFresh, rd.opts.Now = rf.borg.fresh, clock
	case len(rf.senders.keys) > 0:
		rd.opts.Senders = recv.Keys(rf.senders.keys)
	}
	if !rf.sealedOK {
		rd.opts.Opener = g.opener(rf.wallet, bc, rf.groups.refs)
		rd.opts.Binder = g.binder(rf.wallet)
		rd.signer = g.greetingSigner(rf.wallet)
	}
	if rf.unspent {
		chain, err := g.chain(hc)
		if err != nil {
			return nil, err
		}
		rd.opts.Spends = chain
	}
	if rf.seen != "" {
		// The seen-output file is bcommon's record of stamps used, the
		// same file byte for byte.
		l, err := postage.OpenLog(rf.seen)
		if errors.Is(err, postage.ErrLogLocked) {
			return nil, fmt.Errorf("-seen %s: the seen-output file is in use by another beefcat command (%w)", rf.seen, err)
		}
		if err != nil {
			return nil, fmt.Errorf("-seen %s: %w", rf.seen, err)
		}
		rd.seen, rd.opts.Seen = l, l
		// An output older than the limit is refused for its age, so its
		// record is no longer needed. A tip that cannot be had leaves the
		// file as it is. This tip is only for clearing the file: a stream
		// is measured against the tip asked when it arrives, which may be
		// much later for a listener, and the floor the file keeps refuses
		// what was cleared should that tip be lower than this one.
		if rf.maxAge > 0 {
			if tip, err := hc.CurrentHeight(ctx); err == nil && tip > uint32(rf.maxAge) {
				if n, err := l.Prune(tip - uint32(rf.maxAge)); err != nil {
					rd.close()
					return nil, fmt.Errorf("-seen %s: %w", rf.seen, err)
				} else if n > 0 {
					g.say("forgot %d funding output(s) older than -max-age; %d kept in %s", n, l.Len(), rf.seen)
				}
			}
		} else {
			g.say("-seen without -max-age: %s holds %d funding output(s) and grows by one for every carrier accepted, forever", rf.seen, l.Len())
		}
	}
	return rd, nil
}

// run verifies one stream from in and reports the outcome, loudly when it
// is anything but verified from a pinned sender. It returns the exit
// status and the one-line verdict a listener answers the far end with.
func (rd *reader) run(ctx context.Context, in io.Reader) (int, string) {
	g := rd.g
	var out io.Writer = g.stdout
	var tmp *os.File
	if rd.save != "" {
		var err error
		tmp, err = os.CreateTemp(filepath.Dir(rd.save), filepath.Base(rd.save)+".unverified.*")
		if err != nil {
			_, _ = fmt.Fprintln(g.stderr, "beefcat:", err)
			return exitError, "ERROR the reader could not open its output"
		}
		defer func() { _ = os.Remove(tmp.Name()) }()
		defer func() { _ = tmp.Close() }()
		out = tmp
	}
	bw := bufio.NewWriterSize(out, 1<<20)
	start := time.Now()
	s, err := recv.Receive(ctx, bufio.NewReaderSize(in, 1<<20), bw, rd.opts)
	if s.Bytes > 0 && tmp == nil {
		rd.wrote = true
	}
	if ferr := bw.Flush(); err == nil && ferr != nil {
		err = fmt.Errorf("writing the output: %w", ferr)
	}
	if err == nil && tmp != nil {
		if err = tmp.Close(); err == nil {
			err = os.Rename(tmp.Name(), rd.save)
		}
		if err != nil {
			err = fmt.Errorf("writing %s: %w", rd.save, err)
		}
	}
	// What became of the data written so far.
	left := "Nothing was written."
	switch {
	case tmp != nil:
		left = fmt.Sprintf("%s was not written: nothing of this stream is kept.", rd.save)
	case s.Bytes > 0:
		left = fmt.Sprintf("%d bytes of the %d carrier(s) verified before it are already on standard output. THE OUTPUT IS INCOMPLETE: do not use it as the whole.", s.Bytes, s.Carriers)
	}
	var ref *recv.Refusal
	rd.noise = false
	if errors.As(err, &ref) && rd.hideNoise && ref.Code == verify.RefusedDecode && s.Carriers == 0 && s.Bytes == 0 {
		rd.noise = true
		return exitRefused, fmt.Sprintf("%s carrier=%d %s", ref.Code, ref.Carrier, ref.Reason)
	}
	switch {
	case errors.As(err, &ref):
		lines := []string{
			"BEEFCAT REFUSED THIS DATA: " + headline(ref.Code),
			fmt.Sprintf("%s at carrier %d: %s", ref.Code, ref.Carrier, ref.Reason),
		}
		if s.HaveIdentity {
			lines = append(lines, fmt.Sprintf("The carriers verified before it were signed by %x.", s.Identity))
		}
		lines = append(lines, left)
		g.banner(red, lines...)
		_, _ = fmt.Fprintf(g.stderr, "beefcat: %s carrier=%d\n", ref.Code, ref.Carrier)
		code := exitRefused
		if ref.Code == recv.RefusedUntrusted || ref.Code == recv.RefusedSealed {
			code = exitUntrusted
		}
		return code, fmt.Sprintf("%s carrier=%d %s", ref.Code, ref.Carrier, ref.Reason)
	case err != nil:
		g.banner(yellow, "BEEFCAT REACHED NO VERDICT: THIS DATA IS NOT VERIFIED",
			err.Error(),
			"This is not a refusal: beefcat could not decide. "+left)
		_, _ = fmt.Fprintf(g.stderr, "beefcat: %s\n", verify.Error)
		return exitError, fmt.Sprintf("%s the reader could not decide", verify.Error)
	}
	el := time.Since(start)
	who := fmt.Sprintf("%x", s.Identity)
	if !s.Pinned {
		g.banner(yellow, "BEEFCAT WARNING: THE SENDER IS NOT PINNED",
			"This data verified: it is intact, signed by the key below, and that key's postage is mined on your chain.",
			"But you did not say whose data you expected, and anyone with a funded key can send a stream that verifies. If you know the sender's key, pin it and run again:",
			"-k "+who)
	}
	if !g.quiet {
		pin := "pinned with -k"
		if !s.Pinned {
			pin = "NOT PINNED"
		}
		retract := "not checked (-unspent)"
		if s.Unspent {
			retract = "every funding output unspent"
		}
		age := "not checked (-max-age, -min-conf)"
		if s.AgeChecked {
			age = fmt.Sprintf("at most %d block(s) below tip %d", s.Age, s.Tip)
			if rd.opts.MaxAge > 0 {
				age += fmt.Sprintf(", limit %d", rd.opts.MaxAge)
			}
			if rd.opts.MinConf > 1 {
				age += fmt.Sprintf(", at least %d confirmation(s)", rd.opts.MinConf)
			}
		}
		replay := "not checked (-seen): this stream verifies again if it is sent again"
		switch {
		case s.Replay:
			replay = "every funding output new to your record, and now in it"
		case s.Live:
			replay = "this listener's challenge, answered on this connection"
		}
		bound := "no"
		switch {
		case s.BoundChecked:
			bound = "yes: the sender was hidden on the path, and its stream key and every carrier's postage are made out to you"
		case s.Bound:
			bound = "yes, not checked (not opened): the sender is hidden inside"
		}
		sealed := "no: anyone on the path could read it"
		switch {
		case s.Opened && s.OneTime:
			sealed = fmt.Sprintf("to %d reader(s), opened with this connection's one-time key: forward secret, nothing kept opens it again", s.Readers)
		case s.Opened:
			sealed = fmt.Sprintf("to %d reader(s), opened with your key (not forward secret: your identity key opens it again)", s.Readers)
		case s.Sealed:
			sealed = fmt.Sprintf("to %d reader(s), not opened (-sealed-ok): nothing was written", s.Readers)
		}
		_, _ = fmt.Fprintf(g.stderr, "beefcat: %s %d carrier(s), %d bytes in %s\n  sender      %s (%s)\n  stream      %x\n  postage     funding transaction %s, mined at height %d\n  headers     %s\n  retraction  %s\n  age         %s\n  replay      %s\n  sealed      %s\n  bound       %s\n",
			verify.Verified, s.Carriers, s.Bytes, el.Round(time.Millisecond), who, pin, s.Stream, s.Tree, s.Height, rd.src, retract, age, replay, sealed, bound)
	}
	age, replay := "not-checked", "not-checked"
	if s.AgeChecked {
		age = strconv.FormatUint(uint64(s.Age), 10)
	}
	if s.Replay {
		replay = "checked"
	}
	return exitOK, fmt.Sprintf("%s carriers=%d bytes=%d age=%s replay=%s", verify.Verified, s.Carriers, s.Bytes, age, replay)
}

// isPowerOf10 reports whether n is 1, 10, 100 and so on.
func isPowerOf10(n uint64) bool {
	for n >= 10 && n%10 == 0 {
		n /= 10
	}
	return n == 1
}
