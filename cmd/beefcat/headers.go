package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"

	"github.com/lightwebinc/bcommon/headers"
)

// A receiver's whole verdict rests on its header sources, and a source can
// be wrong in three ways that are not forgeries: it follows another chain,
// it has not reached the block a proof names, or it does not answer. Each
// of those is no verdict (exit 1), never a refusal. Only a source that is on
// the right chain, holds the height, and holds another root there refuses a
// proof.
//
// beefcat names no header software. A source is anything that speaks one of
// bcommon's dialects (headers.Parse): a header daemon on this host, a
// chaintracks or block-headers-service, Arcade's header server, a wallet,
// or WhatsOnChain. Several may be given, and then enough of them must agree.

// anchor is a block every source for a network must hold, with the root it
// holds there. Height 900,000 exists on both public networks, after the
// splits that separate BSV from BTC and BCH, and its roots differ, which the
// genesis root (the same on every network) does not.
type anchor struct {
	height uint32
	root   string
}

var anchors = map[string]anchor{
	"main": {900000, "62272ce3662923219acd98587fdb5c0b01557597036d8635207bda8a3fa72a7e"},
	"test": {900000, "547d70aa0bcf856587dd21ceb40fd9033f7d9ccc4b6b861fb67fe60e9e3f584f"},
}

// publicAtOne are the roots main and test hold at height 1. A regtest
// source must hold neither: a private chain has no anchor of its own, but
// it must not be one of the public ones.
var publicAtOne = map[string]string{
	"main": "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
	"test": "f0315ffc38709d70ad5647e22048358dd3745f3ce3874223c80a7c92fab0c8ba",
}

// errBehind is a source that has not reached the height a proof names.
var errBehind = errors.New("the header source has not reached that height")

// errNotThisChain is a source that follows another chain than the network's.
var errNotThisChain = errors.New("the header source follows another chain")

// specList is -headers: repeatable, or several separated by commas.
type specList []string

func (s *specList) String() string { return strings.Join(*s, ",") }

func (s *specList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

var _ flag.Value = (*specList)(nil)

// splitSpecs reads a recorded or given list of sources.
func splitSpecs(v string) []string {
	var l specList
	_ = l.Set(v)
	return l
}

// source is one header source and its chain check, which starts when the
// source is made and is waited for at its first use.
type source struct {
	spec    string
	c       *headers.Client
	network string
	done    chan struct{}
	err     error
	// took is how long the chain check took.
	took time.Duration
}

func newSource(spec, network string) (*source, error) {
	kind, _, implied, err := headers.Parse(spec)
	if err != nil {
		return nil, usage("headers %q: %v", spec, err)
	}
	if kind == headers.WhatsOnChain && implied != network {
		return nil, usage("header source %s is the %s network but network is %s", spec, implied, network)
	}
	c, err := headers.NewSource(spec)
	if err != nil {
		return nil, usage("headers %q: %v", spec, err)
	}
	if c.Kind != headers.Native {
		c.Network = network
	}
	return &source{spec: spec, c: c, network: network}, nil
}

// start begins the chain check, once.
func (s *source) start(ctx context.Context) {
	if s.done != nil {
		return
	}
	s.done = make(chan struct{})
	// A WhatsOnChain source names its network in its specification, and
	// newSource refused one for another network: asking it again would
	// only cost a request.
	if s.c.Kind == headers.WhatsOnChain {
		close(s.done)
		return
	}
	go func() {
		defer close(s.done)
		start := time.Now()
		s.err = chainCheck(ctx, s.c, s.network)
		s.took = time.Since(start)
	}()
}

// ready waits for the chain check and returns its result.
func (s *source) ready(ctx context.Context) error {
	s.start(ctx)
	select {
	case <-s.done:
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// works reports whether the source serves header fields, whose work is
// checked here, rather than bare roots taken at its word.
func (s *source) works() bool { return s.c.Kind != headers.Native }

// rootIs asks a source whether root is the Merkle root at height. A height
// above the source's tip is an error (errBehind), never a "no": the source
// is behind, or the block does not exist, and from one source the two
// cannot be told apart. A stalled source must not call fresh postage
// forged; a proof naming a block that does not exist is then no verdict
// rather than a refusal, and its data is written either way: not at all.
func rootIs(ctx context.Context, t chaintracker.ChainTracker, root *chainhash.Hash, height uint32) (bool, error) {
	ok, err := t.IsValidRootForHeight(ctx, root, height)
	if err != nil || ok {
		return ok, err
	}
	tip, err := t.CurrentHeight(ctx)
	if err != nil {
		return false, fmt.Errorf("it holds no matching root at height %d and did not give its tip: %w", height, err)
	}
	if tip < height {
		return false, fmt.Errorf("%w: it is at height %d, and the proof names %d: the source is behind, or that block does not exist", errBehind, tip, height)
	}
	return false, nil
}

// chainCheck holds a source to the network: the anchor's root on main and
// test, and neither public root at height 1 on regtest.
func chainCheck(ctx context.Context, t chaintracker.ChainTracker, network string) error {
	if a, ok := anchors[network]; ok {
		root, err := chainhash.NewHashFromHex(a.root)
		if err != nil {
			return err
		}
		ok, err := rootIs(ctx, t, root, a.height)
		switch {
		case errors.Is(err, errBehind):
			return fmt.Errorf("%w: it has not reached height %d, which every %s source holds", errNotThisChain, a.height, network)
		case err != nil:
			return err
		case !ok:
			return fmt.Errorf("%w: its root at height %d is not the %s network's", errNotThisChain, a.height, network)
		}
		return nil
	}
	for name, hex := range publicAtOne {
		root, err := chainhash.NewHashFromHex(hex)
		if err != nil {
			return err
		}
		ok, err := t.IsValidRootForHeight(ctx, root, 1)
		if err != nil {
			return err
		}
		if ok {
			return fmt.Errorf("%w: it holds the %s network's block 1, and network is %s", errNotThisChain, name, network)
		}
	}
	return nil
}

// sources is the receiver's header sources as one chain tracker: each is
// asked, and Agree of them must give the same answer.
type sources struct {
	list  []*source
	agree int
	// found is set when the one source was found on this host.
	found bool
}

var _ chaintracker.ChainTracker = (*sources)(nil)

// answer is one source's reply.
type answer struct {
	s   *source
	ok  bool
	tip uint32
	err error
}

// ask puts the same question to every source at once.
func (q *sources) ask(ctx context.Context, f func(*source) answer) []answer {
	out := make([]answer, len(q.list))
	var wg sync.WaitGroup
	for i, s := range q.list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.ready(ctx); err != nil {
				out[i] = answer{s: s, err: err}
				return
			}
			out[i] = f(s)
			out[i].s = s
		}()
	}
	wg.Wait()
	return out
}

// spell names each source's answer, for an error that has to say why.
func spell(as []answer, say func(answer) string) string {
	parts := make([]string, len(as))
	for i, a := range as {
		if a.err != nil {
			parts[i] = fmt.Sprintf("%s: %v", a.s.spec, a.err)
			continue
		}
		parts[i] = a.s.spec + ": " + say(a)
	}
	return strings.Join(parts, "; ")
}

// IsValidRootForHeight is yes when Agree sources hold root at height and
// none holds another, no when Agree hold another and none holds it, and
// otherwise an error: sources that disagree, or too few that answer, give
// no verdict. So a source that lies can stop a verdict, and cannot make one
// unless Agree sources tell the same lie and no source that holds the
// height tells the truth.
func (q *sources) IsValidRootForHeight(ctx context.Context, root *chainhash.Hash, height uint32) (bool, error) {
	if root == nil {
		return false, nil
	}
	as := q.ask(ctx, func(s *source) answer {
		ok, err := rootIs(ctx, s.c, root, height)
		return answer{ok: ok, err: err}
	})
	yes, no, failed := 0, 0, 0
	for _, a := range as {
		switch {
		case a.err != nil:
			failed++
		case a.ok:
			yes++
		default:
			no++
		}
	}
	say := func(a answer) string {
		if a.ok {
			return "holds it"
		}
		return "holds another root"
	}
	switch {
	case yes > 0 && no > 0:
		return false, fmt.Errorf("the header sources disagree about the root at height %d: %s", height, spell(as, say))
	case yes >= q.agree:
		return true, nil
	case no >= q.agree:
		return false, nil
	case len(as) == 1:
		return false, as[0].err
	}
	return false, fmt.Errorf("%d header source(s) answered for height %d and %d must agree: %s", yes+no, height, q.agree, spell(as, say))
}

// usable reports whether enough sources passed their chain check for a
// verdict to be possible at all.
func (q *sources) usable(ctx context.Context) error {
	var failed []string
	for _, s := range q.list {
		if err := s.ready(ctx); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", s.spec, err))
		}
	}
	if len(q.list)-len(failed) < q.agree {
		return fmt.Errorf("no verdict is possible: %d header source(s) must agree and %d cannot be used: %s", q.agree, len(failed), strings.Join(failed, "; "))
	}
	return nil
}

// tips asks every source for its tip; Agree must answer.
func (q *sources) tips(ctx context.Context) (lo, hi uint32, err error) {
	as := q.ask(ctx, func(s *source) answer {
		t, err := s.c.CurrentHeight(ctx)
		return answer{tip: t, err: err}
	})
	n := 0
	for _, a := range as {
		if a.err != nil {
			continue
		}
		if n == 0 || a.tip < lo {
			lo = a.tip
		}
		hi = max(hi, a.tip)
		n++
	}
	if n < q.agree {
		if len(as) == 1 {
			return 0, 0, as[0].err
		}
		return 0, 0, fmt.Errorf("%d header source(s) gave a tip and %d must: %s", n, q.agree, spell(as, func(a answer) string { return fmt.Sprint(a.tip) }))
	}
	return lo, hi, nil
}

// CurrentHeight is the highest tip the sources give: a tip measures how old
// postage is, and the highest makes it oldest, so a source that understates
// its tip cannot make old postage young.
func (q *sources) CurrentHeight(ctx context.Context) (uint32, error) {
	_, hi, err := q.tips(ctx)
	return hi, err
}

// TipRange is the lowest and the highest tip the sources give. A receiver
// counts confirmations from the lowest, so a source that overstates its tip
// cannot make postage deep enough.
func (q *sources) TipRange(ctx context.Context) (uint32, uint32, error) {
	return q.tips(ctx)
}

// String names the sources, as a report prints them.
func (q *sources) String() string {
	specs := make([]string, len(q.list))
	for i, s := range q.list {
		specs[i] = s.spec
	}
	out := strings.Join(specs, ", ")
	if len(specs) > 1 {
		out += fmt.Sprintf(" (%d must agree)", q.agree)
	}
	if q.found {
		out += " (found on this host)"
	}
	return out
}

// localPort is where a header daemon listens by default.
const localPort = 8090

// localCandidates are the header services beefcat looks for on this host
// when it is given none: the one the operator names in
// OVERLAY_CHAIN_TRACKER_URL (an overlay host's chain tracker), then a header
// daemon on its usual loopback port. Each is read through chaintracks v2
// routes under /chaintracks/v2 that answer bare values (bcommon's arcade
// dialect, which a header daemon serves), so whole headers come back and
// their work is checked here; a service that answers only roots is not
// taken without being named.
//
// The loopback port is taken only when a system account or this user
// listens on it (owned). Any user may bind an unprivileged port, and a
// source that serves the real anchor and forged headers elsewhere would
// otherwise be trusted alone. Where the owner cannot be read (no
// /proc/net/tcp), the port is not looked at: name the source.
func localCandidates(getenv func(string) string, owned func(port int) (bool, string)) ([]string, []string) {
	var out, skipped []string
	if v := strings.TrimRight(strings.TrimSpace(getenv(headers.HostSourceEnv)), "/"); v != "" {
		out = append(out, "arcade:"+v)
	}
	spec := fmt.Sprintf("arcade:http://127.0.0.1:%d", localPort)
	if ok, why := owned(localPort); ok {
		out = append(out, spec)
	} else if why != "" {
		skipped = append(skipped, spec+": "+why)
	}
	return out, skipped
}

// maxSystemUID is the highest account id taken as a system account, as
// most Linux distributions set SYS_UID_MAX.
const maxSystemUID = 999

// loopbackOwned reports whether the socket listening on port on loopback
// (or every address) belongs to a system account or to this user, from
// /proc/net/tcp and tcp6. With nothing listening it is false and says
// nothing; with an owner it will not take, it says why.
func loopbackOwned(port int) (bool, string) {
	uid, found := -1, false
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if u, ok := listener(string(b), port); ok {
			uid, found = u, true
			break
		}
	}
	if !found {
		return false, ""
	}
	if uid <= maxSystemUID || uid == os.Getuid() {
		return true, ""
	}
	return false, fmt.Sprintf("it is run by account %d, neither a system account nor you: name it with -headers to use it", uid)
}

// listener finds the owner of a socket listening on port at a loopback or
// wildcard address, in the text of /proc/net/tcp or tcp6.
func listener(table string, port int) (int, bool) {
	suffix := fmt.Sprintf(":%04X", port)
	for _, line := range strings.Split(table, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[3] != "0A" || !strings.HasSuffix(f[1], suffix) {
			continue
		}
		switch strings.TrimSuffix(f[1], suffix) {
		case "0100007F", "00000000",
			"00000000000000000000000001000000", "00000000000000000000000000000000":
		default:
			continue
		}
		var uid int
		if _, err := fmt.Sscan(f[7], &uid); err == nil {
			return uid, true
		}
	}
	return 0, false
}

// discover returns the first local header service on this network, its
// chain check already passed, or nil; and the ones passed over, and why.
func discover(ctx context.Context, network string, getenv func(string) string, owned func(int) (bool, string)) (*source, []string) {
	specs, skipped := localCandidates(getenv, owned)
	for _, spec := range specs {
		s, err := newSource(spec, network)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", spec, err))
			continue
		}
		s.c.Timeout = 5 * time.Second
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		s.start(cctx)
		err = s.ready(cctx)
		cancel()
		if err == nil {
			return s, skipped
		}
		skipped = append(skipped, fmt.Sprintf("%s: %v", spec, err))
	}
	return nil, skipped
}

// tracker is the receiver's header sources, their chain checks started.
func (g *global) tracker(ctx context.Context) (*sources, error) {
	specs, err := g.headerSpecs(ctx)
	if err != nil {
		return nil, err
	}
	q := &sources{found: g.foundSrc != nil}
	for _, spec := range specs {
		s, err := g.newSource(spec)
		if err != nil {
			return nil, err
		}
		s.start(ctx)
		q.list = append(q.list, s)
	}
	q.agree = g.fAgree
	if q.agree == 0 {
		q.agree = min(2, len(q.list))
	}
	if q.agree < 1 || q.agree > len(q.list) {
		return nil, usage("-headers-agree %d: between 1 and the %d header source(s) given", q.agree, len(q.list))
	}
	return q, nil
}

// headerSpecs are the sources to use: those given or recorded, else one
// found on this host, else the network's public one.
func (g *global) headerSpecs(ctx context.Context) ([]string, error) {
	if !g.headersDefault {
		if g.cfg.Headers == "" {
			return nil, usage("no header source: set -headers (network %s has no public one)", g.cfg.Network)
		}
		return splitSpecs(g.cfg.Headers), nil
	}
	if g.found == "" {
		s, skipped := discover(ctx, g.cfg.Network, os.Getenv, loopbackOwned)
		for _, why := range skipped {
			g.say("not using %s", why)
		}
		g.found = g.cfg.Headers
		if s != nil {
			g.found, g.foundSrc = s.spec, s
		}
	}
	return []string{g.found}, nil
}

// newSource is the source for spec: the one found on this host, already
// checked, or a new one.
func (g *global) newSource(spec string) (*source, error) {
	if g.foundSrc != nil && spec == g.foundSrc.spec {
		return g.foundSrc, nil
	}
	return newSource(spec, g.cfg.Network)
}

// headerClient is the one header source fund, sweep, withdraw, status and
// a send's -max-age use: the first given, held to the chain check.
func (g *global) headerClient(ctx context.Context) (*headers.Client, error) {
	specs, err := g.headerSpecs(ctx)
	if err != nil {
		return nil, err
	}
	s, err := g.newSource(specs[0])
	if err != nil {
		return nil, err
	}
	if err := s.ready(ctx); err != nil {
		return nil, fmt.Errorf("the header source %s: %w", s.spec, err)
	}
	return s.c, nil
}

const headersHelp = `usage: beefcat headers [flags]

Asks each header source whether it follows the network, how high it is,
and how long it takes to answer: the sources -headers names, or with none
the one a receiver would find or fall back to.`

// cmdHeaders reports on the header sources.
func cmdHeaders(ctx context.Context, g *global, args []string) (int, error) {
	fs := g.flagSet("headers", headersHelp)
	pos, err := g.parse(fs, args)
	if err != nil {
		return 0, err
	}
	if len(pos) > 0 {
		return 0, usage("headers takes no arguments")
	}
	if err := noLease(fs, "headers"); err != nil {
		return 0, err
	}
	q, err := g.tracker(ctx)
	if err != nil {
		return 0, err
	}
	if failed := report(ctx, g.stdout, q, g.cfg.Network); failed > 0 {
		return exitError, fmt.Errorf("%d of %d header source(s) cannot be used", failed, len(q.list))
	}
	return exitOK, nil
}

// report prints each source and returns how many cannot be used.
func report(ctx context.Context, w io.Writer, q *sources, network string) int {
	failed := 0
	for _, s := range q.list {
		err := s.ready(ctx)
		work := "checked here"
		if !s.works() {
			work = "NOT checked: this dialect gives roots only, taken at its word"
		}
		_, _ = fmt.Fprintf(w, "source   %s\n  dialect  %s\n  work     %s\n", s.spec, s.c.Kind, work)
		if err != nil {
			failed++
			_, _ = fmt.Fprintf(w, "  chain    FAILED: %v\n\n", err)
			continue
		}
		start := time.Now()
		tip, err := s.c.CurrentHeight(ctx)
		if err != nil {
			failed++
			_, _ = fmt.Fprintf(w, "  chain    %s\n  tip      FAILED: %v\n\n", network, err)
			continue
		}
		how := fmt.Sprintf("checked in %s", s.took.Round(time.Millisecond))
		if s.c.Kind == headers.WhatsOnChain {
			how = "named by the source"
		}
		_, _ = fmt.Fprintf(w, "  chain    %s (%s)\n  tip      %d (in %s)\n\n", network, how, tip, time.Since(start).Round(time.Millisecond))
	}
	_, _ = fmt.Fprintf(w, "agree    %d of %d\n", q.agree, len(q.list))
	return failed
}
