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

// behindBy is how far above a source's tip a proof's block may be and
// still be one the source has not reached yet, rather than one that does
// not exist: an hour of blocks. A source further behind than that is not
// one to verify against, and a proof further ahead names no block.
const behindBy = 6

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
		s.err = chainCheck(ctx, s.c, s.network)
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

// rootIs asks a source whether root is the Merkle root at height. Not
// holding a height up to behindBy above its tip is an error (errBehind),
// never a "no": a source one block behind fresh postage must not call it
// forged. A height further above names a block that does not exist, and a
// proof that names one is refused, as a forger cannot then turn a refusal
// into no verdict.
func rootIs(ctx context.Context, t chaintracker.ChainTracker, root *chainhash.Hash, height uint32) (bool, error) {
	ok, err := t.IsValidRootForHeight(ctx, root, height)
	if err != nil || ok {
		return ok, err
	}
	tip, err := t.CurrentHeight(ctx)
	if err != nil {
		return false, fmt.Errorf("it holds no matching root at height %d and did not give its tip: %w", height, err)
	}
	if tip < height && height-tip <= behindBy {
		return false, fmt.Errorf("%w: it is at height %d, and the proof names %d", errBehind, tip, height)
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

// localCandidates are the header services beefcat looks for on this host
// when it is given none: the host's own chain tracker (an overlay host names
// it in OVERLAY_CHAIN_TRACKER_URL), then a header daemon on the usual port.
// Each is read through chaintracks v2 routes under /chaintracks/v2 that
// answer bare values (bcommon's arcade dialect, which a header daemon
// serves), so whole headers come back and their work is checked here; a
// service that answers only roots is not taken without being named.
func localCandidates(getenv func(string) string) []string {
	var out []string
	if v := strings.TrimRight(strings.TrimSpace(getenv(headers.HostSourceEnv)), "/"); v != "" {
		out = append(out, "arcade:"+v)
	}
	out = append(out, "arcade:http://127.0.0.1:8090")
	return out
}

// discover returns the first local header service on this network, or ""
// and why none was taken.
func discover(ctx context.Context, network string, getenv func(string) string) (string, []string) {
	var passed []string
	for _, spec := range localCandidates(getenv) {
		s, err := newSource(spec, network)
		if err != nil {
			continue
		}
		s.c.Timeout = 2 * time.Second
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err = chainCheck(cctx, s.c, network)
		cancel()
		if err == nil {
			return spec, passed
		}
		passed = append(passed, fmt.Sprintf("%s: %v", spec, err))
	}
	return "", passed
}

// tracker is the receiver's header sources, their chain checks started.
func (g *global) tracker(ctx context.Context) (*sources, error) {
	specs, err := g.headerSpecs(ctx)
	if err != nil {
		return nil, err
	}
	q := &sources{found: g.headersDefault && g.found != g.cfg.Headers}
	for _, spec := range specs {
		s, err := newSource(spec, g.cfg.Network)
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
		spec, skipped := discover(ctx, g.cfg.Network, os.Getenv)
		for _, why := range skipped {
			g.say("not using %s", why)
		}
		g.found = g.cfg.Headers
		if spec != "" {
			g.found = spec
		}
	}
	return []string{g.found}, nil
}

// headerClient is the one header source fund, sweep, withdraw, status and
// a send's -max-age use: the first given, held to the chain check.
func (g *global) headerClient(ctx context.Context) (*headers.Client, error) {
	specs, err := g.headerSpecs(ctx)
	if err != nil {
		return nil, err
	}
	s, err := newSource(specs[0], g.cfg.Network)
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
	report(ctx, g.stdout, q, g.cfg.Network)
	if _, _, err := q.tips(ctx); err != nil {
		return exitError, err
	}
	return exitOK, nil
}

func report(ctx context.Context, w io.Writer, q *sources, network string) {
	for _, s := range q.list {
		start := time.Now()
		err := s.ready(ctx)
		el := time.Since(start)
		work := "checked here"
		if !s.works() {
			work = "NOT checked: this dialect gives roots only, taken at its word"
		}
		_, _ = fmt.Fprintf(w, "source   %s\n  dialect  %s\n  work     %s\n", s.spec, s.c.Kind, work)
		if err != nil {
			_, _ = fmt.Fprintf(w, "  chain    FAILED: %v\n\n", err)
			continue
		}
		start = time.Now()
		tip, err := s.c.CurrentHeight(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(w, "  chain    %s\n  tip      FAILED: %v\n\n", network, err)
			continue
		}
		how := fmt.Sprintf("checked in %s", el.Round(time.Millisecond))
		if s.c.Kind == headers.WhatsOnChain {
			how = "named by the source"
		}
		_, _ = fmt.Fprintf(w, "  chain    %s (%s)\n  tip      %d (in %s)\n\n", network, how, tip, time.Since(start).Round(time.Millisecond))
	}
	_, _ = fmt.Fprintf(w, "agree    %d of %d\n", q.agree, len(q.list))
}
