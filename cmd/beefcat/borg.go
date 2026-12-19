package main

// This is the one file that imports borg. beefcat's formats never name it:
// to the rest of beefcat a borg permission is one more answer to "may this
// identity send here?" (recv.Senders), a borg group is one more reader
// (seal.Group), and a member opens a group's wrap by handing it to the
// borg client here, which gives back the stream key and nothing else.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/groupseal"
	"github.com/lightwebinc/bcommon/nodeapi"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/enforce"
	"github.com/lightwebinc/borg/hostclient"
	"github.com/lightwebinc/borg/nodespend"
	borgreader "github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/beefcat/internal/home"
	"github.com/lightwebinc/beefcat/recv"
	"github.com/lightwebinc/beefcat/seal"
	"github.com/lightwebinc/beefcat/wire"
)

// borgPrefix opens a borg name on the command line:
// borg:HALL:ORIGIN:PERMISSION for -k, borg:HALL:ORIGIN:GROUP for -to and
// -group.
const borgPrefix = "borg:"

func isBorg(s string) bool { return strings.HasPrefix(strings.TrimSpace(s), borgPrefix) }

// borgRef is an organization, [hall, origin], and what is named in it: a
// permission, or a group by its id (32 hex digits) or its name.
type borgRef struct {
	hall   string
	origin [borgrec.OriginLen]byte
	what   string
}

func (r borgRef) String() string {
	return borgPrefix + r.hall + ":" + hex.EncodeToString(r.origin[:]) + ":" + r.what
}

// parseBorgRef reads borg:HALL:ORIGIN:WHAT, the origin in 72 hex digits as
// borg prints it.
func parseBorgRef(s string) (borgRef, error) {
	var r borgRef
	parts := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(s), borgPrefix), ":", 3)
	if len(parts) != 3 || parts[2] == "" {
		return r, fmt.Errorf("%q: want borg:HALL:ORIGIN:NAME", s)
	}
	r.hall, r.what = parts[0], parts[2]
	if err := borgrec.CheckHall(r.hall); err != nil {
		return r, fmt.Errorf("%q: hall: %v", s, err)
	}
	b, err := hex.DecodeString(parts[1])
	if err != nil || len(b) != borgrec.OriginLen {
		return r, fmt.Errorf("%q: the origin is %d hex digits", s, 2*borgrec.OriginLen)
	}
	copy(r.origin[:], b)
	return r, nil
}

// parseBorgPermission is -k borg:HALL:ORIGIN:PERMISSION: a full
// permission, no wildcard (beefcat/send/NAME, say).
func parseBorgPermission(s string) (borgRef, error) {
	r, err := parseBorgRef(s)
	if err != nil {
		return r, err
	}
	if _, err := borgrec.Asked(r.what); err != nil {
		return r, fmt.Errorf("%q: permission %q: %v", s, r.what, err)
	}
	return r, nil
}

// parseBorgGroup is -to or -group borg:HALL:ORIGIN:GROUP.
func parseBorgGroup(s string) (borgRef, error) {
	r, err := parseBorgRef(s)
	if err != nil {
		return r, err
	}
	if strings.Contains(r.what, ":") {
		return r, fmt.Errorf("%q: a group is an id or a name, with no colon", s)
	}
	return r, nil
}

// borgBackends is what a borg reader asks of the outside: the hosts of a
// hall (trusted for nothing), a spend source and the reader's own headers.
type borgBackends struct {
	hosts   func(hall string) ([]borgreader.Host, error)
	spends  borgreader.Spends
	headers borgreader.Headers
}

// openBorgBackends makes them from the run's settings: -borg-hosts, the
// chain view (-chain) and the header sources (-headers). Tests replace it.
var openBorgBackends = func(ctx context.Context, g *global, bases []string) (*borgBackends, error) {
	if len(bases) == 0 {
		return nil, usage("a borg name needs the hall's hosts: -borg-hosts URL, two or more")
	}
	q, err := g.tracker(ctx)
	if err != nil {
		return nil, err
	}
	if err := q.usable(ctx); err != nil {
		return nil, err
	}
	// One host is taken when it is all that was given, as one header
	// source is: a host is trusted for nothing, and one that withholds
	// can only leave a read unverified.
	clients, err := hostclient.Clients(bases, hostclient.Options{Min: min(hostclient.MinHosts, len(bases))})
	if err != nil {
		return nil, usage("-borg-hosts: %v", err)
	}
	chain, err := g.chain(q)
	if err != nil {
		return nil, err
	}
	// "Unspent" names a block: the chain view's own best one when it is a
	// node's asset API, else the lowest tip of the header sources, which
	// a lagging source cannot make fresher than it is.
	var tip nodespend.Tip = nodespend.TipFunc(func(ctx context.Context) (chainhash.Hash, uint32, error) {
		lo, _, err := q.TipRange(ctx)
		if err != nil {
			return chainhash.Hash{}, 0, err
		}
		h, err := q.HashAt(ctx, lo)
		return h, lo, err
	})
	if a, ok := chain.Spends.(*nodeapi.Asset); ok {
		tip = nodespend.AssetTip(a)
	}
	src := &nodespend.Source{Spends: chain, Tip: tip, Proofs: chain}
	if len(chain.Tx) > 0 {
		src.Tx = chain
	}
	return &borgBackends{
		hosts: func(hall string) ([]borgreader.Host, error) {
			hs := make([]borgreader.Host, len(clients))
			for i, c := range clients {
				hs[i] = c.ForHall(hall)
			}
			return hs, nil
		},
		spends:  nodespend.Spenders{src},
		headers: q,
	}, nil
}

// borgClient reads organizations for one run: a reader per hall, sharing
// one memory, and a decider per hall for -k permissions.
type borgClient struct {
	b   *borgBackends
	mem borgreader.Memory
	// groups, set on a sender, is the home's record of groups.
	groups *home.Groups
	// fresh and stale are -borg-fresh and -borg-stale.
	fresh, stale time.Duration
	now          func() time.Time

	mu      sync.Mutex
	readers map[string]*borgreader.Reader
	dec     map[string]*enforce.Decider
}

// borg is the run's borg client, made on first use. groups, when set, is
// the sender's home's record: what it has seen of each group is kept
// there, so a lookup can never answer below it, across runs too.
func (g *global) borg(ctx context.Context, bf borgFlags, groups *home.Groups) (*borgClient, error) {
	if g.borgc != nil {
		return g.borgc, nil
	}
	b, err := openBorgBackends(ctx, g, bf.hosts)
	if err != nil {
		return nil, err
	}
	c := &borgClient{b: b, groups: groups, fresh: bf.fresh, stale: bf.stale, now: clock,
		readers: map[string]*borgreader.Reader{}, dec: map[string]*enforce.Decider{}}
	c.mem = borgreader.NewMemMemory()
	if groups != nil {
		c.mem = groupMemory{MemMemory: borgreader.NewMemMemory(), g: groups}
	}
	g.borgc = c
	return c, nil
}

func (c *borgClient) reader(hall string) (*borgreader.Reader, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.readers[hall]; ok {
		return r, nil
	}
	hs, err := c.b.hosts(hall)
	if err != nil {
		return nil, err
	}
	r := &borgreader.Reader{Hosts: hs, Spends: c.b.spends, Headers: c.b.headers, Memory: c.mem, Now: c.now}
	c.readers[hall] = r
	return r, nil
}

func (c *borgClient) decider(hall string) (*enforce.Decider, error) {
	r, err := c.reader(hall)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if d, ok := c.dec[hall]; ok {
		return d, nil
	}
	// Strict: a halted organization, or one whose tip has an unmined
	// spend (contested), lets no one send.
	d := &enforce.Decider{Reader: r, Strict: true, AllowFor: c.fresh, DenyFor: min(c.fresh, enforce.DefaultDenyFor), StaleFor: c.stale, Now: c.now}
	c.dec[hall] = d
	return d, nil
}

// groupKey names a group in the home's record.
func groupKey(hall string, origin [borgrec.OriginLen]byte, id [borgrec.GroupIDLen]byte) string {
	return hall + ":" + hex.EncodeToString(origin[:]) + ":" + hex.EncodeToString(id[:])
}

// groupMemory is a reader's memory whose groups part is the sender's home:
// the highest gseq and epoch seen of each group survive the run (plan rule
// 2a). The walks it holds and the recovery answers are the run's own.
type groupMemory struct {
	*borgreader.MemMemory
	g *home.Groups
}

func (m groupMemory) Seen(hall string, origin [borgrec.OriginLen]byte, group [borgrec.GroupIDLen]byte) (uint64, uint64, bool) {
	r, ok := m.g.Get(groupKey(hall, origin, group))
	return r.Gseq, r.Epoch, ok
}

func (m groupMemory) See(hall string, origin [borgrec.OriginLen]byte, group [borgrec.GroupIDLen]byte, gseq, epoch uint64) error {
	return m.g.Update(groupKey(hall, origin, group), func(r *home.Group) { r.Gseq, r.Epoch = gseq, epoch })
}

// senders is who may send here: the -k keys, then each -k permission.
type senders struct {
	keys  recv.Keys
	perms []borgRef
	c     *borgClient
	say   func(format string, args ...any)
}

// May is yes for a pinned key or a holder of any permission named. A
// permission whose organization cannot be read, with no allow recent
// enough to stand on (-borg-stale), makes it no verdict, unless another
// says yes.
func (s senders) May(ctx context.Context, id [33]byte) (bool, error) {
	if ok, _ := s.keys.May(ctx, id); ok {
		return true, nil
	}
	var errs []error
	for _, p := range s.perms {
		d, err := s.c.decider(p.hall)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ok, err := d.Allows(ctx, p.hall, p.origin, id[:], p.what)
		if ok {
			if errors.Is(err, enforce.ErrStale) {
				s.say("borg: %s could not be read; %x was allowed by it within -borg-stale, and that allow stands: %v", p, id, err)
			}
			return true, nil
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p, err))
		}
	}
	if len(errs) > 0 {
		return false, fmt.Errorf("borg gave no answer: %w", errors.Join(errs...))
	}
	return false, nil
}

// groupIDHex reads a group named by its id, 32 hex digits.
func groupIDHex(what string) ([borgrec.GroupIDLen]byte, bool) {
	var id [borgrec.GroupIDLen]byte
	b, err := hex.DecodeString(what)
	if err != nil || len(b) != borgrec.GroupIDLen {
		return id, false
	}
	copy(id[:], b)
	return id, true
}

// groupID is the group named in org: its id in hex, or the one group whose
// records carry that name.
func groupID(ctx context.Context, org *borgreader.Org, what string) ([borgrec.GroupIDLen]byte, string, error) {
	if id, ok := groupIDHex(what); ok {
		st, err := org.Group(ctx, id)
		if err != nil {
			return id, "", err
		}
		return id, st.Tip.Name, nil
	}
	var id [borgrec.GroupIDLen]byte
	ids, err := org.GroupIDs()
	if err != nil {
		return id, "", err
	}
	found := 0
	var errs []error
	for _, x := range ids {
		st, err := org.Group(ctx, x)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if st.Tip.Name == what {
			id = x
			found++
		}
	}
	switch {
	case len(errs) > 0:
		// A group that could not be read may carry the name too.
		return id, "", fmt.Errorf("%d group(s) could not be read, so the name %q does not name one group for certain: name it by its id: %w", len(errs), what, errors.Join(errs...))
	case found == 1:
		return id, what, nil
	case found > 1:
		return id, "", fmt.Errorf("%d groups are named %q: name it by its id", found, what)
	}
	return id, "", fmt.Errorf("the organization has no group named %q", what)
}

// errGroupAge is a group key past the age limit: never sealed to.
var errGroupAge = errors.New("the group's current key is past its age limit")

// receiving is a sender's lookup of a group's current receiving key (plan
// rules 2, 2a and 4): read from the organization's chain through the
// run's own header sources, refused when its epoch began more than maxAge
// blocks below the tip (or the organization's own limit), refused when it
// answers below the highest epoch this home has seen. A lookup that
// cannot be confirmed stops the send, unless cached: then the key this
// home last confirmed for the group's highest epoch is used, if it is
// still within the age limit.
func (c *borgClient) receiving(ctx context.Context, ref borgRef, maxAge uint32, cached bool, say func(string, ...any)) (seal.Group, error) {
	g, err := c.lookup(ctx, ref, maxAge)
	if err == nil || errors.Is(err, errGroupAge) {
		return g, err
	}
	if !cached {
		return g, fmt.Errorf("%s: the group's current key could not be confirmed on its chain: %w. Nothing was sent. -group-cached, with the group named by its id, seals to the key this home last confirmed", ref, err)
	}
	k, r, ok := c.cachedKey(ref)
	if !ok {
		return g, fmt.Errorf("%s: the group's current key could not be confirmed (%w), and this home has confirmed no key of its highest epoch to fall back on. Nothing was sent", ref, err)
	}
	tip, terr := c.b.headers.CurrentHeight(ctx)
	if terr != nil {
		return g, fmt.Errorf("%s: the group's current key could not be confirmed (%w), and the header sources gave no tip to hold the last confirmed key to its age limit: %v. Nothing was sent", ref, err, terr)
	}
	// The limit is the smaller of -group-max-age and the organization's
	// own, as the confirmed lookup read it. The epoch's beginning was
	// confirmed on the chain; a tip below it is a source behind that
	// block, which makes the key no older.
	limit, by := uint64(maxAge), "-group-max-age"
	if r.RotateEvery != nil && *r.RotateEvery > 0 && (limit == 0 || *r.RotateEvery < limit) {
		limit, by = *r.RotateEvery, "the organization's own limit"
	}
	if age := tip - min(tip, r.Began); limit > 0 && uint64(age) > limit {
		return g, fmt.Errorf("%w: %s epoch %d began at height %d, %d block(s) below tip %d, and the limit is %d (%s); its current key could not be confirmed either: %v", errGroupAge, ref, r.ReceiveEpoch, r.Began, age, tip, limit, by, err)
	}
	pub, perr := hex.DecodeString(r.Receive)
	key, kerr := ec.PublicKeyFromBytes(pub)
	if perr != nil || kerr != nil {
		return g, fmt.Errorf("%s: the home's record of the group holds no usable key", ref)
	}
	id, _ := groupIDHex(k[strings.LastIndex(k, ":")+1:])
	gc := groupseal.Context{Hall: ref.hall, Origin: ref.origin, Group: id, Epoch: uint32(r.ReceiveEpoch)} //nolint:gosec // borg bounds epochs to 32 bits
	say("WARNING: %s could not be confirmed (%v); sealing to the key of epoch %d this home confirmed at %s, as -group-cached asks. A member removed since then may open this stream", ref, err, r.ReceiveEpoch, r.Confirmed.Format(time.RFC3339))
	return seal.Group{Key: key, Context: gc}, nil
}

// cachedKey is the home's record of the group ref names, when it holds the
// key of the highest epoch seen.
func (c *borgClient) cachedKey(ref borgRef) (string, home.Group, bool) {
	if c.groups == nil {
		return "", home.Group{}, false
	}
	id, ok := groupIDHex(ref.what)
	if !ok {
		return "", home.Group{}, false
	}
	k := groupKey(ref.hall, ref.origin, id)
	r, ok := c.groups.Get(k)
	if !ok || r.Receive == "" || r.ReceiveEpoch != r.Epoch {
		return "", home.Group{}, false
	}
	return k, r, true
}

func (c *borgClient) lookup(ctx context.Context, ref borgRef, maxAge uint32) (seal.Group, error) {
	var out seal.Group
	r, err := c.reader(ref.hall)
	if err != nil {
		return out, err
	}
	org, err := r.Read(ctx, ref.hall, ref.origin)
	if err != nil {
		return out, err
	}
	id, name, err := groupID(ctx, org, ref.what)
	if err != nil {
		return out, err
	}
	rc, err := org.Receiving(ctx, id)
	if errors.Is(err, borgreader.ErrEpochAge) {
		return out, fmt.Errorf("%w: %s: %v (the organization's own limit)", errGroupAge, ref, err)
	}
	if err != nil {
		return out, err
	}
	if rc.Epoch > borgrec.MaxEpoch {
		return out, fmt.Errorf("%s: epoch %d out of range", ref, rc.Epoch)
	}
	began, ok := org.Began(id, rc.Epoch)
	switch {
	case !ok:
		return out, fmt.Errorf("%w: %s epoch %d: when it began is not on the path this read verified", errGroupAge, ref, rc.Epoch)
	case maxAge > 0 && (org.TipHeight < began || org.TipHeight-began > maxAge):
		return out, fmt.Errorf("%w: %s epoch %d began at height %d, %d block(s) below tip %d, and the limit is %d (-group-max-age): the organization has not rotated its key", errGroupAge, ref, rc.Epoch, began, org.TipHeight-began, org.TipHeight, maxAge)
	}
	if c.groups != nil {
		st, err := org.Group(ctx, id)
		if err != nil {
			return out, err
		}
		rotate := st.Tip.RotateEvery
		key := hex.EncodeToString(rc.Key.Compressed())
		err = c.groups.Update(groupKey(ref.hall, ref.origin, id), func(g *home.Group) {
			g.Name, g.Epoch = name, rc.Epoch
			g.Receive, g.ReceiveEpoch, g.Began, g.Confirmed = key, rc.Epoch, began, c.now()
			g.RotateEvery = &rotate
		})
		if err != nil {
			return out, fmt.Errorf("recording the group in the home: %w", err)
		}
	}
	out.Key = rc.Key
	out.Context = groupseal.Context{Hall: ref.hall, Origin: ref.origin, Group: id, Epoch: uint32(rc.Epoch)} //nolint:gosec // checked above
	return out, nil
}

// openGroups is a member's borg client: for each group named, it opens the
// epoch keys this member holds, the current epoch first and then earlier
// ones (an earlier one only when a current record releases it to the
// member), derives each epoch's receiving key and tries it on the group
// wraps. It returns the stream key of the first that opens and drops the
// epoch keys: they never leave this function. seal.ErrNotForYou is no
// wrap opening for any group; another error is no verdict.
func (c *borgClient) openGroups(ctx context.Context, w wallet.Interface, groups []borgRef, sender [33]byte, stream [16]byte, b wire.SealBlock) (*seal.Key, error) {
	me, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "beefcat")
	if err != nil {
		return nil, fmt.Errorf("the reader's wallet did not answer: %w", err)
	}
	aad := seal.GroupAAD(sender, stream)
	var errs []error
	for _, ref := range groups {
		k, err := c.openGroup(ctx, w, me.PublicKey.Compressed(), ref, aad, b)
		if err == nil {
			return k, nil
		}
		if !errors.Is(err, seal.ErrNotForYou) {
			errs = append(errs, fmt.Errorf("%s: %w", ref, err))
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return nil, seal.ErrNotForYou
}

// maxEpochsBack bounds how many earlier epochs a member tries.
const maxEpochsBack = 16

func (c *borgClient) openGroup(ctx context.Context, w wallet.Interface, me []byte, ref borgRef, aad []byte, b wire.SealBlock) (*seal.Key, error) {
	r, err := c.reader(ref.hall)
	if err != nil {
		return nil, err
	}
	org, err := r.Read(ctx, ref.hall, ref.origin)
	if err != nil {
		return nil, err
	}
	id, _, err := groupID(ctx, org, ref.what)
	if err != nil {
		return nil, err
	}
	st, err := org.Group(ctx, id)
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < maxEpochsBack && i <= st.Tip.Epoch; i++ {
		e := st.Tip.Epoch - i
		op, err := org.Open(ctx, w, me, id, e)
		switch {
		case errors.Is(err, borgreader.ErrNoWrap), errors.Is(err, borgreader.ErrNoEpoch):
			continue
		case err != nil:
			return nil, err
		}
		k, err := tryEpoch(op, ref, id, e, aad, b)
		if err == nil {
			return k, nil
		}
	}
	return nil, seal.ErrNotForYou
}

// tryEpoch tries one opened epoch on every wrap, and forgets its keys.
func tryEpoch(op *borgreader.Opened, ref borgRef, id [borgrec.GroupIDLen]byte, e uint64, aad []byte, b wire.SealBlock) (*seal.Key, error) {
	defer func() {
		clear(op.Key[:])
		seal.Zero(op.Receiving)
	}()
	gc := groupseal.Context{Hall: ref.hall, Origin: ref.origin, Group: id, Epoch: uint32(e)} //nolint:gosec // borg bounds epochs to 32 bits
	for _, wrap := range b.Wraps {
		pt, err := groupseal.Open(op.Receiving, gc, aad, wrap)
		if err != nil {
			continue
		}
		k, err := seal.FromGroup(pt, b)
		clear(pt)
		if err == nil {
			return k, nil
		}
	}
	return nil, seal.ErrNotForYou
}

// HashAt is the hash of the block at height, from the header sources that
// serve header fields: as many as must agree give the same one, and none
// another. A source with roots only cannot name a block, so it gives none.
func (q *sources) HashAt(ctx context.Context, height uint32) (chainhash.Hash, error) {
	type hashAnswer struct {
		h   chainhash.Hash
		err error
	}
	out := make([]hashAnswer, len(q.list))
	var wg sync.WaitGroup
	for i, s := range q.list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.ready(ctx); err != nil {
				out[i].err = err
				return
			}
			if !s.works() {
				out[i].err = errors.New("it serves roots only, no header to name a block by")
				return
			}
			hd, err := s.c.HeaderAt(ctx, height)
			if err != nil {
				out[i].err = err
				return
			}
			out[i].h = hd.Hash
		}()
	}
	wg.Wait()
	var got *chainhash.Hash
	n := 0
	var why []string
	for i, a := range out {
		if a.err != nil {
			why = append(why, fmt.Sprintf("%s: %v", q.list[i].spec, a.err))
			continue
		}
		if got != nil && !got.IsEqual(&a.h) {
			return chainhash.Hash{}, fmt.Errorf("the header sources disagree about the block at height %d", height)
		}
		h := a.h
		got = &h
		n++
	}
	if got == nil || n < q.agree {
		return chainhash.Hash{}, fmt.Errorf("%d header source(s) named the block at height %d and %d must: %s", n, height, q.agree, strings.Join(why, "; "))
	}
	return *got, nil
}
