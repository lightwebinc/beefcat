package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/headers"

	"github.com/lightwebinc/borg/borgrec"
	"github.com/lightwebinc/borg/borgtest"
	"github.com/lightwebinc/borg/hostclient"
	borgreader "github.com/lightwebinc/borg/reader"

	"github.com/lightwebinc/beefcat/internal/home"
	"github.com/lightwebinc/beefcat/recv"
)

// partyOf is the borg test party whose key is a beefcat home's identity:
// the test reads the home's own key, which no command ever prints.
func partyOf(t *testing.T, name, h string) borgtest.Party {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(h, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var id struct {
		WIF string `json:"wif"`
	}
	if err := json.Unmarshal(raw, &id); err != nil {
		t.Fatal(err)
	}
	k, err := ec.PrivateKeyFromWif(id.WIF)
	if err != nil {
		t.Fatal(err)
	}
	return borgtest.NewParty(name, k)
}

const later = "2031-01-01T00:00:00Z"

// borgOrg is one organization in a borg test world: a group "Team" whose
// epoch key is wrapped to its members, and the role "sender", bound to
// one key, that holds beefcat/send/ops.
type borgOrg struct {
	w       *borgtest.World
	o       *borgtest.Org
	id      [borgrec.GroupIDLen]byte
	last    [32]byte // the group's last record's commitment
	gseq    uint64
	members [][]byte
	bind    borgrec.Entry
	hosts   []*borgtest.HTTPHost
	// epoch is the current one; began the gseq each epoch began at.
	epoch uint64
	began map[uint64]uint64
	// rotate is the group's own age limit, in blocks.
	rotate uint64
}

var dev = borgtest.Devices[0]

// newBorgOrg mints it with members in epoch 0 and sender bound to the role.
func newBorgOrg(t *testing.T, sender borgtest.Party, members ...borgtest.Party) *borgOrg {
	t.Helper()
	return newBorgOrgRotating(t, 0, sender, members...)
}

// newBorgOrgRotating is newBorgOrg with the group's own age limit.
func newBorgOrgRotating(t *testing.T, rotate uint64, sender borgtest.Party, members ...borgtest.Party) *borgOrg {
	t.Helper()
	w := borgtest.NewWorld()
	b := &borgOrg{w: w, o: borgtest.NewOrg(w, borgtest.Hall, borgtest.Root, "beefcat"), id: borgtest.GroupID("beefcat-team"), began: map[uint64]uint64{}, rotate: rotate}
	o := b.o
	for _, m := range members {
		b.members = append(b.members, m.Pub())
	}
	g0 := o.GroupRecord(b.id, 0, 0, 0, [32]byte{}, nil, b.members, nil)
	g0.RotateEvery = b.rotate
	e0, c0 := o.Group(borgtest.Root, g0)
	grant := o.Grant(borgtest.Root, sender, "member", later, false)
	def := o.Policy(borgtest.Root, borgrec.Policy{Kind: borgrec.KindDefinition, Role: "sender", Permissions: []string{"beefcat/send/ops"}})
	b.bind = o.Policy(borgtest.Root, borgrec.Policy{Kind: borgrec.KindBinding, Role: "sender", To: sender.Pub()})
	o.Mint(borgtest.Signers(borgtest.AllPerms, dev), e0, grant, def, b.bind)
	b.last, b.gseq = c0, 0
	if len(members) > 0 {
		b.release(t, 0, g0.Commitment, members...)
	}
	return b
}

// release wraps epoch e's key to members, in a record of that epoch.
func (b *borgOrg) release(t *testing.T, e uint64, commitment [32]byte, members ...borgtest.Party) {
	t.Helper()
	o := b.o
	wr, err := borgtest.WrapTo(o, borgtest.Root, b.id, e, commitment, o.EpochKey(b.id, e), members...)
	if err != nil {
		t.Fatal(err)
	}
	b.gseq++
	g := o.GroupRecord(b.id, b.gseq, e, b.epochSeq(e), b.last, b.members, nil, nil)
	g.RotateEvery = b.rotate
	g.Wraps = [][32]byte{o.Wrap(borgtest.Root, wr)}
	ent, c := o.Group(borgtest.Root, g)
	o.Step(dev, []borgrec.Entry{ent}, nil)
	b.last = c
	b.sync()
}

func (b *borgOrg) epochSeq(e uint64) uint64 { return b.began[e] }

// remove takes member out: a new epoch, released to those who stay.
func (b *borgOrg) remove(t *testing.T, gone borgtest.Party, stay ...borgtest.Party) {
	t.Helper()
	o := b.o
	b.gseq++
	epoch := b.epoch + 1
	b.began[epoch] = b.gseq
	g := o.GroupRecord(b.id, b.gseq, epoch, b.gseq, b.last, b.members, nil, [][]byte{gone.Pub()})
	g.RotateEvery = b.rotate
	ent, c := o.Group(borgtest.Root, g)
	o.Step(dev, []borgrec.Entry{ent}, nil)
	b.last, b.epoch = c, epoch
	b.members = nil
	for _, m := range stay {
		b.members = append(b.members, m.Pub())
	}
	b.release(t, epoch, g.Commitment, stay...)
}

func (b *borgOrg) sync() {
	for _, h := range b.hosts {
		h.Sync()
	}
}

// serve starts two hosts over the world and points beefcat's borg at it.
func (b *borgOrg) serve(t *testing.T) string {
	t.Helper()
	b.hosts = []*borgtest.HTTPHost{borgtest.NewHTTPHost(b.w), borgtest.NewHTTPHost(b.w)}
	for _, h := range b.hosts {
		t.Cleanup(h.Close)
	}
	b.use(t)
	return b.hosts[0].URL + "," + b.hosts[1].URL
}

// use points beefcat's borg at this world: the hosts named on the command
// line, the world's spends and headers.
func (b *borgOrg) use(t *testing.T) {
	t.Helper()
	old := openBorgBackends
	openBorgBackends = func(_ context.Context, _ *global, bases []string) (*borgBackends, error) {
		return &borgBackends{
			hosts: func(hall string) ([]borgreader.Host, error) {
				return hostclient.Hosts(hall, bases, hostclient.Options{})
			},
			spends:  b.w.Spends(),
			headers: b.w.Headers(),
		}, nil
	}
	t.Cleanup(func() { openBorgBackends = old })
}

func (b *borgOrg) ref(what string) string {
	return "borg:" + b.o.Hall + ":" + hex.EncodeToString(b.o.Origin[:]) + ":" + what
}

// An outsider seals to a group; both members open it; one is removed (a
// new epoch); that one cannot open the next stream, the other can. The
// wraps sit in the seal block like a person's: 80 bytes, no reader named.
func TestGroupSeal(t *testing.T) {
	r := newRig(t, 16)
	alice, _ := r.readerHome()
	bob, _ := r.readerHome()
	carol, _ := r.readerHome()
	pa, pb := partyOf(t, "alice", alice), partyOf(t, "bob", bob)
	b := newBorgOrg(t, partyOf(t, "sender", r.home), pa, pb)
	hosts := b.serve(t)
	team := b.ref("Team")
	ver := func(s []byte, h string, args ...string) (int, []byte, string) {
		return cat(t, s, append([]string{"verify", "-network", "regtest", "-headers", r.url, "-k", r.key, "-home", h, "-group", team, "-borg-hosts", hosts}, args...)...)
	}
	data := random(3000)
	s := r.stream(data, "-to", team, "-borg-hosts", hosts, "-chunk", "1K")
	for _, h := range []string{alice, bob} {
		if code, out, e := ver(s, h); code != 0 || !bytes.Equal(out, data) {
			t.Fatalf("a member: exit %d\n%s", code, e)
		}
	}
	code, out, e := ver(s, carol)
	if out = refused(t, "REFUSED-SEALED", code, out, e); len(out) != 0 {
		t.Fatalf("a stranger read %d bytes", len(out))
	}
	// By its id as well as its name.
	byID := r.stream(data, "-to", b.ref(hex.EncodeToString(b.id[:])), "-borg-hosts", hosts)
	if code, out, e := ver(byID, alice); code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("by id: exit %d\n%s", code, e)
	}

	b.remove(t, pb, pa)
	s2 := r.stream(data, "-to", team, "-borg-hosts", hosts)
	if code, out, e := ver(s2, alice); code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("alice after bob left: exit %d\n%s", code, e)
	}
	code, out, e = ver(s2, bob)
	if out = refused(t, "REFUSED-SEALED", code, out, e); len(out) != 0 {
		t.Fatal("a removed member read the next stream")
	}
	// A stream of the earlier epoch still opens for those it was sealed to.
	for _, h := range []string{alice, bob} {
		if code, out, e := ver(s, h); code != 0 || !bytes.Equal(out, data) {
			t.Fatalf("the earlier stream: exit %d\n%s", code, e)
		}
	}
	// The home kept the highest epoch seen, and the key confirmed for it.
	rec, err := home.LoadGroups(r.home)
	if err != nil {
		t.Fatal(err)
	}
	g, ok := rec.Get(groupKey(b.o.Hall, b.o.Origin, b.id))
	if !ok || g.Epoch != 1 || g.ReceiveEpoch != 1 || g.Receive == "" || g.Name != "Team" {
		t.Fatalf("the home's record: %+v", g)
	}
	// A person and a group on one stream: one wrap each.
	grace, gk := r.readerHome()
	s3 := r.stream(data, "-to", gk+","+team, "-borg-hosts", hosts)
	for _, h := range []string{alice, grace} {
		if code, out, e := ver(s3, h); code != 0 || !bytes.Equal(out, data) {
			t.Fatalf("person and group: exit %d\n%s", code, e)
		}
	}
	// A group takes no bound postage.
	if code, _, e := cat(t, data, "-home", r.home, "-o", filepath.Join(t.TempDir(), "x"), "-bound", "-to", team, "-borg-hosts", hosts); code != exitUsage {
		t.Fatalf("-bound to a group: exit %d\n%s", code, e)
	}
}

// A lookup answering a lower epoch than this home has seen is refused, and
// one that cannot be confirmed stops the send: nothing is spent, unless
// -group-cached takes the key this home last confirmed.
func TestGroupLookupRefusals(t *testing.T) {
	r := newRig(t, 16)
	alice, _ := r.readerHome()
	bob, _ := r.readerHome()
	pa, pb := partyOf(t, "alice", alice), partyOf(t, "bob", bob)
	sender := partyOf(t, "sender", r.home)
	cur := newBorgOrg(t, sender, pa, pb)
	cur.remove(t, pb, pa)
	// The same organization as a source that stopped before bob left.
	stale := newBorgOrg(t, sender, pa, pb)
	if stale.o.Origin != cur.o.Origin {
		t.Fatal("the two worlds hold different organizations")
	}
	curHosts := cur.serve(t)
	team := cur.ref("Team")
	data := random(500)
	out := filepath.Join(t.TempDir(), "s")
	to := team
	send := func(hosts string, extra ...string) (int, string) {
		code, _, e := cat(t, data, append([]string{"-home", r.home, "-o", out, "-to", to, "-borg-hosts", hosts}, extra...)...)
		return code, e
	}
	if code, e := send(curHosts); code != 0 {
		t.Fatalf("exit %d\n%s", code, e)
	}
	left := r.postageLeft(r.home)

	staleHosts := stale.serve(t)
	if code, e := send(staleHosts); code != exitError || !strings.Contains(e, "behind") || !strings.Contains(e, "Nothing was sent") {
		t.Fatalf("a lower epoch: exit %d\n%s", code, e)
	}
	// Unconfirmable: the hosts are gone.
	for _, h := range stale.hosts {
		h.Close()
	}
	if code, e := send(staleHosts); code != exitError || !strings.Contains(e, "could not be confirmed") {
		t.Fatalf("no hosts: exit %d\n%s", code, e)
	}
	if got := r.postageLeft(r.home); got != left {
		t.Fatalf("postage spent on a send that stopped: %s, was %s", got, left)
	}
	// The explicit override names the group by its id, and seals to
	// epoch 1's key, which alice opens.
	if code, e := send(staleHosts, "-group-cached"); code != exitUsage || !strings.Contains(e, "by its id") {
		t.Fatalf("-group-cached by name: exit %d\n%s", code, e)
	}
	to = cur.ref(hex.EncodeToString(cur.id[:]))
	code, e := send(staleHosts, "-group-cached")
	if code != 0 || !strings.Contains(e, "-group-cached") {
		t.Fatalf("-group-cached: exit %d\n%s", code, e)
	}
	cur.use(t)
	s, _ := os.ReadFile(out)
	ver := func(h string) (int, []byte, string) {
		return cat(t, s, "verify", "-network", "regtest", "-headers", r.url, "-k", r.key, "-home", h, "-group", team, "-borg-hosts", curHosts)
	}
	if code, got, e := ver(alice); code != 0 || !bytes.Equal(got, data) {
		t.Fatalf("alice: exit %d\n%s", code, e)
	}
	if code, got, e := ver(bob); code != exitUntrusted || len(got) != 0 {
		t.Fatalf("bob: exit %d\n%s", code, e)
	}
	// The age limit: epoch 1 began two blocks below the tip.
	cur.o.Step(dev, nil, nil)
	cur.sync()
	if code, e := send(curHosts, "-group-max-age", "1"); code != exitError || !strings.Contains(e, "age limit") {
		t.Fatalf("past the age limit: exit %d\n%s", code, e)
	}
}

// Who may send, through borg: a holder of beefcat/send/ops verifies, and a
// revoked permission is refused once the receiver's freshness runs out.
// A lookup that fails with no allow recent enough to stand on is no
// verdict.
func TestBorgSenders(t *testing.T) {
	r := newRig(t, 16)
	b := newBorgOrg(t, partyOf(t, "sender", r.home))
	hosts := b.serve(t)
	perm := b.ref("beefcat/send/ops")
	s := r.stream(random(100))
	ver := func(extra ...string) (int, []byte, string) {
		return cat(t, s, append([]string{"verify", "-network", "regtest", "-headers", r.url, "-k", perm, "-borg-hosts", hosts}, extra...)...)
	}
	if code, _, e := ver(); code != 0 || strings.Contains(e, "NOT PINNED") {
		t.Fatalf("a holder: exit %d\n%s", code, e)
	}
	other := r.newHome(2)
	so := r.stream(random(100), "-home", other)
	code, out, e := cat(t, so, "verify", "-network", "regtest", "-headers", r.url, "-k", perm, "-borg-hosts", hosts)
	refused(t, "REFUSED-UNTRUSTED", code, out, e)
	if code, _, e := cat(t, so, "verify", "-network", "regtest", "-headers", r.url, "-k", perm+","+r.identity(other), "-borg-hosts", hosts); code != 0 {
		t.Fatalf("a pinned key beside the permission: exit %d\n%s", code, e)
	}
	if code, _, e := ver("-k", "borg:"+b.o.Hall+":"+hex.EncodeToString(b.o.Origin[:])+":beefcat/send/*"); code != exitUsage {
		t.Fatalf("a wildcard: exit %d\n%s", code, e)
	}

	// Within one receiver: allowed, revoked, refused once -borg-fresh
	// has run out, and not before.
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	oldClock := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = oldClock })
	g := &global{stderr: os.Stderr, quiet: true}
	pr, err := parseBorgPermission(perm)
	if err != nil {
		t.Fatal(err)
	}
	c, err := g.borg(context.Background(), borgFlags{hosts: splitSpecs(hosts), fresh: time.Minute, stale: 0}, nil)
	if err != nil {
		t.Fatal(err)
	}
	may := senders{perms: []borgRef{pr}, c: c, say: g.warn}
	var id [33]byte
	k, _ := parseKey(r.key)
	id = k
	ctx := context.Background()
	if ok, err := may.May(ctx, id); !ok || err != nil {
		t.Fatalf("allowed: %v %v", ok, err)
	}
	b.o.Step(dev, nil, []borgrec.Entry{b.bind})
	b.sync()
	now = now.Add(30 * time.Second)
	if ok, _ := may.May(ctx, id); !ok {
		t.Fatal("refused before the freshness ran out: the answer is reused for -borg-fresh")
	}
	now = now.Add(31 * time.Second)
	if ok, err := may.May(ctx, id); ok || err != nil {
		t.Fatalf("revoked: %v %v", ok, err)
	}
	// And a fresh receiver refuses at once.
	code, out, e = ver()
	refused(t, "REFUSED-UNTRUSTED", code, out, e)

	// No hosts: no verdict, exit 1.
	for _, h := range b.hosts {
		h.Close()
	}
	if code, out, e := ver(); code != exitError || len(out) != 0 {
		t.Fatalf("borg unreadable: exit %d\n%s", code, e)
	}
}

// An allow stands through reads that fail for -borg-stale, and no longer:
// then the lookup has no usable recent answer, and that is no verdict.
func TestBorgStaleAllow(t *testing.T) {
	r := newRig(t, 2)
	b := newBorgOrg(t, partyOf(t, "sender", r.home))
	hosts := b.serve(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	oldClock := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = oldClock })
	g := &global{stderr: os.Stderr, quiet: true}
	c, err := g.borg(context.Background(), borgFlags{hosts: splitSpecs(hosts), fresh: time.Minute, stale: 10 * time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr, _ := parseBorgPermission(b.ref("beefcat/send/ops"))
	var may recv.Senders = senders{perms: []borgRef{pr}, c: c, say: g.warn}
	id, _ := parseKey(r.key)
	ctx := context.Background()
	if ok, err := may.May(ctx, id); !ok || err != nil {
		t.Fatalf("allowed: %v %v", ok, err)
	}
	for _, h := range b.hosts {
		h.Close()
	}
	now = now.Add(2 * time.Minute)
	if ok, err := may.May(ctx, id); !ok || err != nil {
		t.Fatalf("within -borg-stale: %v %v", ok, err)
	}
	now = now.Add(10 * time.Minute)
	if ok, err := may.May(ctx, id); ok || err == nil {
		t.Fatalf("past -borg-stale: %v %v", ok, err)
	}
}

// revokeAfter is a receiver's Senders that, after its first answer,
// revokes the permission in borg and moves the clock past the freshness:
// what a long stream sees when its sender loses its permission midway.
type revokeAfter struct {
	inner  recv.Senders
	revoke func()
	calls  *int
}

func (r revokeAfter) May(ctx context.Context, id [33]byte) (bool, error) {
	ok, err := r.inner.May(ctx, id)
	*r.calls++
	if *r.calls == 1 {
		r.revoke()
	}
	return ok, err
}

// A permission revoked during one stream is refused from the first
// carrier checked after -borg-fresh; what was accepted before stays
// written.
func TestBorgRevokedMidStream(t *testing.T) {
	r := newRig(t, 16)
	b := newBorgOrg(t, partyOf(t, "sender", r.home))
	hosts := b.serve(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	oldClock := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = oldClock })
	g := &global{stderr: os.Stderr, quiet: true}
	c, err := g.borg(context.Background(), borgFlags{hosts: splitSpecs(hosts), fresh: time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr, _ := parseBorgPermission(b.ref("beefcat/send/ops"))
	calls := 0
	o := recv.Options{
		Senders: revokeAfter{inner: senders{perms: []borgRef{pr}, c: c, say: g.warn}, calls: &calls, revoke: func() {
			b.o.Step(dev, nil, []borgrec.Entry{b.bind})
			b.sync()
			now = now.Add(61 * time.Second)
		}},
		SendersFresh: time.Minute, Now: clock, Workers: 1,
	}
	hc, err := headers.NewSource(r.url)
	if err != nil {
		t.Fatal(err)
	}
	o.Headers = hc
	data := random(3000)
	var out bytes.Buffer
	_, err = recv.Receive(context.Background(), bytes.NewReader(r.stream(data, "-chunk", "1000")), &out, o)
	var ref *recv.Refusal
	if !errors.As(err, &ref) || ref.Code != recv.RefusedUntrusted || ref.Carrier != 1 {
		t.Fatalf("want REFUSED-UNTRUSTED at carrier 1: %v", err)
	}
	if !bytes.Equal(out.Bytes(), data[:1000]) {
		t.Fatalf("wrote %d bytes, want the first carrier's 1000", out.Len())
	}
	// A list of keys asks once, and the freshness asks no more of it.
	calls = 0
	keys := recv.Keys{}
	k, _ := parseKey(r.key)
	keys = append(keys, k)
	o = recv.Options{Headers: hc, Senders: revokeAfter{inner: keys, calls: &calls, revoke: func() {}}}
	out.Reset()
	if _, err := recv.Receive(context.Background(), bytes.NewReader(r.stream(data, "-chunk", "1000")), &out, o); err != nil || calls != 1 {
		t.Fatalf("keys: %d calls: %v", calls, err)
	}
}

// -group-cached holds the cached key to the organization's own age limit
// as the confirmed lookup recorded it, and a record written without it to
// -group-max-age alone.
func TestGroupCachedRotateEvery(t *testing.T) {
	r := newRig(t, 16)
	alice, _ := r.readerHome()
	b := newBorgOrgRotating(t, 3, partyOf(t, "sender", r.home), partyOf(t, "alice", alice))
	hosts := b.serve(t)
	to := b.ref(hex.EncodeToString(b.id[:]))
	send := func(extra ...string) (int, string) {
		code, _, e := cat(t, random(100), append([]string{"-home", r.home, "-o", filepath.Join(t.TempDir(), "s"), "-to", to, "-borg-hosts", hosts}, extra...)...)
		return code, e
	}
	if code, e := send(); code != 0 {
		t.Fatalf("exit %d\n%s", code, e)
	}
	rec, err := home.LoadGroups(r.home)
	if err != nil {
		t.Fatal(err)
	}
	key := groupKey(b.o.Hall, b.o.Origin, b.id)
	if g, _ := rec.Get(key); g.RotateEvery == nil || *g.RotateEvery != 3 {
		t.Fatalf("the home did not record the organization's limit: %+v", g)
	}
	for range 3 {
		b.o.Step(dev, nil, nil)
	}
	for _, h := range b.hosts {
		h.Close()
	}
	if code, e := send("-group-cached"); code != exitError || !strings.Contains(e, "organization's own limit") {
		t.Fatalf("past the organization's limit: exit %d\n%s", code, e)
	}
	// A record from before the field: -group-max-age alone.
	path := filepath.Join(r.home, "groups.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]map[string]map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc["groups"][key], "rotate_every")
	raw, _ = json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, e := send("-group-cached"); code != 0 {
		t.Fatalf("an old record: exit %d\n%s", code, e)
	}
}

// A contested organization (an unmined spend of its tip's token) and a
// halted one let no one send (Strict).
func TestBorgSendersStrict(t *testing.T) {
	r := newRig(t, 4)
	b := newBorgOrg(t, partyOf(t, "sender", r.home))
	hosts := b.serve(t)
	s := r.stream(random(100))
	ver := func() (int, []byte, string) {
		return cat(t, s, "verify", "-network", "regtest", "-headers", r.url, "-k", b.ref("beefcat/send/ops"), "-borg-hosts", hosts)
	}
	if code, _, e := ver(); code != 0 {
		t.Fatalf("live: exit %d\n%s", code, e)
	}
	b.w.Unmined(borgrec.Outpoint(b.o.Tip(), borgrec.VoutToken))
	code, out, e := ver()
	refused(t, "REFUSED-UNTRUSTED", code, out, e)

	// Halted: the spender is no token, which a borg host does not hold,
	// so the world's own host answers it here.
	h := newBorgOrg(t, partyOf(t, "sender", r.home))
	h.o.Halt(dev)
	old := openBorgBackends
	openBorgBackends = func(context.Context, *global, []string) (*borgBackends, error) {
		return &borgBackends{
			hosts:   func(string) ([]borgreader.Host, error) { return []borgreader.Host{h.w.Host()}, nil },
			spends:  h.w.Spends(),
			headers: h.w.Headers(),
		}, nil
	}
	t.Cleanup(func() { openBorgBackends = old })
	code, out, e = ver()
	refused(t, "REFUSED-UNTRUSTED", code, out, e)
}

// A group named by name, where another group cannot be read, is refused:
// the name might be that group's too. By its id it is found.
func TestGroupNameWithAnUnreadableGroup(t *testing.T) {
	r := newRig(t, 8)
	alice, _ := r.readerHome()
	b := newBorgOrg(t, partyOf(t, "sender", r.home), partyOf(t, "alice", alice))
	other := borgtest.GroupID("beefcat-other")
	g := b.o.GroupRecord(other, 0, 0, 0, [32]byte{}, nil, [][]byte{partyOf(t, "alice", alice).Pub()}, nil)
	g.Name = "Other"
	ent, c := b.o.Group(borgtest.Root, g)
	b.o.Step(dev, []borgrec.Entry{ent}, nil)
	b.w.HideCarrier(c)
	hosts := b.serve(t)
	send := func(to string) (int, string) {
		code, _, e := cat(t, random(100), "-home", r.home, "-o", filepath.Join(t.TempDir(), "s"), "-to", to, "-borg-hosts", hosts)
		return code, e
	}
	if code, e := send(b.ref("Team")); code != exitError || !strings.Contains(e, "name it by its id") {
		t.Fatalf("by name: exit %d\n%s", code, e)
	}
	if code, e := send(b.ref(hex.EncodeToString(b.id[:]))); code != 0 {
		t.Fatalf("by id: exit %d\n%s", code, e)
	}
}
