package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/mint"

	"github.com/lightwebinc/beefcat/internal/home"
	"github.com/lightwebinc/beefcat/send"
	"github.com/lightwebinc/beefcat/wire"
)

func (r *rig) fundTo(h, reader string, n int) {
	r.t.Helper()
	r.wallet()
	code, o, e := cat(r.t, nil, "fund", "-home", h, "-n", strconv.Itoa(n), "-to", reader, "-wallet", "json+http://127.0.0.1:3321")
	if code != 0 || !strings.Contains(string(o), "made out to "+reader) {
		r.t.Fatalf("fund -to: %d\n%s\n%s", code, o, e)
	}
}

// A bound stream verifies at its reader, with the sender found inside; it
// does not name the sender on the path; it is refused by every other
// reader; and a reader that takes only bound streams refuses one it cannot
// open, and a plain one.
func TestBoundStream(t *testing.T) {
	r := newRig(t, 2)
	grace, gk := r.readerHome()
	danny, dk := r.readerHome()
	r.fundTo(r.home, gk, 4)
	data := random(2500)
	s := r.stream(data, "-to", gk, "-bound", "-chunk", "1K")
	id, _ := hex.DecodeString(r.key)
	if bytes.Contains(s, id) {
		t.Fatal("the sender's identity key is in the stream")
	}
	ver := func(s []byte, args ...string) (int, []byte, string) {
		return cat(t, s, append([]string{"verify", "-network", "regtest", "-headers", r.url}, args...)...)
	}
	code, out, e := ver(s, "-home", grace, "-bound", "-k", r.key)
	if code != 0 || !bytes.Equal(out, data) || !strings.Contains(e, "bound       yes: the sender was hidden") || !strings.Contains(e, r.key) {
		t.Fatalf("grace: exit %d\n%s", code, e)
	}
	code, out, e = ver(s, "-home", danny)
	if out = refused(t, "REFUSED-SEALED", code, out, e); len(out) != 0 {
		t.Fatalf("danny opened it:\n%s", e)
	}
	// A relay: verified, nothing opened, the binding not checked.
	none := filepath.Join(t.TempDir(), "none")
	if code, out, e := ver(s, "-sealed-ok", "-home", none); code != 0 || len(out) != 0 || !strings.Contains(e, "bound       yes, not checked") {
		t.Fatalf("relay: exit %d\n%s", code, e)
	}
	code, out, e = ver(s, "-sealed-ok", "-bound", "-home", none)
	refused(t, "REFUSED-UNBOUND", code, out, e)
	// Pinned to someone else at grace: untrusted, by the sender inside.
	code, out, e = ver(s, "-home", grace, "-k", dk)
	refused(t, "REFUSED-UNTRUSTED", code, out, e)
	// -bound refuses a plain stream.
	plain := r.stream([]byte("plain\n"), "-to", gk)
	code, out, e = ver(plain, "-home", grace, "-bound")
	refused(t, "REFUSED-UNBOUND", code, out, e)
	// A sealed stream to danny can spend no postage made out to grace.
	if code, _, e := cat(t, []byte("x"), "-home", r.home, "-o", filepath.Join(t.TempDir(), "x"), "-to", dk, "-bound"); code == 0 || !strings.Contains(e, "postage made out to "+dk+" for 0") {
		t.Fatalf("bound to danny on grace's postage: %d\n%s", code, e)
	}
	// Plain sends do not spend bound postage, and bound sends not plain.
	if _, o, _ := cat(t, nil, "status", "-home", r.home); !strings.Contains(string(o), "made out to "+gk) {
		t.Fatalf("status:\n%s", o)
	}
}

// A sender that claims another's identity inside a bound stream is refused
// at the reader: the stream key is not the one that identity makes out to
// it.
func TestBoundImpersonation(t *testing.T) {
	r := newRig(t, 2)
	grace, gk := r.readerHome()
	mallory := r.newHome(2)
	r.fundTo(mallory, gk, 2)
	g := &global{home: mallory, cfg: home.Config{Network: "regtest"}}
	h, err := g.openHome()
	if err != nil {
		t.Fatal(err)
	}
	sg := h.e.Signer()
	gb, _ := hex.DecodeString(gk)
	reader, _ := ec.PublicKeyFromBytes(gb)
	var rk [33]byte
	copy(rk[:], gb)
	victim, _ := hex.DecodeString(r.key)
	snd := &send.Sender{Wallet: sg, Originator: sg.Originator, State: h.st, Readers: [][33]byte{rk}, Bound: reader}
	copy(snd.Identity[:], victim) // the claim
	var buf bytes.Buffer
	if _, err := snd.Stream(context.Background(), strings.NewReader("i am r\n"), &buf); err != nil {
		t.Fatal(err)
	}
	h.close()
	code, out, e := cat(t, buf.Bytes(), "verify", "-network", "regtest", "-headers", r.url, "-home", grace)
	if out = refused(t, "REFUSED-UNBOUND", code, out, e); len(out) != 0 || !strings.Contains(e, "not the one") {
		t.Fatalf("impersonation:\n%s", e)
	}
}

// A bound tree is swept with the derivation it was made out under.
func TestSweepBoundTree(t *testing.T) {
	r := newRig(t, 2)
	_, gk := r.readerHome()
	r.fundTo(r.home, gk, 2)
	st, err := os.ReadFile(filepath.Join(r.home, "state.json"))
	if err != nil || !bytes.Contains(st, []byte(`"bound"`)) {
		t.Fatalf("no binding recorded: %v", err)
	}
	code, o, e := cat(t, nil, "sweep", "-home", r.home, "-yes")
	if code != 0 || strings.Count(string(o), "swept tree") != 2 {
		t.Fatalf("sweep: %d\n%s\n%s", code, o, e)
	}
}

// A bound stream sent live to its reader's listener: forward secret,
// bound, and its recording does not open with the reader's identity key.
// A relay that strips the greeting is refused.
func TestBoundLive(t *testing.T) {
	r := newRig(t, 2)
	grace, gk := r.readerHome()
	r.fundTo(r.home, gk, 4)
	pl, pr := freePort(t), freePort(t)
	done := listenOnce(t, r, pl, "-home", grace, "-bound", "-k", r.key)
	rec, stop := relay(t, pr, pl, func(g wire.Greeting) wire.Greeting { return g })
	data := []byte("bound and live\n")
	if code, e := dial(t, data, "-home", r.home, "-to", gk, "-bound", "127.0.0.1", pr); code != 0 || !strings.Contains(e, "forward secret") {
		t.Fatalf("send: %d\n%s", code, e)
	}
	code, out, e := done()
	if code != 0 || !bytes.Equal(out, data) || !strings.Contains(e, "forward secret, nothing kept") || !strings.Contains(e, "bound       yes: the sender") {
		t.Fatalf("listener: exit %d\n%s", code, e)
	}
	stop()
	vc, vout, ve := cat(t, rec.Bytes(), "verify", "-network", "regtest", "-headers", r.url, "-home", grace)
	if vout = refused(t, "REFUSED-SEALED", vc, vout, ve); len(vout) != 0 {
		t.Fatalf("the identity key opened the recording:\n%s", ve)
	}
	pl, pr = freePort(t), freePort(t)
	done = listenOnce(t, r, pl, "-home", grace, "-bound")
	_, stop = relay(t, pr, pl, func(g wire.Greeting) wire.Greeting { g.Signed, g.Signature = false, nil; return g })
	if code, e := dial(t, data, "-home", r.home, "-to", gk, "-bound", "127.0.0.1", pr); code == 0 || !strings.Contains(e, "did not sign its greeting") {
		t.Fatalf("relay: %d\n%s", code, e)
	}
	stop()
	_, _, _ = done()
}

// Nothing of a bound stream, its tree or its sweep is the home's fund key
// or its fund script, which plain streams show beside the sender's
// identity: the wallet pays the tree and keeps the change, and the tree's
// reserve pays the sweep. Without a wallet, -to is refused.
func TestBoundNamesNoFundKey(t *testing.T) {
	r := newRig(t, 2)
	_, gk := r.readerHome()
	if code, _, e := cat(t, nil, "fund", "-home", r.home, "-n", "2", "-to", gk); code != exitUsage || !strings.Contains(e, "never the pool") {
		t.Fatalf("fund -to with no wallet: %d\n%s", code, e)
	}
	g := &global{home: r.home, cfg: home.Config{Network: "regtest"}}
	h, err := g.openHome()
	if err != nil {
		t.Fatal(err)
	}
	sg := h.e.Signer()
	fk, err := sg.FundKey()
	if err != nil {
		t.Fatal(err)
	}
	fs, err := sg.FundScript()
	if err != nil {
		t.Fatal(err)
	}
	poolBefore := h.e.Pool.Balance()
	h.close()
	marks := map[string][]byte{"fund key": fk.Compressed(), "fund key hash": fk.Hash(), "fund script": fs.Bytes()}
	r.fundTo(r.home, gk, 3)
	s := r.stream(random(2000), "-to", gk, "-bound", "-chunk", "1K")
	h, err = g.openHome()
	if err != nil {
		t.Fatal(err)
	}
	var tree string
	for id := range h.st.Bound {
		tree = id
	}
	h.close()
	// Only the bound tree: a plain tree's sweep is paid from the pool.
	if code, o, e := cat(t, nil, "sweep", "-home", r.home, "-tree", tree, "-yes"); code != 0 || !strings.Contains(string(o), "swept tree") {
		t.Fatalf("sweep: %d\n%s\n%s", code, o, e)
	}
	if h, err = g.openHome(); err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if got := h.e.Pool.Balance(); got != poolBefore {
		t.Fatalf("the pool went from %d to %d sat: it paid for bound postage", poolBefore, got)
	}
	blobs := map[string][]byte{"stream": s}
	for _, tr := range h.st.Trees {
		if _, ok := h.st.Bound[tr.Txid]; ok {
			blobs["tree "+tr.Txid], _ = hex.DecodeString(tr.RawHex)
		}
	}
	for _, sw := range h.st.Sweeps {
		blobs["sweep "+sw.Txid], _ = hex.DecodeString(sw.RawHex)
	}
	if len(blobs) != 3 {
		t.Fatalf("want a stream, one bound tree and its sweep, have %d", len(blobs))
	}
	for bn, b := range blobs {
		for mn, m := range marks {
			if bytes.Contains(b, m) {
				t.Errorf("the %s is in the %s", mn, bn)
			}
		}
	}
}

// A fund -to that stops after the wallet broadcast its tree and before the
// block adopts the tree on the next run, by its txid, and the wallet pays
// nothing twice.
func TestBoundTreeAdoptedAfterCrash(t *testing.T) {
	r := newRig(t, 2)
	_, gk := r.readerHome()
	w := r.wallet()
	r.chain.SetHold(true)
	defer func(d time.Duration) { progressEvery = d }(progressEvery)
	progressEvery = 300 * time.Millisecond
	code, _, e := cat(t, nil, "fund", "-home", r.home, "-n", "3", "-to", gk, "-wallet", "json+http://127.0.0.1:3321", "-wait", "1s")
	paid := w.coin.TxID().String()
	for _, want := range []string{
		"waiting for the block that mines funding tree " + paid,
		"still waiting for funding tree " + paid + " to be mined",
		"was not mined within 1s",
		"run `beefcat fund` again to wait for it once more",
	} {
		if code == 0 || !strings.Contains(e, want) {
			t.Fatalf("fund -to under a held chain: %d, no %q\n%s", code, want, e)
		}
	}
	st, err := os.ReadFile(filepath.Join(r.home, "state.json"))
	if err != nil || !bytes.Contains(st, []byte(`"rawHex"`)) || !bytes.Contains(st, []byte(paid)) {
		t.Fatalf("the broadcast tree was not kept: %v", err)
	}
	r.chain.SetHold(false)
	r.chain.Mine()
	for _, args := range [][]string{{"-n", "0"}, {"-n", "3", "-to", gk, "-wallet", "json+http://127.0.0.1:3321"}} {
		code, o, e := cat(t, nil, append([]string{"fund", "-home", r.home}, args...)...)
		if code != 0 {
			t.Fatalf("fund %v: %d\n%s\n%s", args, code, o, e)
		}
		if args[1] == "0" && !strings.Contains(e, "adopted funding tree "+paid) {
			t.Fatalf("not adopted:\n%s", e)
		}
	}
	if got := w.coin.TxID().String(); got != paid {
		t.Fatalf("the wallet paid again (%s): the tree was not adopted", got)
	}
	if _, o, _ := cat(t, nil, "status", "-home", r.home); !strings.Contains(string(o), "made out to "+gk) {
		t.Fatalf("status:\n%s", o)
	}
	s := r.stream(random(1500), "-to", gk, "-bound", "-chunk", "1K")
	if len(s) == 0 {
		t.Fatal("no stream")
	}
}

// A bound tree is swept at the fee rate its reserve was sized at: a rate
// raised since does not leave it unsweepable.
func TestSweepBoundAtMintedRate(t *testing.T) {
	r := newRig(t, 2)
	_, gk := r.readerHome()
	r.fundTo(r.home, gk, 2)
	old := fees
	defer func() { fees = old }()
	fees.Rate = mint.Rate{Sats: 50, Bytes: 1}
	fees.MaxRate = mint.Rate{}
	g := &global{home: r.home, cfg: home.Config{Network: "regtest"}}
	h, err := g.openHome()
	if err != nil {
		t.Fatal(err)
	}
	var tree string
	for id, b := range h.st.Bound {
		if b.Fee == nil || b.Fee.Bytes == 0 {
			t.Fatal("no fee rate kept with the bound tree")
		}
		tree = id
	}
	h.close()
	if code, o, e := cat(t, nil, "sweep", "-home", r.home, "-tree", tree, "-yes"); code != 0 || !strings.Contains(string(o), "swept tree") {
		t.Fatalf("sweep after a rate rise: %d\n%s\n%s", code, o, e)
	}
}
