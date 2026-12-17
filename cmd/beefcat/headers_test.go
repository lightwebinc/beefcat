package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// lagging is the rig's chain as a source that stands n blocks lower: it
// does not hold the top n blocks and gives the lower tip.
func (r *rig) lagging(t *testing.T, n uint32) string {
	t.Helper()
	top := r.chain.Height() - n
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/v1/tip" {
			_, _ = fmt.Fprintf(w, `{"height":%d}`, top)
			return
		}
		var h uint32
		if _, err := fmt.Sscanf(q.URL.Path, "/v1/root/%d", &h); err == nil && h > top {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		r.chain.ServeHTTP(w, q)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// A source that has not reached the postage's block gives no verdict: it
// does not call fresh postage forged.
func TestASourceBehindIsNoVerdict(t *testing.T) {
	r := newRig(t, 1)
	s := r.stream([]byte("fresh"))
	// One block behind, and far behind: a stalled source is no better
	// placed to call postage forged than a slow one.
	at := r.chain.Height() // the postage's block
	for _, by := range []uint32{1, 10} {
		r.mine(5)
		code, out, e := cat(t, s, "verify", "-network", "regtest", "-headers", r.lagging(t, r.chain.Height()-at+by), "-k", r.key)
		if code != exitError || len(out) != 0 || strings.Contains(e, "REFUSED") || !strings.Contains(e, "has not reached that height") {
			t.Fatalf("%d behind: exit %d\n%s", by, code, e)
		}
	}
	// Once it catches up, the same stream verifies.
	if code, _, e := cat(t, s, "verify", "-network", "regtest", "-headers", r.url, "-k", r.key); code != 0 {
		t.Fatalf("exit %d\n%s", code, e)
	}
}

func TestSeveralSources(t *testing.T) {
	r := newRig(t, 1)
	s := r.stream([]byte("data"))
	ver := func(args ...string) (int, []byte, string) {
		return cat(t, s, append([]string{"verify", "-network", "regtest", "-k", r.key}, args...)...)
	}
	t.Run("two that agree", func(t *testing.T) {
		if code, out, e := ver("-headers", r.url, "-headers", r.url); code != 0 || string(out) != "data" || !strings.Contains(e, "(2 must agree)") {
			t.Fatalf("exit %d\n%s", code, e)
		}
	})
	t.Run("commas", func(t *testing.T) {
		if code, _, e := ver("-headers", r.url+","+r.url); code != 0 {
			t.Fatalf("exit %d\n%s", code, e)
		}
	})
	t.Run("one on another chain is no verdict", func(t *testing.T) {
		code, out, e := ver("-headers", r.url, "-headers", r.elsewhere(t))
		if code != exitError || len(out) != 0 || !strings.Contains(e, "disagree") || strings.Contains(e, "REFUSED") {
			t.Fatalf("exit %d\n%s", code, e)
		}
	})
	t.Run("two on another chain refuse", func(t *testing.T) {
		other := r.elsewhere(t)
		code, out, e := ver("-headers", other, "-headers", other)
		refused(t, "REFUSED-BUMP", code, out, e)
	})
	t.Run("one down", func(t *testing.T) {
		down := "http://127.0.0.1:1"
		if code, _, e := ver("-headers", r.url, "-headers", down); code != exitError || !strings.Contains(e, "must agree") {
			t.Fatalf("exit %d\n%s", code, e)
		}
		if code, _, e := ver("-headers", r.url, "-headers", down, "-headers-agree", "1"); code != 0 {
			t.Fatalf("-headers-agree 1: exit %d\n%s", code, e)
		}
	})
	t.Run("agree out of range", func(t *testing.T) {
		if code, _, _ := ver("-headers", r.url, "-headers-agree", "2"); code != exitUsage {
			t.Fatalf("exit %d", code)
		}
	})
}

// Depth is counted from the lowest tip and age from the highest, so a
// source that misreports its tip refuses postage and never admits it.
func TestTipRange(t *testing.T) {
	r := newRig(t, 1)
	s := r.stream([]byte("data"))
	// The postage is at the tip; three blocks later it has four
	// confirmations at the honest tip and three at the lagging one. Each
	// check below passes if the other tip were used.
	r.mine(3)
	low := r.lagging(t, 1)
	ver := func(args ...string) (int, []byte, string) {
		return cat(t, s, append([]string{"verify", "-network", "regtest", "-k", r.key, "-headers", r.url, "-headers", low, "-headers-agree", "1"}, args...)...)
	}
	// Both tips agree the postage passes, or that it fails.
	if code, _, e := ver("-min-conf", "3", "-max-age", "3"); code != 0 {
		t.Fatalf("both pass: exit %d\n%s", code, e)
	}
	code, out, e := ver("-min-conf", "5")
	refused(t, "REFUSED-STALE", code, out, e)
	code, out, e = ver("-max-age", "1")
	refused(t, "REFUSED-STALE", code, out, e)
	// The tips put it on both sides of the limit: no verdict, either way.
	for _, f := range [][]string{{"-min-conf", "4"}, {"-max-age", "2"}} {
		code, out, e := ver(f...)
		if code != exitError || len(out) != 0 || strings.Contains(e, "REFUSED") || !strings.Contains(e, "tips differ") {
			t.Fatalf("%v: exit %d\n%s", f, code, e)
		}
	}
}

// stand is a tracker with given roots and a tip, for the chain check.
type stand struct {
	roots map[uint32]string
	tip   uint32
}

func (s stand) IsValidRootForHeight(_ context.Context, root *chainhash.Hash, h uint32) (bool, error) {
	return s.roots[h] == root.String(), nil
}

func (s stand) CurrentHeight(context.Context) (uint32, error) { return s.tip, nil }

func TestChainCheck(t *testing.T) {
	main := anchors["main"]
	for _, c := range []struct {
		name    string
		network string
		s       stand
		ok      bool
	}{
		{"main on main", "main", stand{map[uint32]string{main.height: main.root}, 980000}, true},
		{"test on main", "main", stand{map[uint32]string{main.height: anchors["test"].root}, 1700000}, false},
		{"a short chain on main", "main", stand{nil, 15000}, false},
		{"a private chain on regtest", "regtest", stand{map[uint32]string{1: strings.Repeat("ab", 32)}, 200}, true},
		{"main on regtest", "regtest", stand{map[uint32]string{1: publicAtOne["main"]}, 980000}, false},
		{"test on regtest", "regtest", stand{map[uint32]string{1: publicAtOne["test"]}, 1700000}, false},
	} {
		err := chainCheck(context.Background(), c.s, c.network)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, errNotThisChain)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// header900000 is mainnet's block 900,000 header: a real one, so it
// carries real work.
const header900000 = "0000002a87504a32f004c21443667e2e0b2637bd53e36ec027cc7d0e00000000000000007e2aa73f8ada7b2035866d03977555010b5cdb7f5898cd9a21232966e32c2762d36d4268a4991318ec3c2c99"

// chaintracksAt serves one header at 900,000 as a header daemon's
// chaintracks v2 routes do: under /chaintracks/v2, values bare.
func chaintracksAt(t *testing.T, raw string) *httptest.Server {
	t.Helper()
	b, _ := hex.DecodeString(raw)
	le := func(o int) uint32 { return uint32(b[o]) | uint32(b[o+1])<<8 | uint32(b[o+2])<<16 | uint32(b[o+3])<<24 }
	rev := func(x []byte) string {
		h, _ := chainhash.NewHash(x)
		return h.String()
	}
	hash := chainhash.DoubleHashH(b)
	hdr := map[string]any{"height": 900000, "version": le(0), "previousHash": rev(b[4:36]), "merkleRoot": rev(b[36:68]),
		"time": le(68), "bits": le(72), "nonce": le(76), "hash": hash.String()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("content-type", "application/json")
		switch q.URL.Path {
		case "/chaintracks/v2/header/height/900000":
			_ = json.NewEncoder(w).Encode(hdr)
		case "/chaintracks/v2/height":
			_, _ = w.Write([]byte(`{"height":980000}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDiscover(t *testing.T) {
	if chainhash.DoubleHashH(must(hex.DecodeString(header900000))).String() != "000000000000000002feb6a36e1b8bf81409d0252e285449e3d0ef2388c5506a" {
		t.Fatal("the header is not block 900,000")
	}
	good := chaintracksAt(t, header900000)
	env := func(v string) func(string) string { return func(string) string { return v } }
	nobody := func(int) (bool, string) { return false, "" }
	s, skipped := discover(context.Background(), "main", env(good.URL), nobody)
	if s == nil || s.spec != "arcade:"+good.URL || len(skipped) != 0 {
		t.Fatalf("%v %v", s, skipped)
	}
	// The same host's source is not one for test: it is skipped, and why.
	s, skipped = discover(context.Background(), "test", env(good.URL), nobody)
	if s != nil || len(skipped) == 0 || !strings.Contains(skipped[0], "follows another chain") {
		t.Fatalf("%v %v", s, skipped)
	}
	// The loopback port is looked at only when its owner is taken.
	_, skipped = discover(context.Background(), "main", env(""), func(int) (bool, string) { return false, "run by account 1234" })
	if len(skipped) != 1 || !strings.Contains(skipped[0], "1234") {
		t.Fatalf("%v", skipped)
	}
}

func TestListenerOwner(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F9A 00000000:0000 0A 00000000:00000000 00:00000000 00000000   997        0 1 1 0 100 0 0 10 0
   1: 0100007F:1F9B 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 1 1 0 100 0 0 10 0
   2: 0A00000F:1F9C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   3: 0100007F:1F9D 0100007F:9000 01 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
`
	for _, c := range []struct {
		port, uid int
		ok        bool
	}{{8090, 997, true}, {8091, 1001, true}, {8092, 0, false}, {8093, 0, false}, {8094, 0, false}} {
		uid, ok := listener(table, c.port)
		if ok != c.ok || uid != c.uid {
			t.Errorf("port %d: %d %v", c.port, uid, ok)
		}
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
