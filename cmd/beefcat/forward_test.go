package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/beefcat/wire"
)

// relay forwards one connection from port in to the listener at port out,
// passing the greeting through mod and recording what the sender says.
func relay(t *testing.T, in, out string, mod func(wire.Greeting) wire.Greeting) (*bytes.Buffer, func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:"+in)
	if err != nil {
		t.Fatal(err)
	}
	var rec bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		o, g := raw(t, out)
		defer func() { _ = o.Close() }()
		_, _ = c.Write(mod(g).Append(nil))
		go func() { _, _ = io.Copy(c, o) }()
		_, _ = io.Copy(io.MultiWriter(o, &rec), c)
		_ = o.(*net.TCPConn).CloseWrite()
		time.Sleep(200 * time.Millisecond)
	}()
	return &rec, func() { _ = l.Close(); wg.Wait() }
}

// A listener with an identity signs its greeting with a one-time key; a
// stream sealed to it opens with that key, and the recording of it does
// not open later with the listener's identity key: forward secrecy.
func TestForwardSecrecy(t *testing.T) {
	r := newRig(t, 8)
	grace, gk := r.readerHome()
	pl, pr := freePort(t), freePort(t)
	done := listenOnce(t, r, pl, "-k", r.key, "-home", grace)
	rec, stop := relay(t, pr, pl, func(g wire.Greeting) wire.Greeting { return g })
	data := []byte("forward secret\n")
	code, e := dial(t, data, "-home", r.home, "-to", gk, "-listener", gk, "127.0.0.1", pr)
	if code != 0 || !strings.Contains(e, "one-time key (forward secret)") {
		t.Fatalf("send: %d\n%s", code, e)
	}
	code, out, le := done()
	if code != 0 || !bytes.Equal(out, data) || !strings.Contains(le, "forward secret, nothing kept opens it again") {
		t.Fatalf("listener: exit %d\n%s", code, le)
	}
	stop()
	// The recording, with grace's identity: it does not open.
	vc, vout, ve := cat(t, rec.Bytes(), "verify", "-network", "regtest", "-headers", r.url, "-k", r.key, "-home", grace)
	if vout = refused(t, "REFUSED-SEALED", vc, vout, ve); len(vout) != 0 {
		t.Fatalf("the identity key opened a forward-secret recording:\n%s", ve)
	}
}

// A sender that names its listener refuses a greeting the listener did not
// sign: an unsigned one from a relay, or one signed by someone else. Nothing
// is spent.
func TestNamedListenerRefusesRelay(t *testing.T) {
	r := newRig(t, 4)
	grace, gk := r.readerHome()
	_, dk := r.readerHome()
	before := r.postageLeft(r.home)

	pl, pr := freePort(t), freePort(t)
	done := listenOnce(t, r, pl, "-k", r.key, "-home", grace)
	_, stop := relay(t, pr, pl, func(g wire.Greeting) wire.Greeting {
		g.Signed, g.Signature = false, nil
		return g
	})
	code, e := dial(t, []byte("x"), "-home", r.home, "-to", gk, "-listener", gk, "127.0.0.1", pr)
	if code == 0 || !strings.Contains(e, "did not sign its greeting") {
		t.Fatalf("stripped greeting: %d\n%s", code, e)
	}
	stop()
	_, _, _ = done()

	pl = freePort(t)
	done = listenOnce(t, r, pl, "-k", r.key, "-home", grace)
	code, e = dial(t, []byte("x"), "-home", r.home, "-to", dk, "-listener", dk, "127.0.0.1", pl)
	if code == 0 || !strings.Contains(e, "a relay or another listener") {
		t.Fatalf("another listener: %d\n%s", code, e)
	}
	_, _, _ = done()

	// A signed greeting changed on the path is refused even unnamed.
	pl, pr = freePort(t), freePort(t)
	done = listenOnce(t, r, pl, "-k", r.key, "-home", grace)
	_, stop = relay(t, pr, pl, func(g wire.Greeting) wire.Greeting {
		g.OneTime[7] ^= 1
		return g
	})
	code, e = dial(t, []byte("x"), "-home", r.home, "-to", gk, "127.0.0.1", pr)
	if code == 0 || !strings.Contains(e, "does not verify") {
		t.Fatalf("changed greeting: %d\n%s", code, e)
	}
	stop()
	_, _, _ = done()
	if after := r.postageLeft(r.home); after != before {
		t.Fatalf("postage spent: %s, then %s", before, after)
	}
}

// A listener survives a thousand connections that send garbage, or
// nothing, and then takes a good stream.
func TestThousandBadCallers(t *testing.T) {
	if testing.Short() {
		t.Skip("a thousand connections")
	}
	r := newRig(t, 2)
	grace, gk := r.readerHome()
	p := freePort(t)
	done := listenRx(t, r, p, "-k", r.key, "-home", grace)
	for i := 0; i < 1000; i++ {
		c, _ := raw(t, p)
		switch i % 3 {
		case 0:
			_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		case 1:
			_, _ = c.Write(append(append([]byte{}, wire.Preamble...), 0xff, 0xff, 0xff, 0xff))
		}
		_ = c.Close()
	}
	data := random(4000)
	if code, e := dial(t, data, "-home", r.home, "-to", gk, "127.0.0.1", p); code != 0 {
		t.Fatalf("send: %d\n%s", code, e)
	}
	code, out, e := done()
	if code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("exit %d, %d bytes\n%s", code, len(out), e[max(0, len(e)-2000):])
	}
}

// One -to reader over a connection names the listener: a far end with no
// identity, or another identity, is refused unless -any-listener, and then
// the stream is not forward secret.
func TestOneReaderNamesTheListener(t *testing.T) {
	r := newRig(t, 6)
	grace, gk := r.readerHome()
	danny, _ := r.readerHome()
	data := []byte("for grace\n")

	// A listener with no identity: grace's stream through it.
	p := freePort(t)
	done := listenOnce(t, r, p, "-k", r.key, "-sealed-ok")
	code, e := dial(t, data, "-home", r.home, "-to", gk, "127.0.0.1", p)
	if code == 0 || !strings.Contains(e, "did not sign its greeting") || !strings.Contains(e, "-any-listener") {
		t.Fatalf("unsigned far end: %d\n%s", code, e)
	}
	_, _, _ = done()
	p = freePort(t)
	done = listenOnce(t, r, p, "-k", r.key, "-sealed-ok")
	code, e = dial(t, data, "-home", r.home, "-to", gk, "-any-listener", "127.0.0.1", p)
	if code != 0 || !strings.Contains(e, "not forward secret") {
		t.Fatalf("-any-listener: %d\n%s", code, e)
	}
	_, _, _ = done()

	// Danny's listener: refused before anything is spent.
	p = freePort(t)
	done = listenOnce(t, r, p, "-k", r.key, "-home", danny)
	code, e = dial(t, data, "-home", r.home, "-to", gk, "127.0.0.1", p)
	if code == 0 || !strings.Contains(e, "a relay or another listener") {
		t.Fatalf("another listener: %d\n%s", code, e)
	}
	_, _, _ = done()

	// Grace's own listener: forward secret.
	p = freePort(t)
	done = listenOnce(t, r, p, "-k", r.key, "-home", grace)
	if code, e := dial(t, data, "-home", r.home, "-to", gk, "127.0.0.1", p); code != 0 || !strings.Contains(e, "forward secret") {
		t.Fatalf("grace: %d\n%s", code, e)
	}
	if code, out, e := done(); code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("grace: exit %d\n%s", code, e)
	}
}

// flaky signs while ok is set, and otherwise fails, as a wallet gone away.
type flaky struct {
	*wallet.CompletedProtoWallet
	ok *atomic.Bool
}

func (f flaky) CreateSignature(ctx context.Context, a wallet.CreateSignatureArgs, o string) (*wallet.CreateSignatureResult, error) {
	if !f.ok.Load() {
		return nil, errors.New("wallet gone")
	}
	return f.CompletedProtoWallet.CreateSignature(ctx, a, o)
}

// A listener whose wallet stops signing closes each connection rather
// than greet unsigned; one whose wallet does not sign at all does not
// open its port.
func TestListenerNeverGreetsUnsigned(t *testing.T) {
	r := newRig(t, 2)
	k, _ := ec.NewPrivateKey()
	pw, _ := wallet.NewCompletedProtoWallet(k)
	var ok atomic.Bool
	ok.Store(true)
	old := openReaderWallet
	openReaderWallet = func(string) (wallet.Interface, error) { return flaky{pw, &ok}, nil }
	defer func() { openReaderWallet = old }()

	p := freePort(t)
	done := listenRx(t, r, p, "-k", r.key, "-wallet", "json+http://127.0.0.1:1")
	c, g := raw(t, p)
	_ = c.Close()
	if !g.Signed {
		t.Fatal("the first greeting is unsigned")
	}
	ok.Store(false)
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", "127.0.0.1:"+p)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		if g, err := wire.ReadGreeting(c); err == nil {
			t.Fatalf("a greeting with the wallet gone: signed=%v", g.Signed)
		}
		_ = c.Close()
	}
	ok.Store(true)
	data := []byte("after the outage\n")
	if code, e := dial(t, data, "-home", r.home, "127.0.0.1", p); code != 0 {
		t.Fatalf("send: %d\n%s", code, e)
	}
	if code, out, e := done(); code != 0 || !bytes.Equal(out, data) || !strings.Contains(e, "connection closed") {
		t.Fatalf("exit %d\n%s", code, e)
	}

	ok.Store(false)
	code, _, e := cat(t, nil, append(append([]string{"-l", "127.0.0.1:" + freePort(t)}, r.rx[:4]...), "-k", r.key, "-wallet", "json+http://127.0.0.1:1")...)
	if code == 0 || !strings.Contains(e, "did not sign") {
		t.Fatalf("a listener whose wallet signs nothing: %d\n%s", code, e)
	}
}

// A listener with -fs-only takes a stream with a one-time wrap for its
// connection and refuses the downgrade a relay can still make: with two
// -to readers and no -listener, a sender that gets an unsigned greeting
// seals to the identity keys alone.
func TestFSOnly(t *testing.T) {
	r := newRig(t, 8)
	grace, gk := r.readerHome()
	_, dk := r.readerHome()
	data := []byte("forward secret only\n")
	pl := freePort(t)
	done := listenOnce(t, r, pl, "-home", grace, "-fs-only")
	if code, e := dial(t, data, "-home", r.home, "-to", gk, "127.0.0.1", pl); code != 0 {
		t.Fatalf("send: %d\n%s", code, e)
	}
	if code, out, e := done(); code != 0 || !bytes.Equal(out, data) || !strings.Contains(e, "forward secret") {
		t.Fatalf("listener: exit %d\n%s", code, e)
	}
	pl, pr := freePort(t), freePort(t)
	done = listenOnce(t, r, pl, "-home", grace, "-fs-only")
	_, stop := relay(t, pr, pl, func(g wire.Greeting) wire.Greeting { g.Signed, g.Signature = false, nil; return g })
	_, _ = dial(t, data, "-home", r.home, "-to", gk+","+dk, "127.0.0.1", pr)
	code, out, e := done()
	refused(t, "REFUSED-NOT-FS", code, out, e)
	stop()
	if code, _, _ := cat(t, nil, "-l", freePort(t), "-home", grace, "-fs-only", "-recorded"); code != exitUsage {
		t.Fatalf("-fs-only -recorded: exit %d", code)
	}
}
