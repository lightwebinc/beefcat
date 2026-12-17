package main

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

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
