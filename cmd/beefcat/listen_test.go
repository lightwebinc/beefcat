package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lightwebinc/beefcat/wire"
)

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	return p
}

// raw connects to a listener as anything might, waiting for its port to
// open, and reads its greeting.
func raw(t *testing.T, port string) (net.Conn, wire.Greeting) {
	t.Helper()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", "127.0.0.1:"+port)
		if err != nil {
			if i > 200 {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		g, err := wire.ReadGreeting(c)
		if err != nil {
			t.Fatal(err)
		}
		return c, g
	}
}

// rawSend writes b on a connection and returns the listener's verdict line.
func rawSend(t *testing.T, port string, b []byte) string {
	t.Helper()
	c, _ := raw(t, port)
	defer func() { _ = c.Close() }()
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).CloseWrite()
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(line)
}

// readerHome is an identity with no postage: what a reader of sealed
// streams needs.
func (r *rig) readerHome() (string, string) {
	r.t.Helper()
	h := filepath.Join(r.t.TempDir(), "reader")
	if code, _, e := cat(r.t, nil, "init", "-home", h, "-devchain", r.url); code != 0 {
		r.t.Fatalf("init: %d\n%s", code, e)
	}
	return h, r.identity(h)
}

func (r *rig) postageLeft(h string) string {
	r.t.Helper()
	_, o, _ := cat(r.t, nil, "status", "-home", h)
	for _, l := range strings.Split(string(o), "\n") {
		if strings.HasPrefix(l, "postage") {
			return l
		}
	}
	r.t.Fatalf("no postage line:\n%s", o)
	return ""
}

// A caller that fails ends nothing: a port scanner, garbage, a stream that
// does not verify. The listener exits on the first stream that verifies.
// Callers that sent no beefcat stream (garbage, or nothing) are only
// counted, unless -v.
func TestListenerOutlastsBadCallers(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		r := newRig(t, 2)
		p := freePort(t)
		flags := []string{"-k", r.key}
		if verbose {
			flags = append(flags, "-v")
		}
		done := listenRx(t, r, p, flags...)
		for range 2 {
			if v := rawSend(t, p, []byte("GET / HTTP/1.1\r\n\r\n")); !strings.HasPrefix(v, "beefcat REFUSED-DECODE") {
				t.Fatalf("garbage: %q", v)
			}
		}
		c, _ := raw(t, p)
		_ = c.Close()
		data := random(5000)
		if code, e := dial(t, data, "-home", r.home, "127.0.0.1", p); code != 0 {
			t.Fatalf("send: %d\n%s", code, e)
		}
		code, out, e := done()
		if code != 0 || !bytes.Equal(out, data) {
			t.Fatalf("exit %d, %d bytes\n%s", code, len(out), e)
		}
		shown, counted := strings.Count(e, "REFUSED-DECODE carrier="), strings.Count(e, "sent no beefcat stream")
		ended, from := strings.Count(e, "that caller ended nothing"), strings.Count(e, "connection from")
		if verbose && (shown != 3 || counted != 0 || ended != 3 || from != 4) ||
			!verbose && (shown != 0 || counted != 1 || ended != 0 || from != 0 || !strings.Contains(e, "1 caller(s) so far") || !strings.Contains(e, "that stream came from")) {
			t.Fatalf("verbose %v: %d shown, %d counted, %d ended, %d from\n%s", verbose, shown, counted, ended, from, e)
		}
	}
}

func TestIsPowerOf10(t *testing.T) {
	for n, want := range map[uint64]bool{0: false, 1: true, 2: false, 10: true, 11: false, 100: true, 1000: true, 1010: false} {
		if isPowerOf10(n) != want {
			t.Errorf("%d: %v", n, !want)
		}
	}
}

// A stream made ahead of time answers no challenge: a listener takes it
// only with -recorded.
func TestRecordedStream(t *testing.T) {
	r := newRig(t, 2)
	data := []byte("made ahead\n")
	s := r.stream(data)
	p := freePort(t)
	done := listenOnce(t, r, p, "-k", r.key)
	if v := rawSend(t, p, s); !strings.HasPrefix(v, "beefcat REFUSED-REPLAY") {
		t.Fatalf("%q", v)
	}
	if code, _, e := done(); code != exitRefused || !strings.Contains(e, "-recorded") {
		t.Fatalf("exit %d\n%s", code, e)
	}
	p = freePort(t)
	done = listenOnce(t, r, p, "-k", r.key, "-recorded")
	if v := rawSend(t, p, s); !strings.HasPrefix(v, "beefcat VERIFIED") {
		t.Fatalf("%q", v)
	}
	if code, out, e := done(); code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("exit %d\n%s", code, e)
	}
	// beefcat verify takes it as it is: a file is a recording.
	if code, out, e := r.verify(s, "-k", r.key); code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("verify: %d\n%s", code, e)
	}
}

// A live stream recorded on its way and sent to another listener answers
// that listener's challenge, not this one's.
func TestALiveStreamReplayedIsRefused(t *testing.T) {
	r := newRig(t, 2)
	pa, pp := freePort(t), freePort(t)
	done := listenOnce(t, r, pa, "-k", r.key)
	// A relay between sender and listener that keeps what the sender says.
	l, err := net.Listen("tcp", "127.0.0.1:"+pp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	var rec bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		in, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = in.Close() }()
		out, g := raw(t, pa)
		defer func() { _ = out.Close() }()
		_, _ = in.Write(g.Append(nil))
		go func() { _, _ = io.Copy(in, out) }()
		_, _ = io.Copy(io.MultiWriter(out, &rec), in)
		_ = out.(*net.TCPConn).CloseWrite()
		time.Sleep(200 * time.Millisecond)
	}()
	data := []byte("dose 1.8 mg/L\n")
	if code, e := dial(t, data, "-home", r.home, "127.0.0.1", pp); code != 0 {
		t.Fatalf("send: %d\n%s", code, e)
	}
	if code, out, e := done(); code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("exit %d\n%s", code, e)
	}
	wg.Wait()
	pb := freePort(t)
	done = listenOnce(t, r, pb, "-k", r.key)
	if v := rawSend(t, pb, rec.Bytes()); !strings.HasPrefix(v, "beefcat REFUSED-REPLAY") {
		t.Fatalf("%q", v)
	}
	if code, out, e := done(); code != exitRefused || len(out) != 0 || !strings.Contains(e, "another challenge") {
		t.Fatalf("exit %d\n%s", code, e)
	}
}

// A stream that starts after its first carrier is refused, even when the
// carrier it starts with is the signed last one.
func TestTheFrontCutOff(t *testing.T) {
	r := newRig(t, 4)
	s := r.stream(random(3000), "-chunk", "1K")
	var frames [][]byte
	for b := s[len(wire.Preamble):]; len(b) > 0; {
		n := int(binary.BigEndian.Uint32(b))
		frames, b = append(frames, b[:4+n]), b[4+n:]
	}
	if len(frames) != 3 {
		t.Fatalf("%d frames", len(frames))
	}
	cut := append(append([]byte{}, wire.Preamble...), frames[2]...)
	code, out, e := r.verify(cut, "-k", r.key)
	if out = refused(t, "REFUSED-SEQ", code, out, e); len(out) != 0 {
		t.Fatalf("wrote %d bytes", len(out))
	}
}

func TestSealed(t *testing.T) {
	r := newRig(t, 16)
	grace, gk := r.readerHome()
	danny, dk := r.readerHome()
	stranger, _ := r.readerHome()
	data := random(3000)
	s := r.stream(data, "-to", gk, "-chunk", "1K")
	ver := func(s []byte, args ...string) (int, []byte, string) {
		return cat(t, s, append([]string{"verify", "-network", "regtest", "-headers", r.url, "-k", r.key}, args...)...)
	}
	if code, out, e := ver(s, "-home", grace); code != 0 || !bytes.Equal(out, data) || !strings.Contains(e, "to 1 reader(s), opened") {
		t.Fatalf("grace: exit %d\n%s", code, e)
	}
	// Anyone on the path sees no data: it is not in the stream.
	if bytes.Contains(s, data[:64]) {
		t.Fatal("the data is in the stream in the clear")
	}
	code, out, e := ver(s, "-home", stranger)
	if out = refused(t, "REFUSED-SEALED", code, out, e); len(out) != 0 || !strings.Contains(e, "none of them you") {
		t.Fatalf("a stranger:\n%s", e)
	}
	code, out, e = ver(s, "-home", filepath.Join(t.TempDir(), "none"))
	if out = refused(t, "REFUSED-SEALED", code, out, e); len(out) != 0 || !strings.Contains(e, "you gave no key") {
		t.Fatalf("no key:\n%s", e)
	}
	// Checked without opening: verified, nothing written.
	if code, out, e := ver(s, "-sealed-ok", "-home", filepath.Join(t.TempDir(), "none")); code != 0 || len(out) != 0 || !strings.Contains(e, "not opened") {
		t.Fatalf("-sealed-ok: exit %d\n%s", code, e)
	}
	// Two readers, each opens it.
	s = r.stream(data, "-to", gk+","+dk)
	for _, h := range []string{grace, danny} {
		if code, out, e := ver(s, "-home", h); code != 0 || !bytes.Equal(out, data) {
			t.Fatalf("%s: exit %d\n%s", h, code, e)
		}
	}
	// Line by line, with its empty last carrier.
	lines := []byte("one\ntwo\n")
	s = r.stream(lines, "-to", gk, "-lines")
	if code, out, e := ver(s, "-home", grace); code != 0 || !bytes.Equal(out, lines) {
		t.Fatalf("lines: exit %d %q\n%s", code, out, e)
	}
}

// A listener that takes only sealed streams says so in its greeting, and a
// sender that would send in the clear stops before it spends anything.
func TestSealedListener(t *testing.T) {
	r := newRig(t, 4)
	grace, gk := r.readerHome()
	p := freePort(t)
	done := listenRx(t, r, p, "-k", r.key, "-sealed", "-home", grace)
	before := r.postageLeft(r.home)
	code, e := dial(t, []byte("in the clear"), "-home", r.home, "127.0.0.1", p)
	if code == 0 || !strings.Contains(e, "takes only sealed streams") {
		t.Fatalf("a plain send: %d\n%s", code, e)
	}
	if after := r.postageLeft(r.home); after != before {
		t.Fatalf("postage spent: %s, then %s", before, after)
	}
	data := []byte("sealed\n")
	if code, e := dial(t, data, "-home", r.home, "-to", gk, "127.0.0.1", p); code != 0 {
		t.Fatalf("a sealed send: %d\n%s", code, e)
	}
	if code, out, e := done(); code != 0 || !bytes.Equal(out, data) {
		t.Fatalf("exit %d\n%s", code, e)
	}
}
