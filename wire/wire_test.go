package wire

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	h := Header{Last: true, Seq: 7}
	h.Stream[0], h.Identity[0], h.Challenge[31] = 1, 3, 5
	p := append(h.Append(nil), "data"...)
	if len(p) != HeaderLen+4 {
		t.Fatalf("header is %d bytes, want %d", len(p)-4, HeaderLen)
	}
	got, data, err := Parse(p)
	if err != nil || got != h || string(data) != "data" {
		t.Fatalf("%+v %q %v", got, data, err)
	}
	if ours, _ := Classify(p); !ours {
		t.Fatal("not classified")
	}
	if ours, _ := Classify([]byte("other")); ours {
		t.Fatal("classified another payload")
	}
}

func TestParseRefusals(t *testing.T) {
	good := func() []byte { return Header{}.Append(nil) }
	for name, mut := range map[string]func([]byte) []byte{
		"short":            func(p []byte) []byte { return p[:HeaderLen-1] },
		"magic":            func(p []byte) []byte { p[0] = 'X'; return p },
		"version":          func(p []byte) []byte { p[4] = 1; return p },
		"flags":            func(p []byte) []byte { p[5] = 4; return p },
		"sealed, no block": func(p []byte) []byte { p[5] = FlagSealed; return p },
		"too much data":    func(p []byte) []byte { return append(p, make([]byte, MaxData+1)...) },
	} {
		if _, _, err := Parse(mut(good())); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if err := Params.ValidatePayload(mut(good())); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
	if _, _, err := Parse(good()); err != nil {
		t.Fatal(err)
	}
}

func TestFrames(t *testing.T) {
	var b bytes.Buffer
	if err := WritePreamble(&b); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&b, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if WriteFrame(&b, nil) == nil || WriteFrame(&b, make([]byte, MaxFrame+1)) == nil {
		t.Fatal("wrote a frame out of bounds")
	}
	r := bytes.NewReader(b.Bytes())
	if err := ReadPreamble(r); err != nil {
		t.Fatal(err)
	}
	if f, err := ReadFrame(r); err != nil || string(f) != "abc" {
		t.Fatalf("%q %v", f, err)
	}
	if _, err := ReadFrame(r); err != io.EOF {
		t.Fatalf("at the end: %v", err)
	}
	// A length out of bounds is refused before anything is allocated.
	for _, n := range [][]byte{{0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		if _, err := ReadFrame(bytes.NewReader(n)); !errors.Is(err, ErrFrame) {
			t.Fatalf("length %x: %v", n, err)
		}
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 9, 1})); err != io.ErrUnexpectedEOF {
		t.Fatalf("a short frame: %v", err)
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0})); err != io.ErrUnexpectedEOF {
		t.Fatalf("a short length: %v", err)
	}
	if err := ReadPreamble(bytes.NewReader([]byte("BEEFCAT\x01"))); !errors.Is(err, ErrFrame) {
		t.Fatalf("another framing version: %v", err)
	}
}

func TestSealedPayload(t *testing.T) {
	b := SealBlock{Salt: [4]byte{1}, Commitment: [32]byte{2}, Wraps: [][]byte{make([]byte, WrapLen), make([]byte, WrapLen)}}
	h := Header{Sealed: true}
	first := append(b.Append(h.Append(nil)), make([]byte, TagLen+3)...)
	got, data, err := Parse(first)
	if err != nil || !got.Sealed {
		t.Fatal(err)
	}
	pb, ct, err := ParseSealBlock(data)
	if err != nil || len(pb.Wraps) != 2 || len(ct) != TagLen+3 || pb.Salt != b.Salt || pb.Commitment != b.Commitment {
		t.Fatalf("%+v %d %v", pb, len(ct), err)
	}
	for name, p := range map[string][]byte{
		"no ciphertext":             b.Append(h.Append(nil)),
		"wraps cut short":           b.Append(h.Append(nil))[:HeaderLen+37+WrapLen],
		"no readers":                append(SealBlock{}.Append(h.Append(nil)), make([]byte, TagLen)...),
		"later, shorter than a tag": append(Header{Sealed: true, Seq: 1}.Append(nil), 1, 2),
		"later, too long":           append(Header{Sealed: true, Seq: 1}.Append(nil), make([]byte, MaxData+TagLen+1)...),
	} {
		if _, _, err := Parse(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	many := SealBlock{Wraps: make([][]byte, MaxReaders+1)}
	for i := range many.Wraps {
		many.Wraps[i] = make([]byte, WrapLen)
	}
	if _, _, err := Parse(append(many.Append(h.Append(nil)), make([]byte, TagLen)...)); err == nil {
		t.Error("17 readers: accepted")
	}
}

func TestGreeting(t *testing.T) {
	g := Greeting{SealedOnly: true, MaxAge: 144}
	g.Challenge[0] = 7
	b := g.Append(nil)
	if len(b) != GreetingLen {
		t.Fatalf("%d bytes", len(b))
	}
	got, err := ReadGreeting(bytes.NewReader(b))
	if err != nil || !reflect.DeepEqual(got, g) {
		t.Fatalf("%+v %v", got, err)
	}
	if got.Verify() == nil {
		t.Fatal("an unsigned greeting verified")
	}
	for name, mut := range map[string]func([]byte){
		"magic":                   func(b []byte) { b[0] = 'X' },
		"version":                 func(b []byte) { b[8] = 1 },
		"flags":                   func(b []byte) { b[9] = 4 },
		"signed flag on 46 bytes": func(b []byte) { b[9] |= GreetSigned },
	} {
		c := append([]byte(nil), b...)
		mut(c)
		if _, err := ReadGreeting(bytes.NewReader(c)); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ReadGreeting(bytes.NewReader(b[:10])); !errors.Is(err, ErrFrame) {
		t.Errorf("short: %v", err)
	}
}

// A signed greeting round trips, verifies under its identity, and every
// bit of it changed is refused, by ReadGreeting or by Verify.
func TestSignedGreeting(t *testing.T) {
	g := SignGreetingForTest(t, Greeting{MaxAge: 6})
	b := g.Append(nil)
	if len(b) != GreetingSignedLen+len(g.Signature) || len(b) > GreetingSignedLen+MaxGreetingSig {
		t.Fatalf("%d bytes", len(b))
	}
	got, err := ReadGreeting(bytes.NewReader(b))
	if err != nil || !reflect.DeepEqual(got, g) {
		t.Fatalf("%+v %v", got, err)
	}
	if err := got.Verify(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(b)*8; i++ {
		c := append([]byte(nil), b...)
		c[i/8] ^= 1 << (i % 8)
		r, err := ReadGreeting(bytes.NewReader(c))
		if err == nil && r.Signed && r.Verify() == nil {
			t.Fatalf("bit %d flipped: still verifies", i)
		}
	}
	for n := GreetingLen; n < len(b); n++ {
		if _, err := ReadGreeting(bytes.NewReader(b[:n])); !errors.Is(err, ErrFrame) {
			t.Fatalf("cut at %d: %v", n, err)
		}
	}
}

func TestBoundHeaderAndPrefix(t *testing.T) {
	h := Header{Sealed: true, Bound: true, Seq: 0}
	got, _, err := Parse(append(SealBlock{Wraps: [][]byte{make([]byte, WrapLen)}}.Append(h.Append(nil)), make([]byte, TagLen)...))
	if err != nil || !got.Bound || !got.Sealed {
		t.Fatalf("%+v %v", got, err)
	}
	if _, _, err := Parse(Header{Bound: true, Seq: 1}.Append(nil)); !errors.Is(err, ErrPayload) {
		t.Fatalf("bound and not sealed: %v", err)
	}
	p := BoundPrefix{Identity: [33]byte{2, 9}, Stream: [KeyIDLen]byte{7}, Tree: [KeyIDLen]byte{5}}
	for _, seq := range []uint64{0, 3} {
		b := append(p.Append(nil, seq), "data"...)
		want := BoundLen
		if seq == 0 {
			want = BoundFirstLen
		}
		if len(b) != want+4 {
			t.Fatalf("seq %d: %d bytes", seq, len(b))
		}
		q, rest, err := ParseBoundPrefix(seq, b)
		if err != nil || string(rest) != "data" || q.Tree != p.Tree || (seq == 0 && (q.Identity != p.Identity || q.Stream != p.Stream)) {
			t.Fatalf("seq %d: %+v %q %v", seq, q, rest, err)
		}
		if _, _, err := ParseBoundPrefix(seq, b[:want-1]); !errors.Is(err, ErrPayload) {
			t.Fatalf("seq %d short: %v", seq, err)
		}
	}
}
