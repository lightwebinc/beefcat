package main

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/lightwebinc/bcommon/headers"

	"github.com/lightwebinc/beefcat/recv"
)

// BenchmarkReceiveSealed opens and verifies 32 sealed carriers of about
// 4 MiB at their reader, held in memory, with the reader's home identity:
// sealed to the reader, and (where the build has it) bound.
func BenchmarkReceiveSealed(b *testing.B) {
	const carriers = 32
	_, url := benchChain(b)
	r := &rig{t: b, url: url}
	r.home = r.newHome(carriers + 2)
	rh, rk := r.readerHomeB()
	hc, err := headers.NewSource(url)
	if err != nil {
		b.Fatal(err)
	}
	g := &global{home: rh}
	for _, bc := range benchModes(r, rk, carriers) {
		b.Run(bc.name, func(b *testing.B) {
			b.SetBytes(carriers << 22)
			for range b.N {
				o := recv.Options{Headers: hc, Opener: g.opener("", nil, nil), Binder: binderOf(g)}
				if _, err := recv.Receive(context.Background(), bytes.NewReader(bc.stream), io.Discard, o); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
