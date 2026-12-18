package main

import (
	"path/filepath"
	"strconv"

	"github.com/lightwebinc/beefcat/recv"
)

type benchMode struct {
	name   string
	stream []byte
}

func (r *rig) readerHomeB() (string, string) {
	h := filepath.Join(r.t.TempDir(), "reader")
	if code, _, e := cat(r.t, nil, "init", "-home", h, "-devchain", r.url); code != 0 {
		r.t.Fatalf("init: %d\n%s", code, e)
	}
	return h, r.identity(h)
}

func benchModes(r *rig, rk string, carriers int) []benchMode {
	sealed := r.stream(random(carriers<<22-carriers*200), "-to", rk)
	r.wallet()
	if code, _, e := cat(r.t, nil, "fund", "-home", r.home, "-n", strconv.Itoa(carriers+1), "-to", rk, "-wallet", "json+http://127.0.0.1:3321"); code != 0 {
		r.t.Fatalf("fund -to: %d\n%s", code, e)
	}
	bound := r.stream(random(carriers<<22-carriers*200), "-to", rk, "-bound")
	return []benchMode{{"sealed", sealed}, {"bound", bound}}
}

func binderOf(g *global) recv.Binder { return g.binder("") }
