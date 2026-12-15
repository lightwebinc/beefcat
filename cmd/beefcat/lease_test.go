//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lightwebinc/bcommon/homelock"

	"github.com/lightwebinc/beefcat/internal/home"
)

// TestHomeLock: a command on a home another command holds is refused.
func TestHomeLock(t *testing.T) {
	r := newRig(t, 1)
	unlock, err := home.Lock(r.home, home.Lease{})
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0"); code != exitError || !strings.Contains(e, "in use by another beefcat command") {
		t.Fatalf("fund on a held home: %d\n%s%s", code, o, e)
	}
}

// TestHomeLease: a home leased to another host is refused, naming that host
// and -take-lease; -take-lease moves the lease here; a lease taken under
// -host-id is that identity's alone.
func TestHomeLease(t *testing.T) {
	r := newRig(t, 1)
	fund := func(flags ...string) (int, string) {
		t.Helper()
		code, o, e := cat(t, nil, append([]string{"fund", "-home", r.home, "-n", "0"}, flags...)...)
		return code, string(o) + e
	}
	ok := func(flags ...string) {
		t.Helper()
		if code, out := fund(flags...); code != 0 {
			t.Fatalf("fund %v: %d\n%s", flags, code, out)
		}
	}
	refused := func(want string, flags ...string) {
		t.Helper()
		if code, out := fund(flags...); code != exitError || !strings.Contains(out, want) {
			t.Fatalf("fund %v: %d, want %d with %q\n%s", flags, code, exitError, want, out)
		}
	}
	other := `{"v":1,"host":"other.example","since":"2026-01-01T00:00:00Z"}` + "\n"
	if err := os.WriteFile(filepath.Join(r.home, homelock.LeaseFile), []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	refused(`leased to the host "other.example"`)
	refused("-take-lease")
	ok("-take-lease")
	if l, err := homelock.ReadLease(r.home); err != nil || l.Host == "other.example" {
		t.Fatalf("lease after -take-lease: %+v %v", l, err)
	}
	ok()

	ok("-take-lease", "-host-id", "instance-a")
	ok("-host-id", "instance-a")
	refused("-take-lease")
	refused("-take-lease", "-host-id", "instance-b")
	t.Setenv("BEEFCAT_HOST_ID", "instance-a")
	ok()
}
