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

// TestHomeLeaseEnvironment: BEEFCAT_HOST_ID that is not the lease's is
// refused, an explicit -host-id overrides it, and BEEFCAT_TAKE_LEASE takes
// nothing: only the flag moves a lease.
func TestHomeLeaseEnvironment(t *testing.T) {
	r := newRig(t, 1)
	fund := func(flags ...string) (int, string) {
		t.Helper()
		code, o, e := cat(t, nil, append([]string{"fund", "-home", r.home, "-n", "0"}, flags...)...)
		return code, string(o) + e
	}
	if code, out := fund("-take-lease", "-host-id", "instance-a"); code != 0 {
		t.Fatalf("take the lease as instance-a: %d\n%s", code, out)
	}
	t.Setenv("BEEFCAT_HOST_ID", "instance-b")
	if code, out := fund(); code != exitError || !strings.Contains(out, "-take-lease") {
		t.Fatalf("BEEFCAT_HOST_ID instance-b on instance-a's lease: %d\n%s", code, out)
	}
	if code, out := fund("-host-id", "instance-a"); code != 0 {
		t.Fatalf("-host-id instance-a over BEEFCAT_HOST_ID instance-b: %d\n%s", code, out)
	}
	t.Setenv("BEEFCAT_TAKE_LEASE", "1")
	if code, out := fund(); code != exitError || !strings.Contains(out, "-take-lease") {
		t.Fatalf("BEEFCAT_TAKE_LEASE took the lease: %d\n%s", code, out)
	}
	if l, err := homelock.ReadLease(r.home); err != nil || l.HostID == "" {
		t.Fatalf("the lease moved: %+v %v", l, err)
	}
}

// TestLeaseFlagsRefused: a command that takes no lock refuses the lease
// flags instead of ignoring them.
func TestLeaseFlagsRefused(t *testing.T) {
	r := newRig(t, 1)
	for _, args := range [][]string{
		{"status", "-home", r.home, "-take-lease"},
		{"status", "-home", r.home, "-host-id", "instance-a"},
		{"verify", "-home", r.home, "-take-lease"},
		{"-l", "127.0.0.1:0", "-home", r.home, "-host-id", "instance-a"},
	} {
		code, o, e := cat(t, nil, args...)
		if code != exitUsage || !strings.Contains(e, "the lease flags are for init, fund, sweep, withdraw and sending") {
			t.Fatalf("%v: %d\n%s%s", args, code, o, e)
		}
	}
	t.Setenv("BEEFCAT_HOST_ID", "instance-a")
	if code, o, e := cat(t, nil, "status", "-home", r.home); code != 0 {
		t.Fatalf("status with BEEFCAT_HOST_ID: %d\n%s%s", code, o, e)
	}
}

// TestHostIDNotInConfig: a host_id written into the home's config.json is
// not read: the home moves between hosts, so its identity there is none.
func TestHostIDNotInConfig(t *testing.T) {
	r := newRig(t, 1)
	if code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0", "-take-lease", "-host-id", "instance-a"); code != 0 {
		t.Fatalf("take the lease as instance-a: %d\n%s%s", code, o, e)
	}
	p := filepath.Join(r.home, "config.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "{", `{"host_id": "instance-a",`, 1))
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0"); code != exitError || !strings.Contains(e, "-take-lease") {
		t.Fatalf("host_id in config.json was used: %d\n%s%s", code, o, e)
	}
}
