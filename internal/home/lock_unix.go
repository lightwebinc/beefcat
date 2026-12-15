//go:build unix

package home

import (
	"context"
	"errors"
	"fmt"

	"github.com/lightwebinc/bcommon/homelock"
)

// ErrLocked is a home another beefcat command is using.
var ErrLocked = errors.New("the home is in use by another beefcat command")

// Lock takes the home's lock: one command that spends from its pool or
// writes its state at a time, on one host. It is bcommon's homelock: a
// flock that excludes other commands on this host, and a lease naming the
// host that uses the home, which refuses another host on a shared or
// synchronized tree until it is run once with -take-lease. The returned
// function releases the flock and leaves the lease.
func Lock(dir string, l Lease) (func(), error) {
	unlock, err := homelock.Lock(context.Background(), dir, homelock.Options{TakeLease: l.Take, Override: "-take-lease", HostID: l.HostID})
	if errors.Is(err, homelock.ErrInUse) {
		return nil, fmt.Errorf("%w: %s", ErrLocked, dir)
	}
	return unlock, err
}
