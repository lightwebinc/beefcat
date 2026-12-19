package home

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const groupsFile = "groups.json"

// Group is what a sender keeps of one borg group it sealed to: the highest
// record sequence and epoch it has seen, which no later lookup may answer
// below, and the receiving key it last confirmed on the chain.
type Group struct {
	// Name is the group's name as its records gave it.
	Name string `json:"name,omitempty"`
	// Gseq and Epoch are the highest seen. They never go down.
	Gseq  uint64 `json:"gseq"`
	Epoch uint64 `json:"epoch"`
	// Receive is the receiving key of epoch ReceiveEpoch (hex), which
	// began at height Began, confirmed at Confirmed. It is good only while
	// ReceiveEpoch is Epoch: a higher epoch seen without its key leaves
	// no key to seal to.
	Receive      string `json:"receive,omitempty"`
	ReceiveEpoch uint64 `json:"receive_epoch,omitempty"`
	Began        uint32 `json:"began,omitempty"`
	// RotateEvery is the organization's own age limit for the epoch's key
	// (blocks; 0 for none), as the confirmed lookup read it. A record
	// written without it (nil) is held to the sender's limit only.
	RotateEvery *uint64   `json:"rotate_every,omitempty"`
	Confirmed   time.Time `json:"confirmed,omitzero"`
}

// Groups is the home's record of groups, in groups.json. Every change is
// written before it returns. The caller holds the home's lock.
type Groups struct {
	mu   sync.Mutex
	path string
	G    map[string]Group `json:"groups"`
}

// LoadGroups reads the home's record of groups, or starts an empty one.
func LoadGroups(dir string) (*Groups, error) {
	g := &Groups{path: filepath.Join(dir, groupsFile), G: map[string]Group{}}
	raw, err := os.ReadFile(g.path)
	if errors.Is(err, os.ErrNotExist) {
		return g, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, g); err != nil {
		return nil, fmt.Errorf("%s: %w", groupsFile, err)
	}
	if g.G == nil {
		g.G = map[string]Group{}
	}
	return g, nil
}

// Get is the record of the group under key.
func (g *Groups) Get(key string) (Group, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, ok := g.G[key]
	return r, ok
}

// Update changes the record under key with f, keeps gseq and epoch at the
// higher of old and new, and writes the file.
func (g *Groups) Update(key string, f func(*Group)) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	old, had := g.G[key]
	r := old
	f(&r)
	r.Gseq, r.Epoch = max(r.Gseq, old.Gseq), max(r.Epoch, old.Epoch)
	if sameGroup(r, old) {
		return nil
	}
	g.G[key] = r
	raw, err := json.MarshalIndent(g, "", "  ")
	if err == nil {
		err = writeAtomic(g.path, append(raw, '\n'))
	}
	if err != nil {
		// What is not on disk is not held.
		if had {
			g.G[key] = old
		} else {
			delete(g.G, key)
		}
	}
	return err
}

func sameGroup(a, b Group) bool {
	ra, rb := a.RotateEvery, b.RotateEvery
	a.RotateEvery, b.RotateEvery = nil, nil
	return a == b && (ra == rb || (ra != nil && rb != nil && *ra == *rb))
}
