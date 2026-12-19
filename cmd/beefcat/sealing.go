package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/pushdrop"

	"github.com/lightwebinc/beefcat/recv"
	"github.com/lightwebinc/beefcat/seal"
	"github.com/lightwebinc/beefcat/wire"
)

// openTimeout bounds opening a sealed stream, every wallet call in it
// together. A receiver opens unattended, and a sender waits two minutes
// for its verdict by default (-w), so a wallet left waiting on a prompt
// is no verdict by then, not five minutes later.
const openTimeout = 2 * time.Minute

// openReaderWallet is the reader's BRC-100 wallet at a URL. Tests replace
// it.
var openReaderWallet = func(url string) (wallet.Interface, error) {
	return jsonwallet.Open("beefcat", url, openTimeout)
}

// opener opens sealed streams with the reader's key: the BRC-100 wallet
// at walletURL, else the home's identity. A reader with neither has no
// opener, and a sealed stream is refused for that. The wallet is opened
// only when a sealed stream arrives: a reader of plain streams needs no
// key. With groups, a stream not sealed to the reader is tried as a
// member of each group, through the borg client bc.
func (g *global) opener(walletURL string, bc *borgClient, groups []borgRef) recv.Opener {
	if walletURL == "" {
		if _, err := os.Stat(filepath.Join(g.home, "identity.json")); err != nil {
			return nil
		}
	}
	return func(ctx context.Context, sender [33]byte, stream [16]byte, b wire.SealBlock) (*seal.Key, error) {
		ctx, cancel := context.WithTimeout(ctx, openTimeout)
		defer cancel()
		var w wallet.Interface
		if walletURL != "" {
			var err error
			if w, err = openReaderWallet(walletURL); err != nil {
				return nil, err
			}
		} else {
			e, err := g.wallet()
			if err != nil {
				return nil, err
			}
			w = e.Signer()
		}
		k, err := seal.Open(ctx, w, "beefcat", sender, stream, b)
		if errors.Is(err, seal.ErrNotForYou) && len(groups) > 0 {
			k, err = bc.openGroups(ctx, w, groups, sender, stream, b)
		}
		if err != nil && !errors.Is(err, seal.ErrNotForYou) {
			return nil, err
		}
		return k, err
	}
}

// greetingSigner is a listener's identity for signing its greetings: the
// BRC-100 wallet at walletURL, else the home's identity. A listener with
// neither greets unsigned.
func (g *global) greetingSigner(walletURL string) func(ctx context.Context) (wallet.Interface, error) {
	if walletURL == "" {
		if _, err := os.Stat(filepath.Join(g.home, "identity.json")); err != nil {
			return nil
		}
	}
	return func(context.Context) (wallet.Interface, error) {
		if walletURL != "" {
			return openReaderWallet(walletURL)
		}
		e, err := g.wallet()
		if err != nil {
			return nil, err
		}
		return e.Signer(), nil
	}
}

// binder recomputes a bound stream's keys with the reader's key, as the
// opener does: the BRC-100 wallet at walletURL, else the home's identity.
func (g *global) binder(walletURL string) recv.Binder {
	sign := g.greetingSigner(walletURL)
	if sign == nil {
		return nil
	}
	return func(ctx context.Context, identity [33]byte, keyID string) (*ec.PublicKey, error) {
		ctx, cancel := context.WithTimeout(ctx, openTimeout)
		defer cancel()
		w, err := sign(ctx)
		if err != nil {
			return nil, err
		}
		id, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "beefcat")
		if err != nil {
			return nil, err
		}
		sender, err := ec.PublicKeyFromBytes(identity[:])
		if err != nil {
			return nil, err
		}
		d := pushdrop.Derivation{Protocol: wire.Protocol, KeyID: keyID, Counterparty: id.PublicKey}
		return d.ReaderLockingKey(ctx, w, "beefcat", sender)
	}
}
