package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/beefcat/recv"
	"github.com/lightwebinc/beefcat/seal"
	"github.com/lightwebinc/beefcat/wire"
)

// opener opens sealed streams with the reader's key: the BRC-100 wallet
// at walletURL, else the home's identity. A reader with neither has no
// opener, and a sealed stream is refused for that. The wallet is opened
// only when a sealed stream arrives: a reader of plain streams needs no
// key.
func (g *global) opener(walletURL string) recv.Opener {
	if walletURL == "" {
		if _, err := os.Stat(filepath.Join(g.home, "identity.json")); err != nil {
			return nil
		}
	}
	return func(ctx context.Context, sender [33]byte, stream [16]byte, b wire.SealBlock) (*seal.Key, error) {
		var w wallet.Interface
		if walletURL != "" {
			var err error
			if w, err = openWallet(walletURL); err != nil {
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
		if err != nil && !errors.Is(err, seal.ErrNotForYou) {
			return nil, err
		}
		return k, err
	}
}
