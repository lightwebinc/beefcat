package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/jsonwallet"
	"github.com/lightwebinc/bcommon/walletfund"
)

// The pool's coin can come from, and go back to, a BRC-100 wallet the user
// already runs (BSV Desktop, or any wallet on the wallet wire). The wallet
// then picks the coins, pays the fee and keeps its own change; beefcat's
// pool holds only what it spends on postage. Two calls do it:
//
//   - fund -wallet: the wallet's createAction pays the home's fund script,
//     and the Atomic BEEF it answers is imported once mined;
//   - withdraw -wallet: a BRC-29 payment to the wallet's identity key,
//     handed over by its internalizeAction, with no message box between.
//
// The wallet asks its user before it spends (createAction); taking a
// payment in (internalizeAction) and giving its identity key do not spend.

// walletTimeout bounds one call to the wallet. A spend can wait on its
// user's approval, so it is long.
const walletTimeout = 5 * time.Minute

// openWallet is the BRC-100 wallet at a URL: json+http for a desktop
// wallet's JSON interface, plain http for the wallet wire, loopback only.
// Tests replace it.
var openWallet = func(url string) (wallet.Interface, error) {
	return jsonwallet.Open("beefcat", url, walletTimeout)
}

// importPayment reads a wallet's payment for the pool once mined. Tests
// replace it.
var importPayment = walletfund.ImportWith

// walletIdentity is the identity key of the wallet at url, in hex.
func walletIdentity(ctx context.Context, url string) (string, error) {
	w, err := openWallet(url)
	if err != nil {
		return "", fmt.Errorf("wallet %s: %w", url, err)
	}
	key, err := walletfund.Identity(ctx, w, "beefcat")
	if err != nil {
		return "", fmt.Errorf("wallet %s: %w", url, err)
	}
	return key, nil
}

// internalize hands withdrawal n, its Atomic BEEF beef, to the wallet
// n.Wallet as a BRC-29 payment, and records the delivery in its notice.
func (g *global) internalize(ctx context.Context, n notice, beef []byte, path string) error {
	fail := func(err error) error {
		g.banner(yellow, "THE PAYMENT IS MADE BUT THE WALLET DID NOT TAKE IT",
			fmt.Sprintf("%d sat went to a key derived for %s, and the wallet at %s answered: %v", n.Satoshis, n.Recipient, n.Wallet, err),
			"The wallet cannot see the payment until it takes it. Hand it over again with: beefcat withdraw -redeliver "+n.Txid+" -wallet "+n.Wallet,
			"The notice is also in "+path+".")
		return errors.New("withdraw: the wallet did not take the payment")
	}
	w, err := openWallet(n.Wallet)
	if err != nil {
		return fail(err)
	}
	if err := walletfund.Remit(ctx, w, "beefcat", beef, 0, n.Prefix, n.Suffix, n.Sender, "beefcat pool withdrawal"); err != nil {
		return fail(err)
	}
	n.Delivered = true
	if _, err := g.writeNotice(n); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(g.stdout, "  taken in by the wallet at %s\n", n.Wallet)
	return nil
}

// fundFromWallet has the wallet at url pay sats to the home's fund script,
// waits for the block that mines it, and puts it in the pool. A payment
// the wallet made but that is not in the pool when the wait ends is not
// lost: it is printed with the command that imports it once mined.
func (g *global) fundFromWallet(ctx context.Context, e *engine, h *opened, url string, sats uint64) error {
	w, err := openWallet(url)
	if err != nil {
		return fmt.Errorf("wallet %s: %w", url, err)
	}
	fund, err := h.e.Signer().FundScript()
	if err != nil {
		return err
	}
	g.say("asking the wallet at %s to pay %d sat into the pool (it may ask you to approve)", url, sats)
	p, err := walletfund.Pay(ctx, w, "beefcat", fund, sats, "Fund the beefcat pool")
	if err != nil {
		// A wallet still waiting on its user's approval when the call gave
		// up can approve and pay afterwards: the coin is then at the fund
		// address, not lost.
		return fmt.Errorf("%w; if it pays after all, find the payment in the wallet and import it once mined with: beefcat fund -n 0 -txid TXID", err)
	}
	g.say("the wallet paid %d sat in %s; waiting for the block that mines it", sats, p.Txid)
	// A wallet that paid from change of its own not yet mined is read from
	// the chain view right after its block, and a view indexes a block some
	// time after it is mined: bcommon asks a view that is behind again for
	// five minutes, and each wait is said here.
	im, err := importPayment(ctx, p, fund, e.hc, e.payer, e.chain, walletfund.Options{Notify: func(wait time.Duration, err error) {
		g.say("the payment is mined and the chain view does not show it yet (%v); asking again in %s", err, wait.Round(time.Second))
	}})
	var pending *walletfund.PendingError
	switch {
	case errors.As(err, &pending):
		g.say("%v; import it once mined with: beefcat fund -n 0 -txid %s", pending.Err, pending.Txid)
		return errors.New("fund: the wallet's payment is not in the pool yet")
	case err != nil:
		return g.importError(h.e, err)
	}
	added, err := h.e.Pool.Add(im.Outputs...)
	if err != nil {
		return err
	}
	g.say("imported %d output(s), %d sat, mined at height %d; pool %d output(s), %d sat", added, im.Sats, im.Height, h.e.Pool.Count(), h.e.Pool.Balance())
	return nil
}
