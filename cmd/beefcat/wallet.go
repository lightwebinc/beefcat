package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/guard"
	"github.com/lightwebinc/bcommon/jsonwallet"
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

// walletIdentity is the identity key of the wallet at url, in hex.
func walletIdentity(ctx context.Context, url string) (string, error) {
	w, err := openWallet(url)
	if err != nil {
		return "", fmt.Errorf("wallet %s: %w", url, err)
	}
	res, err := w.GetPublicKey(ctx, wallet.GetPublicKeyArgs{IdentityKey: true}, "beefcat")
	if err != nil {
		return "", fmt.Errorf("wallet %s did not give its identity key: %w", url, err)
	}
	if res == nil || res.PublicKey == nil {
		return "", fmt.Errorf("wallet %s answered no identity key", url)
	}
	return hex.EncodeToString(res.PublicKey.Compressed()), nil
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
	prefix, err := base64.StdEncoding.DecodeString(n.Prefix)
	if err != nil {
		return fmt.Errorf("notice %s: derivation prefix: %w", path, err)
	}
	suffix, err := base64.StdEncoding.DecodeString(n.Suffix)
	if err != nil {
		return fmt.Errorf("notice %s: derivation suffix: %w", path, err)
	}
	sender, err := ec.PublicKeyFromString(n.Sender)
	if err != nil {
		return fmt.Errorf("notice %s: sender: %w", path, err)
	}
	w, err := openWallet(n.Wallet)
	if err != nil {
		return fail(err)
	}
	// The derivation goes as bytes and is written as base64 on the JSON
	// wire, which is the prefix and suffix the payment's key was derived
	// under (bwallet.PaymentKeyID).
	_, err = w.InternalizeAction(ctx, wallet.InternalizeActionArgs{
		Tx:          beef,
		Description: "beefcat pool withdrawal",
		Labels:      []string{"beefcat"},
		Outputs: []wallet.InternalizeOutput{{
			OutputIndex: 0,
			Protocol:    wallet.InternalizeProtocolWalletPayment,
			PaymentRemittance: &wallet.Payment{
				DerivationPrefix: prefix, DerivationSuffix: suffix, SenderIdentityKey: sender,
			},
		}},
	}, "beefcat")
	if err != nil {
		return fail(err)
	}
	n.Delivered = true
	if _, err := g.writeNotice(n); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(g.stdout, "  taken in by the wallet at %s\n", n.Wallet)
	return nil
}

// fundAfterMined waits for the wallet's payment beef, txid, to mine and
// imports it from the chain view.
func (g *global) fundAfterMined(ctx context.Context, e *engine, h *opened, beef []byte, txid string, fund *script.Script, later string) error {
	_, tx, _, err := guard.ParseBEEF(beef, guard.DefaultBound)
	if err != nil || tx == nil {
		g.say("the wallet paid the pool in %s, but its transaction could not be read (%v); %s", txid, err, later)
		return errors.New("fund: the wallet's payment is not in the pool yet")
	}
	g.say("the wallet paid in %s from coin of its own that has not mined; waiting for the block that mines it", txid)
	if _, _, err := e.payer.Await(ctx, "pool payment", tx); err != nil {
		g.say("the payment %s is not known to be mined (%v); %s", txid, err, later)
		return errors.New("fund: the wallet's payment is not in the pool yet")
	}
	im, err := bwallet.ImportTxid(ctx, txid, fund, e.chain, e.hc)
	if err != nil {
		g.say("the payment %s mined, but was not taken (%v); %s", txid, err, later)
		return g.importError(h.e, err)
	}
	added, err := h.e.Pool.Add(im.Outputs...)
	if err != nil {
		return err
	}
	g.say("imported %d output(s), %d sat, mined at height %d; pool %d output(s), %d sat", added, im.Sats, im.Height, h.e.Pool.Count(), h.e.Pool.Balance())
	return nil
}

// fundFromWallet has the wallet at url pay sats to the home's fund script,
// waits for the block that mines it, and puts it in the pool. A payment
// the wallet made but that is not mined in time is not lost: it is printed
// with the command that imports it once it is.
func (g *global) fundFromWallet(ctx context.Context, e *engine, h *opened, url string, sats uint64) error {
	w, err := openWallet(url)
	if err != nil {
		return fmt.Errorf("wallet %s: %w", url, err)
	}
	fund, err := h.e.Signer().FundScript()
	if err != nil {
		return err
	}
	no := false
	g.say("asking the wallet at %s to pay %d sat into the pool (it may ask you to approve)", url, sats)
	res, err := w.CreateAction(ctx, wallet.CreateActionArgs{
		Description: "Fund the beefcat pool",
		Outputs: []wallet.CreateActionOutput{{
			LockingScript: fund.Bytes(), Satoshis: sats, OutputDescription: "beefcat pool coin",
		}},
		Labels:  []string{"beefcat"},
		Options: &wallet.CreateActionOptions{RandomizeOutputs: &no, AcceptDelayedBroadcast: &no},
	}, "beefcat")
	if err != nil {
		// A wallet still waiting on its user's approval when the call gave
		// up can approve and pay afterwards: the coin is then at the fund
		// address, not lost.
		return fmt.Errorf("the wallet did not answer with a payment (%w); if it pays after all, find the payment in the wallet and import it once mined with: beefcat fund -n 0 -txid TXID", err)
	}
	txid := res.Txid.String()
	later := "import it once mined with: beefcat fund -n 0 -txid " + txid
	if len(res.Tx) == 0 {
		g.say("the wallet paid the pool in %s and handed over no transaction; %s", txid, later)
		return errors.New("fund: the wallet's payment is not in the pool yet")
	}
	im, err := bwallet.ImportBEEF(ctx, res.Tx, fund, e.hc, bwallet.ImportOptions{})
	if errors.Is(err, bwallet.ErrUnprovenParent) {
		// A wallet often pays from its own change that has not mined: the
		// payment is then two unmined hops from a proof. Wait for it to
		// mine and read it from the chain view, as fund -txid does.
		return g.fundAfterMined(ctx, e, h, res.Tx, txid, fund, later)
	}
	if err != nil {
		g.say("the wallet paid the pool in %s, but its transaction was not taken (%v); %s", txid, err, later)
		return g.importError(h.e, err)
	}
	if !im.Mined {
		g.say("the wallet paid %d sat in %s; waiting for the block that mines it", im.Sats, im.Txid)
		mp, height, err := e.payer.Await(ctx, "pool payment", im.Tx)
		if err != nil {
			g.say("the payment %s is not known to be mined (%v); %s", im.Txid, err, later)
			return errors.New("fund: the wallet's payment is not in the pool yet")
		}
		im.Tx.MerklePath = mp
		beef, err := im.Tx.BEEF()
		if err != nil {
			return err
		}
		if im, err = bwallet.ImportBEEF(ctx, beef, fund, e.hc, bwallet.ImportOptions{RefuseUnmined: true}); err != nil {
			g.say("the payment %s mined at height %d, but its proof was not taken (%v); %s", txid, height, err, later)
			return g.importError(h.e, err)
		}
	}
	added, err := h.e.Pool.Add(im.Outputs...)
	if err != nil {
		return err
	}
	g.say("imported %d output(s), %d sat, mined at height %d; pool %d output(s), %d sat", added, im.Sats, im.Height, h.e.Pool.Count(), h.e.Pool.Balance())
	return nil
}
