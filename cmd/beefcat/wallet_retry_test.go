package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/walletfund"
)

// fund -wallet says each wait for a chain view that is behind the block,
// imports once the view shows the payment, and when the view stays behind
// prints the command that imports the payment later. The asking itself is
// bcommon's (walletfund.ImportWith) and is tested there.
func TestFundFromWalletWaitsForTheChainView(t *testing.T) {
	r := newRig(t, 1)
	key, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	w := &standIn{t: t, payer: r.newHome(1), key: key}
	oldW, oldI := openWallet, importPayment
	openWallet = func(string) (wallet.Interface, error) { return w, nil }
	defer func() { openWallet, importPayment = oldW, oldI }()
	const url = "json+http://127.0.0.1:3321"
	behind := nodeapi.ErrTxNotFound

	// The view is behind twice, then shows the payment.
	importPayment = func(ctx context.Context, p *walletfund.Payment, fund *script.Script, hc chaintracker.ChainTracker, a walletfund.Awaiter, c walletfund.Chain, o walletfund.Options) (*bwallet.Import, error) {
		if o.Notify == nil {
			t.Fatal("no notice of a wait")
		}
		o.Notify(5*time.Second, behind)
		o.Notify(10*time.Second, behind)
		return oldI(ctx, p, fund, hc, a, c, o)
	}
	code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0", "-wallet", url, "-sats", "7000")
	if code != 0 || !strings.Contains(e, "imported 1 output(s), 7000 sat") ||
		strings.Count(e, "the chain view does not show it yet") != 2 || !strings.Contains(e, "asking again in 5s") || !strings.Contains(e, "asking again in 10s") {
		t.Fatalf("behind, then imported: %d\n%s%s", code, o, e)
	}

	// The view stays behind: the payment is named with the command that imports it.
	var txid string
	importPayment = func(_ context.Context, p *walletfund.Payment, _ *script.Script, _ chaintracker.ChainTracker, _ walletfund.Awaiter, _ walletfund.Chain, o walletfund.Options) (*bwallet.Import, error) {
		txid = p.Txid
		o.Notify(30*time.Second, behind)
		return nil, &walletfund.PendingError{Txid: p.Txid, Err: errors.Join(errors.New("the chain view was still behind after 5m0s"), behind)}
	}
	code, o, e = cat(t, nil, "fund", "-home", r.home, "-n", "0", "-wallet", url, "-sats", "7000")
	if code == 0 || !strings.Contains(e, "beefcat fund -n 0 -txid "+txid) || !strings.Contains(e, "still behind") {
		t.Fatalf("still behind: %d\n%s%s", code, o, e)
	}

	// Another error is not a wait: nothing is said of one.
	importPayment = func(_ context.Context, p *walletfund.Payment, _ *script.Script, _ chaintracker.ChainTracker, _ walletfund.Awaiter, _ walletfund.Chain, _ walletfund.Options) (*bwallet.Import, error) {
		return nil, &walletfund.PendingError{Txid: p.Txid, Err: errors.New("the view is broken")}
	}
	code, o, e = cat(t, nil, "fund", "-home", r.home, "-n", "0", "-wallet", url, "-sats", "7000")
	if code == 0 || strings.Contains(e, "asking again") || !strings.Contains(e, "the view is broken") {
		t.Fatalf("another error: %d\n%s%s", code, o, e)
	}
}
