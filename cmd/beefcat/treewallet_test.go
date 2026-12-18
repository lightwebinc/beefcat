package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"
)

// treeWallet is a BRC-100 wallet for the tests that pays any outputs it is
// asked for from one coin of its own, under a key no beefcat home knows,
// keeps its change, and mines the payment on the rig's chain. It is first
// paid by another home, so a home that funds through it spends nothing of
// its own.
type treeWallet struct {
	wallet.Interface
	r    *rig
	key  *ec.PrivateKey
	lock *script.Script
	coin *transaction.Transaction
	vout uint32
}

var (
	treeWalletsMu sync.Mutex
	treeWallets   = map[*rig]*treeWallet{}
)

// wallet is the rig's treeWallet, made and paid on first use, and set as
// the wallet every -wallet URL opens.
func (r *rig) wallet() *treeWallet {
	r.t.Helper()
	treeWalletsMu.Lock()
	defer treeWalletsMu.Unlock()
	if w := treeWallets[r]; w != nil {
		return w
	}
	key, err := ec.NewPrivateKey()
	if err != nil {
		r.t.Fatal(err)
	}
	addr, err := script.NewAddressFromPublicKey(key.PubKey(), false)
	if err != nil {
		r.t.Fatal(err)
	}
	lock, err := p2pkh.Lock(addr)
	if err != nil {
		r.t.Fatal(err)
	}
	payer := r.newHome(1)
	code, out, e := cat(r.t, nil, "withdraw", "-home", payer, "-sats", "200000", "-yes", addr.AddressString)
	if code != 0 {
		r.t.Fatalf("tree wallet: pay: %d\n%s%s", code, out, e)
	}
	txid := strings.Fields(string(out)[strings.Index(string(out), "txid"):])[1]
	r.chain.Mine()
	w := &treeWallet{r: r, key: key, lock: lock}
	if w.coin, err = w.mined(txid); err != nil {
		r.t.Fatal(err)
	}
	for i, o := range w.coin.Outputs {
		if o.LockingScript.Equals(lock) {
			w.vout = uint32(i) //nolint:gosec // a test
		}
	}
	treeWallets[r] = w
	r.t.Cleanup(func() {
		treeWalletsMu.Lock()
		delete(treeWallets, r)
		treeWalletsMu.Unlock()
	})
	old := openWallet
	openWallet = func(string) (wallet.Interface, error) { return w, nil }
	r.t.Cleanup(func() { openWallet = old })
	return w
}

func (w *treeWallet) mined(txid string) (*transaction.Transaction, error) {
	tx := w.r.chain.Tx(txid)
	mp, _, ok := w.r.chain.Proof(txid)
	if tx == nil || !ok {
		return nil, fmt.Errorf("tree wallet: %s is not mined", txid)
	}
	tx.MerklePath = mp
	return tx, nil
}

func (w *treeWallet) CreateAction(_ context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	un, err := p2pkh.Unlock(w.key, nil)
	if err != nil {
		return nil, err
	}
	tx := transaction.NewTransaction()
	tx.AddInputFromTx(w.coin, w.vout, un)
	var paid uint64
	for _, o := range args.Outputs {
		tx.AddOutput(&transaction.TransactionOutput{LockingScript: script.NewFromBytes(o.LockingScript), Satoshis: o.Satoshis})
		paid += o.Satoshis
	}
	have := w.coin.Outputs[w.vout].Satoshis
	if have < paid+2000 {
		return nil, errors.New("tree wallet: not enough")
	}
	tx.AddOutput(&transaction.TransactionOutput{LockingScript: w.lock, Satoshis: have - paid - 1000})
	if err := tx.Sign(); err != nil {
		return nil, err
	}
	if err := w.r.chain.Send(tx); err != nil {
		return nil, err
	}
	beef, err := tx.AtomicBEEF(false)
	if err != nil {
		return nil, err
	}
	w.coin = tx // unmined while the chain holds it
	if mined, err := w.mined(tx.TxID().String()); err == nil {
		w.coin = mined
	}
	w.vout = uint32(len(tx.Outputs) - 1) //nolint:gosec // a test
	return &wallet.CreateActionResult{Txid: *tx.TxID(), Tx: beef}, nil
}
