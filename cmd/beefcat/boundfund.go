package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/carrier"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/producer"

	"github.com/lightwebinc/beefcat/internal/home"
	"github.com/lightwebinc/beefcat/wire"
)

// A tree made out to a reader is never paid for from the pool. Every pool
// coin is locked to the home's fund key, which plain streams show beside
// the sender's identity: a bound tree that spent one, or paid change to it,
// would name its sender to anyone who looks the tree up. The user's
// BRC-100 wallet pays for it instead and keeps its own change, and the
// tree carries one more output than the carriers it is for, under the
// same key: the reserve, which pays the sweep's fee, so the sweep needs no
// pool coin either. What is left of the reserve after the fee goes to the
// sweep's tombstone, under the tree's key.

// sweepSize is about how many bytes the sweep of a tree of n outputs and
// its reserve takes: each input spends a funding output (outpoint, a
// signature and a key), and one tombstone is paid.
func sweepSize(n int) int { return 10 + (n+1)*150 + 80 }

// reserveSats is the reserve of a bound tree of n outputs: the sweep's fee,
// and the dust threshold on top so the tombstone keeps something.
func reserveSats(n int) (uint64, error) {
	fee, err := fees.For(sweepSize(n))
	if err != nil {
		return 0, err
	}
	return fee + fees.Dust, nil
}

// walletTree is producer.Trees.Fund for a tree made out to e.bindTo: the
// wallet at e.walletURL pays count outputs of treeSats and the reserve, all
// locked to one key under a key id of the tree's own, and broadcasts it;
// the binding is recorded before the block is waited for.
func (e *engine) walletTree(ctx context.Context, count int) (*transaction.Transaction, *transaction.MerklePath, uint32, error) {
	sg := e.h.e.Signer()
	var kid [wire.KeyIDLen]byte
	if _, err := rand.Read(kid[:]); err != nil {
		return nil, nil, 0, err
	}
	lock, err := carrier.FundingLock(ctx, sg, sg.Originator, wire.BoundFunding(e.bindTo, kid))
	if err != nil {
		return nil, nil, 0, err
	}
	reserve, err := reserveSats(count)
	if err != nil {
		return nil, nil, 0, err
	}
	w, err := openWallet(e.walletURL)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("wallet %s: %w", e.walletURL, err)
	}
	outs := make([]wallet.CreateActionOutput, 0, count+1)
	for range count {
		outs = append(outs, wallet.CreateActionOutput{LockingScript: lock.Bytes(), Satoshis: treeSats, OutputDescription: "beefcat postage"})
	}
	outs = append(outs, wallet.CreateActionOutput{LockingScript: lock.Bytes(), Satoshis: reserve, OutputDescription: "beefcat sweep reserve"})
	no := false
	e.g.say("asking the wallet at %s to pay a funding tree of %d output(s) and its sweep reserve, %d sat (it may ask you to approve)", e.walletURL, count, uint64(count)*treeSats+reserve) //nolint:gosec // count is at most 1023
	res, err := w.CreateAction(ctx, wallet.CreateActionArgs{
		Description: "Postage for a beefcat reader",
		Outputs:     outs,
		Options:     &wallet.CreateActionOptions{RandomizeOutputs: &no, AcceptDelayedBroadcast: &no},
	}, "beefcat")
	if err != nil {
		return nil, nil, 0, fmt.Errorf("wallet %s paid no funding tree: %w", e.walletURL, err)
	}
	if res == nil || len(res.Tx) == 0 {
		return nil, nil, 0, errors.New("the wallet answered no transaction")
	}
	tx, err := transaction.NewTransactionFromBEEF(res.Tx)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("the wallet's funding tree: %w", err)
	}
	if err := checkBoundTree(tx, lock, count, reserve); err != nil {
		return nil, nil, 0, err
	}
	// Recorded before the wait: a run that stops here still knows the
	// tree's reader and key id when it is adopted later.
	txid := tx.TxID().String()
	rate := fees.Rate // the rate reserveSats sized the reserve at
	if !fees.MaxRate.IsZero() && rate.Cmp(fees.MaxRate) > 0 {
		rate = fees.MaxRate
	}
	e.h.st.Bind(txid, home.Binding{Reader: hex.EncodeToString(e.bindTo.Compressed()), KeyID: wire.KeyID(kid), RawHex: tx.Hex(),
		Fee: &home.ReserveFee{Sats: rate.Sats, Bytes: rate.Bytes, Floor: fees.Floor}})
	if err := e.h.st.Save(); err != nil {
		return nil, nil, 0, err
	}
	mp, height, err := e.awaitTree(ctx, tx)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("%w; the wallet broadcast funding tree %s and this home keeps it: run `beefcat fund` again to wait for it once more", err, txid)
	}
	return tx, mp, height, nil
}

// progressEvery is how often awaitTree says it is still waiting.
var progressEvery = time.Minute

// awaitTree waits for the block that mines tx, a funding tree a wallet
// broadcast, and says so while it waits: the txid, how long it has waited
// and how many blocks have passed since the wait began. A wait that ends
// without the block says what that means.
func (e *engine) awaitTree(ctx context.Context, tx *transaction.Transaction) (*transaction.MerklePath, uint32, error) {
	txid := tx.TxID().String()
	limit := e.payer.Timeout
	if limit <= 0 {
		limit = producer.DefaultTimeout
	}
	start := time.Now()
	from, ferr := e.hc.CurrentHeight(ctx)
	e.g.say("waiting for the block that mines funding tree %s (the wallet broadcast it; giving up after %s, set by -wait)", txid, limit)
	blocks := func() string {
		if ferr != nil {
			return "blocks passed unknown"
		}
		tip, err := e.hc.CurrentHeight(ctx)
		if err != nil || tip < from {
			return "blocks passed unknown"
		}
		return fmt.Sprintf("%d block(s) passed, tip %d", tip-from, tip)
	}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		t := time.NewTicker(progressEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				e.g.say("still waiting for funding tree %s to be mined: %s waited, %s", txid, time.Since(start).Round(time.Second), blocks())
			}
		}
	}()
	mp, height, err := e.payer.Await(ctx, "funding tree", tx)
	close(done)
	<-stopped
	if err != nil && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
		return nil, 0, fmt.Errorf("funding tree %s was not mined within %s (%s): it may still be mined later, or the network may have dropped it; look it up by its txid", txid, limit, blocks())
	}
	return mp, height, err
}

// checkBoundTree refuses a tree the wallet built other than it was asked:
// the outputs in order, every one under lock.
func checkBoundTree(tx *transaction.Transaction, lock *script.Script, count int, reserve uint64) error {
	if len(tx.Outputs) < count+1 {
		return fmt.Errorf("the wallet's funding tree has %d output(s), not %d and its reserve", len(tx.Outputs), count)
	}
	for i := 0; i <= count; i++ {
		o := tx.Outputs[i]
		want := uint64(treeSats)
		if i == count {
			want = reserve
		}
		if !o.LockingScript.Equals(lock) || o.Satoshis != want {
			return fmt.Errorf("the wallet's funding tree: output %d is not the one asked for", i)
		}
	}
	return nil
}

// reserveOf is the vout of tree's sweep reserve when it is made out to a
// reader (the output after its count, under the same lock), and false for
// a plain tree.
func reserveOf(tree *transaction.Transaction, t *funding.Tree) (uint32, bool) {
	n := int(t.Count)
	if len(tree.Outputs) <= n || n == 0 || !tree.Outputs[n].LockingScript.Equals(tree.Outputs[0].LockingScript) {
		return 0, false
	}
	return t.Count, true
}

// sweepBound sweeps tree, made out to a reader, with no pool coin: its
// reserve pays the fee and the rest goes to the tombstone, all under the
// tree's own key. The record is kept as cmdSweep keeps a pool-paid one.
func (e *engine) sweepBound(ctx context.Context, id string, tree *transaction.Transaction, t *funding.Tree, vouts []uint32) (*transaction.Transaction, error) {
	st := e.h.st
	r, ok := reserveOf(tree, t)
	if !ok {
		return nil, fmt.Errorf("sweep of tree %s: it is made out to a reader and has no sweep reserve; only the pool could pay its fee, and that would name you", id)
	}
	params, err := treeParams(st, id)
	if err != nil {
		return nil, err
	}
	sg := e.h.e.Signer()
	tomb, err := carrier.FundingLock(ctx, sg, sg.Originator, params)
	if err != nil {
		return nil, err
	}
	tx, err := carrier.SweepAt(ctx, sg, sg.Originator, params, tree, append(vouts, r), nil, 0, nil, tomb, reserveFees(st.Bound[id]))
	if err != nil {
		return nil, fmt.Errorf("sweep of tree %s: %w", id, err)
	}
	used := t.Next
	t.Next = t.Count
	st.Sweeps = append(st.Sweeps, home.Sweep{Tree: id, Txid: tx.TxID().String(), RawHex: tx.Hex()})
	if err := st.Save(); err != nil {
		return nil, err
	}
	_, height, err := e.payer.SettleAndWait(ctx, "sweep", tx)
	if err != nil {
		if errors.Is(err, producer.ErrRefused) || !strings.Contains(err.Error(), "waiting for a proof") {
			st.Sweeps = st.Sweeps[:len(st.Sweeps)-1]
			t.Next = used
			if serr := st.Save(); serr != nil {
				return nil, serr
			}
			return nil, fmt.Errorf("sweep of tree %s: %w", id, err)
		}
		return nil, fmt.Errorf("%w (the sweep is broadcast; run `beefcat sweep -yes` again later)", err)
	}
	st.Sweeps[len(st.Sweeps)-1].Height = height
	return tx, st.Save()
}

// adoptBound adopts every tree a wallet broadcast for a reader in an
// earlier run that stopped before its block: the binding kept the tree,
// so it is found by its txid, waited for, and recorded as fund records a
// tree it saw mined. One still not mined is said and left for a later run.
func (e *engine) adoptBound(ctx context.Context) error {
	st := e.h.st
	for txid, b := range st.Bound {
		if b.RawHex == "" || st.Tree(txid) != nil {
			continue
		}
		tx, err := transaction.NewTransactionFromHex(b.RawHex)
		if err != nil || tx.TxID().String() != txid || len(tx.Outputs) < 2 {
			return fmt.Errorf("funding tree %s: the home's record of it is not that tree", txid)
		}
		count := len(tx.Outputs) - 1
		for count > 0 && !tx.Outputs[count].LockingScript.Equals(tx.Outputs[0].LockingScript) {
			count-- // the wallet's change follows the reserve
		}
		if count == 0 {
			return fmt.Errorf("funding tree %s: no sweep reserve under its key", txid)
		}
		e.g.say("funding tree %s, made out to %s, was broadcast by an earlier run", txid, b.Reader)
		mp, height, err := e.awaitTree(ctx, tx)
		if err != nil {
			e.g.say("funding tree %s is not mined yet (%v); run `beefcat fund` again later", txid, err)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		beef, err := funding.KeepBEEF(tx, mp)
		if err != nil {
			return fmt.Errorf("funding tree %s: %w", txid, err)
		}
		rec := funding.Tree{IdentityKeyHex: e.h.e.Signer().IdentityHex(), Txid: txid, RawHex: b.RawHex,
			BumpHex: funding.BumpHex(mp), Height: height, BeefHex: beef, Sats: treeSats,
			Count: uint32(count), Funder: "wallet"} //nolint:gosec // at most 1023
		if err := (treeState{e}).Adopt(rec); err != nil {
			return err
		}
		e.g.say("adopted funding tree %s: %d output(s) made out to %s, mined at height %d", txid, count, b.Reader, height)
	}
	return nil
}

// reserveFees is the fee policy a bound tree is swept at: the one its
// reserve was sized at when the tree was made, or today's for a record
// that names none.
func reserveFees(b home.Binding) mint.Fees {
	if b.Fee == nil || b.Fee.Bytes == 0 {
		return fees
	}
	return mint.Fees{Rate: mint.Rate{Sats: b.Fee.Sats, Bytes: b.Fee.Bytes}, Floor: b.Fee.Floor, Dust: fees.Dust}
}
