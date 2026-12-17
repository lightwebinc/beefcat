package main

import (
	"context"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"

	"github.com/lightwebinc/bcommon/mint"
)

// coin is a P2PKH output of sats and its lock, as a pool coin is.
func coin(t *testing.T, sats uint64) (mint.Input, *script.Script) {
	t.Helper()
	key, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := script.NewAddressFromPublicKey(key.PubKey(), true)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := p2pkh.Lock(addr)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := p2pkh.Unlock(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	prev := transaction.NewTransaction()
	prev.AddOutput(&transaction.TransactionOutput{Satoshis: sats, LockingScript: lock})
	return mint.Input{Tx: prev, Vout: 0, Unlocker: unlock}, lock
}

// The payments of the 2026-12-17 run: 40 sat from coins of 150 and 200 sat
// paid 110 and 160 in fee under mint.DefaultFees and kept no change. Under
// fees each pays the network rate and keeps its change.
func TestWithdrawKeepsChange(t *testing.T) {
	withChange, whole, err := paymentFees()
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []uint64{150, 200, 2400} {
		fee, dest := coin(t, in)
		tx, err := mint.Payment(context.Background(), dest, 40, fee, dest, fees)
		if err != nil {
			t.Fatalf("%d sat coin: %v", in, err)
		}
		if len(tx.Outputs) != 2 {
			t.Fatalf("%d sat coin: %d outputs, want a payment and change", in, len(tx.Outputs))
		}
		paid := in - tx.TotalOutputSatoshis()
		if want, _ := fees.For(tx.Size()); paid < want || paid > withChange {
			t.Fatalf("%d sat coin: fee %d for %d bytes, want %d to %d", in, paid, tx.Size(), want, withChange)
		}
	}
	// A coin paid whole has one output and pays at most whole.
	fee, dest := coin(t, 150)
	tx, err := mint.Payment(context.Background(), dest, 150-whole, fee, dest, fees)
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.Outputs) != 1 || 150-tx.TotalOutputSatoshis() != whole {
		t.Fatalf("whole coin: %d outputs, fee %d, want 1 and %d", len(tx.Outputs), 150-tx.TotalOutputSatoshis(), whole)
	}
	// The smallest coin a payment of 40 is taken from (need) still pays it.
	fee, dest = coin(t, 40+withChange)
	if _, err := mint.Payment(context.Background(), dest, 40, fee, dest, fees); err != nil {
		t.Fatalf("a coin of exactly the need: %v", err)
	}
	if withChange > 25 || whole > 20 {
		t.Fatalf("fees %d and %d: more than the network rate", withChange, whole)
	}
}
