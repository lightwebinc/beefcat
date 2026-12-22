package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/producer"
	"github.com/lightwebinc/bcommon/publish"
	"github.com/lightwebinc/bcommon/testchain"

	"github.com/lightwebinc/beefcat/internal/peerpay"
	"github.com/lightwebinc/beefcat/wire"
)

// other is the transaction a competing spend is made by.
var other = strings.Repeat("ab", 32)

// spendFirstInput marks the first input of the transaction txid spent by
// other, as a competing spend the network took first would.
func spendFirstInput(t *testing.T, c *testchain.Chain, txid string) {
	t.Helper()
	tx := c.Tx(txid)
	if tx == nil {
		t.Fatalf("the chain does not hold %s", txid)
	}
	in := tx.Inputs[0]
	c.SpendElsewhere(in.SourceTXID.String(), in.SourceTxOutIndex, other)
}

// spendNextElsewhere does spendFirstInput to the next transaction the chain
// takes and holds unmined, as soon as it is there.
func spendNextElsewhere(t *testing.T, c *testchain.Chain) {
	t.Helper()
	known := map[string]bool{}
	for _, id := range c.Txids() {
		known[id] = true
	}
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			for _, id := range c.Txids() {
				if !known[id] && !c.Mined(id) {
					in := c.Tx(id).Inputs[0]
					c.SpendElsewhere(in.SourceTXID.String(), in.SourceTxOutIndex, other)
					return
				}
			}
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() {
		close(done)
		wg.Wait()
	})
}

// pool is the home's coin pool as it is on disk.
func pool(t *testing.T, h string) []bwallet.Output {
	t.Helper()
	e, err := bwallet.Open(h, wire.Profile)
	if err != nil {
		t.Fatal(err)
	}
	return e.Pool.Outputs()
}

func address(t *testing.T) string {
	t.Helper()
	key, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := script.NewAddressFromPublicKey(key.PubKey(), false)
	if err != nil {
		t.Fatal(err)
	}
	return addr.AddressString
}

func txidIn(t *testing.T, stdout []byte) string {
	t.Helper()
	i := strings.Index(string(stdout), "txid")
	if i < 0 {
		t.Fatalf("no txid in %q", stdout)
	}
	return strings.Fields(string(stdout)[i:])[1]
}

// loud asserts a banner with headline and returns stderr with the
// banner's lines joined again, as they were before it wrapped them.
func loud(t *testing.T, stderr, headline string) string {
	t.Helper()
	text := strings.ReplaceAll(stderr, "\n!!  ", " ")
	if !strings.Contains(text, headline) || !strings.Contains(stderr, strings.Repeat("!", 76)) {
		t.Fatalf("no %q banner:\n%s", headline, stderr)
	}
	return text
}

// A payment the network refuses while withdraw waits for its block is
// reported in a banner, -q or not, and exits nonzero. It never mines, so
// its change is not booked, and the coin a competing spend took is out of
// the pool.
func TestWithdrawRefusedIsLoud(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	spendNextElsewhere(t, r.chain)
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-q", "-sats", "5000", "-wait", "1m", "-yes", address(t))
	if code != exitError {
		t.Fatalf("exit %d, want %d\n%s%s", code, exitError, o, e)
	}
	e = loud(t, e, "THE NETWORK REFUSED THE PAYMENT: IT WILL NEVER BE MINED")
	txid := txidIn(t, o)
	if !strings.Contains(e, "spent by "+other) || !strings.Contains(e, "out of the pool") {
		t.Fatalf("the banner does not say why, or what became of the coin:\n%s", e)
	}
	spent := r.chain.Tx(txid).Inputs[0]
	for _, c := range pool(t, r.home) {
		if c.Unproven || c.TxID == txid {
			t.Fatalf("the refused payment's change is booked: %+v", c)
		}
		if c.TxID == spent.SourceTXID.String() && c.Vout == spent.SourceTxOutIndex {
			t.Fatalf("the coin another transaction spent is back in the pool: %s", c.Outpoint())
		}
	}
}

// A refused payment to an identity key whose notice was delivered says
// so, and that the recipient is owed nothing.
func TestWithdrawRefusedAfterDeliveryIsLoud(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	rk, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rhex := hex.EncodeToString(rk.PubKey().Compressed())
	old := deliver
	deliver = func(_ context.Context, _ string, _ wallet.Interface, _ peerpay.Message) error {
		// The payment is on the network, and a competing spend of its coin
		// gets there first.
		for _, id := range r.chain.Txids() {
			if !r.chain.Mined(id) {
				spendFirstInput(t, r.chain, id)
			}
		}
		return nil
	}
	defer func() { deliver = old }()
	link := "peerpay:" + rhex + "?url=https%3A%2F%2Fbox.example.com"
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-q", "-sats", "4000", "-wait", "1m", "-yes", link)
	if code != exitError {
		t.Fatalf("exit %d, want %d\n%s%s", code, exitError, o, e)
	}
	e = loud(t, e, "THE NETWORK REFUSED THE PAYMENT: IT WILL NEVER BE MINED")
	if !strings.Contains(e, "Its notice reached the payment inbox of "+rhex) || !strings.Contains(e, "marked refused: beefcat withdraw -redeliver does not deliver it") {
		t.Fatalf("the banner does not say the notice was delivered:\n%s", e)
	}
}

// A payment not mined within -wait can still mine: its change is held, and
// a later command puts it in the pool once the payment has mined.
func TestWithdrawPendingChangeIsCollected(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", address(t))
	if code != 0 || strings.Contains(e, "REFUSED") {
		t.Fatalf("a payment not mined in time: %d\n%s%s", code, o, e)
	}
	txid := txidIn(t, o)
	change := func() (n int, unproven bool) {
		for _, c := range pool(t, r.home) {
			if c.TxID == txid {
				n, unproven = n+1, unproven || c.Unproven
			}
		}
		return n, unproven
	}
	if n, unproven := change(); n != 1 || !unproven {
		t.Fatalf("the change is not held: %d coin(s), unproven %v", n, unproven)
	}
	// Not mined yet: a later command leaves it held.
	if code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0"); code != 0 {
		t.Fatalf("fund: %d\n%s%s", code, o, e)
	}
	if n, unproven := change(); n != 1 || !unproven {
		t.Fatalf("the change of an unmined payment: %d coin(s), unproven %v", n, unproven)
	}
	r.chain.Mine()
	code, o, e = cat(t, nil, "fund", "-home", r.home, "-n", "0")
	if code != 0 {
		t.Fatalf("fund after the payment mined: %d\n%s%s", code, o, e)
	}
	if n, unproven := change(); n != 1 || unproven {
		t.Fatalf("the change of a mined payment: %d coin(s), unproven %v", n, unproven)
	}
	if !strings.Contains(e, "change from "+txid+": mined at height") {
		t.Fatalf("fund does not say it collected the change:\n%s", e)
	}
}

// A payment not mined within -wait and refused afterwards is found by the
// next command, which says so loudly and takes its held change out of the
// pool.
func TestWithdrawRefusedLaterIsLoud(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", address(t))
	if code != 0 {
		t.Fatalf("withdraw: %d\n%s%s", code, o, e)
	}
	txid := txidIn(t, o)
	spendFirstInput(t, r.chain, txid)
	code, o, e = cat(t, nil, "fund", "-home", r.home, "-q", "-n", "0")
	if code != 0 {
		t.Fatalf("fund: %d\n%s%s", code, o, e)
	}
	e = loud(t, e, "THE NETWORK REFUSED THE PAYMENT: IT WILL NEVER BE MINED")
	if !strings.Contains(e, txid) || !strings.Contains(e, "is taken out") {
		t.Fatalf("the banner does not name the payment or its change:\n%s", e)
	}
	for _, c := range pool(t, r.home) {
		if c.TxID == txid {
			t.Fatalf("the refused payment's change is still in the pool: %+v", c)
		}
	}
}

// sweptBy is the sweep status names for the home's one tree, or "".
func sweptBy(t *testing.T, h string) (string, string) {
	t.Helper()
	_, o, _ := cat(t, nil, "status", "-home", h)
	for _, l := range strings.Split(string(o), "\n") {
		if !strings.HasPrefix(l, "tree ") {
			continue
		}
		if _, rest, ok := strings.Cut(l, "swept by "); ok {
			return strings.Fields(rest)[0], l
		}
		return "", l
	}
	t.Fatalf("no tree in status:\n%s", o)
	return "", ""
}

// refuseEarlierSweep leaves a sweep broadcast by one run, not mined, then
// marks input in of it spent by another transaction and runs sweep -yes
// again. It returns that run's exit status and its stderr with the banner's
// lines joined, and the sweep's transaction.
func refuseEarlierSweep(t *testing.T, r *rig, in func(n int) int) (int, string, *transaction.Transaction) {
	t.Helper()
	r.chain.SetHold(true)
	code, o, e := cat(t, nil, "sweep", "-home", r.home, "-wait", "100ms", "-yes")
	if code != exitError || !strings.Contains(e, "the sweep is broadcast") {
		t.Fatalf("a sweep not mined in time: %d\n%s%s", code, o, e)
	}
	sweep, _ := sweptBy(t, r.home)
	tx := r.chain.Tx(sweep)
	if sweep == "" || tx == nil {
		t.Fatal("the sweep is not recorded, or not on the chain")
	}
	spent := tx.Inputs[in(len(tx.Inputs))]
	r.chain.SpendElsewhere(spent.SourceTXID.String(), spent.SourceTxOutIndex, other)
	code, o, e = cat(t, nil, "sweep", "-home", r.home, "-q", "-yes")
	if code != exitError {
		t.Fatalf("exit %d, want %d\n%s%s", code, exitError, o, e)
	}
	return code, loud(t, e, "THE NETWORK REFUSED THE SWEEP: IT RETRACTS NOTHING"), tx
}

// A sweep broadcast by an earlier run and refused since is reported in a
// banner, and its record goes. The tree stays closed to sends. A tree
// output spent elsewhere was spent by another copy of the home, so the
// banner says no sweep of the whole tree can mine, and names the earlier
// run's fee coin, which is in no pool, with the command that takes it back.
func TestSweepRefusedIsLoud(t *testing.T) {
	r := newRig(t, 1)
	_, e, tx := refuseEarlierSweep(t, r, func(int) int { return 0 })
	tree, fee := tx.Inputs[0].SourceTXID.String(), tx.Inputs[len(tx.Inputs)-1]
	for _, want := range []string{
		tx.TxID().String(),
		"Funding output " + tree + ".0 of the tree is spent by " + other,
		"another copy of this home spent it",
		fmt.Sprintf("Its fee coin %s.%d is not in the pool", fee.SourceTXID, fee.SourceTxOutIndex),
		"beefcat fund -n 0 -txid " + fee.SourceTXID.String() + " takes it back",
	} {
		if !strings.Contains(e, want) {
			t.Fatalf("the banner does not say %q:\n%s", want, e)
		}
	}
	if strings.Contains(e, "beefcat sweep -yes again") {
		t.Fatalf("the banner says to sweep again, which cannot mine:\n%s", e)
	}
	if by, line := sweptBy(t, r.home); by != "" || !strings.Contains(line, " 0 of 1 left") {
		t.Fatalf("after the refusal: %s", line)
	}
}

// An earlier run's sweep refused for its fee coin, spent elsewhere, can be
// made again: the banner says to, and that the coin is gone.
func TestSweepRefusedForItsFeeCoinIsLoud(t *testing.T) {
	r := newRig(t, 1)
	_, e, tx := refuseEarlierSweep(t, r, func(n int) int { return n - 1 })
	fee := tx.Inputs[len(tx.Inputs)-1]
	for _, want := range []string{
		"beefcat sweep -yes again",
		fmt.Sprintf("Its fee coin %s.%d is spent by %s.", fee.SourceTXID, fee.SourceTxOutIndex, other),
	} {
		if !strings.Contains(e, want) {
			t.Fatalf("the banner does not say %q:\n%s", want, e)
		}
	}
	if strings.Contains(e, "another copy of this home") || strings.Contains(e, "takes it back") {
		t.Fatalf("the banner blames the tree, or offers back a spent coin:\n%s", e)
	}
}

// A sweep the network refuses while it is waited for is reported in a
// banner, and undone.
func TestSweepRefusedWhileWaitingIsLoud(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	spendNextElsewhere(t, r.chain)
	code, o, e := cat(t, nil, "sweep", "-home", r.home, "-q", "-wait", "1m", "-yes")
	if code != exitError {
		t.Fatalf("exit %d, want %d\n%s%s", code, exitError, o, e)
	}
	loud(t, e, "THE NETWORK REFUSED THE SWEEP: IT RETRACTS NOTHING")
	if by, line := sweptBy(t, r.home); by != "" || !strings.Contains(line, " 1 of 1 left") {
		t.Fatalf("after the refusal: %s", line)
	}
}

// The notice of a payment the network refused is never delivered again,
// whether withdraw found the refusal while it waited or a later command
// found it: -redeliver refuses it in a banner naming the payment, and the
// message box is not asked.
func TestRedeliverOfARefusedPaymentIsRefused(t *testing.T) {
	for _, later := range []bool{false, true} {
		r := newRig(t, 1)
		r.chain.SetHold(true)
		rk, err := ec.NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		link := "peerpay:" + hex.EncodeToString(rk.PubKey().Compressed()) + "?url=https%3A%2F%2Fbox.example.com"
		deliveries := 0
		old := deliver
		deliver = func(_ context.Context, _ string, _ wallet.Interface, _ peerpay.Message) error {
			deliveries++
			if !later {
				// A competing spend of the payment's coin gets there first.
				for _, id := range r.chain.Txids() {
					if !r.chain.Mined(id) {
						spendFirstInput(t, r.chain, id)
					}
				}
			}
			return nil
		}
		wait := "1m"
		if later {
			wait = "100ms"
		}
		code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-q", "-sats", "4000", "-wait", wait, "-yes", link)
		txid := txidIn(t, o)
		if later {
			if code != 0 {
				deliver = old
				t.Fatalf("a payment not mined in time: %d\n%s%s", code, o, e)
			}
			spendFirstInput(t, r.chain, txid)
			code, o, e = cat(t, nil, "fund", "-home", r.home, "-q", "-n", "0")
		}
		if !strings.Contains(e, "THE NETWORK REFUSED THE PAYMENT") || deliveries != 1 {
			deliver = old
			t.Fatalf("later %v: no refusal, or %d deliveries: %d\n%s%s", later, deliveries, code, o, e)
		}
		code, o, e = cat(t, nil, "withdraw", "-home", r.home, "-q", "-redeliver", txid)
		deliver = old
		if code != exitError || deliveries != 1 {
			t.Fatalf("later %v: -redeliver of a refused payment: exit %d, %d deliveries\n%s%s", later, code, deliveries, o, e)
		}
		e = loud(t, e, "THE NETWORK REFUSED THIS PAYMENT: ITS NOTICE IS NOT DELIVERED")
		if !strings.Contains(e, "Payment "+txid+": ") || !strings.Contains(e, "spent by "+other) {
			t.Fatalf("later %v: the banner does not name the payment and why:\n%s", later, e)
		}
	}
}

// fakeSpender answers Spender from a map keyed by outpoint.
type fakeSpender map[string]string

func (f fakeSpender) Spender(_ context.Context, txid string, vout uint32) (string, error) {
	return f[fmt.Sprintf("%s.%d", txid, vout)], nil
}

// A refused payment whose input coin no other transaction spent leaves the
// coin in no pool: strandedCoins names it with the command that takes it
// back, and says nothing of a coin that is in the pool.
func TestStrandedCoinsNamesTheUnspentInput(t *testing.T) {
	parent := strings.Repeat("cd", 32)
	h, err := chainhash.NewHashFromHex(parent)
	if err != nil {
		t.Fatal(err)
	}
	tx := transaction.NewTransaction()
	tx.Inputs = append(tx.Inputs, &transaction.TransactionInput{SourceTXID: h, SourceTxOutIndex: 1})
	got := strandedCoins(context.Background(), fakeSpender{}, tx, nil)
	if !strings.Contains(got, parent+".1") || !strings.Contains(got, "beefcat fund -n 0 -txid "+parent) {
		t.Fatalf("the unspent input is not named with its recovery: %q", got)
	}
	if got := strandedCoins(context.Background(), fakeSpender{parent + ".1": other}, tx, nil); !strings.Contains(got, "spent by "+other) || strings.Contains(got, "takes it back") {
		t.Fatalf("a spent input is offered back: %q", got)
	}
	if got := strandedCoins(context.Background(), fakeSpender{}, tx, []bwallet.Output{{TxID: parent, Vout: 1}}); got != "" {
		t.Fatalf("a coin in the pool is reported stranded: %q", got)
	}
}

// The banner of a refusal found by a later command names the payment's
// input coin, which the run that spent it took from the pool.
func TestWithdrawRefusedLaterNamesItsInput(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", address(t))
	if code != 0 {
		t.Fatalf("withdraw: %d\n%s%s", code, o, e)
	}
	txid := txidIn(t, o)
	in := r.chain.Tx(txid).Inputs[0]
	spendFirstInput(t, r.chain, txid)
	_, _, e = cat(t, nil, "fund", "-home", r.home, "-q", "-n", "0")
	e = loud(t, e, "THE NETWORK REFUSED THE PAYMENT")
	if want := fmt.Sprintf("Its input coin %s.%d is spent by %s", in.SourceTXID, in.SourceTxOutIndex, other); !strings.Contains(e, want) {
		t.Fatalf("the banner does not name the input coin, %q:\n%s", want, e)
	}
}

// Without -yes withdraw only previews: it does not collect held change,
// report a refused payment, or rewrite its notice.
func TestWithdrawPreviewChangesNothing(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", address(t))
	if code != 0 {
		t.Fatalf("withdraw: %d\n%s%s", code, o, e)
	}
	txid := txidIn(t, o)
	spendFirstInput(t, r.chain, txid)
	before := pool(t, r.home)
	code, o, e = cat(t, nil, "withdraw", "-home", r.home, "-sats", "1000", address(t))
	if code != 0 || strings.Contains(e, "REFUSED") || !strings.Contains(string(o), "nothing was spent") {
		t.Fatalf("preview: %d\n%s%s", code, o, e)
	}
	if after := pool(t, r.home); len(after) != len(before) {
		t.Fatalf("the preview changed the pool: %d coin(s), was %d", len(after), len(before))
	}
}

// A payment that is refused after its notice failed to deliver reports
// both.
func TestWithdrawRefusedKeepsTheDeliveryError(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	rk, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	old := deliver
	deliver = func(_ context.Context, _ string, _ wallet.Interface, _ peerpay.Message) error {
		for _, id := range r.chain.Txids() {
			if !r.chain.Mined(id) {
				spendFirstInput(t, r.chain, id)
			}
		}
		return fmt.Errorf("box down")
	}
	defer func() { deliver = old }()
	link := "peerpay:" + hex.EncodeToString(rk.PubKey().Compressed()) + "?url=https%3A%2F%2Fbox.example.com"
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-q", "-sats", "4000", "-wait", "1m", "-yes", link)
	if code != exitError {
		t.Fatalf("exit %d\n%s%s", code, o, e)
	}
	if !strings.Contains(e, "withdraw: the notice was not delivered") || !strings.Contains(e, "the network refused the payment") {
		t.Fatalf("the error drops the delivery failure or the refusal:\n%s", e)
	}
}

// timeoutOnce makes the chain take the first transaction sent and answer
// its sender with an error, as a broadcast that times out after the network
// took it does. It records the transaction.
func timeoutOnce(c *testchain.Chain, sent **transaction.Transaction) {
	var inner atomic.Bool
	c.Refuse = func(tx *transaction.Transaction) string {
		if inner.Swap(true) {
			return ""
		}
		*sent = tx
		if err := c.Send(tx); err != nil {
			return err.Error()
		}
		return "timeout"
	}
}

// noticeOf reads the home's notice of payment txid.
func noticeOf(t *testing.T, home, txid string) notice {
	t.Helper()
	var n notice
	raw, err := os.ReadFile(filepath.Join(home, "payments", txid+".json"))
	if err == nil {
		err = json.Unmarshal(raw, &n)
	}
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A payment whose broadcast times out after the network took it is
// waited for: not mined in time, its change is held, its coin is not handed
// out again, and its notice is marked unconfirmed. -redeliver refuses it
// until it mines, then delivers it with its proof (R217).
func TestWithdrawTimeoutThenMine(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	var sent *transaction.Transaction
	timeoutOnce(r.chain, &sent)
	rk, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	deliveries := 0
	old := deliver
	deliver = func(_ context.Context, _ string, _ wallet.Interface, _ peerpay.Message) error {
		deliveries++
		return nil
	}
	defer func() { deliver = old }()
	link := "peerpay:" + hex.EncodeToString(rk.PubKey().Compressed()) + "?url=https%3A%2F%2Fbox.example.com"
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", link)
	if code == 0 || !strings.Contains(e, "was sent but is unconfirmed") || !strings.Contains(e, "-redeliver") || !strings.Contains(e, "change is already booked") || deliveries != 0 {
		t.Fatalf("exit %d, %d deliveries\n%s%s", code, deliveries, o, e)
	}
	txid := sent.TxID().String()
	in := sent.Inputs[0]
	spent := fmt.Sprintf("%s.%d", in.SourceTXID, in.SourceTxOutIndex)
	held := 0
	for _, c := range pool(t, r.home) {
		if c.Outpoint() == spent {
			t.Fatalf("the payment's coin is back in the pool: %+v", c)
		}
		if c.TxID == txid && c.Unproven {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("the change is not held: %d", held)
	}
	if n := noticeOf(t, r.home, txid); !n.Unconfirmed || n.Refused != "" {
		t.Fatalf("notice: %+v", n)
	}
	// Not mined: -redeliver refuses it.
	code, o, e = cat(t, nil, "withdraw", "-home", r.home, "-redeliver", txid)
	if code == 0 || deliveries != 0 || !strings.Contains(e, "wait for it to mine") || !strings.Contains(e, "double spent") {
		t.Fatalf("-redeliver before mining: exit %d, %d deliveries\n%s%s", code, deliveries, o, e)
	}
	r.chain.Mine()
	code, o, e = cat(t, nil, "withdraw", "-home", r.home, "-redeliver", txid)
	if code != 0 || deliveries != 1 {
		t.Fatalf("-redeliver after mining: exit %d, %d deliveries\n%s%s", code, deliveries, o, e)
	}
	n := noticeOf(t, r.home, txid)
	if n.Unconfirmed || !n.Delivered {
		t.Fatalf("notice after mining: %+v", n)
	}
	raw, _ := hex.DecodeString(n.BeefHex)
	tx, err := transaction.NewTransactionFromBEEF(raw)
	if err != nil || tx.MerklePath == nil {
		t.Fatalf("the notice's BEEF carries no proof: %v", err)
	}
	// The change is collected, and the coin is still not spendable.
	if code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0"); code != 0 {
		t.Fatalf("fund: %d\n%s%s", code, o, e)
	}
	collected := false
	for _, c := range pool(t, r.home) {
		if c.Outpoint() == spent {
			t.Fatalf("the payment's coin is in the pool: %+v", c)
		}
		collected = collected || (c.TxID == txid && !c.Unproven)
	}
	if !collected {
		t.Fatal("the change of the mined payment is not collected")
	}
}

// A broadcast error for a payment whose coin another transaction spent is a
// refusal: the notice is marked refused and the coin is out of the pool.
func TestWithdrawSubmitDoubleSpent(t *testing.T) {
	r := newRig(t, 1)
	var spent string
	r.chain.Refuse = func(tx *transaction.Transaction) string {
		in := tx.Inputs[0]
		spent = fmt.Sprintf("%s.%d", in.SourceTXID, in.SourceTxOutIndex)
		r.chain.SpendElsewhere(in.SourceTXID.String(), in.SourceTxOutIndex, other)
		return "missing or spent input"
	}
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-q", "-sats", "5000", "-wait", "1m", "-yes", address(t))
	if code != exitError {
		t.Fatalf("exit %d\n%s%s", code, o, e)
	}
	loud(t, e, "THE NETWORK REFUSED THE PAYMENT: IT WILL NEVER BE MINED")
	matches, _ := filepath.Glob(filepath.Join(r.home, "payments", "*.json"))
	if len(matches) != 1 {
		t.Fatalf("notices: %v", matches)
	}
	txid := strings.TrimSuffix(filepath.Base(matches[0]), ".json")
	if n := noticeOf(t, r.home, txid); n.Refused == "" {
		t.Fatalf("the notice is not marked refused: %+v", n)
	}
	for _, c := range pool(t, r.home) {
		if c.Outpoint() == spent || c.TxID == txid {
			t.Fatalf("the pool keeps %+v", c)
		}
	}
}

// inPool is whether the home's pool holds outpoint op, and whether it holds
// any change of txid.
func inPool(t *testing.T, home, op, txid string) (coin, change bool) {
	t.Helper()
	for _, c := range pool(t, home) {
		coin = coin || c.Outpoint() == op
		change = change || c.TxID == txid
	}
	return coin, change
}

func outpointOf(in *transaction.TransactionInput) string {
	return fmt.Sprintf("%s.%d", in.SourceTXID, in.SourceTxOutIndex)
}

// A payment whose broadcast gave an error and that the network never took
// is sent again, once, by a later run once it is stuckBlocks unmined. A
// refusal naming no spender gives nothing back: it waits, with a warning,
// and its coin stays out of the pool.
func TestWithdrawNeverTakenIsSentAgain(t *testing.T) {
	r := newRig(t, 1)
	var sent atomic.Pointer[transaction.Transaction]
	r.chain.Refuse = func(tx *transaction.Transaction) string {
		sent.Store(tx)
		return "no answer"
	}
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", address(t))
	if code == 0 || !strings.Contains(e, "was sent but is unconfirmed") {
		t.Fatalf("exit %d\n%s%s", code, o, e)
	}
	tx := sent.Load()
	txid, op := tx.TxID().String(), outpointOf(tx.Inputs[0])
	if coin, change := inPool(t, r.home, op, txid); coin || !change {
		t.Fatalf("after the error: coin in pool %v, change held %v", coin, change)
	}
	// A later run before stuckBlocks leaves it waiting.
	if code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0"); code != 0 || strings.Contains(e, "REFUSED") {
		t.Fatalf("fund: %d\n%s%s", code, o, e)
	}
	if n := noticeOf(t, r.home, txid); !n.Unconfirmed || n.Resent || n.Refused != "" {
		t.Fatalf("notice before %d blocks: %+v", stuckBlocks, n)
	}
	if _, err := r.chain.Generate(stuckBlocks, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"); err != nil {
		t.Fatal(err)
	}
	stuck(t, r, txid, op)
}

// stuck asserts a run past stuckBlocks sends payment txid again, warns, and
// leaves it waiting with its coin op out of the pool; and that a later run
// does not send it again.
func stuck(t *testing.T, r *rig, txid, op string) {
	t.Helper()
	for run := 0; run < 2; run++ {
		code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0")
		if code != 0 || strings.Contains(e, "REFUSED") || !strings.Contains(e, "WARNING: payment "+txid) || !strings.Contains(e, "fund -n 0 -txid") {
			t.Fatalf("run %d: %d\n%s%s", run, code, o, e)
		}
		if again := strings.Contains(e, "sent again"); again != (run == 0) {
			t.Fatalf("run %d: sent again %v\n%s", run, again, e)
		}
		if coin, change := inPool(t, r.home, op, txid); coin || !change {
			t.Fatalf("run %d: coin in pool %v, change held %v", run, coin, change)
		}
		if n := noticeOf(t, r.home, txid); !n.Unconfirmed || !n.Resent || n.Refused != "" {
			t.Fatalf("run %d: notice %+v", run, n)
		}
	}
}

// knownSettler answers its first submit with a timeout and every later one
// with "already in mempool", sending nothing.
type knownSettler struct {
	calls atomic.Int32
	sent  atomic.Pointer[transaction.Transaction]
}

func (s *knownSettler) Submit(_ context.Context, tx *transaction.Transaction) error {
	if s.calls.Add(1) == 1 {
		s.sent.Store(tx)
		return context.DeadlineExceeded
	}
	return fmt.Errorf("arcade refused %s: txn-already-known (already in mempool)", tx.TxID())
}

func (s *knownSettler) Name() string { return "known" }

// A resend answered "already in mempool" leaves the payment waiting: its
// coin is not given back.
func TestWithdrawResendAlreadyKnownWaits(t *testing.T) {
	r := newRig(t, 1)
	s := &knownSettler{}
	old := wrapSettler
	wrapSettler = func(publish.Settler) publish.Settler { return s }
	defer func() { wrapSettler = old }()
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", address(t))
	if code == 0 || !strings.Contains(e, "was sent but is unconfirmed") {
		t.Fatalf("exit %d\n%s%s", code, o, e)
	}
	tx := s.sent.Load()
	if _, err := r.chain.Generate(stuckBlocks, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"); err != nil {
		t.Fatal(err)
	}
	stuck(t, r, tx.TxID().String(), outpointOf(tx.Inputs[0]))
	if n := s.calls.Load(); n != 2 {
		t.Fatalf("%d submits, want 2", n)
	}
}

// A run that stopped after the broadcast error, before booking the change,
// loses nothing: a later run finds the payment mined from its notice and
// books the change.
func TestWithdrawCrashBeforeChange(t *testing.T) {
	r := newRig(t, 1)
	r.chain.SetHold(true)
	var sent *transaction.Transaction
	timeoutOnce(r.chain, &sent)
	if code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-sats", "5000", "-wait", "100ms", "-yes", address(t)); code == 0 {
		t.Fatalf("exit %d\n%s%s", code, o, e)
	}
	txid := sent.TxID().String()
	// The crash: the change was never booked.
	w, err := bwallet.Open(r.home, wire.Profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range w.Pool.Outputs() {
		if c.TxID == txid {
			if _, err := w.Pool.Remove(c); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, change := inPool(t, r.home, "", txid); change {
		t.Fatal("the change is still held")
	}
	r.chain.Mine()
	if code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0"); code != 0 {
		t.Fatalf("fund: %d\n%s%s", code, o, e)
	}
	booked := false
	for _, c := range pool(t, r.home) {
		booked = booked || (c.TxID == txid && !c.Unproven)
	}
	if !booked {
		t.Fatal("the change of the mined payment is not booked")
	}
	if n := noticeOf(t, r.home, txid); n.Unconfirmed {
		t.Fatalf("notice: %+v", n)
	}
}

// refusingSettler refuses every transaction, naming no spender.
type refusingSettler struct {
	sent atomic.Pointer[transaction.Transaction]
}

func (s *refusingSettler) Submit(_ context.Context, tx *transaction.Transaction) error {
	s.sent.Store(tx)
	return fmt.Errorf("%w: policy", producer.ErrRefused)
}

func (s *refusingSettler) Name() string { return "refusing" }

// A plain refusal at broadcast that names no spender puts the coin back in
// the pool.
func TestWithdrawPlainRefusalReturnsCoin(t *testing.T) {
	r := newRig(t, 1)
	s := &refusingSettler{}
	old := wrapSettler
	wrapSettler = func(publish.Settler) publish.Settler { return s }
	defer func() { wrapSettler = old }()
	code, o, e := cat(t, nil, "withdraw", "-home", r.home, "-q", "-sats", "5000", "-yes", address(t))
	if code != exitError {
		t.Fatalf("exit %d\n%s%s", code, o, e)
	}
	e = loud(t, e, "THE NETWORK REFUSED THE PAYMENT")
	if !strings.Contains(e, "back in the pool") {
		t.Fatalf("banner:\n%s", e)
	}
	tx := s.sent.Load()
	if coin, change := inPool(t, r.home, outpointOf(tx.Inputs[0]), tx.TxID().String()); !coin || change {
		t.Fatalf("coin in pool %v, change %v", coin, change)
	}
	if n := noticeOf(t, r.home, tx.TxID().String()); n.Refused == "" {
		t.Fatalf("notice: %+v", n)
	}
}
