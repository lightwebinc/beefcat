package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
	"github.com/lightwebinc/bcommon/funding"
	"github.com/lightwebinc/bcommon/mint"
	"github.com/lightwebinc/bcommon/nodeapi"
	"github.com/lightwebinc/bcommon/producer"

	"github.com/lightwebinc/beefcat/internal/peerpay"
)

const withdrawHelp = `usage: beefcat withdraw [-sats N] [-messagebox URL] -yes TO
       beefcat withdraw [-sats N] -wallet URL -yes

Pay coin out of the home's pool. With -wallet the payment goes to the
BRC-100 wallet at URL (BSV Desktop: json+http://127.0.0.1:3321): a BRC-29
payment to its own identity key, handed to it at once (internalizeAction),
with no message box. The wallet keeps the coin, and its own change. TO is
otherwise one of:

  an address               a plain payment to it
  an identity key          a BRC-29 payment only that key's wallet can spend,
                           handed to its PeerPay inbox at -messagebox
  peerpay:KEY?url=URL      the same, with the message box in the link

A payment to an identity key is locked to a key derived for this one
payment, so the recipient's wallet needs the derivation to see it. beefcat
puts that, with the payment and its proofs, in the recipient's payment
inbox, encrypted to the recipient. It also writes the same notice to
payments/<txid>.json in the home before anything is broadcast, so a
delivery that fails can be repeated with -redeliver TXID and no coin is
ever stranded. The notice of a payment beefcat finds refused is marked so,
and -redeliver refuses it, loudly: that payment is void.

Without -sats, the largest coin in the pool is paid out whole, less the
miner fee. The fee is the network rate on the payment's size (about 23
sat), and change of 20 sat or more comes back to the pool; smaller change
is added to the fee. Funding outputs already minted are postage, not coin: they are
not withdrawn (see beefcat sweep).

The payment is broadcast, then waited for up to -wait for the block that
mines it. One not mined by then can still mine: its change is held, and
the next fund, sweep or withdraw puts it in the pool once it has mined. A
payment the network refuses, because a coin it spends is spent by another
transaction, never mines: a banner says so, its change is not booked, and
a withdraw still waiting for it exits nonzero. A broadcast that gives an
error, such as a timeout, may still have reached the network: it is waited
for the same way. Not mined by then, its change is held, the withdraw exits
nonzero, and its notice is marked unconfirmed: -redeliver delivers it only
once the chain shows it mined.

Nothing is spent without -yes.`

// notice is what a withdrawal keeps of itself: enough to deliver it again.
type notice struct {
	Txid       string `json:"txid"`
	To         string `json:"to"`
	Satoshis   uint64 `json:"satoshis"`
	Recipient  string `json:"recipientIdentityKey,omitempty"`
	Sender     string `json:"senderIdentityKey,omitempty"`
	Prefix     string `json:"derivationPrefix,omitempty"`
	Suffix     string `json:"derivationSuffix,omitempty"`
	MessageBox string `json:"messageBox,omitempty"`
	// Wallet is the BRC-100 wallet the payment is handed to directly
	// (withdraw -wallet), in place of a message box.
	Wallet string `json:"wallet,omitempty"`
	// BeefHex is the payment as Atomic BEEF, with its proofs.
	BeefHex   string `json:"beef"`
	Delivered bool   `json:"delivered,omitempty"`
	// Refused is why the network refused the payment, once beefcat has
	// found it refused: it never mines, and its notice is not delivered
	// again.
	Refused string `json:"refused,omitempty"`
	// Unconfirmed is set from before the payment's broadcast until the
	// network takes it or it mines: while set, the payment may or may not
	// be on the network, and -redeliver delivers it only once it mines.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
	// Tip is the chain's height when the payment was made: an unconfirmed
	// one still unmined stuckBlocks later is sent again, once (Resent).
	Tip    uint32    `json:"tip,omitempty"`
	Resent bool      `json:"resent,omitempty"`
	At     time.Time `json:"at"`
}

// deliver puts a payment in its recipient's inbox; tests replace it.
var deliver = func(ctx context.Context, box string, w wallet.Interface, m peerpay.Message) error {
	return peerpay.Send(ctx, box, w, m)
}

// randomToken is a BRC-29 derivation part. It is padded base64: a wallet
// re-encodes it canonically, and an unpadded string would become another
// key id on the far side.
func randomToken() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

// Sizes of a signed withdrawal, one P2PKH input, plus the two bytes the fee
// loop allows the input's signature: with a change output, and without.
const (
	paymentSize      = 226 + 2
	wholePaymentSize = 192 + 2
)

// paymentFees is what a withdrawal pays the miner under fees: with a change
// output, and paying a coin whole.
func paymentFees() (withChange, whole uint64, err error) {
	if withChange, err = fees.For(paymentSize); err != nil {
		return 0, 0, err
	}
	whole, err = fees.For(wholePaymentSize)
	return withChange, whole, err
}

func cmdWithdraw(ctx context.Context, g *global, args []string) error {
	fs := g.flagSet("withdraw", withdrawHelp)
	fs.StringVar(&g.fSettle, "settle", "", "settlement leg (default: the home's, else arcade:<network>)")
	sats := fs.Uint64("sats", 0, "satoshis to pay; 0 pays the largest coin whole, less the fee")
	box := fs.String("messagebox", "", "the recipient's message box server, for a payment to an identity key")
	walletURL := fs.String("wallet", "", "pay the BRC-100 wallet at this URL and hand it the payment (BSV Desktop: json+http://127.0.0.1:3321)")
	redeliver := fs.String("redeliver", "", "deliver again the notice of an earlier withdrawal, by its txid; spends nothing, and never delivers one the network refused")
	yes := fs.Bool("yes", false, "actually pay; without it nothing is spent")
	wait := fs.Duration("wait", 30*time.Minute, "how long to wait for the block that mines the payment")
	pos, err := g.parse(fs, args)
	if err != nil {
		return err
	}
	h, err := g.openHome()
	if err != nil {
		return err
	}
	defer h.close()
	sg := h.e.Signer()
	if *redeliver != "" {
		if len(pos) > 0 {
			return usage("-redeliver takes no destination")
		}
		n, path, err := g.readNotice(*redeliver)
		if err != nil {
			return err
		}
		if n.Recipient == "" {
			return usage("withdrawal %s paid an address: there is nothing to deliver", n.Txid)
		}
		if n.Refused != "" {
			g.banner(red, "THE NETWORK REFUSED THIS PAYMENT: ITS NOTICE IS NOT DELIVERED",
				fmt.Sprintf("Payment %s: %s", n.Txid, n.Refused),
				"It will never be mined, so its notice names a payment that is void, and nothing was sent to "+n.MessageBox+". The notice stays in "+path+".")
			return errors.New("withdraw: the network refused that payment; its notice is not delivered")
		}
		if n.Unconfirmed {
			e, err := g.engine(ctx, h, *wait)
			if err != nil {
				return err
			}
			if n, err = e.pending(ctx, n, path); err != nil {
				return err
			}
			switch {
			case n.Refused != "":
				return errors.New("withdraw: the network refused that payment; its notice is not delivered")
			case n.Unconfirmed:
				return fmt.Errorf("withdraw: payment %s is not known to be mined: wait for it to mine and run -redeliver again; if it never mines, it may have been double spent, and its notice must not be delivered", n.Txid)
			}
		}
		if *walletURL != "" && *box != "" {
			return usage("-redeliver goes to one place: -wallet or -messagebox, not both")
		}
		if *walletURL != "" {
			n.Wallet, n.MessageBox = *walletURL, ""
		}
		if *box != "" {
			n.Wallet, n.MessageBox = "", *box
		}
		if n.Wallet != "" {
			return g.deliverNotice(ctx, sg, n, path)
		}
		// The notice's box, or the one given now, is held to the same rule
		// as a new withdrawal's: nothing goes to a message box in the clear.
		if err := peerpay.CheckBox(n.MessageBox); err != nil {
			return usage("%v", err)
		}
		return g.deliverNotice(ctx, sg, n, path)
	}
	var dest *script.Script
	var n notice
	if *walletURL != "" {
		if len(pos) != 0 || *box != "" {
			return usage("-wallet pays the wallet itself: it takes no destination and no -messagebox")
		}
		key, err := walletIdentity(ctx, *walletURL)
		if err != nil {
			return err
		}
		pos = []string{key}
		n.Wallet = *walletURL
	}
	if len(pos) != 1 {
		return usage("withdraw [-sats N] [-messagebox URL] -yes TO (an address, an identity key, or a peerpay: link), or withdraw [-sats N] -wallet URL -yes")
	}
	to := pos[0]
	n.To = to
	switch {
	case strings.HasPrefix(to, "peerpay:"):
		key, linkBox, err := peerpay.ParseURI(to)
		if err != nil {
			return usage("%v", err)
		}
		n.Recipient = key
		if *box == "" {
			*box = linkBox
		}
	case peerpay.CheckKey(to) == nil:
		n.Recipient = to
	default:
		addr, err := script.NewAddressFromString(to)
		if err != nil {
			return usage("%q is not an address, an identity key or a peerpay: link", to)
		}
		if mainnet := strings.HasPrefix(to, "1"); mainnet != (g.cfg.Network == "main") {
			return usage("address %s is not a %s address", to, g.cfg.Network)
		}
		if dest, err = p2pkh.Lock(addr); err != nil {
			return err
		}
	}
	if n.Recipient != "" {
		if n.Wallet == "" {
			if *box == "" {
				return usage("a payment to an identity key needs its message box: -messagebox URL, or a peerpay: link that names one")
			}
			if err := peerpay.CheckBox(*box); err != nil {
				return usage("%v", err)
			}
		}
		if n.Recipient == sg.IdentityHex() {
			return usage("that is this home's own identity key")
		}
		n.MessageBox, n.Sender = *box, sg.IdentityHex()
		n.Prefix, n.Suffix = randomToken(), randomToken()
		if dest, err = sg.PaymentDestination(ctx, n.Recipient, n.Prefix, n.Suffix); err != nil {
			return err
		}
	}
	e, err := g.engine(ctx, h, *wait)
	if err != nil {
		return err
	}
	// A preview changes nothing: held change is collected, and a refused
	// payment's notice rewritten, only once -yes is given.
	if *yes {
		if err := e.collect(ctx); err != nil {
			return err
		}
	}
	var largest uint64
	for _, o := range h.e.Pool.Outputs() {
		if o.Spendable(e.payer.Tip) && o.Satoshis > largest {
			largest = o.Satoshis
		}
	}
	// The amount: what was asked, or the largest spendable coin less the fee.
	// A payment is one P2PKH input and a P2PKH output, with change when
	// there is any; the sizes carry the fee loop's two bytes per input.
	_, whole, err := paymentFees()
	if err != nil {
		return err
	}
	// A coin of the payment and the whole fee pays it: what is left over
	// is under the dust and goes to the fee, so no change is made.
	pay, need := *sats, *sats+whole
	if pay == 0 {
		if largest <= whole {
			return fmt.Errorf("the pool holds no coin larger than the %d sat fee (pool: %d output(s), %d sat)", whole, h.e.Pool.Count(), h.e.Pool.Balance())
		}
		pay, need = largest-whole, largest
	}
	if need > largest {
		return fmt.Errorf("the pool's largest coin is %d sat; %d sat and the %d sat fee do not fit in it", largest, pay, whole)
	}
	how := "a plain payment"
	if n.Recipient != "" {
		how = "a BRC-29 payment, delivered to its PeerPay inbox at " + n.MessageBox
		if n.Wallet != "" {
			how = "a BRC-29 payment, handed to the wallet at " + n.Wallet
		}
	}
	if !*yes {
		_, _ = fmt.Fprintf(g.stdout, "would pay %d sat to %s on network %s: %s\nnothing was spent; run again with -yes\n", pay, to, g.cfg.Network, how)
		if len(h.e.Pool.UnprovenTxids()) > 0 {
			_, _ = fmt.Fprintln(g.stdout, "change held from unmined payments is not counted; it is collected with -yes")
		}
		return nil
	}
	fee, err := e.payer.TakeAtLeast(ctx, need)
	if err != nil {
		return fmt.Errorf("withdraw: %w", err)
	}
	change, err := sg.FundScript()
	if err != nil {
		e.payer.GiveBack()
		return err
	}
	tx, err := mint.Payment(ctx, dest, pay, fee, change, fees)
	if err != nil {
		e.payer.GiveBack()
		return fmt.Errorf("withdraw: %w", err)
	}
	beef, err := funding.BEEF(tx)
	if err != nil {
		e.payer.GiveBack()
		return fmt.Errorf("withdraw: %w", err)
	}
	// The notice is on disk, marked unconfirmed, before the payment is on
	// the network: the mark comes off once the network takes it or it mines.
	n.Txid, n.Satoshis, n.BeefHex, n.At = tx.TxID().String(), tx.Outputs[0].Satoshis, hex.EncodeToString(beef), time.Now().UTC()
	n.Unconfirmed, n.Tip = true, e.payer.Tip
	path, err := g.writeNotice(n)
	if err != nil {
		e.payer.GiveBack()
		return err
	}
	g.say("payment %s: %d sat to %s, broadcasting via %s (%d bytes)", n.Txid, n.Satoshis, to, e.payer.Settler.Name(), tx.Size())
	var mp *transaction.MerklePath
	var height uint32
	var derr error
	back, given := false, false
	serr := e.payer.Settler.Submit(ctx, tx)
	switch {
	case serr != nil && refusal(serr, n.Txid):
		// A plain refusal: the payment never mines. A coin the refusal
		// names another spender of is dropped, never returned; any other
		// goes back to the pool.
		err = fmt.Errorf("payment: %w: %w", producer.ErrRefused, serr)
		given = true
		coin, ok := e.payer.Reserved(fee)
		var se *nodeapi.SpentError
		if ok && errors.As(serr, &se) && se.By != "" && strings.EqualFold(se.Outpoint, coin.Outpoint()) {
			// The reservation is left to end with this run: GiveBack would
			// put the spent coin back.
			e.dropCoin(coin, n.Txid, se.By)
		} else {
			e.payer.GiveBack()
			back = ok
		}
	case serr != nil:
		// A timeout or a network error says nothing either way: the payment
		// may be on the network. The coin stays reserved, and the wait says
		// whether it mines, or another transaction spent its coin.
		g.say("payment %s: the broadcast gave an error (%v); waiting to see whether it mines", n.Txid, serr)
		mp, height, err = e.payer.Await(ctx, "payment", tx)
	default:
		n.Unconfirmed = false
		_, _ = fmt.Fprintf(g.stdout, "paid %d sat to %s\n  txid   %s\n  notice %s\n", n.Satoshis, to, n.Txid, path)
		derr = g.settleNotice(ctx, sg, n, path)
		mp, height, err = e.payer.Await(ctx, "payment", tx)
	}
	switch {
	case errors.Is(err, producer.ErrRefused):
		// It never mines: its change is not booked, and its coin goes back
		// to the pool only if the refusal did not show it spent by another
		// transaction (producer.Payer.Await takes such a coin out).
		if !given {
			_, back = e.payer.Reserved(fee)
			e.payer.GiveBack()
		}
		coin := "The coin it spent is spent by another transaction and is out of the pool."
		if back {
			coin = "The coin it spent is back in the pool."
		}
		return errors.Join(errors.New("withdraw: the network refused the payment"), g.refusedPayment(n.Txid, err, "No change from it is booked. "+coin), derr)
	case err != nil:
		// Not mined in time, or the chain view could not say: the payment
		// can still mine, so its change is held (engine.collect), and its
		// coin is not handed out again.
		e.payer.Change(tx, 0, nil)
		if serr != nil {
			redo := ""
			if n.Recipient != "" {
				redo = fmt.Sprintf(" Once it mines, deliver it with beefcat withdraw -redeliver %s.", n.Txid)
			}
			return fmt.Errorf("withdraw: payment %s was sent but is unconfirmed (%w).%s Its change is already booked, and is spendable once the payment mines. Its notice stays in %s", n.Txid, serr, redo, path)
		}
		g.say("the payment is broadcast and not known to be mined (%v); its change is held until a later fund, sweep or withdraw finds it mined", err)
		return derr
	}
	e.payer.Change(tx, height, mp)
	if serr != nil {
		// It mined after all: the notice loses its mark and gains the proof.
		n.Unconfirmed = false
		beef, berr := funding.BEEF(tx)
		if berr == nil {
			n.BeefHex = hex.EncodeToString(beef)
		} else {
			berr = fmt.Errorf("withdraw: the notice keeps the payment without its proof: %w", berr)
		}
		_, _ = fmt.Fprintf(g.stdout, "paid %d sat to %s\n  txid   %s\n  notice %s\n", n.Satoshis, to, n.Txid, path)
		derr = errors.Join(berr, g.settleNotice(ctx, sg, n, path))
	}
	_, _ = fmt.Fprintf(g.stdout, "  mined at height %d; pool %d output(s), %d sat\n", height, h.e.Pool.Count(), h.e.Pool.Balance())
	return derr
}

// settleNotice records a payment the network has taken: the notice is
// rewritten first, so its marks are on disk whatever the delivery does, then
// a payment to an identity key is delivered.
func (g *global) settleNotice(ctx context.Context, w wallet.Interface, n notice, path string) error {
	if _, err := g.writeNotice(n); err != nil {
		return err
	}
	if n.Recipient != "" {
		return g.deliverNotice(ctx, w, n, path)
	}
	return nil
}

// refusal is whether a broadcast error of payment txid is the network's
// plain refusal, rather than a timeout or a network error that says nothing
// either way. A double spend that names txid itself as the spender is the
// payment on the network, not a refusal.
func refusal(err error, txid string) bool {
	if !errors.Is(err, nodeapi.ErrDoubleSpent) && !errors.Is(err, producer.ErrRefused) {
		return false
	}
	var se *nodeapi.SpentError
	return !errors.As(err, &se) || !strings.EqualFold(se.By, txid)
}

// dropCoin takes a coin that transaction by spent out of the pool, should it
// be there, as producer.Payer does: txid is the payment it was to pay for.
func (e *engine) dropCoin(coin bwallet.Output, txid, by string) {
	if _, err := e.h.e.Pool.Remove(coin); err != nil {
		e.g.say("payment %s: its coin %s is spent by %s and could not be taken out of the pool: %v", txid, coin.Outpoint(), by, err)
		return
	}
	e.g.say("payment %s: its coin %s is spent by %s, so it is out of the pool and is not returned", txid, coin.Outpoint(), by)
}

// stuckBlocks is how many blocks an unconfirmed payment may stay unmined
// before it is sent again, once, and its held change is warned of.
const stuckBlocks = 6

// pending settles the notice, at path, of a payment whose broadcast gave an
// error, from what the chain view says of it now:
//
//   - mined: its change is booked (a run that stopped before booking it
//     loses nothing; the pool skips change it holds), and the notice loses
//     its mark and gains the proof;
//   - refused, a coin of it spent by another transaction: its held change
//     is taken out, with a banner, and the notice is marked refused;
//   - unmined stuckBlocks after it was made: it is sent again, once. A
//     refusal of that, the network holding none of its inputs spent, means
//     the network never took it: its coins go back to the pool, its held
//     change is taken out, and the notice is marked refused. An acceptance
//     means it is waited for still.
//
// The error is only one of writing the home.
func (e *engine) pending(ctx context.Context, n notice, path string) (notice, error) {
	raw, err := hex.DecodeString(n.BeefHex)
	if err != nil {
		return n, fmt.Errorf("notice %s: %w", path, err)
	}
	tx, err := transaction.NewTransactionFromBEEF(raw)
	if err != nil {
		return n, fmt.Errorf("notice %s: %w", path, err)
	}
	proofs := producer.Proofs{Source: e.chain, Spends: e.chain}
	mp, height, err := proofs.OfTx(ctx, tx)
	switch {
	case err == nil:
		e.payer.Change(tx, height, mp)
		tx.MerklePath = mp
		beef, err := funding.BEEF(tx)
		if err != nil {
			return n, fmt.Errorf("payment %s: %w", n.Txid, err)
		}
		n.Unconfirmed, n.BeefHex = false, hex.EncodeToString(beef)
		if _, err := e.g.writeNotice(n); err != nil {
			return n, err
		}
		e.g.say("payment %s: mined at height %d; its change is booked and its notice confirmed", n.Txid, height)
		return n, nil
	case errors.Is(err, producer.ErrRefused):
		return e.refusePending(ctx, n, tx, err, false)
	case !errors.Is(err, nodeapi.ErrNotMined):
		e.g.say("payment %s is unconfirmed: the chain view could not say whether it mined (%v)", n.Txid, err)
		return n, nil
	}
	age := e.payer.Tip - min(e.payer.Tip, n.Tip)
	if n.Tip == 0 || age < stuckBlocks {
		return n, nil
	}
	if !n.Resent {
		serr := e.payer.Settler.Submit(ctx, tx)
		if serr == nil || ambiguous(serr) {
			n.Resent = serr == nil
			if _, err := e.g.writeNotice(n); err != nil {
				return n, err
			}
			if serr == nil {
				e.g.say("payment %s: unmined after %d blocks, sent again; the network took it, so it is waited for still", n.Txid, age)
				return n, nil
			}
		} else if spent := nodeapi.SpentElsewhereIn(ctx, e.chain, tx); spent != nil {
			return e.refusePending(ctx, n, tx, fmt.Errorf("%w: %w", producer.ErrRefused, spent), false)
		} else if !e.spentBySelf(ctx, tx) {
			return e.refusePending(ctx, n, tx, fmt.Errorf("%w: sent again after %d blocks unmined: %w", producer.ErrRefused, age, serr), true)
		}
	}
	e.g.say("WARNING: payment %s has not mined in %d blocks; its change is held. If it never mines, beefcat withdraw -redeliver %s asks again, and beefcat fund -n 0 -txid TXID takes back a coin of it no transaction spent", n.Txid, age, n.Txid)
	return n, nil
}

// ambiguous is whether a broadcast error says nothing of the transaction:
// the leg did not answer.
func ambiguous(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &ne)
}

// spentBySelf is whether the chain view shows an input of tx spent by tx:
// the network holds it.
func (e *engine) spentBySelf(ctx context.Context, tx *transaction.Transaction) bool {
	for _, in := range tx.Inputs {
		if in.SourceTXID == nil {
			continue
		}
		if by, err := e.chain.Spender(ctx, in.SourceTXID.String(), in.SourceTxOutIndex); err == nil && strings.EqualFold(by, tx.TxID().String()) {
			return true
		}
	}
	return false
}

// refusePending settles a pending payment the network refused (why): its
// held change is taken out of the pool and, with giveBack, the coins it
// spent go back, since the network never took it. A banner says so, and
// marks the notice.
func (e *engine) refusePending(ctx context.Context, n notice, tx *transaction.Transaction, why error, giveBack bool) (notice, error) {
	pool := e.h.e.Pool
	var sats uint64
	for _, o := range pool.Outputs() {
		if o.TxID == n.Txid {
			if _, err := pool.Remove(o); err != nil {
				return n, err
			}
			sats += o.Satoshis
		}
	}
	note := fmt.Sprintf("Its change, %d sat, was held in the pool until it mined, and is taken out.", sats)
	if giveBack {
		var back []bwallet.Output
		for _, in := range tx.Inputs {
			src := in.SourceTransaction
			if src == nil || int(in.SourceTxOutIndex) >= len(src.Outputs) {
				continue
			}
			out := src.Outputs[in.SourceTxOutIndex]
			o := bwallet.Output{TxID: src.TxID().String(), Vout: in.SourceTxOutIndex, Satoshis: out.Satoshis,
				LockingScript: out.LockingScript.String(), Raw: src.Hex(), Unproven: src.MerklePath == nil}
			if src.MerklePath != nil {
				o.Height, o.Bump = src.MerklePath.BlockHeight, funding.BumpHex(src.MerklePath)
			}
			back = append(back, o)
		}
		if _, err := pool.Add(back...); err != nil {
			return n, err
		}
		note += fmt.Sprintf(" The network never took it: the %d coin(s) it spent are back in the pool.", len(back))
	} else {
		note += strandedCoins(ctx, e.chain, tx, pool.Outputs())
	}
	if err := e.g.refusedPayment(n.Txid, why, note); err != nil {
		return n, err
	}
	n.Refused = strings.TrimPrefix(why.Error(), "payment: ")
	return n, nil
}

// pendingNotices settles every unconfirmed notice in the home (pending).
func (e *engine) pendingNotices(ctx context.Context) error {
	paths, err := filepath.Glob(filepath.Join(e.g.home, "payments", "*.json"))
	if err != nil {
		return err
	}
	for _, path := range paths {
		n, _, err := e.g.readNotice(strings.TrimSuffix(filepath.Base(path), ".json"))
		if err != nil || !n.Unconfirmed || n.Refused != "" {
			continue
		}
		if _, err := e.pending(ctx, n, path); err != nil {
			return err
		}
	}
	return nil
}

// refusedPayment says, loudly, that the network will never mine payment
// txid: an input of it is spent by another transaction. err is the
// refusal, and pool what became of the coin. The payment's notice records
// the refusal, so that -redeliver never delivers it; the error is a notice
// that could not be written.
func (g *global) refusedPayment(txid string, err error, pool string) error {
	why := strings.TrimPrefix(err.Error(), "payment: ")
	lines := []string{"THE NETWORK REFUSED THE PAYMENT: IT WILL NEVER BE MINED",
		fmt.Sprintf("Payment %s: %s", txid, why), "The recipient receives nothing. " + pool}
	n, path, nerr := g.readNotice(txid)
	var werr error
	if nerr == nil {
		n.Refused = why
		if _, werr = g.writeNotice(n); werr != nil {
			werr = fmt.Errorf("the notice %s does not record the refusal: %w", path, werr)
		}
	}
	if nerr == nil && n.Recipient != "" {
		if n.Delivered {
			lines = append(lines, "Its notice reached the payment inbox of "+n.Recipient+": tell the recipient that the payment is void.")
		}
		if werr != nil {
			lines = append(lines, "Its notice stays in "+path+" but could not be marked refused: do not deliver it again.")
		} else {
			lines = append(lines, "Its notice stays in "+path+", marked refused: beefcat withdraw -redeliver does not deliver it.")
		}
	}
	g.banner(red, lines...)
	return werr
}

// deliverNotice hands a BRC-29 payment to its recipient's inbox and marks
// the notice delivered.
func (g *global) deliverNotice(ctx context.Context, w wallet.Interface, n notice, path string) error {
	beef, err := hex.DecodeString(n.BeefHex)
	if err != nil {
		return fmt.Errorf("notice %s: %w", path, err)
	}
	if n.Wallet != "" {
		return g.internalize(ctx, n, beef, path)
	}
	m, err := peerpay.Seal(ctx, w, "beefcat", n.Recipient, peerpay.NewToken(beef, n.Satoshis, n.Prefix, n.Suffix))
	if err != nil {
		return err
	}
	if err := deliver(ctx, n.MessageBox, w, m); err != nil {
		g.banner(yellow, "THE PAYMENT IS MADE BUT NOT DELIVERED",
			fmt.Sprintf("%d sat went to a key derived for %s, and the message box did not take the notice: %v", n.Satoshis, n.Recipient, err),
			"The recipient's wallet cannot see the payment until it has the notice. Deliver it again with: beefcat withdraw -redeliver "+n.Txid,
			"The notice is also in "+path+" and can be handed over by any other means.")
		return errors.New("withdraw: the notice was not delivered")
	}
	n.Delivered = true
	if _, err := g.writeNotice(n); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(g.stdout, "  delivered to the payment inbox of %s at %s\n", n.Recipient, n.MessageBox)
	return nil
}

func (g *global) noticePath(txid string) string {
	return filepath.Join(g.home, "payments", txid+".json")
}

func (g *global) writeNotice(n notice) (string, error) {
	dir := filepath.Join(g.home, "payments")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	raw, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return "", err
	}
	path := g.noticePath(n.Txid)
	return path, os.WriteFile(path, append(raw, '\n'), 0o600)
}

func (g *global) readNotice(txid string) (notice, string, error) {
	var n notice
	if len(txid) != 64 || strings.Trim(txid, "0123456789abcdef") != "" {
		return n, "", usage("-redeliver %q is not a transaction id", txid)
	}
	path := g.noticePath(txid)
	raw, err := os.ReadFile(path)
	if err != nil {
		return n, "", fmt.Errorf("no notice of withdrawal %s in this home: %w", txid, err)
	}
	if err := json.Unmarshal(raw, &n); err != nil {
		return n, "", fmt.Errorf("%s: %w", path, err)
	}
	return n, path, nil
}
