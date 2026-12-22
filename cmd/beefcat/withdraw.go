package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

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
	Unconfirmed bool      `json:"unconfirmed,omitempty"`
	At          time.Time `json:"at"`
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
			if n, err = g.confirmNotice(ctx, h, n, *wait); err != nil {
				return err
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
	n.Unconfirmed = true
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
	case serr != nil && (errors.Is(serr, nodeapi.ErrDoubleSpent) || errors.Is(serr, producer.ErrRefused)):
		// A plain refusal: the payment never mines. Its coin goes back to
		// the pool unless the refusal names another spender of it.
		err = fmt.Errorf("payment: %w: %w", producer.ErrRefused, serr)
		coin, ok := e.payer.Reserved(fee)
		e.payer.GiveBack()
		given = true
		var se *nodeapi.SpentError
		back = ok
		if ok && errors.As(serr, &se) && se.By != "" && strings.EqualFold(se.Outpoint, coin.Outpoint()) {
			if _, rerr := h.e.Pool.Remove(coin); rerr == nil {
				back = false
			}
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
		if beef, err := funding.BEEF(tx); err == nil {
			n.BeefHex = hex.EncodeToString(beef)
		}
		_, _ = fmt.Fprintf(g.stdout, "paid %d sat to %s\n  txid   %s\n  notice %s\n", n.Satoshis, to, n.Txid, path)
		derr = g.settleNotice(ctx, sg, n, path)
	}
	_, _ = fmt.Fprintf(g.stdout, "  mined at height %d; pool %d output(s), %d sat\n", height, h.e.Pool.Count(), h.e.Pool.Balance())
	return derr
}

// settleNotice records a payment the network has taken: it delivers the
// notice of a payment to an identity key, which rewrites it, and rewrites
// any other.
func (g *global) settleNotice(ctx context.Context, w wallet.Interface, n notice, path string) error {
	if n.Recipient != "" {
		return g.deliverNotice(ctx, w, n, path)
	}
	_, err := g.writeNotice(n)
	return err
}

// confirmNotice settles the notice of a payment whose broadcast gave an
// error: one the chain view shows mined loses its mark and gains its proof;
// one it does not is refused, as is one it shows refused.
func (g *global) confirmNotice(ctx context.Context, h *opened, n notice, wait time.Duration) (notice, error) {
	raw, err := hex.DecodeString(n.BeefHex)
	if err != nil {
		return n, err
	}
	tx, err := transaction.NewTransactionFromBEEF(raw)
	if err != nil {
		return n, fmt.Errorf("notice of %s: %w", n.Txid, err)
	}
	e, err := g.engine(ctx, h, wait)
	if err != nil {
		return n, err
	}
	proofs := producer.Proofs{Source: e.chain, Spends: e.chain, Tx: func(string) (*transaction.Transaction, error) { return tx, nil }}
	mp, _, err := proofs.Of(ctx, n.Txid)
	switch {
	case errors.Is(err, producer.ErrRefused):
		return n, errors.Join(errors.New("withdraw: the network refused that payment; its notice is not delivered"),
			g.refusedPayment(n.Txid, err, "Its change is taken out of the pool by the next fund, sweep or withdraw."))
	case err != nil:
		return n, fmt.Errorf("withdraw: payment %s is not known to be mined (%w): wait for it to mine and run -redeliver again; if it never mines, it may have been double spent, and its notice must not be delivered", n.Txid, err)
	}
	tx.MerklePath = mp
	beef, err := funding.BEEF(tx)
	if err != nil {
		return n, err
	}
	n.Unconfirmed, n.BeefHex = false, hex.EncodeToString(beef)
	if _, err := g.writeNotice(n); err != nil {
		return n, err
	}
	g.say("payment %s is mined: its notice is confirmed", n.Txid)
	return n, nil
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
