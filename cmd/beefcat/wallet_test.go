package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
	"github.com/bsv-blockchain/go-sdk/wallet"

	"github.com/lightwebinc/bcommon/bwallet"
)

// standIn is a BRC-100 wallet for the tests. Its createAction pays the
// one output it is asked for from another beefcat home on the same chain
// (withdraw to the output's address) and answers that payment's BEEF as
// the payment left it, unmined; its internalizeAction keeps what it was
// given.
type standIn struct {
	wallet.Interface
	t     *testing.T
	payer string
	key   *ec.PrivateKey
	taken []wallet.InternalizeActionArgs
}

func (s *standIn) GetPublicKey(_ context.Context, args wallet.GetPublicKeyArgs, _ string) (*wallet.GetPublicKeyResult, error) {
	if !args.IdentityKey {
		return nil, errors.New("stand-in: only the identity key")
	}
	return &wallet.GetPublicKeyResult{PublicKey: s.key.PubKey()}, nil
}

func (s *standIn) CreateAction(_ context.Context, args wallet.CreateActionArgs, _ string) (*wallet.CreateActionResult, error) {
	if len(args.Outputs) != 1 {
		return nil, fmt.Errorf("stand-in: %d outputs", len(args.Outputs))
	}
	o := args.Outputs[0]
	ls := script.NewFromBytes(o.LockingScript)
	if !ls.IsP2PKH() {
		return nil, errors.New("stand-in: not P2PKH")
	}
	pkh, err := ls.PublicKeyHash()
	if err != nil {
		return nil, err
	}
	addr, err := script.NewAddressFromPublicKeyHash(pkh, false)
	if err != nil {
		return nil, err
	}
	code, out, e := cat(s.t, nil, "withdraw", "-home", s.payer, "-sats", fmt.Sprint(o.Satoshis), "-yes", addr.AddressString)
	if code != 0 {
		return nil, fmt.Errorf("stand-in: pay: %d\n%s%s", code, out, e)
	}
	txid := strings.Fields(string(out)[strings.Index(string(out), "txid"):])[1]
	n, err := os.ReadFile(filepath.Join(s.payer, "payments", txid+".json"))
	if err != nil {
		return nil, err
	}
	beefHex := string(n)
	beefHex = beefHex[strings.Index(beefHex, `"beef": "`)+len(`"beef": "`):]
	beef, err := hex.DecodeString(beefHex[:strings.Index(beefHex, `"`)])
	if err != nil {
		return nil, err
	}
	h, err := chainhash.NewHashFromHex(txid)
	if err != nil {
		return nil, err
	}
	return &wallet.CreateActionResult{Txid: *h, Tx: beef}, nil
}

func (s *standIn) InternalizeAction(_ context.Context, args wallet.InternalizeActionArgs, _ string) (*wallet.InternalizeActionResult, error) {
	s.taken = append(s.taken, args)
	return &wallet.InternalizeActionResult{Accepted: true}, nil
}

// A wallet pays the pool (fund -wallet), and the pool pays the wallet back
// (withdraw -wallet) as a BRC-29 payment the wallet's key can spend.
func TestWalletLeg(t *testing.T) {
	r := newRig(t, 1)
	key, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	w := &standIn{t: t, payer: r.newHome(1), key: key}
	old := openWallet
	openWallet = func(string) (wallet.Interface, error) { return w, nil }
	defer func() { openWallet = old }()
	const url = "json+http://127.0.0.1:3321"

	_, before, _ := cat(t, nil, "status", "-home", r.home)
	code, o, e := cat(t, nil, "fund", "-home", r.home, "-n", "0", "-wallet", url, "-sats", "7000")
	if code != 0 || !strings.Contains(e, "imported 1 output(s), 7000 sat") {
		t.Fatalf("fund -wallet: %d\n%s%s\nbefore:\n%s", code, o, e, before)
	}
	for _, bad := range [][]string{{"-wallet", url}, {"-sats", "5"}, {"-wallet", url, "-sats", "5", "-txid", strings.Repeat("0", 64)}} {
		if code, _, _ := cat(t, nil, append([]string{"fund", "-home", r.home, "-n", "0"}, bad...)...); code != exitUsage {
			t.Fatalf("fund %v: exit %d", bad, code)
		}
	}

	code, o, e = cat(t, nil, "withdraw", "-home", r.home, "-sats", "3000", "-wallet", url, "-yes")
	if code != 0 || !strings.Contains(string(o), "taken in by the wallet") || len(w.taken) != 1 {
		t.Fatalf("withdraw -wallet: %d, %d taken\n%s%s", code, len(w.taken), o, e)
	}
	got := w.taken[0]
	if len(got.Outputs) != 1 || got.Outputs[0].Protocol != wallet.InternalizeProtocolWalletPayment || got.Outputs[0].PaymentRemittance == nil {
		t.Fatalf("internalized %+v", got.Outputs)
	}
	pay := got.Outputs[0].PaymentRemittance
	if hex.EncodeToString(pay.SenderIdentityKey.Compressed()) != r.key {
		t.Fatal("the sender is not the home's identity")
	}
	// The wallet re-derives the key the payment is locked to.
	txid := strings.Fields(string(o)[strings.Index(string(o), "txid"):])[1]
	tx := r.chain.Tx(txid)
	forSelf := true
	k, err := wallet.NewProtoWallet(wallet.ProtoWalletArgs{Type: wallet.ProtoWalletArgsTypePrivateKey, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	res, err := k.GetPublicKey(context.Background(), wallet.GetPublicKeyArgs{
		EncryptionArgs: wallet.EncryptionArgs{
			ProtocolID:   bwallet.PaymentProtocol,
			KeyID:        bwallet.PaymentKeyID(base64.StdEncoding.EncodeToString(pay.DerivationPrefix), base64.StdEncoding.EncodeToString(pay.DerivationSuffix)),
			Counterparty: wallet.Counterparty{Type: wallet.CounterpartyTypeOther, Counterparty: pay.SenderIdentityKey},
		},
		ForSelf: &forSelf,
	}, "test")
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := script.NewAddressFromPublicKey(res.PublicKey, false)
	lock, _ := p2pkh.Lock(addr)
	if tx == nil || tx.Outputs[0].Satoshis != 3000 || !tx.Outputs[0].LockingScript.Equals(lock) {
		t.Fatalf("payment %s is not 3000 sat to the wallet's derived key", txid)
	}
	// It can be handed over again, and -wallet takes no destination.
	if code, _, e := cat(t, nil, "withdraw", "-home", r.home, "-redeliver", txid); code != 0 || len(w.taken) != 2 {
		t.Fatalf("redeliver: %d, %d taken\n%s", code, len(w.taken), e)
	}
	if code, _, _ := cat(t, nil, "withdraw", "-home", r.home, "-redeliver", txid, "-wallet", url, "-messagebox", "https://box.example.com"); code != exitUsage || len(w.taken) != 2 {
		t.Fatalf("redeliver to a wallet and a box: exit %d, %d taken", code, len(w.taken))
	}
	// On the JSON wire the derivation is the base64 strings the key was
	// derived under, which a TypeScript wallet uses as they are.
	var notice struct {
		Prefix string `json:"derivationPrefix"`
		Suffix string `json:"derivationSuffix"`
	}
	b, err := os.ReadFile(filepath.Join(r.home, "payments", txid+".json"))
	if err != nil || json.Unmarshal(b, &notice) != nil {
		t.Fatalf("notice: %v", err)
	}
	wire, err := json.Marshal(pay)
	if err != nil {
		t.Fatal(err)
	}
	var sent struct {
		Prefix string `json:"derivationPrefix"`
		Suffix string `json:"derivationSuffix"`
	}
	if err := json.Unmarshal(wire, &sent); err != nil || sent.Prefix != notice.Prefix || sent.Suffix != notice.Suffix || notice.Prefix == "" {
		t.Fatalf("on the wire %s, derived under %q %q", wire, notice.Prefix, notice.Suffix)
	}
	if code, _, _ := cat(t, nil, "withdraw", "-home", r.home, "-wallet", url, "-yes", r.key); code != exitUsage {
		t.Fatalf("-wallet with a destination: exit %d", code)
	}
}
