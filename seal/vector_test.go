package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/keyed"

	"github.com/lightwebinc/beefcat/wire"
)

// The one-time wrap vector: fixed keys, stream, content key and IV. The
// test recomputes the wrap with go-sdk's ECDH and the standard library's
// SHA-256 and AES-GCM alone, and checks package seal writes the same bytes.
type oneTimeVector struct {
	ListenerOneTimePriv string `json:"listenerOneTimePriv"`
	SenderOneTimePriv   string `json:"senderOneTimePriv"`
	Sender              string `json:"sender"`
	Stream              string `json:"stream"`
	Challenge           string `json:"challenge"`
	ContentKey          string `json:"contentKey"`
	IV                  string `json:"iv"`
	SenderOneTimePub    string `json:"senderOneTimePub"`
	WrapKey             string `json:"wrapKey"`
	Wrap                string `json:"wrap"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOneTimeVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/onetime-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v oneTimeVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	lp, _ := ec.PrivateKeyFromBytes(unhex(t, v.ListenerOneTimePriv))
	sp, _ := ec.PrivateKeyFromBytes(unhex(t, v.SenderOneTimePriv))
	var sender [33]byte
	var stream [16]byte
	var k [32]byte
	var iv [32]byte
	copy(sender[:], unhex(t, v.Sender))
	copy(stream[:], unhex(t, v.Stream))
	var challenge [32]byte
	copy(challenge[:], unhex(t, v.Challenge))
	copy(k[:], unhex(t, v.ContentKey))
	copy(iv[:], unhex(t, v.IV))

	// go-sdk and the standard library alone.
	shared, err := sp.DeriveSharedSecret(lp.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write([]byte("beefcat one-time wrap v1"))
	h.Write(shared.Compressed())
	h.Write(sp.PubKey().Compressed())
	h.Write(lp.PubKey().Compressed())
	h.Write(sender[:])
	h.Write(stream[:])
	h.Write(challenge[:])
	wk := h.Sum(nil)
	blk, _ := aes.NewCipher(wk)
	g, _ := cipher.NewGCMWithNonceSize(blk, 32)
	want := append(append([]byte{}, iv[:]...), g.Seal(nil, iv[:], k[:], nil)...)
	if os.Getenv("BEEFCAT_WRITE_VECTORS") != "" {
		v.WrapKey, v.Wrap = hex.EncodeToString(wk), hex.EncodeToString(want)
		v.SenderOneTimePub = hex.EncodeToString(sp.PubKey().Compressed())
		out, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile("testdata/onetime-v1.json", append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if hex.EncodeToString(wk) != v.WrapKey || hex.EncodeToString(want) != v.Wrap ||
		hex.EncodeToString(sp.PubKey().Compressed()) != v.SenderOneTimePub {
		t.Fatalf("the vector does not reproduce:\nwrapKey %x\nwrap %x", wk, want)
	}

	// Package seal writes the same, and opens it with the listener's key.
	wrap, ot, err := oneTimeWrapWith(k, sender, stream, challenge, lp.PubKey(), sp, iv)
	if err != nil || hex.EncodeToString(wrap) != v.Wrap || hex.EncodeToString(ot[:]) != v.SenderOneTimePub {
		t.Fatalf("seal writes %x %v", wrap, err)
	}
	b := wire.SealBlock{HasOneTime: true, OneTime: ot, Wraps: [][]byte{wrap}, Commitment: keyed.Commitment(k)}
	if _, err := OpenOneTime(lp, sender, stream, challenge, b); err != nil {
		t.Fatal(err)
	}
}
