package seal

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"

	"github.com/lightwebinc/bcommon/groupseal"
	"github.com/lightwebinc/bcommon/keyed"

	"github.com/lightwebinc/beefcat/wire"
)

// The group wrap vector: a fixed receiving key, context, sender, stream,
// content key and the randomness groupseal hedges its ephemeral key with.
// The associated data is rebuilt here by hand; package seal must write
// the same 80 bytes, and groupseal must open them to the content key.
type groupVector struct {
	ReceivingPriv string `json:"receivingPriv"`
	ReceivingPub  string `json:"receivingPub"`
	Hall          string `json:"hall"`
	Origin        string `json:"origin"`
	Group         string `json:"group"`
	Epoch         uint32 `json:"epoch"`
	Sender        string `json:"sender"`
	Stream        string `json:"stream"`
	AAD           string `json:"aad"`
	ContentKey    string `json:"contentKey"`
	Random        string `json:"random"`
	EphemeralX    string `json:"ephemeralX"`
	Wrap          string `json:"wrap"`
}

func TestGroupVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/group-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v groupVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d, _ := ec.PrivateKeyFromBytes(unhex(t, v.ReceivingPriv))
	if !bytes.Equal(d.PubKey().Compressed(), unhex(t, v.ReceivingPub)) {
		t.Fatal("receiving key")
	}
	gc := groupseal.Context{Hall: v.Hall, Epoch: v.Epoch}
	copy(gc.Origin[:], unhex(t, v.Origin))
	copy(gc.Group[:], unhex(t, v.Group))
	var sender [33]byte
	var stream [16]byte
	var k [32]byte
	copy(sender[:], unhex(t, v.Sender))
	copy(stream[:], unhex(t, v.Stream))
	copy(k[:], unhex(t, v.ContentKey))
	wrap := unhex(t, v.Wrap)

	aad := append(append([]byte("beefcat group wrap v1"), sender[:]...), stream[:]...)
	if !bytes.Equal(aad, unhex(t, v.AAD)) || !bytes.Equal(GroupAAD(sender, stream), aad) {
		t.Fatal("the associated data differs")
	}
	got, err := groupWrap(bytes.NewReader(unhex(t, v.Random)), Group{Key: d.PubKey(), Context: gc}, sender, stream, k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wrap) || len(wrap) != wire.WrapLen || !bytes.Equal(wrap[:32], unhex(t, v.EphemeralX)) {
		t.Fatalf("wrap %x, want %x", got, wrap)
	}
	pt, err := groupseal.Open(d, gc, aad, wrap)
	if err != nil || !bytes.Equal(pt, k[:]) {
		t.Fatalf("open: %v", err)
	}
	key, err := FromGroup(pt, wire.SealBlock{Commitment: keyed.Commitment(k)})
	if err != nil || key.k != k {
		t.Fatalf("FromGroup: %v", err)
	}
}
