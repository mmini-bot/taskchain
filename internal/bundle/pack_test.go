package bundle

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func packTestKey(t *testing.T, b byte) *keys.Key {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = b
	}
	k, err := keys.FromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testBinding(t *testing.T, k *keys.Key, party string, saltByte byte) []byte {
	t.Helper()
	h := record.Header{
		V: 1, Type: record.TypeBinding, Item: "-", Signer: k.Public(),
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, Party: party,
	}
	var salt [16]byte
	for i := range salt {
		salt[i] = saltByte
	}
	facts := make([]record.Fact, 6)
	for i := range facts {
		facts[i] = record.Fact{Mark: 2}
	}
	rec, err := record.Sign(h, &record.BindingBody{Salt: salt[:], Facts: facts}, k)
	if err != nil {
		t.Fatal(err)
	}
	data, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPackUnpackRoundTrip(t *testing.T) {
	k1 := packTestKey(t, 1)
	k2 := packTestKey(t, 2)
	k3 := packTestKey(t, 3)
	// Pass records out of digest order to verify sorting.
	recs := [][]byte{
		testBinding(t, k3, "C", 3),
		testBinding(t, k1, "A", 1),
		testBinding(t, k2, "B", 2),
	}
	container, err := PackContainer(recs)
	if err != nil {
		t.Fatal(err)
	}
	if string(container[:4]) != ContainerMagic {
		t.Fatalf("magic %q", container[:4])
	}
	out, err := UnpackContainer(container)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("unpacked %d records", len(out))
	}
	// Output is sorted by digest.
	var prev [32]byte
	for i, data := range out {
		rec, err := record.Parse(data)
		if err != nil {
			t.Fatal(err)
		}
		if d := rec.Digest(); i > 0 && bytes.Compare(d[:], prev[:]) <= 0 {
			t.Fatal("records not sorted ascending by digest")
		}
		prev = rec.Digest()
	}
	// Every input record is present byte-for-byte.
	for _, orig := range recs {
		rec, _ := record.Parse(orig)
		found := false
		for _, got := range out {
			g, _ := record.Parse(got)
			if g.Digest() == rec.Digest() {
				if !bytes.Equal(got, orig) {
					t.Fatal("record bytes changed in round trip")
				}
				found = true
			}
		}
		if !found {
			t.Fatal("record missing after round trip")
		}
	}
	// Repacking the unpacked bytes gives the identical container.
	again, err := PackContainer(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(container, again) {
		t.Fatal("container not byte-identical on repack")
	}
}

func TestPackRejectsDuplicates(t *testing.T) {
	k := packTestKey(t, 9)
	r := testBinding(t, k, "A", 9)
	_, err := PackContainer([][]byte{r, r})
	var re *record.Error
	if !errors.As(err, &re) || re.Code != "F12" {
		t.Fatalf("PackContainer duplicate: %v", err)
	}
	// Handcraft a container with the same record twice.
	var c []byte
	c = append(c, ContainerMagic...)
	c = appendContainerVarint(c, 2)
	for i := 0; i < 2; i++ {
		c = appendContainerVarint(c, len(r))
		c = append(c, r...)
	}
	_, err = UnpackContainer(c)
	if !errors.As(err, &re) || re.Code != "F12" {
		t.Fatalf("UnpackContainer duplicate: %v", err)
	}
}

func TestUnpackRejectsMalformed(t *testing.T) {
	k := packTestKey(t, 9)
	r := testBinding(t, k, "A", 9)
	// Bad magic.
	if _, err := UnpackContainer([]byte("TCB2\x00")); err == nil {
		t.Fatal("bad magic accepted")
	}
	// Trailing bytes after the declared count.
	var c []byte
	c = append(c, ContainerMagic...)
	c = appendContainerVarint(c, 1)
	c = appendContainerVarint(c, len(r))
	c = append(c, r...)
	c = append(c, 0)
	var re *record.Error
	if _, err := UnpackContainer(c); !errors.As(err, &re) || re.Code != "F04" {
		t.Fatalf("trailing bytes: %v", err)
	}
	// Overrunning record length.
	c = append(c[:0], ContainerMagic...)
	c = appendContainerVarint(c, 1)
	c = appendContainerVarint(c, len(r)+100)
	c = append(c, r...)
	if _, err := UnpackContainer(c); !errors.As(err, &re) || re.Code != "F03" {
		t.Fatalf("overrun: %v", err)
	}
}
