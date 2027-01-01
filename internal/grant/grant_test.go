package grant

import (
	"testing"

	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func gkey(t *testing.T, b byte) *keys.Key {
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

func gdig(b byte) [32]byte {
	var d [32]byte
	for i := range d {
		d[i] = b
	}
	return d
}

func gsalt(b byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = b
	}
	return out
}

func gscope(item string, terms [32]byte, role string, level byte, data [][32]byte) record.Scope {
	r := role
	l := level
	return record.Scope{
		Item: item, Terms: terms,
		Acts: []record.GrantAct{{Act: 1, Role: &r}, {Act: 2, Level: &l}},
		Data: data,
	}
}

type grantSpec struct {
	signer   *keys.Key
	binding  [32]byte
	grantee  [32]byte
	count    byte
	source   [32]byte
	lifetime record.Lifetime
	scope    record.Scope
	target   *record.Target
	saltByte byte
}

func mkGrant(t *testing.T, s grantSpec) *record.Record {
	t.Helper()
	h := record.Header{
		V: 1, Type: record.TypeGrant, Item: s.scope.Item, Terms: s.scope.Terms,
		Signer: s.signer.Public(), Binding: s.binding, Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Grantee: s.grantee, GrantCount: s.count, GrantSource: s.source,
		Revocation: 1, Lifetime: s.lifetime,
	}
	gb := &record.GrantBody{Salt: gsalt(s.saltByte), Scope: s.scope, Target: s.target}
	r, err := record.Sign(h, gb, s.signer)
	if err != nil {
		t.Fatalf("sign grant: %v", err)
	}
	return r
}

func mkWithdrawal(t *testing.T, k *keys.Key, binding [32]byte, grantDigest [32]byte, saltByte byte) *record.Record {
	t.Helper()
	item, terms := "item-1", gdig(1)
	h := record.Header{
		V: 1, Type: record.TypeWithdrawal, Item: item, Terms: terms,
		Signer: k.Public(), Binding: binding, Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1, Grant: grantDigest,
	}
	r, err := record.Sign(h, &record.WithdrawalBody{Salt: gsalt(saltByte), Reason: []byte("revoked")}, k)
	if err != nil {
		t.Fatalf("sign withdrawal: %v", err)
	}
	return r
}

func passBinding([32]byte, [32]byte) Result { return Result{Status: Pass} }

func baseQuery(act *Act) Query {
	return Query{
		Act:     act,
		Binding: passBinding,
	}
}

func TestSingleAllowConsumptionOrder(t *testing.T) {
	h, a := gkey(t, 1), gkey(t, 2)
	terms := gdig(1)
	data := gdig(2)
	g := mkGrant(t, grantSpec{
		signer: h, binding: gdig(3), grantee: a.Public(), count: 1,
		scope:    gscope("item-1", terms, "analyst", 1, [][32]byte{data}),
		target:   &record.Target{Item: "item-1", Terms: terms, Stage: 0, Act: 1, Key: a.Public()},
		saltByte: 1,
	})
	act := &Act{Item: "item-1", Terms: terms, Stage: 0, Role: "analyst", Acceptor: a.Public(), OfferSigner: h.Public(), Exposed: []record.Exposed{{Data: data, Level: 1}}}
	actDigest := gdig(10)
	useDigest := gdig(20)

	// No use yet: stands.
	q := baseQuery(act)
	q.ActDigest = actDigest
	if r := Standing(g, q); r.Status != Pass {
		t.Fatalf("unused single allow: %+v", r)
	}
	// A prior counting use in the act's history consumes it.
	q = baseQuery(act)
	q.ActDigest = actDigest
	q.ActHistory = map[[32]byte]bool{useDigest: true}
	q.Uses = [][32]byte{useDigest}
	if r := Standing(g, q); r.Status != Fail || r.Reason != "single-use-consumed" {
		t.Fatalf("prior use: %+v", r)
	}
	// A use that holds this act is later: this act is the first use.
	q = baseQuery(act)
	q.ActDigest = actDigest
	q.Uses = [][32]byte{useDigest}
	q.HistoryOf = func(d [32]byte) (map[[32]byte]bool, bool) {
		if d == useDigest {
			return map[[32]byte]bool{useDigest: true, actDigest: true}, true
		}
		return nil, false
	}
	if r := Standing(g, q); r.Status != Pass {
		t.Fatalf("later use: %+v", r)
	}
}

func TestSingleAllowUnorderedUseMismatch(t *testing.T) {
	h, a := gkey(t, 1), gkey(t, 2)
	terms := gdig(1)
	data := gdig(2)
	g := mkGrant(t, grantSpec{
		signer: h, binding: gdig(3), grantee: a.Public(), count: 1,
		scope:    gscope("item-1", terms, "analyst", 1, [][32]byte{data}),
		target:   &record.Target{Item: "item-1", Terms: terms, Stage: 0, Act: 1, Key: a.Public()},
		saltByte: 1,
	})
	act := &Act{Item: "item-1", Terms: terms, Stage: 0, Role: "analyst", Acceptor: a.Public(), OfferSigner: h.Public(), Exposed: []record.Exposed{{Data: data, Level: 1}}}
	actDigest, useDigest := gdig(10), gdig(20)
	q := baseQuery(act)
	q.ActDigest = actDigest
	q.Uses = [][32]byte{useDigest}
	q.HistoryOf = func(d [32]byte) (map[[32]byte]bool, bool) {
		return map[[32]byte]bool{useDigest: true}, true
	}
	if r := Standing(g, q); r.Status != Mismatch || r.Reason != "single-use-unordered" {
		t.Fatalf("unordered use: %+v", r)
	}
}

func TestSingleRefusalTarget(t *testing.T) {
	h, a, c := gkey(t, 1), gkey(t, 2), gkey(t, 3)
	terms := gdig(1)
	data := gdig(2)
	targetA := &record.Target{Item: "item-1", Terms: terms, Stage: 0, Act: 1, Key: a.Public()}
	targetC := &record.Target{Item: "item-1", Terms: terms, Stage: 0, Act: 1, Key: c.Public()}
	gA := mkGrant(t, grantSpec{signer: h, binding: gdig(3), grantee: a.Public(), count: 2,
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{data}), target: targetA, saltByte: 1})
	gC := mkGrant(t, grantSpec{signer: h, binding: gdig(3), grantee: c.Public(), count: 2,
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{data}), target: targetC, saltByte: 2})
	act := &Act{Item: "item-1", Terms: terms, Stage: 0, Role: "analyst", Acceptor: a.Public(), OfferSigner: h.Public()}
	if !SingleRefusalMatches(gA, *act) {
		t.Fatal("single refusal of A should match A's act")
	}
	if SingleRefusalMatches(gC, *act) {
		t.Fatal("single refusal of C must not match A's act")
	}
	if IsPositive(gA) {
		t.Fatal("single refusal is not positive")
	}
}

func TestWithdrawalsThreePositions(t *testing.T) {
	h, a := gkey(t, 1), gkey(t, 2)
	terms, data := gdig(1), gdig(2)
	g := mkGrant(t, grantSpec{
		signer: h, binding: gdig(3), grantee: a.Public(), count: 3,
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{data}), saltByte: 1,
	})
	act := &Act{Item: "item-1", Terms: terms, Stage: 0, Role: "analyst", Acceptor: a.Public(), OfferSigner: h.Public(), Exposed: []record.Exposed{{Data: data, Level: 1}}}
	w := mkWithdrawal(t, h, gdig(3), g.Digest(), 2)
	wDig, actDig := w.Digest(), gdig(10)

	// In the act's history: fail.
	q := baseQuery(act)
	q.ActHistory = map[[32]byte]bool{wDig: true}
	q.ActDigest = actDig
	q.AllHeldWithdrawals = []*record.Record{w}
	if r := Standing(g, q); r.Status != Fail || r.Reason != "withdrawn" || r.Outside {
		t.Fatalf("withdrawal in history: %+v", r)
	}
	// Withdrawal whose own history holds the act: no effect.
	q = baseQuery(act)
	q.ActDigest = actDig
	q.AllHeldWithdrawals = []*record.Record{w}
	q.HistoryOf = func(d [32]byte) (map[[32]byte]bool, bool) {
		return map[[32]byte]bool{wDig: true, actDig: true}, true
	}
	if r := Standing(g, q); r.Status != Pass {
		t.Fatalf("withdrawal cited by act: %+v", r)
	}
	// Any other held withdrawal: conflicting branch, outside.
	q = baseQuery(act)
	q.ActDigest = actDig
	q.AllHeldWithdrawals = []*record.Record{w}
	q.HistoryOf = func(d [32]byte) (map[[32]byte]bool, bool) {
		return map[[32]byte]bool{wDig: true}, true
	}
	if r := Standing(g, q); r.Status != Fail || r.Reason != "withdrawal-conflict" || !r.Outside {
		t.Fatalf("withdrawal held elsewhere: %+v", r)
	}
}

func TestDerivedSourceCascadeAndNarrowing(t *testing.T) {
	h, a, b := gkey(t, 1), gkey(t, 2), gkey(t, 3)
	terms, d1, d2 := gdig(1), gdig(2), gdig(3)
	src := mkGrant(t, grantSpec{
		signer: h, binding: gdig(4), grantee: a.Public(), count: 3,
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{d1}), saltByte: 1,
	})
	narrow := mkGrant(t, grantSpec{
		signer: a, binding: gdig(5), grantee: b.Public(), count: 3, source: src.Digest(),
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{d1}), saltByte: 2,
	})
	broad := mkGrant(t, grantSpec{
		signer: a, binding: gdig(5), grantee: b.Public(), count: 3, source: src.Digest(),
		scope: gscope("item-1", terms, "analyst", 2, [][32]byte{d1}), saltByte: 3,
	})
	broadData := mkGrant(t, grantSpec{
		signer: a, binding: gdig(5), grantee: b.Public(), count: 3, source: src.Digest(),
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{d2}), saltByte: 4,
	})
	wrongSigner := mkGrant(t, grantSpec{
		signer: b, binding: gdig(6), grantee: a.Public(), count: 3, source: src.Digest(),
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{d1}), saltByte: 5,
	})
	records := map[[32]byte]*record.Record{src.Digest(): src}
	act := &Act{Item: "item-1", Terms: terms, Stage: 0, Role: "analyst", Acceptor: b.Public(), OfferSigner: a.Public(), Exposed: []record.Exposed{{Data: d1, Level: 1}}}
	q := baseQuery(act)
	q.RecordOf = func(d [32]byte) *record.Record { return records[d] }
	if r := Standing(narrow, q); r.Status != Pass {
		t.Fatalf("narrow derived: %+v", r)
	}
	if r := Standing(broad, q); r.Status != Fail || r.Reason != "source-scope-broadened" {
		t.Fatalf("broad derived: %+v", r)
	}
	if r := Standing(broadData, q); r.Status != Fail || r.Reason != "source-scope-broadened" {
		t.Fatalf("broad data derived: %+v", r)
	}
	if r := Standing(wrongSigner, q); r.Status != Fail || r.Reason != "source-signer-unauthorised" {
		t.Fatalf("wrong signer derived: %+v", r)
	}
	// A withdrawal of the source in the act's history falls through to the derived grant.
	w := mkWithdrawal(t, h, gdig(4), src.Digest(), 9)
	q2 := q
	q2.ActDigest = gdig(10)
	q2.ActHistory = map[[32]byte]bool{w.Digest(): true}
	q2.AllHeldWithdrawals = []*record.Record{w}
	if r := Standing(narrow, q2); r.Status != Fail || r.Reason != "withdrawn" {
		t.Fatalf("withdrawn source cascade: %+v", r)
	}
	// Unknown source standing stays unknown, never a pass.
	srcLT := mkGrant(t, grantSpec{
		signer: h, binding: gdig(4), grantee: a.Public(), count: 3, source: ([32]byte{}),
		lifetime: record.Lifetime{Kind: 1, Clock: strptr("c"), Point: strptr("p")},
		scope:    gscope("item-1", terms, "analyst", 1, [][32]byte{d1}), saltByte: 6,
	})
	derLT := mkGrant(t, grantSpec{
		signer: a, binding: gdig(5), grantee: b.Public(), count: 3, source: srcLT.Digest(),
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{d1}), saltByte: 7,
	})
	records[srcLT.Digest()] = srcLT
	if r := Standing(derLT, q); r.Status != Unknown || r.Reason != "lifetime-not-placed" {
		t.Fatalf("unknown source cascade: %+v", r)
	}
	q3 := q
	q3.RecordOf = func(d [32]byte) *record.Record { return nil }
	if r := Standing(narrow, q3); r.Status != Unknown || r.Reason != "source-missing" {
		t.Fatalf("missing source: %+v", r)
	}
}

func strptr(s string) *string { return &s }

func TestLifetimeUnknownVsPlacement(t *testing.T) {
	h, a := gkey(t, 1), gkey(t, 2)
	terms, data := gdig(1), gdig(2)
	g := mkGrant(t, grantSpec{
		signer: h, binding: gdig(3), grantee: a.Public(), count: 3,
		lifetime: record.Lifetime{Kind: 1, Clock: strptr("clock-1"), Point: strptr("p1")},
		scope:    gscope("item-1", terms, "analyst", 1, [][32]byte{data}), saltByte: 1,
	})
	act := &Act{Item: "item-1", Terms: terms, Stage: 0, Role: "analyst", Acceptor: a.Public(), OfferSigner: h.Public(), Exposed: []record.Exposed{{Data: data, Level: 1}}}
	actDigest := gdig(10)
	q := baseQuery(act)
	q.ActDigest = actDigest
	if r := Standing(g, q); r.Status != Unknown || r.Reason != "lifetime-not-placed" {
		t.Fatalf("no placement: %+v", r)
	}
	q.Placements = []Placement{{Clock: "clock-1", Point: "p1", Record: actDigest, Side: "after"}}
	if r := Standing(g, q); r.Status != Fail || r.Reason != "lifetime-expired" {
		t.Fatalf("placed after: %+v", r)
	}
	q.Placements = []Placement{{Clock: "clock-1", Point: "p1", Record: actDigest, Side: "before"}}
	if r := Standing(g, q); r.Status != Pass {
		t.Fatalf("placed before: %+v", r)
	}
	q.Placements = []Placement{{Clock: "clock-2", Point: "p1", Record: actDigest, Side: "before"}}
	if r := Standing(g, q); r.Status != Unknown || r.Reason != "lifetime-not-placed" {
		t.Fatalf("wrong clock placement: %+v", r)
	}
	q.Placements = []Placement{
		{Clock: "clock-1", Point: "p1", Record: actDigest, Side: "before"},
		{Clock: "clock-1", Point: "p1", Record: actDigest, Side: "after"},
	}
	if r := Standing(g, q); r.Status != Unknown || r.Reason != "placement-conflict" {
		t.Fatalf("conflicting placements: %+v", r)
	}
}

func TestUnknownStandingNeverPass(t *testing.T) {
	h, a := gkey(t, 1), gkey(t, 2)
	terms, data := gdig(1), gdig(2)
	act := &Act{Item: "item-1", Terms: terms, Stage: 0, Role: "analyst", Acceptor: a.Public(), OfferSigner: h.Public(), Exposed: []record.Exposed{{Data: data, Level: 1}}}
	// Body withheld.
	hdr := record.Header{
		V: 1, Type: record.TypeGrant, Item: "item-1", Terms: terms,
		Signer: h.Public(), Binding: gdig(3), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1, Grantee: a.Public(), GrantCount: 3, Revocation: 1,
	}
	withheld, err := record.Sign(hdr, nil, h)
	if err != nil {
		t.Fatal(err)
	}
	q := baseQuery(act)
	if r := Standing(withheld, q); r.Status != Unknown || r.Reason != "body-missing" {
		t.Fatalf("withheld body: %+v", r)
	}
	q.Binding = nil
	g := mkGrant(t, grantSpec{signer: h, binding: gdig(3), grantee: a.Public(), count: 3,
		scope: gscope("item-1", terms, "analyst", 1, [][32]byte{data}), saltByte: 1})
	if r := Standing(g, q); r.Status != Unknown {
		t.Fatalf("missing binding check: %+v", r)
	}
}
