package check

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

func addRecordToFixture(t *testing.T, f *fixture, r *record.Record) {
	t.Helper()
	d := r.Digest()
	e := &bundle.Entry{
		Digest: d, File: fmt.Sprintf("records/%s.tcr", hex.EncodeToString(d[:])),
		Record: r, SigValid: true, BodyPresent: len(r.Body) > 0, NameOK: true,
	}
	f.bundle.Records[d] = e
	f.bundle.Candidates = append(f.bundle.Candidates, e)
}

func parseBefore(t *testing.T, res *BeforeResult) map[string]any {
	t.Helper()
	v, err := canon.ParseJSON(res.JSON)
	if err != nil {
		t.Fatalf("before JSON: %v\n%s", err, res.JSON)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("before JSON is not an object")
	}
	return m
}

func TestBeforeAllThreeAnswersAllow(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	res, err := Before(f.bundle, f.trust, f.a, BeforeOptions{
		Item: "item-1", Stage: 0, Role: "analyst", Act: "accept-role",
		Category: "none", Policy: digestByte(44), PolicySet: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Decision != "allow" {
		t.Fatalf("exit %d decision %s: %s", res.ExitCode, res.Decision, res.JSON)
	}
	m := parseBefore(t, res)
	for _, k := range []string{"settled_assignee", "role_holder", "permission", "category"} {
		if m[k] != "pass" {
			t.Fatalf("%s = %v\n%s", k, m[k], res.JSON)
		}
	}
	if m["stop"] != "none" || m["report"] != "" {
		t.Fatalf("unexpected stop/report: %v %v", m["stop"], m["report"])
	}
}

func TestBeforeRoleHolderNotAssignee(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	role := "analyst"
	lvl := byte(1)
	h := record.Header{
		V: 1, Type: record.TypeGrant, Item: "item-1", Terms: f.origin.Header.Terms,
		Signer: f.h.Public(), Binding: f.hb, Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1, Grantee: f.b.Public(), GrantCount: 3, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 0},
	}
	g := sign(t, f.h, h, &record.GrantBody{
		Salt: salt(70),
		Scope: record.Scope{
			Item: "item-1", Terms: f.origin.Header.Terms,
			Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
			Data: [][32]byte{digestByte(55)},
		},
	})
	addRecordToFixture(t, f, g)
	res, err := Before(f.bundle, f.trust, f.b, BeforeOptions{
		Item: "item-1", Stage: 0, Role: "analyst", Act: "accept-role",
		Category: "none", Policy: digestByte(44), PolicySet: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || res.Decision != "allow" {
		t.Fatalf("exit %d decision %s: %s", res.ExitCode, res.Decision, res.JSON)
	}
	m := parseBefore(t, res)
	if m["settled_assignee"] != "fail" || m["role_holder"] != "pass" || m["permission"] != "pass" {
		t.Fatalf("answers: %v\n%s", m, res.JSON)
	}
}

func TestBeforeUnknownStandingAndCategoryBlock(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	// A standing grant with an unplaced "until" lifetime: standing unknown.
	role := "analyst"
	lvl := byte(1)
	clk, pt := "clock-1", "p1"
	h := record.Header{
		V: 1, Type: record.TypeGrant, Item: "item-1", Terms: f.origin.Header.Terms,
		Signer: f.h.Public(), Binding: f.hb, Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1, Grantee: f.b.Public(), GrantCount: 3, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 1, Clock: &clk, Point: &pt},
	}
	g := sign(t, f.h, h, &record.GrantBody{
		Salt: salt(71),
		Scope: record.Scope{
			Item: "item-1", Terms: f.origin.Header.Terms,
			Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
			Data: [][32]byte{digestByte(55)},
		},
	})
	addRecordToFixture(t, f, g)
	res, err := Before(f.bundle, f.trust, f.b, BeforeOptions{
		Item: "item-1", Stage: 0, Role: "analyst", Act: "accept-role",
		Category: "none", Policy: digestByte(44), PolicySet: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 1 || res.Decision != "block" {
		t.Fatalf("exit %d decision %s: %s", res.ExitCode, res.Decision, res.JSON)
	}
	m := parseBefore(t, res)
	if m["permission"] != "unknown" || m["permission_reason"] != "M-5/lifetime-not-placed" {
		t.Fatalf("permission answer: %v\n%s", m, res.JSON)
	}

	// Category unstated is unknown, even for the assignee.
	res2, err := Before(f.bundle, f.trust, f.a, BeforeOptions{
		Item: "item-1", Stage: 0, Role: "analyst", Act: "accept-role",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.ExitCode != 1 || res2.Decision != "block" {
		t.Fatalf("category unstated exit %d decision %s: %s", res2.ExitCode, res2.Decision, res2.JSON)
	}
	m2 := parseBefore(t, res2)
	if m2["category"] != "unknown" || m2["category_reason"] != "grant/category-unstated" {
		t.Fatalf("category answer: %v", m2)
	}
}

func TestBeforeBelowG3StopAndOutsideEnvelopeReport(t *testing.T) {
	h := mustKey(1)
	a := mustKey(2)
	bH := buildBinding(t, h, 80, "H")
	bA := buildBinding(t, a, 81, "A")
	policyDigest := digestByte(44)
	terms, _ := fixtureOriginTerms(h, a, policyDigest, digestByte(55), 1)
	terms.Envelope = nil
	terms.Dangerous = record.Dangerous{Categories: []string{"none", "destructive"}}
	terms.Grade = "G1"
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		t.Fatal(err)
	}
	termsDig := record.TermsDigest(termsBytes)
	role := "analyst"
	lvl := byte(1)
	gh := record.Header{
		V: 1, Type: record.TypeGrant, Item: "item-1", Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1, Grantee: a.Public(), GrantCount: 3, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 0},
	}
	grantRec := sign(t, h, gh, &record.GrantBody{
		Salt: salt(82),
		Scope: record.Scope{
			Item: "item-1", Terms: termsDig,
			Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
			Data: [][32]byte{digestByte(55)},
		},
	})
	origin := sign(t, h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: "item-1", Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Policies: []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}},
	}, &record.OriginBody{Salt: salt(83), Terms: terms})
	recs := []*record.Record{bH, bA, grantRec, origin}
	bu := &bundle.Bundle{Records: map[[32]byte]*bundle.Entry{}}
	for _, r := range recs {
		d := r.Digest()
		e := &bundle.Entry{Digest: d, File: fmt.Sprintf("records/%x.tcr", d), Record: r, SigValid: true, BodyPresent: len(r.Body) > 0, NameOK: true}
		bu.Records[d] = e
		bu.Candidates = append(bu.Candidates, e)
	}
	tr := &trust.Trust{
		Pins:       []trust.Pin{{Digest: policyDigest, ID: "p1", Version: 1}},
		Assertions: map[[32]byte]*trust.Entry{},
		Grants:     map[[32]byte]*trust.Entry{},
	}
	res, err := Before(bu, tr, a, BeforeOptions{
		Item: "item-1", Stage: 0, Role: "analyst", Act: "accept-role",
		Category: "destructive", Policy: policyDigest, PolicySet: true,
		EmitOutside: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 2 || res.Decision != "refuse" || res.Reason != "grant/dangerous-below-g3" {
		t.Fatalf("exit %d decision %s reason %s: %s", res.ExitCode, res.Decision, res.Reason, res.JSON)
	}
	m := parseBefore(t, res)
	if m["stop"] != "dangerous" || m["report"] != res.ReportDigest || res.ReportDigest == "" {
		t.Fatalf("stop/report: %v\n%s", m, res.JSON)
	}
	rep, err := record.Parse(res.OutsideEnvelope)
	if err != nil {
		t.Fatalf("outside-envelope report parse: %v", err)
	}
	if rep.Header.Type != record.TypeReport || rep.Header.ReportPoint != "outside-envelope" {
		t.Fatalf("report header: %+v", rep.Header)
	}
	if rep.Header.Signer != a.Public() {
		t.Fatalf("report signer: %x", rep.Header.Signer)
	}
	if err := rep.Verify(); err != nil {
		t.Fatalf("report signature: %v", err)
	}
}

func TestTermsBelowG3Predicate(t *testing.T) {
	decider := mustKey(9).Public()
	env := &record.Envelope{}
	cases := []struct {
		name  string
		terms record.Terms
		want  bool
	}{
		{"envelope-grade-g1", record.Terms{Grade: "G1", Envelope: env, Dangerous: record.Dangerous{Categories: []string{"none"}}}, false},
		{"envelope-grade-g2", record.Terms{Grade: "G2", Envelope: env, Dangerous: record.Dangerous{Categories: []string{"none"}}}, false},
		{"envelope-grade-g3", record.Terms{Grade: "G3", Envelope: env, Dangerous: record.Dangerous{Categories: []string{"none"}}}, false},
		{"envelope-grade-other", record.Terms{Grade: "not-a-grade", Envelope: env, Dangerous: record.Dangerous{Categories: []string{"none"}}}, false},
		{"envelope-dangerous-no-decider", record.Terms{Grade: "G3", Envelope: env, Dangerous: record.Dangerous{Categories: []string{"destructive"}}}, false},
		{"envelope-dangerous-decider", record.Terms{Grade: "G1", Envelope: env, Dangerous: record.Dangerous{Categories: []string{"destructive"}, Decider: &decider}}, true},
		{"no-envelope-grade-g4", record.Terms{Grade: "G4", Dangerous: record.Dangerous{Categories: []string{"none"}}}, true},
	}
	for _, tc := range cases {
		if got := termsBelowG3(&tc.terms); got != tc.want {
			t.Errorf("%s: termsBelowG3 = %v, want %v", tc.name, got, tc.want)
		}
	}
}
