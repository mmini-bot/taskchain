package check

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

// rfixture is a minimal G3 roster fixture used by the A3/A4/A5/A6 tests.
type rfixture struct {
	t      *testing.T
	h, a   *keys.Key
	bk     *keys.Key
	coord  *keys.Key
	terms  record.Terms
	tDig   [32]byte
	disc   [32]byte
	bC, bH *record.Record
	bA     *record.Record
	aH, aA *record.Record
	eH     *record.Record
	eA     *record.Record
	eB     *record.Record
	origin *record.Record
	offer  *record.Record
	acc    *record.Record
	roster record.Roster // the acceptance's roster (entry A)
	bundle *bundle.Bundle
	trust  *trust.Trust
	extra  []*record.Record
}

type rcfg struct {
	entryRole        string
	entryGrade       byte
	entryBindingBad  bool
	entryAnchored    bool
	entryFresh       *record.Freshness
	entrySource      [32]byte
	entrySubjectB    bool
	entryDupRole     bool
	entryCondNeed    byte
	entryCondVal     []byte
	entryRoleLevel   byte
	omitEntryA       bool
	omitIssuerPin    bool
	issuerBindingBad bool
	offerRosterVer   uint64
	offerRosterDig   [32]byte
	offerRosterID    string
	offerHLevel      byte
	offerGrants      [][32]byte
	accRosterKind    byte
	accSource        byte
	accGrants        [][32]byte
	omitBAbinding    bool
	bAWrongEntry     string
	extraEntries     []*record.Record
	placements       []trust.Placement
	noAssertions     bool
	condUseAssertion bool
	stageFloor       byte
	termsPolicies    []record.Policy
	pins             []trust.Pin
	extraRecords     []*record.Record
}

func buildRfix(t *testing.T, cfg rcfg) *rfixture {
	t.Helper()
	f := &rfixture{t: t, h: mustKey(1), a: mustKey(2), bk: mustKey(3), coord: mustKey(9)}
	f.disc = digestByte(33)
	if cfg.entryRole == "" {
		cfg.entryRole = "analyst"
	}
	if cfg.entryGrade == 0 {
		cfg.entryGrade = 3
	}
	if cfg.entryCondNeed == 0 {
		cfg.entryCondNeed = 2
	}
	if cfg.entryCondVal == nil {
		cfg.entryCondVal = []byte("v1")
	}
	if cfg.entryRoleLevel == 0 {
		cfg.entryRoleLevel = 1
	}
	if cfg.offerHLevel == 0 {
		cfg.offerHLevel = 1
	}
	if cfg.stageFloor == 0 {
		cfg.stageFloor = 3
	}
	if cfg.offerRosterVer == 0 {
		cfg.offerRosterVer = 1
	}
	if cfg.offerRosterDig == ([32]byte{}) {
		cfg.offerRosterDig = digestByte(77)
	}
	if cfg.offerRosterID == "" {
		cfg.offerRosterID = "r1"
	}
	if cfg.accSource == 0 {
		cfg.accSource = 2
	}
	if cfg.accRosterKind == 0 {
		cfg.accRosterKind = 1
	}

	decl := record.Declarations{E1: 1, E2: 1, E3: 1, E4: 1, E5: 1}
	f.terms = record.Terms{
		Identifier: "id-r",
		Salt:       salt(2),
		Outcome:    []byte("out"),
		Stages: []record.Stage{{
			Role:       "analyst",
			Conditions: []record.StageCondition{{Name: "c1", Need: 2, Value: []byte("v1")}},
			Floor:      cfg.stageFloor,
		}},
		Owner:            record.Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G3",
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Policies:         cfg.termsPolicies,
		Envelope: &record.Envelope{
			Declarations: decl,
			Limits: record.Limits{
				Effort:     record.Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
				Time:       record.TimeLimit{Kind: 1, Value: "event"},
				Disclosure: []record.Disclosure{{Material: f.disc, Level: 1}},
				Loss:       []byte("loss"),
			},
		},
		Dispute: "none",
	}
	tb, err := record.EncodeTerms(f.terms)
	if err != nil {
		t.Fatal(err)
	}
	f.tDig = record.TermsDigest(tb)

	unknownFacts := make([]record.Fact, 6)
	for i := range unknownFacts {
		unknownFacts[i] = record.Fact{Mark: 3}
	}
	f.bC = sign(t, f.coord, record.Header{
		V: 1, Type: record.TypeBinding, Item: "-", Signer: f.coord.Public(),
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, Party: "coordinator",
	}, &record.BindingBody{Salt: salt(90), Facts: unknownFacts})

	var badBind *record.Record
	entryBinding := digestByte(88)
	if cfg.entryBindingBad {
		bindFacts := make([]record.Fact, 6)
		for i := range bindFacts {
			bindFacts[i] = record.Fact{Mark: 3}
		}
		badBind = sign(t, f.h, record.Header{
			V: 1, Type: record.TypeBinding, Item: "-", Signer: f.h.Public(),
			Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, Party: "coordinator",
		}, &record.BindingBody{Salt: salt(95), Facts: bindFacts})
		entryBinding = badBind.Digest()
	}
	rosterTuple := func(id string, ver uint64, dig [32]byte, entry string) record.Roster {
		return record.Roster{Kind: 1, Issuer: f.coord.Public(), ID: id, Version: ver, Digest: dig, Entry: entry}
	}
	f.roster = rosterTuple("r1", 1, digestByte(77), "A")

	entry := func(label, name, principal, role string, subj [32]byte, kind byte, node string, nodeSet bool,
		grade byte, anchored bool, fresh *record.Freshness, source [32]byte,
		tuple record.Roster, condNeed byte, condVal []byte, dupRole bool, roleLevel byte) *record.Record {
		var anc *byte
		if anchored {
			one := byte(1)
			anc = &one
		}
		conds := []record.RosterCondition{{Name: "c1", Need: condNeed, Value: condVal}}
		roles := []record.RosterRole{{Role: role, Level: roleLevel, Conditions: conds}}
		if dupRole {
			roles = append(roles, record.RosterRole{Role: role, Level: roleLevel + 1, Conditions: []record.RosterCondition{{Name: "c2", Need: 2, Value: []byte("x")}}})
		}
		return sign(t, f.coord, record.Header{
			V: 1, Type: record.TypeRoster, Item: "-", Signer: f.coord.Public(),
			Binding: entryBinding,
			Roster:  tuple,
			HLevel:  1, BLevel: 1,
			Subject: subj, Principal: principal, AssertionKind: kind, Node: node, NodeSet: nodeSet,
		}, &record.RosterBody{Salt: salt(81), Grade: grade, Anchored: anc, Roles: roles, Source: source, Freshness: fresh})
	}

	f.eH = entry("E_H", "H", "H", "owner", f.h.Public(), 1, "", false, 3, false, nil, [32]byte{}, rosterTuple("r1", 1, digestByte(77), "H"), 2, []byte("v1"), false, 1)
	eASubj := f.a.Public()
	if cfg.entrySubjectB {
		eASubj = f.bk.Public()
	}
	f.eA = entry("E_A", "A", "node1/A", cfg.entryRole, eASubj, 2, "node1", true,
		cfg.entryGrade, cfg.entryAnchored, cfg.entryFresh, cfg.entrySource,
		rosterTuple("r1", 1, digestByte(77), "A"), cfg.entryCondNeed, cfg.entryCondVal, cfg.entryDupRole, cfg.entryRoleLevel)
	f.eB = entry("E_B", "B", "node1/B", "reviewer", f.bk.Public(), 2, "node1", true, 3, false, nil, [32]byte{}, rosterTuple("r1", 1, digestByte(77), "B"), 2, []byte("v1"), false, 1)

	mkFacts := func(principal string, kind byte, role string, e *record.Record) []record.Fact {
		ev := e.Digest()
		facts := make([]record.Fact, 6)
		for i := range facts {
			facts[i] = record.Fact{Mark: 3}
		}
		facts[1] = record.Fact{Value: []byte(principal), Mark: 1, Evidence: &ev}
		facts[4] = record.Fact{Value: []byte{kind}, Mark: 1, Evidence: &ev}
		facts[5] = record.Fact{Value: []byte(role), Mark: 1, Evidence: &ev}
		return facts
	}
	f.bH = sign(t, f.h, record.Header{
		V: 1, Type: record.TypeBinding, Item: "-", Signer: f.h.Public(),
		Roster: rosterTuple("r1", 1, digestByte(77), "H"), HLevel: 1, BLevel: 1, Party: "H",
	}, &record.BindingBody{Salt: salt(91), Facts: mkFacts("H", 1, "owner", f.eH)})
	bAEntry := "A"
	if cfg.bAWrongEntry != "" {
		bAEntry = cfg.bAWrongEntry
	}
	f.bA = sign(t, f.a, record.Header{
		V: 1, Type: record.TypeBinding, Item: "-", Signer: f.a.Public(),
		Roster: rosterTuple("r1", 1, digestByte(77), bAEntry), HLevel: 1, BLevel: 1, Party: "A",
	}, &record.BindingBody{Salt: salt(92), Facts: mkFacts("node1/A", 2, "analyst", f.eA)})

	mkAssertion := func(subject [32]byte, principal string, kind byte, node string, nodeSet bool) *record.Record {
		return sign(t, f.coord, record.Header{
			V: 1, Type: record.TypeAssertion, Item: "-", Signer: f.coord.Public(),
			Binding: digestByte(93), Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
			Subject: subject, Principal: principal, AssertionKind: kind, Node: node, NodeSet: nodeSet,
		}, &record.AssertionBody{Salt: salt(94)})
	}
	f.aH = mkAssertion(f.h.Public(), "H", 1, "", false)
	f.aA = mkAssertion(f.a.Public(), "node1/A", 2, "node1", true)

	f.origin = sign(t, f.h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: "id-r", Terms: f.tDig,
		Signer: f.h.Public(), Binding: f.bH.Digest(),
		Roster: rosterTuple("r1", 1, digestByte(77), "H"), HLevel: 1, BLevel: 1,
		Policies: cfg.termsPolicies,
	}, &record.OriginBody{Salt: salt(21), Terms: f.terms})
	originDig := f.origin.Digest()

	f.offer = sign(t, f.h, record.Header{
		V: 1, Type: record.TypeOffer, Item: "id-r", Terms: f.tDig,
		Signer: f.h.Public(), Binding: f.bH.Digest(), Prev: [][32]byte{originDig},
		Roster: rosterTuple(cfg.offerRosterID, cfg.offerRosterVer, cfg.offerRosterDig, "H"),
		HLevel: cfg.offerHLevel, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: f.h.Public(), OfferReceiver: f.a.Public(),
	}, &record.OfferBody{Salt: salt(22), Stage: 0, Role: "analyst", Grants: cfg.offerGrants})
	offerDig := f.offer.Digest()

	var ev *[32]byte
	var ed [32]byte
	if cfg.condUseAssertion {
		ed = f.aA.Digest()
	} else {
		ed = f.eA.Digest()
	}
	ev = &ed
	accRoster := rosterTuple("r1", 1, digestByte(77), "A")
	if cfg.accRosterKind == 2 {
		accRoster = record.Roster{Kind: 2, ID: "r1", Version: 1, Digest: digestByte(77), Entry: "A"}
	} else if cfg.accRosterKind == 0 {
		accRoster = record.Roster{Kind: 0}
	}
	f.acc = sign(t, f.a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: "id-r", Terms: f.tDig,
		Signer: f.a.Public(), Binding: f.bA.Digest(), Prev: [][32]byte{offerDig},
		Roster: accRoster, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
	}, &record.AcceptanceBody{
		Salt: salt(25), Role: "analyst",
		Conditions: []record.AcceptanceCondition{{Name: "c1", Value: []byte("v1"), Mark: 1, Evidence: ev}},
		Permission: record.Permission{Source: cfg.accSource, Grants: cfg.accGrants},
	})

	recs := []*record.Record{f.bC, f.bH, f.origin, f.offer, f.acc}
	if !cfg.omitBAbinding {
		recs = append(recs, f.bA)
	}
	recs = append(recs, cfg.extraRecords...)
	f.bundle = &bundle.Bundle{Records: map[[32]byte]*bundle.Entry{}}
	for _, r := range recs {
		d := r.Digest()
		e := &bundle.Entry{
			Digest: d, File: fmt.Sprintf("records/%s.tcr", hex.EncodeToString(d[:])),
			Record: r, SigValid: true, BodyPresent: len(r.Body) > 0, NameOK: true,
		}
		f.bundle.Records[d] = e
		f.bundle.Candidates = append(f.bundle.Candidates, e)
	}

	f.trust = &trust.Trust{
		Pins:       cfg.pins,
		Placements: cfg.placements,
		Assertions: map[[32]byte]*trust.Entry{},
		Grants:     map[[32]byte]*trust.Entry{},
		Rosters:    map[[32]byte]*trust.Entry{},
		Bindings:   map[[32]byte]*trust.Entry{},
	}
	if !cfg.omitIssuerPin {
		f.trust.Issuers = []trust.Issuer{{Key: f.coord.Public(), Name: "coordinator"}}
	}
	addEntry := func(r *record.Record) *trust.Entry {
		return &trust.Entry{Digest: r.Digest(), File: "x", Record: r, BodyPresent: true}
	}
	addRoster := func(r *record.Record) {
		f.trust.Rosters[r.Digest()] = addEntry(r)
	}
	addRoster(f.eH)
	if !cfg.omitEntryA {
		addRoster(f.eA)
	}
	addRoster(f.eB)
	for _, r := range cfg.extraEntries {
		addRoster(r)
	}
	if !cfg.noAssertions {
		f.trust.Assertions[f.aH.Digest()] = addEntry(f.aH)
		f.trust.Assertions[f.aA.Digest()] = addEntry(f.aA)
	}
	// bC is the issuer binding; held with the rosters.
	f.trust.Rosters[f.bC.Digest()] = addEntry(f.bC)
	if badBind != nil {
		f.trust.Rosters[badBind.Digest()] = addEntry(badBind)
	}
	return f
}

func (f *rfixture) check(opts Options) *Result {
	f.t.Helper()
	res, err := Check(f.bundle, f.trust, nil, opts)
	if err != nil {
		f.t.Fatalf("Check: %v", err)
	}
	return res
}

func (f *rfixture) accRow(res *Result) map[string]any {
	return firstAcceptance(f.t, itemReport(f.t, res))
}

func TestRosterBaselineAccepted(t *testing.T) {
	f := buildRfix(t, rcfg{})
	res := f.check(Options{})
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := f.accRow(res)
	if acc["verdict"] != "accepted" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
	for i := 1; i <= 8; i++ {
		if i == 7 {
			continue
		}
		if v := checkValue(acc, fmt.Sprintf("M-%d", i)); v != "pass" {
			t.Fatalf("M-%d = %s\n%s", i, v, res.JSON)
		}
	}
}

func TestRosterMissingEntryPending(t *testing.T) {
	f := buildRfix(t, rcfg{omitEntryA: true})
	res := f.check(Options{})
	if res.ExitCode != 1 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := f.accRow(res)
	if v := checkValue(acc, "M-5"); v != "unknown" {
		t.Fatalf("M-5 = %s", v)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
	if v := checkValue(acc, "M-8"); v != "pass" {
		t.Fatalf("M-8 = %s", v)
	}
	// Evidence list names the roster digest.
	if got := checkReason(acc, "M-5"); got != "M-5/roster-entry-missing" {
		t.Fatalf("M-5 reason %s", got)
	}
}

func checkReason(acc map[string]any, name string) string {
	for _, c := range acc["checks"].([]any) {
		m := c.(map[string]any)
		if m["check"] == name {
			return m["reason"].(string)
		}
	}
	return ""
}

func TestRosterDuplicateNameRejected(t *testing.T) {
	f := buildRfix(t, rcfg{entryDupRole: true})
	res := f.check(Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := f.accRow(res)
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s", v)
	}
	if got := checkReason(acc, "M-5"); got != "roster/duplicate-name" {
		t.Fatalf("M-5 reason %s", got)
	}
}

func TestRosterIssuerUnpinnedUnknown(t *testing.T) {
	f := buildRfix(t, rcfg{omitIssuerPin: true})
	res := f.check(Options{})
	acc := f.accRow(res)
	if v := checkValue(acc, "M-5"); v != "unknown" {
		t.Fatalf("M-5 = %s: %s", v, res.JSON)
	}
	if got := checkReason(acc, "M-5"); got != "roster/issuer-unpinned" {
		t.Fatalf("M-5 reason %s", got)
	}
}

func TestRosterIssuerBindingFails(t *testing.T) {
	// The entries' header 6 names a binding record held in the trust but
	// signed by another key: authentication fails with roster/issuer-binding.
	fx := buildRfix(t, rcfg{entryBindingBad: true})
	res := fx.check(Options{})
	acc := fx.accRow(res)
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s: %s", v, res.JSON)
	}
	if got := checkReason(acc, "M-5"); got != "roster/issuer-binding" {
		t.Fatalf("M-5 reason %s", got)
	}
}

func TestRosterSubjectDiffers(t *testing.T) {
	f := buildRfix(t, rcfg{entrySubjectB: true})
	res := f.check(Options{})
	acc := f.accRow(res)
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s: %s", v, res.JSON)
	}
	if got := checkReason(acc, "M-5"); got != "roster/subject-differs" {
		t.Fatalf("M-5 reason %s", got)
	}
	if res.ExitCode != 2 {
		t.Fatalf("exit %d", res.ExitCode)
	}
}

func TestRosterRegressedInvalid(t *testing.T) {
	f := buildRfix(t, rcfg{offerRosterVer: 2})
	res := f.check(Options{})
	it := itemReport(t, res)
	found := false
	for _, row := range it["invalid"].([]any) {
		m := row.(map[string]any)
		if m["reason"] == "acceptance/roster-regressed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("acceptance not invalid roster-regressed: %s", res.JSON)
	}
	if v := f.accRow(res)["verdict"]; v != "rejected" {
		t.Fatalf("verdict %v", v)
	}
}

func TestRosterDigestDiffersInvalid(t *testing.T) {
	f := buildRfix(t, rcfg{offerRosterDig: digestByte(78)})
	res := f.check(Options{})
	it := itemReport(t, res)
	found := false
	for _, row := range it["invalid"].([]any) {
		m := row.(map[string]any)
		if m["reason"] == "acceptance/roster-digest-differs" {
			found = true
		}
	}
	if !found {
		t.Fatalf("acceptance not invalid roster-digest-differs: %s", res.JSON)
	}
}

func TestRosterStaleRejected(t *testing.T) {
	f := buildRfix(t, rcfg{entryFresh: &record.Freshness{Clock: "c", Until: "t1"}})
	f.trust.Placements = []trust.Placement{{Clock: "c", Point: "t1", Record: f.acc.Digest(), Side: "after"}}
	res := f.check(Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := f.accRow(res)
	if got := checkReason(acc, "M-5"); got != "roster/stale" {
		t.Fatalf("M-5 reason %s", got)
	}
	if acc["verdict"] != "rejected" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestRosterFreshnessUnplacedUnknown(t *testing.T) {
	f := buildRfix(t, rcfg{entryFresh: &record.Freshness{Clock: "c", Until: "t1"}})
	res := f.check(Options{})
	acc := f.accRow(res)
	if v := checkValue(acc, "M-5"); v != "unknown" {
		t.Fatalf("M-5 = %s", v)
	}
	if got := checkReason(acc, "M-5"); got != "roster/freshness-unplaced" {
		t.Fatalf("M-5 reason %s", got)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestRosterPlacementConflictUnknown(t *testing.T) {
	f := buildRfix(t, rcfg{entryFresh: &record.Freshness{Clock: "c", Until: "t1"}})
	d := f.acc.Digest()
	f.trust.Placements = []trust.Placement{
		{Clock: "c", Point: "t1", Record: d, Side: "after"},
		{Clock: "c", Point: "t1", Record: d, Side: "before"},
	}
	res := f.check(Options{})
	acc := f.accRow(res)
	if got := checkReason(acc, "M-5"); got != "roster/placement-conflict" {
		t.Fatalf("M-5 reason %s", got)
	}
}

func mkLaterEntry(t *testing.T, f *rfixture, grade byte, eff *record.Effective) *record.Record {
	t.Helper()
	tuple := record.Roster{Kind: 1, Issuer: f.coord.Public(), ID: "r1", Version: 2, Digest: digestByte(79), Entry: "A"}
	return sign(t, f.coord, record.Header{
		V: 1, Type: record.TypeRoster, Item: "-", Signer: f.coord.Public(),
		Binding: digestByte(88), Roster: tuple, HLevel: 1, BLevel: 1,
		Subject: f.a.Public(), Principal: "node1/A", AssertionKind: 2, Node: "node1", NodeSet: true,
	}, &record.RosterBody{
		Salt: salt(82), Grade: grade,
		Roles:     []record.RosterRole{{Role: "analyst", Level: 1, Conditions: []record.RosterCondition{{Name: "c1", Need: 2, Value: []byte("v1")}}}},
		Effective: eff,
	})
}

func TestRosterSupersededByPlacement(t *testing.T) {
	// Effective point placed before the acceptance: fail outside history ->
	// Pending, Mismatch with reliance.
	f := buildRfix(t, rcfg{})
	v2 := mkLaterEntry(t, f, 4, &record.Effective{Clock: "c", Point: "t2"})
	f.trust.Rosters[v2.Digest()] = &trust.Entry{Digest: v2.Digest(), File: "z", Record: v2, BodyPresent: true}
	f.trust.Placements = []trust.Placement{{Clock: "c", Point: "t2", Record: f.acc.Digest(), Side: "after"}}
	res := f.check(Options{})
	acc := f.accRow(res)
	if got := checkReason(acc, "M-5"); got != "roster/superseded" {
		t.Fatalf("M-5 reason %s", got)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
	relied := f.check(Options{Relied: []string{hexDigest(f.acc.Digest())}})
	if f.accRow(relied)["verdict"] != "mismatch" {
		t.Fatalf("relied verdict %v", f.accRow(relied)["verdict"])
	}
}

func TestRosterSupersededAfterNoEffect(t *testing.T) {
	f := buildRfix(t, rcfg{})
	v2 := mkLaterEntry(t, f, 4, &record.Effective{Clock: "c", Point: "t2"})
	f.trust.Rosters[v2.Digest()] = &trust.Entry{Digest: v2.Digest(), File: "z", Record: v2, BodyPresent: true}
	f.trust.Placements = []trust.Placement{
		{Clock: "c", Point: "t2", Record: f.acc.Digest(), Side: "before"},
		{Clock: "c", Point: "t2", Record: f.bA.Digest(), Side: "before"},
	}
	res := f.check(Options{})
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	if f.accRow(res)["verdict"] != "accepted" {
		t.Fatalf("verdict %v", f.accRow(res)["verdict"])
	}
}

func TestRosterSupersededUnorderedUnknown(t *testing.T) {
	f := buildRfix(t, rcfg{})
	v2 := mkLaterEntry(t, f, 4, nil)
	f.trust.Rosters[v2.Digest()] = &trust.Entry{Digest: v2.Digest(), File: "z", Record: v2, BodyPresent: true}
	res := f.check(Options{})
	acc := f.accRow(res)
	if got := checkReason(acc, "M-5"); got != "roster/superseded-unordered" {
		t.Fatalf("M-5 reason %s", got)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestRosterEquivocation(t *testing.T) {
	// An equivocating entry with the same entry name and tuple is named by the
	// acceptance's reference too: both in history -> Rejected.
	f := buildRfix(t, rcfg{})
	dup := sign(t, f.coord, record.Header{
		V: 1, Type: record.TypeRoster, Item: "-", Signer: f.coord.Public(),
		Binding: digestByte(88),
		Roster:  record.Roster{Kind: 1, Issuer: f.coord.Public(), ID: "r1", Version: 1, Digest: digestByte(77), Entry: "A"},
		HLevel:  1, BLevel: 1,
		Subject: f.a.Public(), Principal: "node1/A", AssertionKind: 2, Node: "node1", NodeSet: true,
	}, &record.RosterBody{
		Salt: salt(83), Grade: 3,
		Roles: []record.RosterRole{{Role: "analyst", Level: 1, Conditions: []record.RosterCondition{{Name: "c1", Need: 2, Value: []byte("v1")}}}},
	})
	f.trust.Rosters[dup.Digest()] = &trust.Entry{Digest: dup.Digest(), File: "z", Record: dup, BodyPresent: true}
	res := f.check(Options{})
	acc := f.accRow(res)
	if got := checkReason(acc, "M-5"); got != "roster/contradicted" {
		t.Fatalf("M-5 reason %s", got)
	}
	if acc["verdict"] != "rejected" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestRosterEquivocationOutsidePending(t *testing.T) {
	f := buildRfix(t, rcfg{})
	dup := sign(t, f.coord, record.Header{
		V: 1, Type: record.TypeRoster, Item: "-", Signer: f.coord.Public(),
		Binding: digestByte(88),
		Roster:  record.Roster{Kind: 1, Issuer: f.coord.Public(), ID: "r1", Version: 1, Digest: digestByte(77), Entry: "A2"},
		HLevel:  1, BLevel: 1,
		Subject: f.a.Public(), Principal: "node1/A", AssertionKind: 2, Node: "node1", NodeSet: true,
	}, &record.RosterBody{
		Salt: salt(84), Grade: 3,
		Roles: []record.RosterRole{{Role: "analyst", Level: 1, Conditions: []record.RosterCondition{{Name: "c1", Need: 2, Value: []byte("v1")}}}},
	})
	f.trust.Rosters[dup.Digest()] = &trust.Entry{Digest: dup.Digest(), File: "z", Record: dup, BodyPresent: true}
	res := f.check(Options{})
	acc := f.accRow(res)
	if got := checkReason(acc, "M-5"); got != "roster/contradicted" {
		t.Fatalf("M-5 reason %s", got)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
	relied := f.check(Options{Relied: []string{hexDigest(f.acc.Digest())}})
	if f.accRow(relied)["verdict"] != "mismatch" {
		t.Fatalf("relied verdict %v", f.accRow(relied)["verdict"])
	}
}

func TestRosterRoleAndLevelAndConditions(t *testing.T) {
	f := buildRfix(t, rcfg{entryRole: "reviewer"})
	res := f.check(Options{})
	if got := checkReason(f.accRow(res), "M-5"); got != "M-5/role-not-held" {
		t.Fatalf("role variant M-5 reason %s", got)
	}
	f2 := buildRfix(t, rcfg{offerHLevel: 2})
	res2 := f2.check(Options{})
	if got := checkReason(f2.accRow(res2), "M-5"); got != "M-5/level-above-role" {
		t.Fatalf("level variant M-5 reason %s", got)
	}
	f3 := buildRfix(t, rcfg{entryCondVal: []byte("v2")})
	res3 := f3.check(Options{})
	if got := checkReason(f3.accRow(res3), "M-5"); got != "M-5/condition-contradicted" {
		t.Fatalf("condition variant M-5 reason %s", got)
	}
}

func TestRosterAuthoritySourceGrant(t *testing.T) {
	// A grant to another key never suffices.
	base := buildRfix(t, rcfg{})
	mkGrant := func(grantee [32]byte) *record.Record {
		role := "analyst"
		lvl := byte(1)
		return sign(t, base.h, record.Header{
			V: 1, Type: record.TypeGrant, Item: "id-r", Terms: base.tDig,
			Signer: base.h.Public(), Binding: base.bH.Digest(), Roster: record.Roster{Kind: 0},
			HLevel: 1, BLevel: 1,
			Grantee: grantee, GrantCount: 3, Revocation: 1, Lifetime: record.Lifetime{Kind: 0},
		}, &record.GrantBody{
			Salt: salt(70),
			Scope: record.Scope{
				Item: "id-r", Terms: base.tDig,
				Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
				Data: [][32]byte{base.disc},
			},
		})
	}
	gB := mkGrant(base.bk.Public())
	fBad := buildRfix(t, rcfg{entrySource: gB.Digest(), accGrants: [][32]byte{gB.Digest()}, offerGrants: [][32]byte{gB.Digest()}, extraRecords: []*record.Record{gB}})
	resBad := fBad.check(Options{})
	if got := checkReason(fBad.accRow(resBad), "M-5"); got != "M-5/no-positive-grant" {
		t.Fatalf("wrong-key M-5 reason %s", got)
	}
	if fBad.accRow(resBad)["verdict"] != "rejected" {
		t.Fatalf("wrong-key verdict %v", fBad.accRow(resBad)["verdict"])
	}
	// A standing grant to the acceptor passes.
	gA := mkGrant(base.a.Public())
	fGood := buildRfix(t, rcfg{entrySource: gA.Digest(), accGrants: [][32]byte{gA.Digest()}, offerGrants: [][32]byte{gA.Digest()}, extraRecords: []*record.Record{gA}})
	resGood := fGood.check(Options{})
	if resGood.ExitCode != 0 {
		t.Fatalf("good grant exit %d: %s", resGood.ExitCode, resGood.JSON)
	}
	if fGood.accRow(resGood)["verdict"] != "accepted" {
		t.Fatalf("good grant verdict %v", fGood.accRow(resGood)["verdict"])
	}
	// Not cited: fail source-not-cited.
	fNotCited := buildRfix(t, rcfg{entrySource: gA.Digest()})
	if got := checkReason(fNotCited.accRow(fNotCited.check(Options{})), "M-5"); got != "M-5/source-not-cited" {
		t.Fatalf("not-cited M-5 reason %s", got)
	}
	// Source cited but not held: unknown source-missing.
	missing := digestByte(71)
	fMiss := buildRfix(t, rcfg{entrySource: missing, accGrants: [][32]byte{missing}, offerGrants: [][32]byte{missing}})
	resMiss := fMiss.check(Options{})
	if got := checkReason(fMiss.accRow(resMiss), "M-5"); got != "M-5/source-missing" {
		t.Fatalf("missing M-5 reason %s", got)
	}
	if fMiss.accRow(resMiss)["verdict"] != "pending" {
		t.Fatalf("missing verdict %v", fMiss.accRow(resMiss)["verdict"])
	}
}

func TestRosterBindingAndPoliciesAndRosterDiffer(t *testing.T) {
	f := buildRfix(t, rcfg{omitBAbinding: true})
	res := f.check(Options{})
	if got := checkReason(f.accRow(res), "M-5"); got != "M-5/binding-missing" {
		t.Fatalf("binding missing M-5 reason %s", got)
	}
	if f.accRow(res)["verdict"] != "pending" {
		t.Fatalf("binding missing verdict %v", f.accRow(res)["verdict"])
	}
	f2 := buildRfix(t, rcfg{bAWrongEntry: "X"})
	res2 := f2.check(Options{})
	if got := checkReason(f2.accRow(res2), "M-5"); got != "M-5/binding-differs" {
		t.Fatalf("binding differs M-5 reason %s", got)
	}
	// Policies cited but no pins: unknown.
	pol := record.Policy{ID: "p1", Version: 1, Digest: digestByte(44)}
	f3 := buildRfix(t, rcfg{termsPolicies: []record.Policy{pol}})
	res3 := f3.check(Options{})
	if v := checkValue(f3.accRow(res3), "M-5"); v != "unknown" {
		t.Fatalf("policy pins missing M-5 = %s", v)
	}
	// Pinned policy passes.
	f4 := buildRfix(t, rcfg{termsPolicies: []record.Policy{pol}, pins: []trust.Pin{{Digest: digestByte(44), ID: "p1", Version: 1}}})
	if f4.check(Options{}).ExitCode != 0 {
		t.Fatalf("pinned policy not accepted: %s", f4.check(Options{}).JSON)
	}
	// Offer roster id differs: fail roster-differs.
	f5 := buildRfix(t, rcfg{offerRosterID: "other"})
	res5 := f5.check(Options{})
	if got := checkReason(f5.accRow(res5), "M-5"); got != "M-5/roster-differs" {
		t.Fatalf("roster differs M-5 reason %s", got)
	}
	// Task roster: unknown task-roster-unavailable.
	f6 := buildRfix(t, rcfg{accRosterKind: 2})
	res6 := f6.check(Options{})
	if got := checkReason(f6.accRow(res6), "M-5"); got != "M-5/task-roster-unavailable" {
		t.Fatalf("task roster M-5 reason %s", got)
	}
}

func TestM8AnchoredG2(t *testing.T) {
	// Anchored G2 meets D at L2 (offer hlevel 2) and F=1; the entry role level
	// is 2 so M-5 passes as well -> Accepted.
	f := buildRfix(t, rcfg{entryGrade: 2, entryAnchored: true, offerHLevel: 2, entryRoleLevel: 2, stageFloor: 1})
	res := f.check(Options{})
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	if f.accRow(res)["verdict"] != "accepted" {
		t.Fatalf("verdict %v", f.accRow(res)["verdict"])
	}
	// Anchored G2 never meets an F above G2.
	f2 := buildRfix(t, rcfg{entryGrade: 2, entryAnchored: true, offerHLevel: 2, entryRoleLevel: 2, stageFloor: 3})
	res2 := f2.check(Options{})
	if got := checkReason(f2.accRow(res2), "M-8"); got != "M-8/floor-not-met" {
		t.Fatalf("M-8 reason %s", got)
	}
	if v := checkValue(f2.accRow(res2), "M-5"); v != "pass" {
		t.Fatalf("M-5 = %s", v)
	}
	if f2.accRow(res2)["verdict"] != "rejected" {
		t.Fatalf("verdict %v", f2.accRow(res2)["verdict"])
	}
}

func TestM8BindingAloneAboveG1Unknown(t *testing.T) {
	// No entry held, no assertions, binding only, need above G1: unknown.
	f := buildRfix(t, rcfg{omitEntryA: true, noAssertions: true, offerHLevel: 2, entryRoleLevel: 2, stageFloor: 1})
	res := f.check(Options{})
	acc := f.accRow(res)
	if v := checkValue(acc, "M-8"); v != "unknown" {
		t.Fatalf("M-8 = %s: %s", v, res.JSON)
	}
	if got := checkReason(acc, "M-8"); got != "M-8/grade-evidence-missing" {
		t.Fatalf("M-8 reason %s", got)
	}
}

func TestM8AssertionG3NoRoster(t *testing.T) {
	f := newFixture(t, fixtureCfg{exposedLevel: 2})
	issuer := mustKey(9)
	ass := sign(t, issuer, record.Header{
		V: 1, Type: record.TypeAssertion, Item: "-", Signer: issuer.Public(),
		Binding: digestByte(93), Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		Subject: f.a.Public(), Principal: "node1/A", AssertionKind: 2, Node: "node1", NodeSet: true,
	}, &record.AssertionBody{Salt: salt(94)})
	f.trust.Issuers = []trust.Issuer{{Key: issuer.Public(), Name: "coordinator"}}
	f.trust.Assertions[ass.Digest()] = &trust.Entry{Digest: ass.Digest(), File: "a", Record: ass, BodyPresent: true}
	res := runCheck(t, f, Options{})
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-8"); v != "pass" {
		t.Fatalf("M-8 = %s: %s", v, res.JSON)
	}
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s", v)
	}
}

func TestM4MarkEvidencePaths(t *testing.T) {
	// Assertion evidence cannot state a stage condition: M-4 fails.
	fa := buildRfix(t, rcfg{condUseAssertion: true})
	resA := fa.check(Options{})
	accA := fa.accRow(resA)
	if v := checkValue(accA, "M-4"); v != "fail" {
		t.Fatalf("assertion condition M-4 = %s: %s", v, resA.JSON)
	}
	if got := checkReason(accA, "M-4"); got != "M-4/evidence-invalid" {
		t.Fatalf("assertion condition reason %s", got)
	}
	// Entry condition at need 1 is insufficient for a need-2 condition.
	fn1 := buildRfix(t, rcfg{entryCondNeed: 1})
	resN := fn1.check(Options{})
	if got := checkReason(fn1.accRow(resN), "M-4"); got != "M-4/evidence-invalid" {
		t.Fatalf("need-1 condition reason %s", got)
	}
}

func TestA6VerifyMarkEvidence(t *testing.T) {
	f := buildRfix(t, rcfg{})
	c, err := newChecker(f.bundle, f.trust, Options{})
	if err != nil {
		t.Fatal(err)
	}
	c.collectItems()
	it := c.items["id-r"]
	_ = it
	ev := f.eA.Digest()
	cases := []struct {
		name string
		kind int
		role string
		cond string
		val  []byte
		want rosterStatus
	}{
		{"principal", markPrincipal, "", "", []byte("node1/A"), rPass},
		{"principal wrong", markPrincipal, "", "", []byte("other"), rFail},
		{"human kind", markHumanKind, "", "", []byte{2}, rPass},
		{"human kind wrong", markHumanKind, "", "", []byte{1}, rFail},
		{"permission", markPermission, "", "", []byte("analyst"), rPass},
		{"permission missing", markPermission, "", "", []byte("owner"), rFail},
		{"condition", markCondition, "analyst", "c1", []byte("v1"), rPass},
		{"condition wrong", markCondition, "analyst", "c1", []byte("v2"), rFail},
		{"continuity", markContinuity, "", "", []byte("x"), rFail},
		{"instance", markInstance, "", "", []byte("x"), rFail},
		{"origin", markOrigin, "", "", []byte("x"), rFail},
	}
	for _, tc := range cases {
		mr := c.verifyMarkEvidence(f.acc, ev, tc.kind, tc.role, tc.cond, tc.val)
		if mr.status != tc.want {
			t.Errorf("%s: status %v, want %v (reason %s)", tc.name, mr.status, tc.want, mr.reason)
		}
	}
	// Assertion evidence states principal and kind, not permission or condition.
	aev := f.aA.Digest()
	if mr := c.verifyMarkEvidence(f.acc, aev, markPrincipal, "", "", []byte("node1/A")); mr.status != rPass {
		t.Fatalf("assertion principal: %v %s", mr.status, mr.reason)
	}
	if mr := c.verifyMarkEvidence(f.acc, aev, markHumanKind, "", "", []byte{2}); mr.status != rPass {
		t.Fatalf("assertion kind: %v %s", mr.status, mr.reason)
	}
	if mr := c.verifyMarkEvidence(f.acc, aev, markPermission, "", "", []byte("analyst")); mr.status != rFail {
		t.Fatalf("assertion permission: %v %s", mr.status, mr.reason)
	}
	if mr := c.verifyMarkEvidence(f.acc, aev, markCondition, "analyst", "c1", []byte("v1")); mr.status != rFail {
		t.Fatalf("assertion condition: %v %s", mr.status, mr.reason)
	}
	// unheld evidence stays unknown; other held kinds (a binding) stay unknown.
	if mr := c.verifyMarkEvidence(f.acc, digestByte(66), markPrincipal, "", "", []byte("node1/A")); mr.status != rUnknown {
		t.Fatalf("unheld evidence: %v", mr.status)
	}
	if mr := c.verifyMarkEvidence(f.acc, f.bH.Digest(), markPrincipal, "", "", []byte("H")); mr.status != rUnknown {
		t.Fatalf("binding evidence: %v", mr.status)
	}
}

func TestBundleIgnoresRosterRecord(t *testing.T) {
	f := buildRfix(t, rcfg{})
	// Put E_A as a record file in the bundle: the check reports it as
	// ignored/trust-only and reads it only from trust.
	recs := []*record.Record{f.bH, f.origin, f.offer, f.acc, f.eA}
	// bundle with the roster record file parsed as a record file: use
	// bundle.Load on a temp directory to exercise the loader path.
	dir := t.TempDir()
	if err := writeBundleFile(dir+"/records/"+hexDigest(f.eA.Digest())+".tcr", f.eA); err != nil {
		t.Fatal(err)
	}
	for _, r := range recs[:4] {
		if err := writeBundleFile(dir+"/records/"+hexDigest(r.Digest())+".tcr", r); err != nil {
			t.Fatal(err)
		}
	}
	b, err := bundle.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Ignored) != 1 || b.Ignored[0].Reason != "ignored/trust-only" {
		t.Fatalf("ignored: %+v", b.Ignored)
	}
	if _, ok := b.Records[f.eA.Digest()]; ok {
		t.Fatal("roster record kept in bundle records")
	}
}

func writeBundleFile(path string, r *record.Record) error {
	data, err := r.Encode()
	if err != nil {
		return err
	}
	return writeFile(path, data)
}

func writeFile(path string, data []byte) error {
	if err := osMkdirAll(path); err != nil {
		return err
	}
	return osWriteFile(path, data)
}

func osMkdirAll(path string) error {
	return os.MkdirAll(filepath.Dir(path), 0o755)
}

func osWriteFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0o644)
}
