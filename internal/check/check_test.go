package check

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

type fixture struct {
	t          *testing.T
	h, a, b    *keys.Key
	hb, ab, bb [32]byte
	bundle     *bundle.Bundle
	trust      *trust.Trust
	terms      record.Terms
	recs       []*record.Record
	accept     *record.Record
	offer      *record.Record
	origin     *record.Record
}

type fixtureCfg struct {
	exposedLevel         byte
	conditionMark        byte
	conditionValue       []byte
	omitGrants           bool
	singleAllow          bool
	withdrawn            bool
	offerBasisMissing    bool
	offerReceiverB       bool
	acceptanceOfferTerms *[32]byte
	acceptanceRole       string
	refusalBefore        bool
	closureUnknownBefore bool
	rosterOrg            bool
	offerBindingA        bool
	extraOrigin          bool
	originHLevel         byte
	omitClaim            bool
	dangerousDecider     bool
}

func pubHex(k *keys.Key) string {
	p := k.Public()
	return hex.EncodeToString(p[:])
}

func mustKey(seedByte byte) *keys.Key {
	var seed [32]byte
	for i := range seed {
		seed[i] = seedByte
	}
	k, err := keys.FromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	return k
}

func salt(b byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = b
	}
	return out
}

func digestByte(b byte) [32]byte {
	var d [32]byte
	for i := range d {
		d[i] = b
	}
	return d
}

func sign(t *testing.T, k *keys.Key, h record.Header, payload any) *record.Record {
	t.Helper()
	r, err := record.Sign(h, payload, k)
	if err != nil {
		t.Fatalf("sign %s: %v", h.Type.Name(), err)
	}
	return r
}

func buildBinding(t *testing.T, k *keys.Key, saltByte byte, party string) *record.Record {
	h := record.Header{
		V: 1, Type: record.TypeBinding, Item: "-", Signer: k.Public(),
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		Party: party,
	}
	facts := make([]record.Fact, 6)
	for i := range facts {
		facts[i] = record.Fact{Mark: 2}
	}
	return sign(t, k, h, &record.BindingBody{Salt: salt(saltByte), Facts: facts})
}

func fixtureOriginTerms(h, a *keys.Key, policyDigest, dataDigest [32]byte, exposedLevel byte) (record.Terms, record.OfferTerms) {
	var deps [][32]byte
	decl := record.Declarations{E1: 1, E2: 1, E3: 1, E4: 1, E5: 1}
	limits := record.Limits{
		Effort: record.Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
		Time:   record.TimeLimit{Kind: 1, Value: "event"},
		Disclosure: []record.Disclosure{{
			Material: digestByte(33), Level: 1, Keys: [][32]byte{h.Public(), a.Public()},
		}},
		Loss: []byte("loss"),
	}
	_ = deps
	terms := record.Terms{
		Identifier: "id-1",
		Salt:       salt(2),
		Outcome:    []byte("out"),
		Stages: []record.Stage{{
			Role: "analyst",
			Conditions: []record.StageCondition{{
				Name: "c1", Need: 1, Value: []byte("v1"),
			}},
			Floor: 1,
		}},
		Owner:            record.Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G1",
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Policies:         []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}},
		Envelope: &record.Envelope{
			Declarations: decl,
			Limits:       limits,
		},
		RefusalAllowance: 0,
		Dispute:          "none",
	}
	ot := record.OfferTerms{
		Salt:         salt(3),
		Task:         []byte("task"),
		Outcome:      []byte("out"),
		Role:         "analyst",
		Declarations: decl,
		Limits: record.Limits{
			Effort: record.Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
			Time:   record.TimeLimit{Kind: 1, Value: "event"},
			Disclosure: []record.Disclosure{{
				Material: digestByte(33), Level: 1, Keys: [][32]byte{h.Public(), a.Public()},
			}},
			Loss: []byte("loss"),
		},
		Exposed:   []record.Exposed{{Data: dataDigest, Level: exposedLevel}},
		End:       "end",
		Dispute:   "none",
		Retention: "ret",
	}
	return terms, ot
}

func rosterOrg() record.Roster {
	return record.Roster{
		Kind: 1, Issuer: digestByte(90), ID: "org-1", Version: 1,
		Digest: digestByte(91), Entry: "entry-1",
	}
}

func newFixture(t *testing.T, cfg fixtureCfg) *fixture {
	t.Helper()
	f := &fixture{t: t, h: mustKey(1), a: mustKey(2), b: mustKey(3)}
	if cfg.conditionMark == 0 {
		cfg.conditionMark = 2
	}
	if cfg.conditionValue == nil {
		cfg.conditionValue = []byte("v1")
	}
	if cfg.exposedLevel == 0 {
		cfg.exposedLevel = 1
	}
	bindH := buildBinding(t, f.h, 10, "H")
	bindA := buildBinding(t, f.a, 11, "A")
	bindB := buildBinding(t, f.b, 12, "B")
	f.hb, f.ab, f.bb = bindH.Digest(), bindA.Digest(), bindB.Digest()
	policyDigest := digestByte(44)
	dataDigest := digestByte(55)
	terms, ot := fixtureOriginTerms(f.h, f.a, policyDigest, dataDigest, cfg.exposedLevel)
	if cfg.dangerousDecider {
		decider := f.a.Public()
		terms.Dangerous = record.Dangerous{Categories: []string{"destructive"}, Decider: &decider}
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		t.Fatal(err)
	}
	termsDig := record.TermsDigest(termsBytes)
	otBytes, err := record.EncodeOfferTerms(ot)
	if err != nil {
		t.Fatal(err)
	}
	otDig := record.OfferTermsDigest(otBytes)
	role := "analyst"
	lvl := byte(1)
	roster := record.Roster{Kind: 0}
	if cfg.rosterOrg {
		roster = rosterOrg()
	}

	// Grant.
	var grantRec *record.Record
	if !cfg.omitGrants {
		gh := record.Header{
			V: 1, Type: record.TypeGrant, Item: "item-1", Terms: termsDig,
			Signer: f.h.Public(), Binding: f.hb, Roster: roster, HLevel: 1, BLevel: 1,
			Grantee: f.a.Public(), GrantCount: 3, Revocation: 1,
			Lifetime: record.Lifetime{Kind: 0},
		}
		gb := &record.GrantBody{
			Salt: salt(20),
			Scope: record.Scope{
				Item: "item-1", Terms: termsDig,
				Acts: []record.GrantAct{
					{Act: 1, Role: &role},
					{Act: 2, Level: &lvl},
				},
				Data: [][32]byte{dataDigest},
			},
		}
		if cfg.singleAllow {
			gh.GrantCount = 1
			gb.Target = &record.Target{
				Item: "item-1", Terms: termsDig, Stage: 0, Act: 1, Key: f.a.Public(),
			}
		}
		grantRec = sign(t, f.h, gh, gb)
	}

	// Origin.
	originLevel := byte(1)
	if cfg.originHLevel != 0 {
		originLevel = cfg.originHLevel
	}
	oh := record.Header{
		V: 1, Type: record.TypeOrigin, Item: "item-1", Terms: termsDig,
		Signer: f.h.Public(), Binding: f.hb, Roster: roster, HLevel: originLevel, BLevel: 1,
		Policies: []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}},
	}
	origin := sign(t, f.h, oh, &record.OriginBody{Salt: salt(21), Terms: terms})
	originDig := origin.Digest()

	// Offer.
	offerReceiver := f.a.Public()
	if cfg.offerReceiverB {
		offerReceiver = f.b.Public()
	}
	offerBasis := originDig
	if cfg.offerBasisMissing {
		offerBasis = digestByte(77)
	}
	offerBinding := f.hb
	if cfg.offerBindingA {
		offerBinding = f.ab
	}
	prevOffer := [][32]byte{originDig}
	// A simple offer with not-yet-known acceptance; refusal/closure variants
	// add their own prev below.
	offer := sign(t, f.h, record.Header{
		V: 1, Type: record.TypeOffer, Item: "item-1", Terms: termsDig,
		Signer: f.h.Public(), Binding: offerBinding, Prev: prevOffer,
		Roster: roster, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: offerBasis, OfferPrior: f.h.Public(), OfferReceiver: offerReceiver,
	}, &record.OfferBody{
		Salt: salt(22), Stage: 0, Role: "analyst", OfferTerms: &ot,
		Grants: func() [][32]byte {
			if grantRec == nil {
				return nil
			}
			return [][32]byte{grantRec.Digest()}
		}(),
	})
	offerDig := offer.Digest()

	// Optional closing/refusal/closure records.
	var refusal *record.Record
	if cfg.refusalBefore {
		refusal = sign(t, f.a, record.Header{
			V: 1, Type: record.TypeRefusal, Item: "item-1", Terms: termsDig,
			Signer: f.a.Public(), Binding: f.ab, Prev: [][32]byte{offerDig},
			Roster: roster, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
		}, &record.ReasonBody{Salt: salt(23), Reason: []byte("no")})
	}
	var closureUnknown *record.Record
	if cfg.closureUnknownBefore {
		closureUnknown = sign(t, f.h, record.Header{
			V: 1, Type: record.TypeClosure, Item: "item-1", Terms: termsDig,
			Signer: f.h.Public(), Binding: f.hb, Prev: [][32]byte{offerDig},
			Roster: roster, HLevel: 1, BLevel: 1,
			Outcome: 1, Basis: digestByte(66),
		}, &record.ClosureBody{Salt: salt(24), Note: []byte("x")})
	}

	// Acceptance.
	var grants [][32]byte
	if grantRec != nil {
		grants = [][32]byte{grantRec.Digest()}
	}
	accRole := "analyst"
	if cfg.acceptanceRole != "" {
		accRole = cfg.acceptanceRole
	}
	accOfferTerms := otDig
	if cfg.acceptanceOfferTerms != nil {
		accOfferTerms = *cfg.acceptanceOfferTerms
	}
	cond := record.AcceptanceCondition{Name: "c1", Value: cfg.conditionValue, Mark: cfg.conditionMark}
	var claim *record.Claim
	if !cfg.omitClaim {
		claim = &record.Claim{
			Role: "analyst", Conditions: []record.AcceptanceCondition{{Name: "c1", Value: []byte("v1"), Mark: 2}}, Kind: 1,
		}
	}
	checking := byte(1)
	prevAcc := [][32]byte{offerDig, originDig}
	if refusal != nil {
		prevAcc = [][32]byte{offerDig, refusal.Digest()}
	}
	if closureUnknown != nil {
		prevAcc = [][32]byte{offerDig, closureUnknown.Digest()}
	}
	acc := sign(t, f.a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: "item-1", Terms: termsDig,
		Signer: f.a.Public(), Binding: f.ab, Prev: prevAcc,
		Roster: roster, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
	}, &record.AcceptanceBody{
		Salt: salt(25), Role: accRole,
		Conditions: []record.AcceptanceCondition{cond},
		Permission: record.Permission{Source: 1, Grants: grants},
		Claim:      claim,
		OfferTerms: &accOfferTerms,
		Checking:   &checking,
	})
	f.terms = terms
	f.origin = origin
	f.offer = offer
	f.accept = acc
	f.recs = []*record.Record{bindH, bindA, bindB}
	if cfg.offerBindingA {
		// bindA is the wrong-signer binding used by the offer.
	}
	f.recs = append(f.recs, origin, offer)
	if grantRec != nil {
		f.recs = append(f.recs, grantRec)
	}
	if refusal != nil {
		f.recs = append(f.recs, refusal)
	}
	if closureUnknown != nil {
		f.recs = append(f.recs, closureUnknown)
	}
	f.recs = append(f.recs, acc)
	if cfg.extraOrigin {
		extra := sign(t, f.h, record.Header{
			V: 1, Type: record.TypeOrigin, Item: "item-1", Terms: termsDig,
			Signer: f.h.Public(), Binding: f.hb, Roster: roster, HLevel: 1, BLevel: 1,
			Policies: []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}},
		}, &record.OriginBody{Salt: salt(26), Terms: terms})
		f.recs = append(f.recs, extra)
	}
	f.bundle = &bundle.Bundle{Records: map[[32]byte]*bundle.Entry{}}
	for _, r := range f.recs {
		d := r.Digest()
		e := &bundle.Entry{
			Digest: d, File: fmt.Sprintf("records/%s.tcr", hex.EncodeToString(d[:])),
			Record: r, SigValid: true, BodyPresent: len(r.Body) > 0, NameOK: true,
		}
		f.bundle.Records[d] = e
		f.bundle.Candidates = append(f.bundle.Candidates, e)
	}
	f.trust = &trust.Trust{
		Pins:       []trust.Pin{{Digest: policyDigest, ID: "p1", Version: 1}},
		Assertions: map[[32]byte]*trust.Entry{},
		Grants:     map[[32]byte]*trust.Entry{},
	}
	if cfg.withdrawn && grantRec != nil {
		wd := sign(t, f.h, record.Header{
			V: 1, Type: record.TypeWithdrawal, Item: "item-1", Terms: termsDig,
			Signer: f.h.Public(), Binding: f.hb, Roster: roster, HLevel: 1, BLevel: 1,
			Grant: grantRec.Digest(),
		}, &record.WithdrawalBody{Salt: salt(27), Reason: []byte("revoked")})
		d := wd.Digest()
		f.trust.Grants[d] = &trust.Entry{Digest: d, Record: wd, BodyPresent: true}
	}
	return f
}

func runCheck(t *testing.T, f *fixture, opts Options, reports ...[]byte) *Result {
	t.Helper()
	res, err := Check(f.bundle, f.trust, reports, opts)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if _, err := canon.ParseJSON(res.JSON); err != nil {
		t.Fatalf("report not canonical JSON: %v\n%s", err, res.JSON)
	}
	return res
}

func itemReport(t *testing.T, res *Result) map[string]any {
	t.Helper()
	items, ok := res.Report["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("expected one item, got %v", res.Report["items"])
	}
	return items[0].(map[string]any)
}

func firstAcceptance(t *testing.T, item map[string]any) map[string]any {
	t.Helper()
	accs := item["acceptances"].([]any)
	if len(accs) == 0 {
		t.Fatal("no acceptance")
	}
	return accs[0].(map[string]any)
}

func checkValue(acc map[string]any, name string) string {
	for _, c := range acc["checks"].([]any) {
		m := c.(map[string]any)
		if m["check"] == name {
			return m["value"].(string)
		}
	}
	return ""
}

func TestPassFixture(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	item := itemReport(t, res)
	if item["state"] != "open" {
		t.Fatalf("state %v", item["state"])
	}
	owner := item["owner"].(map[string]any)
	if owner["key"] != pubHex(f.h) {
		t.Fatalf("owner %v", owner)
	}
	pos := item["position"].(map[string]any)
	if pos["kind"] != "assignee" {
		t.Fatalf("position %v", pos)
	}
	keysArr := pos["keys"].([]any)
	if len(keysArr) != 1 || keysArr[0] != pubHex(f.a) {
		t.Fatalf("assignee %v", keysArr)
	}
	acc := firstAcceptance(t, item)
	if acc["verdict"] != "accepted" || acc["local"] != "accepted" {
		t.Fatalf("acceptance verdict %v local %v", acc["verdict"], acc["local"])
	}
	for i := 1; i <= 6; i++ {
		if v := checkValue(acc, fmt.Sprintf("M-%d", i)); v != "pass" {
			t.Fatalf("M-%d = %s\n%s", i, v, res.JSON)
		}
	}
	if v := checkValue(acc, "M-7"); v != "deferred" {
		t.Fatalf("M-7 = %s", v)
	}
	if v := checkValue(acc, "M-8"); v != "pass" {
		t.Fatalf("M-8 = %s", v)
	}
}

func TestM1FailOfferTerms(t *testing.T) {
	bad := digestByte(99)
	f := newFixture(t, fixtureCfg{acceptanceOfferTerms: &bad})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-1"); v != "fail" {
		t.Fatalf("M-1 = %s", v)
	}
	if acc["verdict"] != "rejected" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestM2UnknownMissingBasis(t *testing.T) {
	f := newFixture(t, fixtureCfg{offerBasisMissing: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 1 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	item := itemReport(t, res)
	acc := firstAcceptance(t, item)
	if v := checkValue(acc, "M-2"); v != "unknown" {
		t.Fatalf("M-2 = %s", v)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestM3FailReceiver(t *testing.T) {
	f := newFixture(t, fixtureCfg{offerReceiverB: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-3"); v != "fail" {
		t.Fatalf("M-3 = %s", v)
	}
}

func TestM4FailConditionMark(t *testing.T) {
	f := newFixture(t, fixtureCfg{conditionMark: 3})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-4"); v != "fail" {
		t.Fatalf("M-4 = %s", v)
	}
}

func TestM4ClaimThresholdUsesOriginFloorPredicate(t *testing.T) {
	// Grade text "G1" with an envelope and no dangerous person decider is not
	// below G3: the claim record is not required (terms 8 grade is ignored).
	f := newFixture(t, fixtureCfg{omitClaim: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-4"); v != "pass" {
		t.Fatalf("M-4 = %s: %s", v, res.JSON)
	}
	if acc["verdict"] != "accepted" {
		t.Fatalf("verdict %v: %s", acc["verdict"], res.JSON)
	}

	// Below G3 (dangerous category with a person decider) the claim record
	// is required, even with grade text "G1".
	f2 := newFixture(t, fixtureCfg{omitClaim: true, dangerousDecider: true})
	res2 := runCheck(t, f2, Options{})
	acc2 := firstAcceptance(t, itemReport(t, res2))
	if v := checkValue(acc2, "M-4"); v != "fail" {
		t.Fatalf("below-G3 M-4 = %s: %s", v, res2.JSON)
	}
	if got := checkReason(acc2, "M-4"); got != "M-4/claim-missing" {
		t.Fatalf("below-G3 M-4 reason = %s", got)
	}
}

func TestM5FailNoPositiveGrant(t *testing.T) {
	f := newFixture(t, fixtureCfg{omitGrants: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s", v)
	}
}

func TestM5SingleAllowUsedAccepted(t *testing.T) {
	f := newFixture(t, fixtureCfg{singleAllow: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-5"); v != "pass" {
		t.Fatalf("M-5 = %s", v)
	}
	if acc["verdict"] != "accepted" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestM5WithdrawalHeldOutsideIsPending(t *testing.T) {
	f := newFixture(t, fixtureCfg{withdrawn: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 1 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s", v)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestM5WithdrawalReliedIsMismatch(t *testing.T) {
	f := newFixture(t, fixtureCfg{withdrawn: true})
	ad := f.accept.Digest()
	res := runCheck(t, f, Options{Relied: []string{hex.EncodeToString(ad[:])}})
	if res.ExitCode != 3 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s", v)
	}
	if acc["verdict"] != "mismatch" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestM6FailClosedOffer(t *testing.T) {
	f := newFixture(t, fixtureCfg{refusalBefore: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-6"); v != "fail" {
		t.Fatalf("M-6 = %s", v)
	}
}

func TestM6UnknownUndeterminedClosure(t *testing.T) {
	f := newFixture(t, fixtureCfg{closureUnknownBefore: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 1 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-6"); v != "unknown" {
		t.Fatalf("M-6 = %s", v)
	}
}

func TestM8FailBinding(t *testing.T) {
	f := newFixture(t, fixtureCfg{offerBindingA: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-8"); v != "fail" {
		t.Fatalf("M-8 = %s", v)
	}
}

func TestM8UnknownHigherFloorAndPrecedence(t *testing.T) {
	f := newFixture(t, fixtureCfg{exposedLevel: 2})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s", v)
	}
	if v := checkValue(acc, "M-8"); v != "unknown" {
		t.Fatalf("M-8 = %s", v)
	}
	if acc["verdict"] != "rejected" {
		t.Fatalf("precedence verdict %v", acc["verdict"])
	}
}

func TestRosterBranchSourceMismatch(t *testing.T) {
	// An acceptance under a roster with body source 1 (issuer grant) fails
	// M-5 step 2 (M-5/source-mismatch): the roster branch needs source 2.
	f := newFixture(t, fixtureCfg{rosterOrg: true})
	res := runCheck(t, f, Options{})
	if res.ExitCode != 2 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-5"); v != "fail" {
		t.Fatalf("M-5 = %s", v)
	}
	if acc["verdict"] != "rejected" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
}

func TestM7PassWithSelfReport(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	base := runCheck(t, f, Options{})
	res := runCheck(t, f, Options{Exchanged: true}, base.JSON)
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	item := itemReport(t, res)
	acc := firstAcceptance(t, item)
	if v := checkValue(acc, "M-7"); v != "pass" {
		t.Fatalf("M-7 = %s", v)
	}
	if acc["verdict"] != "accepted" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
	align := res.Report["alignment"].([]any)
	if len(align) != 1 || align[0].(map[string]any)["result"] != "pass" {
		t.Fatalf("alignment %v", align)
	}
}

func TestM7UnavailableAfterExchangeWithoutReport(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	res := runCheck(t, f, Options{Exchanged: true})
	if res.ExitCode != 1 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	item := itemReport(t, res)
	acc := firstAcceptance(t, item)
	if v := checkValue(acc, "M-7"); v != "unavailable" {
		t.Fatalf("M-7 = %s", v)
	}
	if acc["verdict"] != "pending" {
		t.Fatalf("verdict %v", acc["verdict"])
	}
	pos := item["position"].(map[string]any)
	if pos["kind"] != "assignee" {
		t.Fatalf("position %v", pos)
	}
	if keysArr := pos["keys"].([]any); len(keysArr) != 1 || keysArr[0] != pubHex(f.h) {
		t.Fatalf("assignee %v", keysArr)
	}
}

func TestM7FailMismatchPrecedence(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	base := runCheck(t, f, Options{})
	v, err := canon.ParseJSON(base.JSON)
	if err != nil {
		t.Fatal(err)
	}
	root := v.(map[string]any)
	item := root["items"].([]any)[0].(map[string]any)
	acc := item["acceptances"].([]any)[0].(map[string]any)
	acc["local"] = "pending"
	modified, err := canon.EncodeJSON(root)
	if err != nil {
		t.Fatal(err)
	}
	res := runCheck(t, f, Options{Exchanged: true}, modified)
	if res.ExitCode != 3 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	accOut := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(accOut, "M-7"); v != "fail" {
		t.Fatalf("M-7 = %s", v)
	}
	if accOut["verdict"] != "mismatch" {
		t.Fatalf("verdict %v", accOut["verdict"])
	}
	if accOut["class"].(int64) != 3 {
		t.Fatalf("class %v", accOut["class"])
	}
}

func TestAlignmentPositionDiffersMismatchOutcome(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	base := runCheck(t, f, Options{})
	v, err := canon.ParseJSON(base.JSON)
	if err != nil {
		t.Fatal(err)
	}
	root := v.(map[string]any)
	item := root["items"].([]any)[0].(map[string]any)
	local := item["local"].(map[string]any)
	local["keys"] = []any{"0000000000000000000000000000000000000000000000000000000000000099"}
	modified, err := canon.EncodeJSON(root)
	if err != nil {
		t.Fatal(err)
	}
	res := runCheck(t, f, Options{Exchanged: true}, modified)
	if res.ExitCode != 3 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	acc := firstAcceptance(t, itemReport(t, res))
	if v := checkValue(acc, "M-7"); v != "pass" {
		t.Fatalf("per-acceptance M-7 = %s", v)
	}
	if acc["verdict"] != "accepted" {
		t.Fatalf("common-prefix verdict changed: %v", acc["verdict"])
	}
	align := res.Report["alignment"].([]any)
	if len(align) != 1 {
		t.Fatalf("alignment %v", align)
	}
	row := align[0].(map[string]any)
	if row["result"] != "fail" || row["reason"] != "M-7/position-differs" {
		t.Fatalf("alignment row %v", row)
	}
}

func TestCheckFormatErrorsSuppressAndDiagnose(t *testing.T) {
	f := newFixture(t, fixtureCfg{})
	// Malformed comparison report is F19.
	res := runCheck(t, f, Options{Exchanged: true}, []byte("{bad}\n"))
	if res.ExitCode != 4 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	if res.Report["authority"] != "suppressed" {
		t.Fatalf("authority %v", res.Report["authority"])
	}
	items := res.Report["items"].([]any)
	if len(items) != 0 {
		t.Fatalf("suppressed items %v", items)
	}
	errs := res.Report["errors"].([]any)
	if len(errs) != 1 || errs[0].(map[string]any)["code"] != "F19" || errs[0].(map[string]any)["file"] != "report/1" {
		t.Fatalf("errors %v", errs)
	}
	// Diagnostic still exits 4 but derives items without the bad report.
	res2 := runCheck(t, f, Options{Exchanged: true, Diagnose: true}, []byte("{bad}\n"))
	if res2.ExitCode != 4 || res2.Report["authority"] != "diagnostic" {
		t.Fatalf("diagnostic exit %d authority %v", res2.ExitCode, res2.Report["authority"])
	}
	if len(res2.Report["items"].([]any)) != 1 {
		t.Fatalf("diagnostic items missing")
	}
	// Malformed trust evidence is F18 and suppresses.
	f.trust.Errors = append(f.trust.Errors, trust.Diagnostic{Code: "F18", File: "policies.json"})
	res3 := runCheck(t, f, Options{})
	if res3.ExitCode != 4 || res3.Report["authority"] != "suppressed" {
		t.Fatalf("trust error exit %d", res3.ExitCode)
	}
	errs3 := res3.Report["errors"].([]any)
	if len(errs3) != 1 || errs3[0].(map[string]any)["code"] != "F18" || errs3[0].(map[string]any)["file"] != "trust/policies.json" {
		t.Fatalf("trust errors %v", errs3)
	}
}

func TestRedactionMaxLevel(t *testing.T) {
	f := newFixture(t, fixtureCfg{originHLevel: 2})
	res := runCheck(t, f, Options{MaxLevel: 1})
	if res.ExitCode != 0 {
		t.Fatalf("exit %d: %s", res.ExitCode, res.JSON)
	}
	item := itemReport(t, res)
	od := f.origin.Digest()
	want := "redacted:" + hex.EncodeToString(od[:])
	if item["id"] != want {
		t.Fatalf("id %v want %v", item["id"], want)
	}
	if res.Report["level"].(int64) != 1 {
		t.Fatalf("level %v", res.Report["level"])
	}
	// Level 2 shows the id again.
	res2 := runCheck(t, f, Options{MaxLevel: 2})
	if itemReport(t, res2)["id"] != "item-1" {
		t.Fatalf("id not shown at level 2: %v", itemReport(t, res2)["id"])
	}
}

func TestTwoOriginsPositionUnavailable(t *testing.T) {
	f := newFixture(t, fixtureCfg{extraOrigin: true})
	res := runCheck(t, f, Options{})
	item := itemReport(t, res)
	pos := item["position"].(map[string]any)
	if pos["kind"] != "unavailable" {
		t.Fatalf("position %v", pos)
	}
	if res.ExitCode != 1 && res.ExitCode != 2 {
		t.Fatalf("exit %d", res.ExitCode)
	}
}
