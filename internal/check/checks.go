package check

import (
	"bytes"
	"github.com/mmini-bot/taskchain/internal/grant"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

func passCheck() CheckResult { return CheckResult{Value: "pass"} }

func failCheck(reason string) CheckResult {
	return CheckResult{Value: "fail", Reason: reason}
}

func unknownCheck(reason string, missing ...[32]byte) CheckResult {
	return CheckResult{Value: "unknown", Reason: reason, Missing: uniqueDigests(missing)}
}

func deferredCheck() CheckResult {
	return CheckResult{Value: "deferred", Reason: "M-7/deferred"}
}

func historyMissingCode(which int) string {
	switch which {
	case 1:
		return "M-1/history-missing"
	case 2:
		return "M-2/history-missing"
	case 3:
		return "M-3/history-missing"
	case 4:
		return "M-4/history-missing"
	case 5:
		return "M-5/history-missing"
	case 6:
		return "M-6/history-missing"
	case 8:
		return "M-8/history-missing"
	}
	return "M-8/unknown-check"
}

func (c *checker) evalCheck(it *ItemState, acc *AcceptanceState, which int, local bool) CheckResult {
	var res CheckResult
	switch which {
	case 1:
		res = c.checkM1(it, acc)
	case 2:
		res = c.checkM2(it, acc, local)
	case 3:
		res = c.checkM3(it, acc)
	case 4:
		res = c.checkM4(it, acc)
	case 5:
		res = c.checkM5(it, acc)
	case 6:
		res = c.checkM6(it, acc, local)
	case 7:
		return deferredCheck()
	case 8:
		res = c.checkM8(it, acc)
	default:
		return unknownCheck("M-8/unknown-check")
	}
	h := c.histOfItem(it, acc.Digest)
	if res.Value == "pass" && len(h.missing) > 0 {
		res = unknownCheck(historyMissingCode(which), h.missing...)
	}
	// Checks M-1, M-2, M-4 and M-5 read the item's origin, which may not be
	// in this acceptance's declared history. A failure that rests on such an
	// outside record is recorded as an outside failure (6.4 (1)(a)/(3)).
	if res.Value == "fail" && (which == 1 || which == 2 || which == 4 || which == 5) {
		if it.Origin != nil && !h.set[it.Origin.Digest()] {
			res.Outside = true
		}
	}
	return res
}

func (c *checker) checkM1(it *ItemState, acc *AcceptanceState) CheckResult {
	r := acc.Rec
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-1/offer-missing", r.Header.OfferDigest)
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer || offer.Header.Item != r.Header.Item || offer.Header.Terms != r.Header.Terms {
		return failCheck("M-1/header-mismatch")
	}
	if it.Origin == nil {
		return unknownCheck("M-1/origin-missing")
	}
	if it.OriginCount > 1 {
		return unknownCheck("M-1/multiple-origins")
	}
	if it.Origin.Header.Item != offer.Header.Item || it.Origin.Header.Terms != offer.Header.Terms {
		return failCheck("M-1/terms-differ")
	}
	rosterBranch := offer.Header.Roster.Kind != 0 || r.Header.Roster.Kind != 0 || it.RosterKind != 0
	if rosterBranch {
		return passCheck()
	}
	if offer.Payload == nil {
		return unknownCheck("M-1/offer-body-missing", offer.Header.Body)
	}
	if r.Payload == nil {
		return unknownCheck("M-1/body-missing", r.Header.Body)
	}
	ob, ok1 := offer.Payload.(*record.OfferBody)
	ab, ok2 := r.Payload.(*record.AcceptanceBody)
	if !ok1 || !ok2 {
		return unknownCheck("M-1/body-missing")
	}
	if ob.OfferTerms == nil {
		return failCheck("M-1/offer-terms-missing")
	}
	if ab.OfferTerms == nil {
		return failCheck("M-1/offer-terms-missing")
	}
	enc, err := record.EncodeOfferTerms(*ob.OfferTerms)
	if err != nil {
		return failCheck("M-1/offer-terms-invalid")
	}
	want := record.OfferTermsDigest(enc)
	if *ab.OfferTerms != want {
		return failCheck("M-1/offer-terms-differ")
	}
	return passCheck()
}

func (c *checker) checkM2(it *ItemState, acc *AcceptanceState, local bool) CheckResult {
	r := acc.Rec
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-2/offer-missing", r.Header.OfferDigest)
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer {
		return failCheck("M-2/offer-invalid")
	}
	ov := c.evalValidity(it, offer.Digest(), local)
	if ov.State == Invalid {
		return failCheck("M-2/offer-invalid")
	}
	if ov.State == Unknown {
		return unknownCheck("M-2/offer-undetermined", ov.Missing...)
	}
	bref := c.getRef(offer.Header.OfferBasis)
	if bref == nil || bref.rec == nil {
		return unknownCheck("M-2/basis-missing", offer.Header.OfferBasis)
	}
	basis := bref.rec
	if (basis.Header.Type != record.TypeOrigin && basis.Header.Type != record.TypeAcceptance) ||
		basis.Header.Item != offer.Header.Item || basis.Header.Terms != offer.Header.Terms {
		return failCheck("M-2/basis-invalid")
	}
	bv := c.evalValidity(it, basis.Digest(), local)
	if bv.State == Invalid {
		return failCheck("M-2/basis-invalid")
	}
	if bv.State == Unknown {
		return unknownCheck("M-2/basis-undetermined", bv.Missing...)
	}
	var assignee [32]byte
	if basis.Header.Type == record.TypeOrigin {
		assignee = basis.Header.Signer
	} else {
		v := it.VerdictLocal[basis.Digest()]
		if !local {
			v = it.VerdictFinal[basis.Digest()]
		}
		switch v {
		case "accepted", "mismatch":
			assignee = basis.Header.Signer
		case "rejected":
			return failCheck("M-2/basis-invalid")
		default:
			return unknownCheck("M-2/basis-pending")
		}
	}
	if offer.Header.Signer != assignee {
		return failCheck("M-2/basis-not-assignee")
	}
	// Nothing in the acceptor's history moved the work away before the offer.
	set := c.histOfItem(it, offer.Digest()).set
	before := map[[32]byte]bool{}
	for k := range set {
		if k != offer.Digest() {
			before[k] = true
		}
	}
	if len(before) > 0 {
		key, ok, reason := c.assigneeFromSet(it, before, local)
		if ok {
			if key != offer.Header.Signer {
				return failCheck("M-2/basis-not-assignee")
			}
		} else if reason != "no-origin" {
			return unknownCheck("M-2/basis-undetermined")
		}
	}
	// The acceptor's own declared history must not have moved the work away
	// from the issuer either.
	accHist := c.histOfItem(it, r.Digest()).set
	accSet := map[[32]byte]bool{}
	for k := range accHist {
		if k != r.Digest() {
			accSet[k] = true
		}
	}
	if len(accSet) > 0 {
		key, ok, reason := c.assigneeFromSet(it, accSet, local)
		if ok {
			if key != offer.Header.Signer {
				return failCheck("M-2/basis-not-assignee")
			}
		} else if reason != "no-origin" {
			return unknownCheck("M-2/basis-undetermined")
		}
	}
	return passCheck()
}

func (c *checker) checkM3(it *ItemState, acc *AcceptanceState) CheckResult {
	r := acc.Rec
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-3/offer-missing", r.Header.OfferDigest)
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer {
		return failCheck("M-3/offer-invalid")
	}
	if r.Header.Signer != offer.Header.OfferReceiver {
		return failCheck("M-3/not-receiver")
	}
	return passCheck()
}

func (c *checker) checkM4(it *ItemState, acc *AcceptanceState) CheckResult {
	r := acc.Rec
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-4/offer-missing", r.Header.OfferDigest)
	}
	offer := ref.rec
	if offer.Payload == nil {
		return unknownCheck("M-4/offer-body-missing", offer.Header.Body)
	}
	if r.Payload == nil {
		return unknownCheck("M-4/body-missing", r.Header.Body)
	}
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return unknownCheck("M-4/terms-missing")
	}
	ob, ok1 := offer.Payload.(*record.OfferBody)
	ab, ok2 := r.Payload.(*record.AcceptanceBody)
	if !ok1 || !ok2 {
		return unknownCheck("M-4/body-missing")
	}
	if ob.Stage >= uint64(len(terms.Stages)) {
		return failCheck("M-4/stage-range")
	}
	stage := terms.Stages[ob.Stage]
	if ab.Role != ob.Role || ab.Role != stage.Role {
		return failCheck("M-4/role-mismatch")
	}
	condByName := map[string]record.AcceptanceCondition{}
	for _, ac := range ab.Conditions {
		if _, dup := condByName[ac.Name]; dup {
			return failCheck("M-4/condition-duplicate")
		}
		condByName[ac.Name] = ac
	}
	for _, sc := range stage.Conditions {
		ac, ok := condByName[sc.Name]
		if !ok {
			return failCheck("M-4/condition-missing")
		}
		if !bytes.Equal(ac.Value, sc.Value) {
			return failCheck("M-4/condition-value")
		}
		if sc.Need == 2 && it.RosterKind == 0 {
			// A "verified" need under no roster always fails (6.5).
			return failCheck("M-4/verified-need-unsupported")
		}
		switch ac.Mark {
		case 1:
			// Supported cites evidence the checker holds and verifies (A6).
			if ac.Evidence == nil {
				return failCheck("M-4/evidence-missing")
			}
			mr := c.verifyMarkEvidence(r, *ac.Evidence, markCondition, ab.Role, sc.Name, ac.Value)
			switch mr.status {
			case rPass:
				if sc.Need == 2 && mr.condNeed < 2 {
					return failCheck("M-4/evidence-invalid")
				}
			case rFail:
				res := failCheck("M-4/evidence-invalid")
				res.Outside = mr.outside
				return res
			default:
				return unknownCheck("M-4/evidence-missing", *ac.Evidence)
			}
		case 2:
			if sc.Need == 2 {
				return failCheck("M-4/condition-mark")
			}
		default:
			return failCheck("M-4/condition-unknown")
		}
	}
	belowG3 := terms.Envelope == nil || (len(terms.Dangerous.Categories) > 0 && terms.Dangerous.Decider != nil)
	if !belowG3 {
		grade := terms.Grade
		if grade == "G3" || grade == "G4" {
			belowG3 = false
		} else {
			belowG3 = true
		}
	}
	if belowG3 {
		if ab.Claim == nil {
			return failCheck("M-4/claim-missing")
		}
		if ab.Claim.Role != ab.Role {
			return failCheck("M-4/claim-mismatch")
		}
		if len(ab.Claim.Conditions) != len(ab.Conditions) {
			return failCheck("M-4/claim-mismatch")
		}
		claimConds := map[string][]byte{}
		for _, cc := range ab.Claim.Conditions {
			claimConds[cc.Name] = cc.Value
		}
		for _, ac := range ab.Conditions {
			v, ok := claimConds[ac.Name]
			if !ok || !bytes.Equal(v, ac.Value) {
				return failCheck("M-4/claim-mismatch")
			}
		}
	}
	return passCheck()
}

func declarationsCompliant(d record.Declarations) bool {
	return d.E1 == 1 && d.E2 == 1 && d.E3 == 1 && d.E4 == 1 && d.E5 == 1
}

func disclosureKeysEqual(keys [][32]byte, issuer, receiver [32]byte) bool {
	want := map[[32]byte]bool{issuer: true, receiver: true}
	if len(keys) != len(want) {
		return false
	}
	seen := map[[32]byte]bool{}
	for _, k := range keys {
		if !want[k] || seen[k] {
			return false
		}
		seen[k] = true
	}
	return len(seen) == len(want)
}

func (c *checker) checkCompliance(offer *record.Record, acc *record.Record, ot *record.OfferTerms) string {
	if !declarationsCompliant(ot.Declarations) {
		return "M-5/declarations-not-compliant"
	}
	for _, e := range ot.Exposed {
		if e.Level > 1 {
			return "M-5/exposed-level"
		}
	}
	if ot.Limits.Effort.Amount == 0 || ot.Limits.Effort.IncludesChecking != 1 {
		return "M-5/effort"
	}
	switch ot.Limits.Time.Kind {
	case 1: // event
	case 2:
		if ot.Limits.Time.Clock == nil || *ot.Limits.Time.Clock == "" {
			return "M-5/time-clock"
		}
	default:
		return "M-5/time"
	}
	for _, d := range ot.Limits.Disclosure {
		if d.Material == ([32]byte{}) {
			return "M-5/disclosure-material"
		}
		if d.Level > 1 {
			return "M-5/disclosure-level"
		}
		if !disclosureKeysEqual(d.Keys, offer.Header.Signer, acc.Header.Signer) {
			return "M-5/disclosure-keys"
		}
	}
	if len(ot.Limits.Loss) == 0 {
		return "M-5/loss"
	}
	if ot.Overlap != nil {
		return "M-5/overlap"
	}
	return ""
}

func pointsEqual(a, b []record.Point) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Return != b[i].Return {
			return false
		}
	}
	return true
}

func timeEqual(a, b record.TimeLimit) bool {
	if a.Kind != b.Kind || a.Value != b.Value {
		return false
	}
	if (a.Clock == nil) != (b.Clock == nil) {
		return false
	}
	if a.Clock != nil && *a.Clock != *b.Clock {
		return false
	}
	return true
}

func (c *checker) checkAgreement(terms *record.Terms, ob *record.OfferBody, ot *record.OfferTerms) string {
	if terms.Envelope == nil {
		return "M-5/envelope-absent"
	}
	if terms.Overlap != nil {
		return "M-5/overlap"
	}
	env := terms.Envelope
	if ob.Stage >= uint64(len(terms.Stages)) {
		return "M-5/stage-range"
	}
	stage := terms.Stages[ob.Stage]
	if ot.Role != stage.Role {
		return "M-5/stage-role"
	}
	if !pointsEqual(ot.Points, terms.Points) {
		return "M-5/points"
	}
	if ot.Dispute != terms.Dispute {
		return "M-5/dispute"
	}
	if ot.Declarations != env.Declarations {
		return "M-5/declarations"
	}
	if !bytes.Equal(ot.Limits.Loss, env.Limits.Loss) {
		return "M-5/loss"
	}
	if ot.Limits.Effort.Unit != env.Limits.Effort.Unit ||
		ot.Limits.Effort.IncludesChecking != env.Limits.Effort.IncludesChecking ||
		ot.Limits.Effort.Amount > env.Limits.Effort.Amount {
		return "M-5/effort"
	}
	if !timeEqual(ot.Limits.Time, env.Limits.Time) {
		return "M-5/time"
	}
	for _, d := range ot.Limits.Disclosure {
		found := false
		for _, ed := range env.Limits.Disclosure {
			if ed.Material == d.Material && ed.Level == d.Level {
				found = true
				break
			}
		}
		if !found {
			return "M-5/disclosure"
		}
	}
	return ""
}

func digestSetEqual(a, b [][32]byte) bool {
	if len(a) != len(b) {
		return false
	}
	sa := sortDigests(a)
	sb := sortDigests(b)
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func (c *checker) checkM5(it *ItemState, acc *AcceptanceState) CheckResult {
	r := acc.Rec
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-5/offer-missing", r.Header.OfferDigest)
	}
	offer := ref.rec
	switch r.Header.Roster.Kind {
	case 2:
		return unknownCheck("M-5/task-roster-unavailable")
	case 1:
		return c.checkM5Roster(it, acc, offer)
	}
	if offer.Payload == nil {
		return unknownCheck("M-5/offer-body-missing", offer.Header.Body)
	}
	if r.Payload == nil {
		return unknownCheck("M-5/body-missing", r.Header.Body)
	}
	ob, ok1 := offer.Payload.(*record.OfferBody)
	ab, ok2 := r.Payload.(*record.AcceptanceBody)
	if !ok1 || !ok2 {
		return unknownCheck("M-5/body-missing")
	}
	if ob.OfferTerms == nil {
		return failCheck("M-5/offer-terms-missing")
	}
	ot := ob.OfferTerms
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return unknownCheck("M-5/terms-missing")
	}
	// Cited offer-terms digest and checking flag.
	if ab.OfferTerms == nil {
		return failCheck("M-5/offer-terms-missing")
	}
	enc, err := record.EncodeOfferTerms(*ot)
	if err != nil {
		return failCheck("M-5/offer-terms-invalid")
	}
	if *ab.OfferTerms != record.OfferTermsDigest(enc) {
		return failCheck("M-5/offer-terms-digest")
	}
	if ab.Checking == nil || *ab.Checking != 1 {
		return failCheck("M-5/checking")
	}
	// Compliance and agreement (5.3).
	if reason := c.checkCompliance(offer, r, ot); reason != "" {
		return failCheck(reason)
	}
	if reason := c.checkAgreement(terms, ob, ot); reason != "" {
		return failCheck(reason)
	}
	if ab.Permission.Source != 1 {
		return failCheck("M-5/permission-source")
	}
	if !digestSetEqual(ab.Permission.Grants, ob.Grants) {
		return failCheck("M-5/grants-mismatch")
	}
	stageRole := ""
	if ob.Stage < uint64(len(terms.Stages)) {
		stageRole = terms.Stages[ob.Stage].Role
	}
	// Terms must be pinned where cited.
	if len(it.Origin.Header.Policies) > 0 {
		if len(c.t.Pins) == 0 {
			return unknownCheck("M-5/policy-pins-missing")
		}
		for _, p := range it.Origin.Header.Policies {
			var pins []trust.Pin
			for _, pin := range c.t.Pins {
				if pin.ID == p.ID {
					pins = append(pins, pin)
				}
			}
			if len(pins) == 0 {
				return unknownCheck("M-5/policy-pin-missing")
			}
			match := false
			for _, pin := range pins {
				if pin.Version == int64(p.Version) && pin.Digest == p.Digest {
					match = true
					break
				}
			}
			if !match {
				return failCheck("M-5/policy-mismatch")
			}
		}
	}
	// Both bindings verified.
	if res, missing := c.bindingCheck(offer.Header.Signer, offer.Header.Binding); res.Status != grant.Pass {
		if res.Status == grant.Fail {
			return failCheck("M-5/" + res.Reason)
		}
		return unknownCheck("M-5/"+res.Reason, missing...)
	}
	if res, missing := c.bindingCheck(r.Header.Signer, r.Header.Binding); res.Status != grant.Pass {
		if res.Status == grant.Fail {
			return failCheck("M-5/" + res.Reason)
		}
		return unknownCheck("M-5/"+res.Reason, missing...)
	}
	// No single refusal of the act in the acceptance's history, and at least
	// one positive grant standing and matching (5.2, 6.5). Single refuse and
	// single allow counts are evaluated under the full 5.2 lifecycle.
	act := grant.Act{
		Item:        it.ID,
		Terms:       it.Origin.Header.Terms,
		Stage:       ob.Stage,
		Role:        stageRole,
		Acceptor:    r.Header.Signer,
		OfferSigner: offer.Header.Signer,
		Exposed:     ot.Exposed,
	}
	h := c.histOfItem(it, r.Digest())
	var candidates []*record.Record
	unknownReason := ""
	var unknownMissing [][32]byte
	hasPositive := false
	for _, gd := range ab.Permission.Grants {
		ref := c.getRef(gd)
		if ref == nil || ref.rec == nil {
			if unknownReason == "" {
				unknownReason = "M-5/grant-missing"
			}
			unknownMissing = append(unknownMissing, gd)
			continue
		}
		g := ref.rec
		if g.Header.Type != record.TypeGrant {
			return failCheck("M-5/grant-invalid")
		}
		if g.Header.GrantCount == 2 {
			// A single refusal of another target is not a positive grant.
			continue
		}
		hasPositive = true
		candidates = append(candidates, g)
	}
	if !hasPositive {
		if unknownReason != "" {
			return unknownCheck(unknownReason, unknownMissing...)
		}
		return failCheck("M-5/no-positive-grant")
	}
	for anc := range h.set {
		ar := it.ByDigest[anc]
		if ar == nil {
			ar = c.getRec(anc)
		}
		if ar != nil && grant.SingleRefusalMatches(ar, act) {
			return failCheck("M-5/single-refusal")
		}
	}
	mismatchReason := ""
	passAny := false
	insideReason := ""
	outsideReason := ""
	unknownAny := unknownReason != ""
	for _, g := range candidates {
		ma := grant.MatchesAct(g, act)
		if ma.Status == grant.Unknown {
			if !unknownAny {
				unknownReason = "M-5/" + ma.Reason
			}
			unknownAny = true
			unknownMissing = append(unknownMissing, g.Digest())
			continue
		}
		if ma.Status != grant.Pass {
			// A positive grant for another scope, target or party is not a match.
			continue
		}
		uses := c.grantUses(it, g, r, true)
		ag := act
		q := c.grantQuery(&ag, r.Digest(), h.set, uses)
		sr := grant.Standing(g, q)
		switch sr.Status {
		case grant.Pass:
			passAny = true
		case grant.Mismatch:
			if mismatchReason == "" {
				mismatchReason = "M-5/" + sr.Reason
			}
		case grant.Fail:
			if sr.Outside {
				if outsideReason == "" {
					outsideReason = "M-5/" + sr.Reason
				}
			} else if insideReason == "" {
				insideReason = "M-5/" + sr.Reason
			}
		default:
			if !unknownAny {
				unknownReason = "M-5/" + sr.Reason
			}
			unknownAny = true
			unknownMissing = append(unknownMissing, g.Digest())
		}
	}
	if mismatchReason != "" {
		return CheckResult{Value: "fail", Reason: mismatchReason, Mismatch: true}
	}
	if passAny {
		return passCheck()
	}
	if unknownAny {
		return unknownCheck(unknownReason, unknownMissing...)
	}
	if insideReason != "" {
		return failCheck(insideReason)
	}
	if outsideReason != "" {
		return CheckResult{Value: "fail", Reason: outsideReason, Outside: true}
	}
	return failCheck("M-5/no-positive-grant")
}

func (c *checker) checkM6(it *ItemState, acc *AcceptanceState, local bool) CheckResult {
	r := acc.Rec
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-6/offer-missing", r.Header.OfferDigest)
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer {
		return failCheck("M-6/offer-invalid")
	}
	h := c.histOfItem(it, r.Digest())
	verdicts := it.VerdictLocal
	if !local {
		verdicts = it.VerdictFinal
	}
	for anc := range h.set {
		if anc == r.Digest() {
			continue
		}
		ar := it.ByDigest[anc]
		if ar == nil {
			continue
		}
		switch ar.Header.Type {
		case record.TypeRefusal, record.TypeRelease:
			if ar.Header.OfferDigest != r.Header.OfferDigest {
				continue
			}
			vr := c.evalValidity(it, anc, local)
			if vr.State == Valid {
				return failCheck("M-6/offer-closed")
			}
			if vr.State == Unknown {
				return unknownCheck("M-6/offer-state-undetermined", vr.Missing...)
			}
		case record.TypeAcceptance:
			if ar.Header.OfferDigest != r.Header.OfferDigest {
				continue
			}
			v := verdicts[anc]
			if v == "accepted" || v == "mismatch" {
				return failCheck("M-6/already-accepted")
			}
			if v == "pending" || v == "" {
				vr := c.evalValidity(it, anc, local)
				if vr.State == Unknown || v == "pending" {
					return unknownCheck("M-6/other-acceptance-undetermined")
				}
			}
		case record.TypeClosure:
			vr := c.evalValidity(it, anc, local)
			if vr.State == Valid {
				return failCheck("M-6/closed")
			}
			if vr.State == Unknown {
				return unknownCheck("M-6/closure-undetermined", vr.Missing...)
			}
		}
	}
	return passCheck()
}

func (c *checker) checkM8(it *ItemState, acc *AcceptanceState) CheckResult {
	r := acc.Rec
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-8/offer-missing", r.Header.OfferDigest)
	}
	offer := ref.rec
	if r.Header.Roster.Kind == 2 {
		return unknownCheck("M-8/roster-unsupported")
	}
	if offer.Payload == nil {
		return unknownCheck("M-8/body-missing", offer.Header.Body)
	}
	ob, ok := offer.Payload.(*record.OfferBody)
	if !ok {
		return unknownCheck("M-8/body-missing")
	}
	if r.Header.Roster.Kind == 1 {
		return c.checkM8Roster(it, r, offer, ob)
	}
	if ob.OfferTerms == nil {
		return failCheck("M-8/offer-terms-missing")
	}
	// No-roster branch: offering floor G1, accepting floor max(G1, D(X)) with
	// X from the offer-terms exposed and disclosed levels.
	maxLevel := byte(0)
	for _, e := range ob.OfferTerms.Exposed {
		if e.Level > maxLevel {
			maxLevel = e.Level
		}
	}
	for _, d := range ob.OfferTerms.Limits.Disclosure {
		if d.Level > maxLevel {
			maxLevel = d.Level
		}
	}
	var results []CheckResult
	results = append(results, gradeCheck(c.gradeEvidence(offer, offer.Header.Signer, 1, 0)))
	results = append(results, gradeCheck(c.gradeEvidence(r, r.Header.Signer, 1, int(maxLevel))))
	return combineChecks(results)
}

func gradeCheck(gr gradeResult) CheckResult {
	switch gr.status {
	case rPass:
		return passCheck()
	case rFail:
		return failCheck("M-8/" + gr.reason)
	default:
		return unknownCheck("M-8/"+gr.reason, gr.missing...)
	}
}

// checkM8Roster is A5: offering floor F at the offer, accepting floor max(F, D)
// at the acceptance where X gives D.
func (c *checker) checkM8Roster(it *ItemState, r *record.Record, offer *record.Record, ob *record.OfferBody) CheckResult {
	if r.Payload == nil {
		return unknownCheck("M-8/body-missing", r.Header.Body)
	}
	ab, ok := r.Payload.(*record.AcceptanceBody)
	if !ok {
		return unknownCheck("M-8/body-missing", r.Header.Body)
	}
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return unknownCheck("M-8/terms-missing")
	}
	if ob.Stage >= uint64(len(terms.Stages)) {
		return failCheck("M-8/stage-range")
	}
	F := int(terms.Stages[ob.Stage].Floor)
	var results []CheckResult
	results = append(results, gradeCheck(c.gradeEvidence(offer, offer.Header.Signer, F, 0)))
	X := c.dataExposureLevel(it, offer, r, ab, terms)
	results = append(results, gradeCheck(c.gradeEvidence(r, r.Header.Signer, F, int(X))))
	return combineChecks(results)
}

func combineChecks(rs []CheckResult) CheckResult {
	var mismatch, inside, outside, unknown *CheckResult
	for i := range rs {
		ch := &rs[i]
		switch ch.Value {
		case "fail":
			if ch.Mismatch {
				if mismatch == nil {
					mismatch = ch
				}
			} else if !ch.Outside {
				if inside == nil {
					inside = ch
				}
			} else if outside == nil {
				outside = ch
			}
		case "unknown":
			if unknown == nil {
				unknown = ch
			}
		}
	}
	switch {
	case mismatch != nil:
		return *mismatch
	case inside != nil:
		return *inside
	case outside != nil:
		return *outside
	case unknown != nil:
		return *unknown
	}
	return passCheck()
}

func verdictFromChecks(checks []CheckResult, local bool, reliance bool, fork bool, m7 CheckResult) (string, int) {
	outsideFail := false
	insideFail := false
	anyUnknown := false
	anyMismatch := false
	for i, ch := range checks {
		if i == 6 {
			continue
		}
		if ch.Mismatch {
			anyMismatch = true
		}
		switch ch.Value {
		case "fail":
			if ch.Outside {
				outsideFail = true
			} else {
				insideFail = true
			}
		case "unknown":
			anyUnknown = true
		}
	}
	if !local {
		switch m7.Value {
		case "fail", "unavailable", "deferred", "pass":
		default:
			anyUnknown = true
		}
		if m7.Value == "unavailable" {
			anyUnknown = true
		}
	}
	if anyMismatch || (reliance && outsideFail) || (!local && m7.Value == "fail") || fork {
		return "mismatch", 3
	}
	if insideFail {
		return "rejected", 0
	}
	if anyUnknown || outsideFail {
		return "pending", 0
	}
	return "accepted", 0
}

// checkM7Result is implemented in m7.go.
func (c *checker) m7ForAcceptance(it *ItemState, acc *AcceptanceState) CheckResult {
	return c.evalM7(it, acc)
}
