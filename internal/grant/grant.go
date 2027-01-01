// Package grant evaluates grant standing at an act's position (DESIGN.md 5.2).
// It implements own and derived sources, withdrawals in all three positions,
// single allow consumption, single refusals, reader placed lifetimes, and keeps
// unknown standing unknown: never a pass.
package grant

import (
	"github.com/mmini-bot/taskchain/internal/record"
)

// Status is a three-valued result, plus Mismatch for unordered single uses.
type Status int

const (
	Pass Status = iota
	Fail
	Unknown
	Mismatch
)

// Result carries a status, a slug naming the reason when not Pass, and whether
// a failure rests only on records outside the act's declared history.
type Result struct {
	Status  Status
	Reason  string
	Outside bool
}

// BindingCheck verifies that a binding record meets G1 for key.
type BindingCheck func(key [32]byte, bindingDigest [32]byte) Result

// Placement is a reader placement statement (trust placements.json).
type Placement struct {
	Clock  string
	Point  string
	Record [32]byte
	Side   string // "before" or "after"
}

// Query is the evidence available at an act's position.
type Query struct {
	// AllHeldWithdrawals holds every withdrawal record held in the bundle or
	// trust evidence.
	AllHeldWithdrawals []*record.Record
	// ActHistory reports whether a digest is in the act's declared history.
	ActHistory map[[32]byte]bool
	// HistoryOf returns the declared history of a record, if held.
	HistoryOf func(digest [32]byte) (map[[32]byte]bool, bool)
	// RecordOf returns a held record by digest, including standing records.
	RecordOf func(digest [32]byte) *record.Record
	// ActDigest is the digest of the act record (zero before acting).
	ActDigest [32]byte
	// Exposed is the offer's exposed data list (needed for "own").
	Exposed []record.Exposed
	// Binding checks the granter's binding.
	Binding BindingCheck
	// Act, when set, lets Standing evaluate the "Own" condition.
	Act *Act
	// Placements are the reader's placement statements for lifetimes.
	Placements []Placement
	// Uses are the digests of other counting acts that match this grant's
	// target and cite it (single allow consumption).
	Uses [][32]byte
}

// Act describes the act a grant must cover.
type Act struct {
	Item        string
	Terms       [32]byte
	Stage       uint64
	Role        string
	Acceptor    [32]byte
	OfferSigner [32]byte
	Exposed     []record.Exposed
}

// IsPositive reports whether the grant is a positive grant (single allow or
// standing). Single refusal is not positive.
func IsPositive(rec *record.Record) bool {
	if rec == nil || rec.Header.Type != record.TypeGrant {
		return false
	}
	return rec.Header.GrantCount == 1 || rec.Header.GrantCount == 3
}

// Standing evaluates DESIGN 5.2 standing for a grant at the act's position.
// Scope matching is separate (MatchesAct).
func Standing(rec *record.Record, q Query) Result {
	return standing(rec, q, map[[32]byte]bool{}, false)
}

func standing(rec *record.Record, q Query, visiting map[[32]byte]bool, fromSource bool) Result {
	if rec == nil {
		return Result{Status: Unknown, Reason: "grant-missing"}
	}
	if rec.Header.Type != record.TypeGrant {
		return Result{Status: Fail, Reason: "not-a-grant"}
	}
	if err := rec.Verify(); err != nil {
		return Result{Status: Fail, Reason: "signature-invalid"}
	}
	if rec.Payload == nil {
		return Result{Status: Unknown, Reason: "body-missing"}
	}
	gb, ok := rec.Payload.(*record.GrantBody)
	if !ok {
		return Result{Status: Unknown, Reason: "body-missing"}
	}
	d := rec.Digest()
	if visiting[d] {
		return Result{Status: Unknown, Reason: "source-cycle"}
	}
	// Withdrawals of this grant: in the act's history fail; one whose own
	// history holds the act has no effect; any other held is a conflicting
	// branch (outside).
	if wr := withdrawalResult(rec, q); wr.Status != Pass {
		return wr
	}
	// Lifetime: "until" is placed only by reader placement statements.
	if lr := lifetimeResult(rec.Header.Lifetime, q); lr.Status != Pass {
		return lr
	}
	if rec.Header.GrantSource == ([32]byte{}) {
		if q.Act == nil {
			return Result{Status: Unknown, Reason: "own-unavailable"}
		}
		if fromSource {
			// A source grant is grounded when either its granter or its
			// grantee is the signer of the derived grant now acting; data
			// still has to be the issuer's own (L0 or L1).
			if rec.Header.Signer != q.Act.OfferSigner && rec.Header.Grantee != q.Act.OfferSigner {
				return Result{Status: Fail, Reason: "not-own-granter"}
			}
			for _, e := range q.Act.Exposed {
				if e.Level > 1 {
					return Result{Status: Fail, Reason: "not-own-data-level"}
				}
			}
		} else if own := Own(rec.Header.Signer, q.Act.OfferSigner, q.Act.Exposed); own.Status != Pass {
			return own
		}
	} else {
		var src *record.Record
		if q.RecordOf != nil {
			src = q.RecordOf(rec.Header.GrantSource)
		}
		if src == nil {
			return Result{Status: Unknown, Reason: "source-missing"}
		}
		if src.Header.Type != record.TypeGrant {
			return Result{Status: Fail, Reason: "source-invalid"}
		}
		if src.Payload == nil {
			return Result{Status: Unknown, Reason: "body-missing"}
		}
		sgb, ok := src.Payload.(*record.GrantBody)
		if !ok {
			return Result{Status: Unknown, Reason: "body-missing"}
		}
		if rec.Header.Signer != src.Header.Signer && rec.Header.Signer != src.Header.Grantee {
			return Result{Status: Fail, Reason: "source-signer-unauthorised"}
		}
		if !scopeCovers(sgb.Scope, gb.Scope) {
			return Result{Status: Fail, Reason: "source-scope-broadened"}
		}
		visiting[d] = true
		sr := standing(src, q, visiting, true)
		delete(visiting, d)
		if sr.Status != Pass {
			return sr
		}
	}
	if q.Binding != nil {
		br := q.Binding(rec.Header.Signer, rec.Header.Binding)
		if br.Status != Pass {
			return br
		}
	} else {
		return Result{Status: Unknown, Reason: "binding-check-unavailable"}
	}
	switch rec.Header.GrantCount {
	case 3:
		return Result{Status: Pass}
	case 1:
		if gb.Target == nil {
			return Result{Status: Fail, Reason: "target-missing"}
		}
		return singleAllowResult(d, q)
	case 2:
		return Result{Status: Fail, Reason: "not-positive"}
	default:
		return Result{Status: Unknown, Reason: "invalid-count"}
	}
}

func withdrawalResult(rec *record.Record, q Query) Result {
	grantDigest := rec.Digest()
	// In the act's history: fail, whatever else is held.
	var conflicts []*record.Record
	for _, wd := range q.AllHeldWithdrawals {
		if wd == nil || wd.Header.Type != record.TypeWithdrawal || wd.Header.Grant != grantDigest {
			continue
		}
		if wd.Verify() != nil || wd.Header.Signer != rec.Header.Signer {
			continue
		}
		wdg := wd.Digest()
		if q.ActHistory != nil && q.ActHistory[wdg] {
			return Result{Status: Fail, Reason: "withdrawn"}
		}
		// One whose own history holds the act has no effect.
		if q.HistoryOf != nil && q.ActDigest != ([32]byte{}) {
			if h, ok := q.HistoryOf(wdg); ok && h != nil && h[q.ActDigest] {
				continue
			}
		}
		conflicts = append(conflicts, wd)
	}
	if len(conflicts) > 0 {
		return Result{Status: Fail, Reason: "withdrawal-conflict", Outside: true}
	}
	return Result{Status: Pass}
}

func lifetimeResult(lt record.Lifetime, q Query) Result {
	if lt.Kind == 0 {
		if lt.Clock == nil && lt.Point == nil {
			return Result{Status: Pass}
		}
		return Result{Status: Unknown, Reason: "lifetime-unplaced"}
	}
	if lt.Kind != 1 {
		return Result{Status: Unknown, Reason: "lifetime-unplaced"}
	}
	sawBefore := false
	sawAfter := false
	for _, p := range q.Placements {
		if p.Record != q.ActDigest || q.ActDigest == ([32]byte{}) {
			continue
		}
		if lt.Clock != nil && p.Clock != *lt.Clock {
			continue
		}
		if lt.Point != nil && p.Point != *lt.Point {
			continue
		}
		if len(p.Side) == 0 {
			continue
		}
		switch p.Side[0] {
		case 'b':
			sawBefore = true
		case 'a':
			sawAfter = true
		}
	}
	if sawBefore && sawAfter {
		return Result{Status: Unknown, Reason: "placement-conflict"}
	}
	if sawAfter {
		return Result{Status: Fail, Reason: "lifetime-expired"}
	}
	if sawBefore {
		return Result{Status: Pass}
	}
	return Result{Status: Unknown, Reason: "lifetime-not-placed"}
}

func singleAllowResult(grantDigest [32]byte, q Query) Result {
	if len(q.Uses) == 0 {
		return Result{Status: Pass}
	}
	sawUse := false
	for _, use := range q.Uses {
		if use == ([32]byte{}) || use == q.ActDigest {
			continue
		}
		sawUse = true
		// Before acting (no act record yet): any existing use consumed it.
		if q.ActDigest == ([32]byte{}) {
			return Result{Status: Fail, Reason: "single-use-consumed"}
		}
		// The act's history holds this use: a later citation fails.
		if q.ActHistory != nil && q.ActHistory[use] {
			return Result{Status: Fail, Reason: "single-use-consumed"}
		}
		if q.HistoryOf == nil {
			return Result{Status: Unknown, Reason: "use-history-missing"}
		}
		hist, ok := q.HistoryOf(use)
		if !ok || hist == nil {
			return Result{Status: Unknown, Reason: "use-history-missing"}
		}
		if hist[q.ActDigest] {
			// The other use holds this act: this act is first.
			continue
		}
		return Result{Status: Mismatch, Reason: "single-use-unordered"}
	}
	if !sawUse {
		return Result{Status: Pass}
	}
	return Result{Status: Pass}
}

// Own checks the "Own" definition of 5.2: the granter issued the offer and
// every exposed data entry is L0 or L1.
func Own(granter, offerSigner [32]byte, exposed []record.Exposed) Result {
	if granter != offerSigner {
		return Result{Status: Fail, Reason: "not-own-granter"}
	}
	for _, e := range exposed {
		if e.Level > 1 {
			return Result{Status: Fail, Reason: "not-own-data-level"}
		}
	}
	return Result{Status: Pass}
}

func scopeCovers(src, dst record.Scope) bool {
	if dst.Item != src.Item || dst.Terms != src.Terms {
		return false
	}
	srcData := map[[32]byte]bool{}
	for _, d := range src.Data {
		srcData[d] = true
	}
	for _, d := range dst.Data {
		if !srcData[d] {
			return false
		}
	}
	for _, da := range dst.Acts {
		covered := false
		for _, sa := range src.Acts {
			if actCovers(sa, da) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func actCovers(src, dst record.GrantAct) bool {
	if src.Act != dst.Act {
		return false
	}
	switch src.Act {
	case 1:
		if src.Role == nil {
			return true
		}
		if dst.Role == nil {
			return false
		}
		return *src.Role == *dst.Role
	case 2:
		var sl, dl byte
		if src.Level != nil {
			sl = *src.Level
		}
		if dst.Level != nil {
			dl = *dst.Level
		}
		return sl >= dl
	}
	return false
}

// MatchesAct reports whether a grant covers the act: item, terms, stage role
// acceptance and a read act covering every exposed datum at its level.
func MatchesAct(rec *record.Record, act Act) Result {
	if rec == nil || rec.Header.Type != record.TypeGrant {
		return Result{Status: Fail, Reason: "not-a-grant"}
	}
	if rec.Payload == nil {
		return Result{Status: Unknown, Reason: "body-missing"}
	}
	gb, ok := rec.Payload.(*record.GrantBody)
	if !ok {
		return Result{Status: Unknown, Reason: "body-missing"}
	}
	if rec.Header.Signer != act.OfferSigner || rec.Header.Grantee != act.Acceptor {
		return Result{Status: Fail, Reason: "wrong-parties"}
	}
	if gb.Scope.Item != act.Item || gb.Scope.Terms != act.Terms {
		return Result{Status: Fail, Reason: "wrong-scope"}
	}
	if rec.Header.GrantCount == 1 {
		// A single allow target names the act.
		if gb.Target == nil {
			return Result{Status: Fail, Reason: "target-missing"}
		}
		if gb.Target.Item != act.Item || gb.Target.Terms != act.Terms ||
			gb.Target.Stage != act.Stage || gb.Target.Act != 1 || gb.Target.Key != act.Acceptor {
			return Result{Status: Fail, Reason: "wrong-target"}
		}
	}
	if gb.Target != nil {
		if gb.Target.Item != act.Item || gb.Target.Terms != act.Terms ||
			gb.Target.Stage != act.Stage || gb.Target.Act != 1 || gb.Target.Key != act.Acceptor {
			return Result{Status: Fail, Reason: "wrong-target"}
		}
	}
	acceptCovers := false
	for _, a := range gb.Scope.Acts {
		if a.Act == 1 && (a.Role == nil || *a.Role == act.Role) {
			acceptCovers = true
		}
	}
	if !acceptCovers {
		return Result{Status: Fail, Reason: "role-not-covered"}
	}
	dataSet := map[[32]byte]bool{}
	for _, d := range gb.Scope.Data {
		dataSet[d] = true
	}
	for _, e := range act.Exposed {
		if !dataSet[e.Data] {
			return Result{Status: Fail, Reason: "data-not-covered"}
		}
		covered := false
		for _, a := range gb.Scope.Acts {
			if a.Act == 2 && a.Level != nil && *a.Level >= e.Level {
				covered = true
			}
		}
		if !covered {
			return Result{Status: Fail, Reason: "read-level-not-covered"}
		}
	}
	return Result{Status: Pass}
}

// SingleRefusalMatches reports whether rec is a single refusal whose target
// bars the act. The refusal's signature must verify.
func SingleRefusalMatches(rec *record.Record, act Act) bool {
	if rec == nil || rec.Header.Type != record.TypeGrant || rec.Header.GrantCount != 2 {
		return false
	}
	if rec.Verify() != nil {
		return false
	}
	if rec.Payload == nil {
		return false
	}
	gb, ok := rec.Payload.(*record.GrantBody)
	if !ok || gb.Target == nil {
		return false
	}
	t := gb.Target
	if t.Item != act.Item || t.Terms != act.Terms || t.Stage != act.Stage || t.Act != 1 || t.Key != act.Acceptor {
		return false
	}
	return true
}
