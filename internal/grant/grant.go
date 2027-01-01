// Package grant evaluates grant standing at an act's position (DESIGN.md 5.2)
// within the M1 limits: only own-source standing grants without lifetime and
// without a relevant withdrawal are evaluated. Everything else is unknown with
// an explicit reason, never a pass.
package grant

import (
	"github.com/mmini-bot/taskchain/internal/record"
)

// Status is a three-valued result.
type Status int

const (
	Pass Status = iota
	Fail
	Unknown
)

// Result carries a status and a slug naming the reason when not Pass.
type Result struct {
	Status Status
	Reason string
}

// BindingCheck verifies that a binding record meets G1 for key.
type BindingCheck func(key [32]byte, bindingDigest [32]byte) Result

// Query is the evidence available at an act's position.
type Query struct {
	// AllHeldWithdrawals holds every withdrawal record held in the bundle or
	// trust evidence.
	AllHeldWithdrawals []*record.Record
	// ActHistory reports whether a digest is in the act's declared history.
	ActHistory map[[32]byte]bool
	// HistoryOf returns the declared history of a record, if held.
	HistoryOf func(digest [32]byte) (map[[32]byte]bool, bool)
	// ActDigest is the digest of the act record.
	ActDigest [32]byte
	// Exposed is the offer's exposed data list (needed for "own" and read acts).
	Exposed []record.Exposed
	// Binding checks the granter's binding.
	Binding BindingCheck
	// Act, when set, lets Standing evaluate the "Own" condition.
	Act *Act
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

// Standing evaluates DESIGN 5.2 standing for a grant at the act's position
// under M1 restrictions. Scope matching is separate (MatchesAct).
func Standing(rec *record.Record, q Query) Result {
	if rec == nil || rec.Header.Type != record.TypeGrant {
		return Result{Status: Unknown, Reason: "grant-missing"}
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
	_ = gb
	// M1 restrictions: unsupported authorisation features are unknown.
	if rec.Header.GrantSource != ([32]byte{}) {
		return Result{Status: Unknown, Reason: "unsupported-m2-derived-source"}
	}
	if rec.Header.Lifetime.Kind != 0 || rec.Header.Lifetime.Clock != nil || rec.Header.Lifetime.Point != nil {
		return Result{Status: Unknown, Reason: "unsupported-before-m2-lifetime"}
	}
	if rec.Header.GrantCount == 1 || rec.Header.GrantCount == 2 {
		return Result{Status: Unknown, Reason: "unsupported-m2-single-count"}
	}
	if rec.Header.GrantCount != 3 {
		return Result{Status: Unknown, Reason: "unsupported-before-m2"}
	}

	// Withdrawals: M1 evaluates only grants with no relevant withdrawal; a
	// relevant withdrawal held in the bundle or trust makes standing unknown
	// (M-5 unknown) rather than a pass. A withdrawal whose own declared
	// history holds the act has no effect.
	withdrawalUnknown := ""
	for _, wd := range q.AllHeldWithdrawals {
		if wd == nil || wd.Header.Type != record.TypeWithdrawal || wd.Header.Grant != rec.Digest() {
			continue
		}
		wdg := wd.Digest()
		// A withdrawal whose own declared history holds the act has no effect.
		if q.HistoryOf != nil {
			if h, ok := q.HistoryOf(wdg); ok && q.ActDigest != ([32]byte{}) && h[q.ActDigest] {
				continue
			}
		}
		if q.ActHistory != nil && q.ActHistory[wdg] {
			if withdrawalUnknown == "" {
				withdrawalUnknown = "unsupported-before-m2-withdrawal"
			}
			continue
		}
		if withdrawalUnknown == "" {
			withdrawalUnknown = "unsupported-before-m2-withdrawal"
		}
	}
	if withdrawalUnknown != "" {
		return Result{Status: Unknown, Reason: withdrawalUnknown}
	}

	// Own: the granter issued the offer and the exposed data is L0 or L1.
	if q.Act != nil {
		if own := Own(rec.Header.Signer, q.Act.OfferSigner, q.Act.Exposed); own.Status != Pass {
			return own
		}
	} else {
		return Result{Status: Unknown, Reason: "own-unavailable"}
	}
	if q.Binding != nil {
		br := q.Binding(rec.Header.Signer, rec.Header.Binding)
		if br.Status != Pass {
			return br
		}
	} else {
		return Result{Status: Unknown, Reason: "binding-check-unavailable"}
	}
	return Result{Status: Pass}
}

// Own checks the "Own" definition of 5.2: the granter issued the offer and
// every exposed data entry is L0 or L1.
func Own(granter, offerSigner [32]byte, exposed []record.Exposed) Result {
	if granter != offerSigner {
		return Result{Status: Unknown, Reason: "not-own-granter"}
	}
	for _, e := range exposed {
		if e.Level > 1 {
			return Result{Status: Unknown, Reason: "not-own-data-level"}
		}
	}
	return Result{Status: Pass}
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
// bars the act. M2 evaluates the refusal itself; M1 only needs to detect its
// presence so M-5 becomes unknown rather than passing.
func SingleRefusalMatches(rec *record.Record, act Act) bool {
	if rec == nil || rec.Header.Type != record.TypeGrant || rec.Header.GrantCount != 2 {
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
