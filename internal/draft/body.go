package draft

import (
	"fmt"

	"github.com/mmini-bot/taskchain/internal/record"
)

func parseBody(typ record.Type, m map[string]any) (any, error) {
	switch typ {
	case record.TypeOrigin:
		return parseOriginBody(m)
	case record.TypeOffer:
		return parseOfferBody(m)
	case record.TypeAcceptance:
		return parseAcceptanceBody(m)
	case record.TypeRefusal, record.TypeReleaseRequest, record.TypeRelease:
		return parseReasonBody(m, typ)
	case record.TypeCompletion:
		return parseCompletionBody(m)
	case record.TypeReport:
		return parseReportBody(m)
	case record.TypeClosure:
		return parseClosureBody(m)
	case record.TypeBinding:
		return parseBindingBody(m)
	case record.TypeGrant:
		return parseGrantBody(m)
	case record.TypeWithdrawal:
		return parseWithdrawalBody(m)
	case record.TypeAssertion:
		return parseAssertionBody(m)
	case record.TypeRoster:
		return parseRosterBody(m)
	}
	return nil, errAt("F11", "type", "unknown record type %d", typ)
}

func parseOriginBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "terms"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	tv, err := reqObj(m, "terms", "body")
	if err != nil {
		return nil, err
	}
	terms, err := parseTermsValue(tv, "body.terms")
	if err != nil {
		return nil, err
	}
	return &record.OriginBody{Salt: salt, Terms: terms}, nil
}

func parseOfferBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "stage", "role", "offer-terms", "grants", "window"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	stage, err := reqUint(m, "stage", "body", 0, maxUint)
	if err != nil {
		return nil, err
	}
	role, err := reqStr(m, "role", "body")
	if err != nil {
		return nil, err
	}
	b := &record.OfferBody{Salt: salt, Stage: stage, Role: role}
	if ov, set, err := optObj(m, "offer-terms", "body"); err != nil {
		return nil, err
	} else if set {
		ot, err := parseOfferTermsValue(ov, "body.offer-terms")
		if err != nil {
			return nil, err
		}
		b.OfferTerms = &ot
	}
	ga, err := reqArr(m, "grants", "body")
	if err != nil {
		return nil, err
	}
	grants := make([][32]byte, 0, len(ga))
	for i, e := range ga {
		dg, err := toDigest(e, fmt.Sprintf("body.grants[%d]", i))
		if err != nil {
			return nil, err
		}
		grants = append(grants, dg)
	}
	b.Grants = grants
	if wv, set, err := optObj(m, "window", "body"); err != nil {
		return nil, err
	} else if set {
		wp := "body.window"
		if err := checkKeys(wv, wp, "clock", "point"); err != nil {
			return nil, err
		}
		clock, err := reqStr(wv, "clock", wp)
		if err != nil {
			return nil, err
		}
		point, err := reqStr(wv, "point", wp)
		if err != nil {
			return nil, err
		}
		b.Window = &record.Window{Clock: clock, Point: point}
	}
	return b, nil
}

func parseAcceptanceConditions(v any, path string) ([]record.AcceptanceCondition, error) {
	arr, err := toArray(v, path)
	if err != nil {
		return nil, err
	}
	out := make([]record.AcceptanceCondition, 0, len(arr))
	for i, e := range arr {
		p := fmt.Sprintf("%s[%d]", path, i)
		m, err := toMap(e, p)
		if err != nil {
			return nil, err
		}
		if err := checkKeys(m, p, "name", "value", "mark", "evidence"); err != nil {
			return nil, err
		}
		name, err := reqStr(m, "name", p)
		if err != nil {
			return nil, err
		}
		val, err := reqBytes(m, "value", p)
		if err != nil {
			return nil, err
		}
		mark, err := reqEnum(m, "mark", p, 1, 3)
		if err != nil {
			return nil, err
		}
		cond := record.AcceptanceCondition{Name: name, Value: val, Mark: mark}
		if ev, set, err := optDigest(m, "evidence", p); err != nil {
			return nil, err
		} else if set {
			ee := ev
			cond.Evidence = &ee
		}
		out = append(out, cond)
	}
	return out, nil
}

func parseAcceptanceBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "role", "conditions", "permission", "claim", "offer-terms", "checking", "synthesis"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	role, err := reqStr(m, "role", "body")
	if err != nil {
		return nil, err
	}
	cv, err := reqArr(m, "conditions", "body")
	if err != nil {
		return nil, err
	}
	conds, err := parseAcceptanceConditions(cv, "body.conditions")
	if err != nil {
		return nil, err
	}
	pp := "body.permission"
	pm, err := reqObj(m, "permission", "body")
	if err != nil {
		return nil, err
	}
	if err := checkKeys(pm, pp, "source", "grants"); err != nil {
		return nil, err
	}
	source, err := reqEnum(pm, "source", pp, 1, 3)
	if err != nil {
		return nil, err
	}
	ga, err := reqArr(pm, "grants", pp)
	if err != nil {
		return nil, err
	}
	grants := make([][32]byte, 0, len(ga))
	for i, e := range ga {
		dg, err := toDigest(e, fmt.Sprintf("%s.grants[%d]", pp, i))
		if err != nil {
			return nil, err
		}
		grants = append(grants, dg)
	}
	b := &record.AcceptanceBody{
		Salt: salt, Role: role, Conditions: conds,
		Permission: record.Permission{Source: source, Grants: grants},
	}
	if cv, set, err := optObj(m, "claim", "body"); err != nil {
		return nil, err
	} else if set {
		cp := "body.claim"
		if err := checkKeys(cv, cp, "role", "conditions", "kind", "origin", "controllers"); err != nil {
			return nil, err
		}
		crole, err := reqStr(cv, "role", cp)
		if err != nil {
			return nil, err
		}
		ca, err := reqArr(cv, "conditions", cp)
		if err != nil {
			return nil, err
		}
		cconds, err := parseAcceptanceConditions(ca, cp+".conditions")
		if err != nil {
			return nil, err
		}
		ckind, err := reqEnum(cv, "kind", cp, 0, 2)
		if err != nil {
			return nil, err
		}
		claim := &record.Claim{Role: crole, Conditions: cconds, Kind: ckind}
		if v, set, err := optBytes(cv, "origin", cp); err != nil {
			return nil, err
		} else if set {
			claim.Origin = v
		}
		if v, set, err := optBytes(cv, "controllers", cp); err != nil {
			return nil, err
		} else if set {
			claim.Controllers = v
		}
		b.Claim = claim
	}
	if dg, set, err := optDigest(m, "offer-terms", "body"); err != nil {
		return nil, err
	} else if set {
		dd := dg
		b.OfferTerms = &dd
	}
	if ck, set, err := optEnum(m, "checking", "body", 1, 1); err != nil {
		return nil, err
	} else if set {
		cc := ck
		b.Checking = &cc
	}
	if v, set, err := optBytes(m, "synthesis", "body"); err != nil {
		return nil, err
	} else if set {
		b.Synthesis = v
	}
	return b, nil
}

func parseReasonBody(m map[string]any, typ record.Type) (any, error) {
	if err := checkKeys(m, "body", "salt", "reason"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	b := &record.ReasonBody{Salt: salt}
	if v, set, err := optBytes(m, "reason", "body"); err != nil {
		return nil, err
	} else if set {
		b.Reason = v
	}
	return b, nil
}

func parseCompletionBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "result", "criteria"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	result, err := reqDigest(m, "result", "body")
	if err != nil {
		return nil, err
	}
	ca, err := reqArr(m, "criteria", "body")
	if err != nil {
		return nil, err
	}
	crit := make([]string, 0, len(ca))
	for i, e := range ca {
		s, err := toString(e, fmt.Sprintf("body.criteria[%d]", i))
		if err != nil {
			return nil, err
		}
		crit = append(crit, s)
	}
	return &record.CompletionBody{Salt: salt, Result: result, Criteria: crit}, nil
}

func parseReportBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "text", "refs"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	b := &record.ReportBody{Salt: salt}
	if v, set, err := optBytes(m, "text", "body"); err != nil {
		return nil, err
	} else if set {
		b.Text = v
	}
	if ra, set, err := optArr(m, "refs", "body"); err != nil {
		return nil, err
	} else if set {
		refs := make([][32]byte, 0, len(ra))
		for i, e := range ra {
			dg, err := toDigest(e, fmt.Sprintf("body.refs[%d]", i))
			if err != nil {
				return nil, err
			}
			refs = append(refs, dg)
		}
		b.Refs = refs
	}
	return b, nil
}

func parseClosureBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "note"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	b := &record.ClosureBody{Salt: salt}
	if v, set, err := optBytes(m, "note", "body"); err != nil {
		return nil, err
	} else if set {
		b.Note = v
	}
	return b, nil
}

func parseBindingBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "facts"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	fa, err := reqArr(m, "facts", "body")
	if err != nil {
		return nil, err
	}
	if len(fa) != 6 {
		return nil, errAt("F11", "body.facts", "binding facts must list exactly 6 entries, got %d", len(fa))
	}
	facts := make([]record.Fact, 0, 6)
	for i, e := range fa {
		p := fmt.Sprintf("body.facts[%d]", i)
		fm, err := toMap(e, p)
		if err != nil {
			return nil, err
		}
		if err := checkKeys(fm, p, "value", "mark", "evidence"); err != nil {
			return nil, err
		}
		mark, err := reqEnum(fm, "mark", p, 1, 3)
		if err != nil {
			return nil, err
		}
		fact := record.Fact{Mark: mark}
		if val, set, err := optBytes(fm, "value", p); err != nil {
			return nil, err
		} else if set {
			fact.Value = val
		}
		if ev, set, err := optDigest(fm, "evidence", p); err != nil {
			return nil, err
		} else if set {
			ee := ev
			fact.Evidence = &ee
		}
		facts = append(facts, fact)
	}
	return &record.BindingBody{Salt: salt, Facts: facts}, nil
}

func parseGrantBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "scope", "target"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	sp := "body.scope"
	sm, err := reqObj(m, "scope", "body")
	if err != nil {
		return nil, err
	}
	if err := checkKeys(sm, sp, "item", "terms", "acts", "data"); err != nil {
		return nil, err
	}
	item, err := reqStr(sm, "item", sp)
	if err != nil {
		return nil, err
	}
	terms, err := reqDigest(sm, "terms", sp)
	if err != nil {
		return nil, err
	}
	aa, err := reqArr(sm, "acts", sp)
	if err != nil {
		return nil, err
	}
	acts := make([]record.GrantAct, 0, len(aa))
	for i, e := range aa {
		p := fmt.Sprintf("%s.acts[%d]", sp, i)
		am, err := toMap(e, p)
		if err != nil {
			return nil, err
		}
		if err := checkKeys(am, p, "act", "role", "level"); err != nil {
			return nil, err
		}
		act, err := reqEnum(am, "act", p, 1, 2)
		if err != nil {
			return nil, err
		}
		ga := record.GrantAct{Act: act}
		if r, set, err := optStr(am, "role", p); err != nil {
			return nil, err
		} else if set {
			rr := r
			ga.Role = &rr
		}
		if lv, set, err := optEnum(am, "level", p, 0, 3); err != nil {
			return nil, err
		} else if set {
			ll := lv
			ga.Level = &ll
		}
		acts = append(acts, ga)
	}
	da, err := reqArr(sm, "data", sp)
	if err != nil {
		return nil, err
	}
	data := make([][32]byte, 0, len(da))
	for i, e := range da {
		dg, err := toDigest(e, fmt.Sprintf("%s.data[%d]", sp, i))
		if err != nil {
			return nil, err
		}
		data = append(data, dg)
	}
	b := &record.GrantBody{
		Salt: salt,
		Scope: record.Scope{
			Item: item, Terms: terms, Acts: acts, Data: data,
		},
	}
	if tv, set, err := optObj(m, "target", "body"); err != nil {
		return nil, err
	} else if set {
		tp := "body.target"
		if err := checkKeys(tv, tp, "item", "terms", "stage", "act", "key"); err != nil {
			return nil, err
		}
		titem, err := reqStr(tv, "item", tp)
		if err != nil {
			return nil, err
		}
		tterms, err := reqDigest(tv, "terms", tp)
		if err != nil {
			return nil, err
		}
		tstage, err := reqUint(tv, "stage", tp, 0, maxUint)
		if err != nil {
			return nil, err
		}
		tact, err := reqEnum(tv, "act", tp, 1, 2)
		if err != nil {
			return nil, err
		}
		tkey, err := reqKey(tv, "key", tp)
		if err != nil {
			return nil, err
		}
		b.Target = &record.Target{
			Item: titem, Terms: tterms, Stage: tstage, Act: tact, Key: tkey,
		}
	}
	return b, nil
}

func parseWithdrawalBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "reason"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	b := &record.WithdrawalBody{Salt: salt}
	if v, set, err := optBytes(m, "reason", "body"); err != nil {
		return nil, err
	} else if set {
		b.Reason = v
	}
	return b, nil
}

func parseAssertionBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "freshness"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	b := &record.AssertionBody{Salt: salt}
	if fv, set, err := optObj(m, "freshness", "body"); err != nil {
		return nil, err
	} else if set {
		fp := "body.freshness"
		if err := checkKeys(fv, fp, "clock", "until"); err != nil {
			return nil, err
		}
		clock, err := reqStr(fv, "clock", fp)
		if err != nil {
			return nil, err
		}
		until, err := reqStr(fv, "until", fp)
		if err != nil {
			return nil, err
		}
		b.Freshness = &record.Freshness{Clock: clock, Until: until}
	}
	return b, nil
}

func parseRosterBody(m map[string]any) (any, error) {
	if err := checkKeys(m, "body", "salt", "grade", "anchored", "roles", "source", "freshness", "effective"); err != nil {
		return nil, err
	}
	salt, err := parseSalt(m, "body")
	if err != nil {
		return nil, err
	}
	grade, err := reqEnum(m, "grade", "body", 0, 4)
	if err != nil {
		return nil, err
	}
	b := &record.RosterBody{Salt: salt, Grade: grade}
	if an, set, err := optEnum(m, "anchored", "body", 1, 1); err != nil {
		return nil, err
	} else if set {
		aa := an
		b.Anchored = &aa
	}
	ra, err := reqArr(m, "roles", "body")
	if err != nil {
		return nil, err
	}
	roles := make([]record.RosterRole, 0, len(ra))
	for i, e := range ra {
		rp := fmt.Sprintf("body.roles[%d]", i)
		rm, err := toMap(e, rp)
		if err != nil {
			return nil, err
		}
		if err := checkKeys(rm, rp, "role", "level", "conditions"); err != nil {
			return nil, err
		}
		role, err := reqStr(rm, "role", rp)
		if err != nil {
			return nil, err
		}
		level, err := reqEnum(rm, "level", rp, 0, 3)
		if err != nil {
			return nil, err
		}
		ca, err := reqArr(rm, "conditions", rp)
		if err != nil {
			return nil, err
		}
		conds := make([]record.RosterCondition, 0, len(ca))
		for j, ce := range ca {
			cp := fmt.Sprintf("%s.conditions[%d]", rp, j)
			cm, err := toMap(ce, cp)
			if err != nil {
				return nil, err
			}
			if err := checkKeys(cm, cp, "name", "need", "value"); err != nil {
				return nil, err
			}
			name, err := reqStr(cm, "name", cp)
			if err != nil {
				return nil, err
			}
			need, err := reqEnum(cm, "need", cp, 1, 2)
			if err != nil {
				return nil, err
			}
			val, err := reqBytes(cm, "value", cp)
			if err != nil {
				return nil, err
			}
			conds = append(conds, record.RosterCondition{Name: name, Need: need, Value: val})
		}
		roles = append(roles, record.RosterRole{Role: role, Level: level, Conditions: conds})
	}
	b.Roles = roles
	src, err := reqDigest(m, "source", "body")
	if err != nil {
		return nil, err
	}
	b.Source = src
	if fv, set, err := optObj(m, "freshness", "body"); err != nil {
		return nil, err
	} else if set {
		fp := "body.freshness"
		if err := checkKeys(fv, fp, "clock", "until"); err != nil {
			return nil, err
		}
		clock, err := reqStr(fv, "clock", fp)
		if err != nil {
			return nil, err
		}
		until, err := reqStr(fv, "until", fp)
		if err != nil {
			return nil, err
		}
		b.Freshness = &record.Freshness{Clock: clock, Until: until}
	}
	if ev, set, err := optObj(m, "effective", "body"); err != nil {
		return nil, err
	} else if set {
		ep := "body.effective"
		if err := checkKeys(ev, ep, "clock", "point"); err != nil {
			return nil, err
		}
		clock, err := reqStr(ev, "clock", ep)
		if err != nil {
			return nil, err
		}
		point, err := reqStr(ev, "point", ep)
		if err != nil {
			return nil, err
		}
		b.Effective = &record.Effective{Clock: clock, Point: point}
	}
	return b, nil
}
