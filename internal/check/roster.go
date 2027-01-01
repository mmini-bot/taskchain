package check

import (
	"bytes"
	"sort"

	"github.com/mmini-bot/taskchain/internal/grant"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

// Roster entry verification (DESIGN-M3 A3), supported marks (A6) and grade
// evidence (A5).

type rosterStatus int

const (
	rPass rosterStatus = iota
	rFail
	rUnknown
)

type entryResult struct {
	status  rosterStatus
	reason  string
	missing [][32]byte
	outside bool
	rec     *record.Record
	body    *record.RosterBody
	hdr     *record.Header
}

type gradeResult struct {
	status  rosterStatus
	reason  string
	missing [][32]byte
}

type markResult struct {
	status  rosterStatus
	reason  string
	outside bool
	missing [][32]byte
	// condNeed is the need the entry states for a matched condition.
	condNeed byte
}

func rosterTupleEqual(a, b record.Roster) bool {
	return a.Kind == b.Kind && a.Issuer == b.Issuer && a.ID == b.ID &&
		a.Version == b.Version && a.Digest == b.Digest && a.Entry == b.Entry
}

func (c *checker) issuerPinned(key [32]byte) bool {
	for _, is := range c.t.Issuers {
		if is.Key == key {
			return true
		}
	}
	return false
}

func (c *checker) rosterEntriesHeld() []*record.Record {
	var out []*record.Record
	for d, e := range c.t.Rosters {
		if e == nil || e.Record == nil {
			continue
		}
		_ = d
		if e.Record.Header.Type != record.TypeRoster {
			continue
		}
		out = append(out, e.Record)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Digest(), out[j].Digest()
		return bytes.Compare(a[:], b[:]) < 0
	})
	return out
}

func (c *checker) assertionRecords() []*record.Record {
	var out []*record.Record
	for _, e := range c.t.Assertions {
		if e == nil || e.Record == nil || e.Record.Header.Type != record.TypeAssertion {
			continue
		}
		out = append(out, e.Record)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Digest(), out[j].Digest()
		return bytes.Compare(a[:], b[:]) < 0
	})
	return out
}

// authenticateEntry is A3 stage A for one held type 20 record.
func (c *checker) authenticateEntry(r *record.Record) (rosterStatus, string) {
	if r == nil || r.Header.Type != record.TypeRoster || r.Payload == nil {
		return rUnknown, "roster/entry-missing"
	}
	body, ok := r.Payload.(*record.RosterBody)
	if !ok {
		return rUnknown, "roster/entry-missing"
	}
	// Names are unique per entry and per role (A1).
	roles := map[string]bool{}
	for _, role := range body.Roles {
		if roles[role.Role] {
			return rFail, "roster/duplicate-name"
		}
		roles[role.Role] = true
		conds := map[string]bool{}
		for _, cu := range role.Conditions {
			if conds[cu.Name] {
				return rFail, "roster/duplicate-name"
			}
			conds[cu.Name] = true
		}
	}
	if !c.issuerPinned(r.Header.Signer) {
		return rUnknown, "roster/issuer-unpinned"
	}
	if r.Header.Binding != ([32]byte{}) {
		if ref := c.getRef(r.Header.Binding); ref != nil && ref.rec != nil {
			br := c.grantBinding(r.Header.Signer, r.Header.Binding)
			if br.Status == grant.Fail {
				return rFail, "roster/issuer-binding"
			}
		}
	}
	return rPass, ""
}

// entryAuth finds the citer's entry and authenticates it (stage A).
func (c *checker) entryAuth(citer *record.Record, ev *[32]byte) entryResult {
	if citer == nil {
		return entryResult{status: rUnknown, reason: "roster/entry-missing"}
	}
	var named, others []*record.Record
	if ev != nil {
		r := c.getRec(*ev)
		if r == nil || r.Header.Type != record.TypeRoster {
			return entryResult{status: rUnknown, reason: "roster/entry-missing", missing: [][32]byte{*ev}}
		}
		if r.Header.Subject != citer.Header.Signer {
			return entryResult{status: rFail, reason: "roster/subject-differs"}
		}
		named = []*record.Record{r}
	} else {
		if citer.Header.Roster.Kind != 1 {
			return entryResult{status: rUnknown, reason: "roster/entry-missing", missing: [][32]byte{citer.Header.Roster.Digest}}
		}
		for _, r := range c.rosterEntriesHeld() {
			if !rosterTupleEqual(r.Header.Roster, citer.Header.Roster) {
				continue
			}
			if r.Header.Subject == citer.Header.Signer {
				named = append(named, r)
			} else {
				others = append(others, r)
			}
		}
		if len(named) == 0 {
			if len(others) > 0 {
				return entryResult{status: rFail, reason: "roster/subject-differs"}
			}
			return entryResult{status: rUnknown, reason: "roster/entry-missing", missing: [][32]byte{citer.Header.Roster.Digest}}
		}
	}
	var chosen *record.Record
	unknownReason := ""
	for _, r := range named {
		st, reason := c.authenticateEntry(r)
		switch st {
		case rFail:
			return entryResult{status: rFail, reason: reason}
		case rUnknown:
			if unknownReason == "" {
				unknownReason = reason
			}
		case rPass:
			if chosen == nil {
				chosen = r
			} else {
				a, b := r.Digest(), chosen.Digest()
				if bytes.Compare(a[:], b[:]) < 0 {
					chosen = r
				}
			}
		}
	}
	if chosen == nil {
		return entryResult{status: rUnknown, reason: unknownReason}
	}
	body := chosen.Payload.(*record.RosterBody)
	hdr := chosen.Header
	return entryResult{status: rPass, rec: chosen, body: body, hdr: &hdr}
}

func combineEntry(res *entryResult, status rosterStatus, reason string, outside bool, missing [][32]byte) {
	switch status {
	case rPass:
		return
	case rFail:
		if res.status == rFail {
			if res.outside && !outside {
				res.reason = reason
				res.outside = outside
				res.missing = missing
			}
			return
		}
		res.status = rFail
		res.reason = reason
		res.outside = outside
		res.missing = missing
	case rUnknown:
		if res.status == rPass {
			res.status = rUnknown
			res.reason = reason
			res.missing = missing
		}
	}
}

func (c *checker) inCiterHistory(citer *record.Record, d [32]byte) bool {
	if citer == nil {
		return false
	}
	if d == citer.Digest() {
		return true
	}
	h := c.history(citer.Digest(), nil)
	return h != nil && h.set[d]
}

// placementOrder reports rules from A3: the citer is after a point when it or
// any record in its history is placed after it; before only when the citer
// itself is placed before it.
func (c *checker) placementOrder(citer *record.Record, clock, point string) (after, before bool) {
	if citer == nil {
		return false, false
	}
	for _, p := range c.t.Placements {
		if p.Clock != clock || p.Point != point {
			continue
		}
		if p.Side == "after" && c.inCiterHistory(citer, p.Record) {
			after = true
		}
		if p.Side == "before" && p.Record == citer.Digest() {
			before = true
		}
	}
	return after, before
}

func (c *checker) freshnessResult(citer *record.Record, clock, until string) entryResult {
	after, before := c.placementOrder(citer, clock, until)
	switch {
	case after && before:
		return entryResult{status: rUnknown, reason: "roster/placement-conflict"}
	case after:
		return entryResult{status: rFail, reason: "roster/stale"}
	case before:
		return entryResult{status: rPass}
	default:
		return entryResult{status: rUnknown, reason: "roster/freshness-unplaced"}
	}
}

func rosterUsedEqual(ah *record.Header, ab *record.RosterBody, bh *record.Header, bb *record.RosterBody) bool {
	if ah.Principal != bh.Principal || ah.AssertionKind != bh.AssertionKind ||
		ah.NodeSet != bh.NodeSet || ah.Node != bh.Node {
		return false
	}
	if ab.Grade != bb.Grade || ab.Source != bb.Source {
		return false
	}
	aa := ab.Anchored != nil && *ab.Anchored == 1
	ba := bb.Anchored != nil && *bb.Anchored == 1
	if aa != ba {
		return false
	}
	type condKey struct {
		name string
		need byte
		val  string
	}
	roleMap := func(roles []record.RosterRole) map[string][]condKey {
		m := map[string][]condKey{}
		for _, r := range roles {
			var cs []condKey
			for _, cu := range r.Conditions {
				cs = append(cs, condKey{cu.Name, cu.Need, string(cu.Value)})
			}
			sort.Slice(cs, func(i, j int) bool {
				if cs[i].name != cs[j].name {
					return cs[i].name < cs[j].name
				}
				if cs[i].need != cs[j].need {
					return cs[i].need < cs[j].need
				}
				return cs[i].val < cs[j].val
			})
			m[r.Role] = cs
		}
		return m
	}
	// Build role->level and role->conds; compare names, levels and conditions.
	am := map[string]record.RosterRole{}
	for _, r := range ab.Roles {
		am[r.Role] = r
	}
	bm := map[string]record.RosterRole{}
	for _, r := range bb.Roles {
		bm[r.Role] = r
	}
	if len(am) != len(bm) {
		return false
	}
	ac := roleMap(ab.Roles)
	bc := roleMap(bb.Roles)
	for name, ar := range am {
		br, ok := bm[name]
		if !ok || ar.Level != br.Level {
			return false
		}
		if len(ac[name]) != len(bc[name]) {
			return false
		}
		for i := range ac[name] {
			if ac[name][i] != bc[name][i] {
				return false
			}
		}
	}
	return true
}

func (c *checker) supersedeResult(citer *record.Record, er entryResult) entryResult {
	res := entryResult{status: rPass, rec: er.rec, body: er.body, hdr: er.hdr}
	if er.hdr == nil || er.body == nil {
		return res
	}
	issuer := er.hdr.Signer
	id := er.hdr.Roster.ID
	version := er.hdr.Roster.Version
	referenced := map[uint64]bool{}
	if h := c.history(citer.Digest(), nil); h != nil {
		for rd := range h.set {
			var rec *record.Record
			if rd == citer.Digest() {
				rec = citer
			} else {
				rec = c.getRec(rd)
			}
			if rec == nil || rec.Header.Roster.Kind != 1 {
				continue
			}
			ref := rec.Header.Roster
			if ref.Issuer == issuer && ref.ID == id {
				referenced[ref.Version] = true
			}
		}
	}
	byVer := map[uint64][]*record.Record{}
	for _, r := range c.rosterEntriesHeld() {
		if r.Header.Signer != issuer || r.Header.Roster.ID != id {
			continue
		}
		if r.Header.Roster.Version <= version || referenced[r.Header.Roster.Version] {
			continue
		}
		if st, _ := c.authenticateEntry(r); st != rPass {
			continue
		}
		byVer[r.Header.Roster.Version] = append(byVer[r.Header.Roster.Version], r)
	}
	var versions []uint64
	for v := range byVer {
		versions = append(versions, v)
	}
	sort.Slice(versions, func(i, j int) bool { return versions[i] < versions[j] })
	for _, v := range versions {
		list := byVer[v]
		sort.Slice(list, func(i, j int) bool {
			a, b := list[i].Digest(), list[j].Digest()
			return bytes.Compare(a[:], b[:]) < 0
		})
		var cand *record.Record
		for _, r := range list {
			if r.Header.Subject == er.hdr.Subject || r.Header.Roster.Entry == er.hdr.Roster.Entry {
				cand = r
				break
			}
		}
		if cand == nil {
			continue
		}
		cb, ok := cand.Payload.(*record.RosterBody)
		if !ok {
			continue
		}
		if rosterUsedEqual(er.hdr, er.body, &cand.Header, cb) {
			continue
		}
		if cb.Effective == nil {
			combineEntry(&res, rUnknown, "roster/superseded-unordered", false, [][32]byte{cand.Digest()})
			continue
		}
		after, before := c.placementOrder(citer, cb.Effective.Clock, cb.Effective.Point)
		switch {
		case after && before:
			combineEntry(&res, rUnknown, "roster/placement-conflict", false, nil)
		case after:
			combineEntry(&res, rFail, "roster/superseded", true, [][32]byte{cand.Digest()})
		case before:
			// After the citer: no effect.
		default:
			combineEntry(&res, rUnknown, "roster/superseded-unordered", false, [][32]byte{cand.Digest()})
		}
	}
	return res
}

func (c *checker) entryInHistory(citer *record.Record, entry *record.Record) bool {
	if citer == nil || entry == nil {
		return false
	}
	h := c.history(citer.Digest(), nil)
	if h == nil {
		return false
	}
	for rd := range h.set {
		var rec *record.Record
		if rd == citer.Digest() {
			rec = citer
		} else {
			rec = c.getRec(rd)
		}
		if rec == nil || rec.Header.Roster.Kind != 1 {
			continue
		}
		if rec.Header.Signer != entry.Header.Subject {
			continue
		}
		if rosterTupleEqual(rec.Header.Roster, entry.Header.Roster) {
			return true
		}
	}
	return false
}

func (c *checker) equivocationResult(citer *record.Record, er entryResult) entryResult {
	res := entryResult{status: rPass, rec: er.rec, body: er.body, hdr: er.hdr}
	if er.hdr == nil {
		return res
	}
	issuer := er.hdr.Signer
	id := er.hdr.Roster.ID
	version := er.hdr.Roster.Version
	var group []*record.Record
	for _, r := range c.rosterEntriesHeld() {
		if r.Header.Signer != issuer || r.Header.Roster.ID != id || r.Header.Roster.Version != version {
			continue
		}
		if st, _ := c.authenticateEntry(r); st != rPass {
			continue
		}
		group = append(group, r)
	}
	sort.Slice(group, func(i, j int) bool {
		a, b := group[i].Digest(), group[j].Digest()
		return bytes.Compare(a[:], b[:]) < 0
	})
	// Find the deterministic best conflicting pair.
	found := false
	var pa, pb *record.Record
	var pOutside bool
	for i := 0; i < len(group); i++ {
		for j := i + 1; j < len(group); j++ {
			a, b := group[i], group[j]
			if a.Digest() == b.Digest() {
				continue
			}
			if !(a.Header.Roster.Entry == b.Header.Roster.Entry || a.Header.Subject == b.Header.Subject ||
				a.Header.Roster.Digest != b.Header.Roster.Digest) {
				continue
			}
			both := c.entryInHistory(citer, a) && c.entryInHistory(citer, b)
			outside := !both
			if !found || (pOutside && !outside) {
				found = true
				pa, pb = a, b
				pOutside = outside
			}
		}
	}
	if !found {
		return res
	}
	missing := sortDigests([][32]byte{pa.Digest(), pb.Digest()})
	combineEntry(&res, rFail, "roster/contradicted", pOutside, missing)
	return res
}

// entryTimeContradiction runs A3 stages B (freshness, superseding) and C
// (contradiction) for an authenticated entry.
func (c *checker) entryTimeContradiction(citer *record.Record, er entryResult) entryResult {
	res := entryResult{status: rPass, rec: er.rec, body: er.body, hdr: er.hdr}
	if er.body == nil {
		return res
	}
	if er.body.Freshness != nil {
		fr := c.freshnessResult(citer, er.body.Freshness.Clock, er.body.Freshness.Until)
		combineEntry(&res, fr.status, fr.reason, fr.outside, fr.missing)
	}
	sr := c.supersedeResult(citer, er)
	combineEntry(&res, sr.status, sr.reason, sr.outside, sr.missing)
	cr := c.equivocationResult(citer, er)
	combineEntry(&res, cr.status, cr.reason, cr.outside, cr.missing)
	return res
}

// entryFor verifies the entry a citer's header 8 names (A3 stages A, B, C).
func (c *checker) entryFor(citer *record.Record) entryResult {
	if citer == nil {
		return entryResult{status: rUnknown, reason: "roster/entry-missing"}
	}
	d := citer.Digest()
	if r, ok := c.entryCache[d]; ok {
		return *r
	}
	auth := c.entryAuth(citer, nil)
	res := auth
	if auth.status == rPass {
		res = c.entryTimeContradiction(citer, auth)
	}
	cp := res
	c.entryCache[d] = &cp
	return res
}

// entryForEvidence verifies a cited type 20 entry for the citer's key.
func (c *checker) entryForEvidence(citer *record.Record, ev [32]byte) entryResult {
	auth := c.entryAuth(citer, &ev)
	if auth.status != rPass {
		return auth
	}
	return c.entryTimeContradiction(citer, auth)
}

// --- assertions (A3 last paragraph) ---

func assertionContentEqual(a, b record.Header) bool {
	return a.Principal == b.Principal && a.AssertionKind == b.AssertionKind &&
		a.NodeSet == b.NodeSet && a.Node == b.Node
}

func (c *checker) verifyAssertion(citer *record.Record, a *record.Record, key [32]byte) entryResult {
	if a == nil || a.Header.Type != record.TypeAssertion {
		return entryResult{status: rUnknown, reason: "roster/entry-missing"}
	}
	if a.Header.Subject != key {
		return entryResult{status: rFail, reason: "roster/subject-differs"}
	}
	if !c.issuerPinned(a.Header.Signer) {
		return entryResult{status: rUnknown, reason: "roster/issuer-unpinned"}
	}
	if ab, ok := a.Payload.(*record.AssertionBody); ok && ab.Freshness != nil && citer != nil {
		fr := c.freshnessResult(citer, ab.Freshness.Clock, ab.Freshness.Until)
		if fr.status != rPass {
			return fr
		}
	}
	for _, other := range c.assertionRecords() {
		if other.Digest() == a.Digest() || other.Header.Subject != key {
			continue
		}
		if !c.issuerPinned(other.Header.Signer) {
			continue
		}
		if assertionContentEqual(a.Header, other.Header) {
			continue
		}
		missing := sortDigests([][32]byte{a.Digest(), other.Digest()})
		return entryResult{status: rUnknown, reason: "roster/contradicted", missing: missing}
	}
	return entryResult{status: rPass}
}

// --- grade evidence (A5) ---

// gradeEvidence decides whether the evidence held for key meets the stage
// floor needF and the data-level floor for dataLevel. citer is the record
// needing the evidence (its named entry and binding are candidates).
func (c *checker) gradeEvidence(citer *record.Record, key [32]byte, needF int, dataLevel int) gradeResult {
	minGrade := -1
	anchoredAtMin := false
	qualified := 0
	if citer != nil && citer.Header.Roster.Kind == 1 {
		er := c.entryFor(citer)
		if er.status == rPass && er.hdr != nil && er.hdr.Subject == key && er.body != nil {
			g := int(er.body.Grade)
			anchored := er.body.Anchored != nil && *er.body.Anchored == 1
			minGrade = g
			anchoredAtMin = anchored
			qualified++
		}
	}
	if citer != nil {
		for _, a := range c.assertionRecords() {
			if a.Header.Subject != key {
				continue
			}
			ar := c.verifyAssertion(citer, a, key)
			if ar.status != rPass {
				continue
			}
			g := 3
			anchored := false
			if qualified == 0 || g < minGrade {
				minGrade = g
				anchoredAtMin = anchored
			} else if g == minGrade {
				anchoredAtMin = anchoredAtMin && anchored
			}
			qualified++
		}
	}
	if qualified > 0 {
		meets := minGrade >= needF
		switch {
		case dataLevel <= 1:
			meets = meets && minGrade >= 1
		case dataLevel == 2:
			meets = meets && (minGrade >= 3 || (minGrade == 2 && anchoredAtMin))
		default:
			meets = meets && minGrade >= 3
		}
		if meets {
			return gradeResult{status: rPass}
		}
		return gradeResult{status: rFail, reason: "floor-not-met"}
	}
	// Binding, G1, counted only where no entry or assertion is held.
	heldEntry := false
	if citer != nil && citer.Header.Roster.Kind == 1 {
		for _, r := range c.rosterEntriesHeld() {
			if r.Header.Subject != key {
				continue
			}
			if rosterTupleEqual(r.Header.Roster, citer.Header.Roster) {
				heldEntry = true
				break
			}
		}
	}
	heldAssertion := false
	for _, a := range c.assertionRecords() {
		if a.Header.Subject == key {
			heldAssertion = true
			break
		}
	}
	if heldEntry || heldAssertion || citer == nil {
		return gradeResult{status: rUnknown, reason: "grade-evidence-missing"}
	}
	br, missing := c.bindingCheck(key, citer.Header.Binding)
	switch br.Status {
	case grant.Pass:
		if needF <= 1 && dataLevel <= 1 {
			return gradeResult{status: rPass}
		}
		return gradeResult{status: rUnknown, reason: "grade-evidence-missing"}
	case grant.Fail:
		return gradeResult{status: rFail, reason: br.Reason}
	default:
		return gradeResult{status: rUnknown, reason: br.Reason, missing: missing}
	}
}

// --- supported marks (A6) ---

const (
	markContinuity = iota
	markPrincipal
	markInstance
	markOrigin
	markHumanKind
	markPermission
	markCondition
)

// verifyMarkEvidence verifies evidence cited by a supported mark for citer.
// role and condName identify a condition fact; value is the exact fact value.
func (c *checker) verifyMarkEvidence(citer *record.Record, ev [32]byte, kind int, role, condName string, value []byte) markResult {
	if kind == markContinuity || kind == markInstance || kind == markOrigin {
		return markResult{status: rFail, reason: "evidence-invalid"}
	}
	ref := c.getRef(ev)
	if ref == nil || ref.rec == nil {
		return markResult{status: rUnknown, reason: "evidence-missing", missing: [][32]byte{ev}}
	}
	rec := ref.rec
	switch rec.Header.Type {
	case record.TypeRoster:
		er := c.entryForEvidence(citer, ev)
		switch er.status {
		case rFail:
			if er.reason == "roster/contradicted" && er.outside {
				return markResult{status: rUnknown, reason: "evidence-missing", missing: [][32]byte{ev}}
			}
			return markResult{status: rFail, reason: "evidence-invalid", outside: er.outside}
		case rUnknown:
			return markResult{status: rUnknown, reason: "evidence-missing", missing: [][32]byte{ev}}
		}
		body := er.body
		switch kind {
		case markPrincipal:
			if bytes.Equal(value, []byte(er.hdr.Principal)) {
				return markResult{status: rPass}
			}
		case markHumanKind:
			if len(value) == 1 && value[0] == er.hdr.AssertionKind {
				return markResult{status: rPass}
			}
		case markPermission:
			for _, r := range body.Roles {
				if r.Role == string(value) {
					return markResult{status: rPass}
				}
			}
		case markCondition:
			for _, r := range body.Roles {
				if r.Role != role {
					continue
				}
				for _, cu := range r.Conditions {
					if cu.Name == condName && bytes.Equal(cu.Value, value) {
						return markResult{status: rPass, condNeed: cu.Need}
					}
				}
			}
		}
		return markResult{status: rFail, reason: "evidence-invalid"}
	case record.TypeAssertion:
		ar := c.verifyAssertion(citer, rec, citer.Header.Signer)
		switch ar.status {
		case rFail:
			return markResult{status: rFail, reason: "evidence-invalid"}
		case rUnknown:
			return markResult{status: rUnknown, reason: "evidence-missing", missing: [][32]byte{ev}}
		}
		switch kind {
		case markPrincipal:
			if bytes.Equal(value, []byte(rec.Header.Principal)) {
				return markResult{status: rPass}
			}
		case markHumanKind:
			if len(value) == 1 && value[0] == rec.Header.AssertionKind {
				return markResult{status: rPass}
			}
		}
		return markResult{status: rFail, reason: "evidence-invalid"}
	default:
		// Other evidence stays unknown in v1.
		return markResult{status: rUnknown, reason: "evidence-missing", missing: [][32]byte{ev}}
	}
}

// dataExposureLevel is X of A5: the highest of the offer's and the origin's
// hlevel and blevel, each terms 13 disclosure level, and each read-act level
// in grants the acceptance cites.
func (c *checker) dataExposureLevel(it *ItemState, offer *record.Record, acc *record.Record, ab *record.AcceptanceBody, terms *record.Terms) byte {
	var max byte
	upd := func(v byte) {
		if v > max {
			max = v
		}
	}
	if offer != nil {
		upd(offer.Header.HLevel)
		upd(offer.Header.BLevel)
	}
	if it != nil && it.Origin != nil {
		upd(it.Origin.Header.HLevel)
		upd(it.Origin.Header.BLevel)
	}
	if terms != nil && terms.Envelope != nil {
		for _, d := range terms.Envelope.Limits.Disclosure {
			upd(d.Level)
		}
	}
	if ab != nil {
		for _, gd := range ab.Permission.Grants {
			g := c.getRec(gd)
			if g == nil || g.Header.Type != record.TypeGrant {
				continue
			}
			gb, ok := g.Payload.(*record.GrantBody)
			if !ok {
				continue
			}
			for _, a := range gb.Scope.Acts {
				if a.Act == 2 && a.Level != nil {
					upd(*a.Level)
				}
			}
		}
	}
	return max
}

// rosterRefValidity applies A3 stage B step 1 to a citer: the version it
// names must be at least every version of that (issuer, id) its history
// references, and one version may not carry two digests in its history.
func (c *checker) rosterRefValidity(r *record.Record) string {
	own := r.Header.Roster
	if own.Kind != 1 {
		return ""
	}
	h := c.history(r.Digest(), nil)
	if h == nil {
		return ""
	}
	for rd := range h.set {
		var rec *record.Record
		if rd == r.Digest() {
			rec = r
		} else {
			rec = c.getRec(rd)
		}
		if rec == nil || rec.Header.Roster.Kind != 1 {
			continue
		}
		ref := rec.Header.Roster
		if ref.Issuer != own.Issuer || ref.ID != own.ID {
			continue
		}
		if ref.Version > own.Version {
			return r.Header.Type.Name() + "/roster-regressed"
		}
		if ref.Version == own.Version && ref.Digest != own.Digest {
			return r.Header.Type.Name() + "/roster-digest-differs"
		}
	}
	return ""
}

// policiesCheck verifies the origin's cited policies against reader pins
// (A4 step 10).
func (c *checker) policiesCheck(origin *record.Record) CheckResult {
	if origin == nil || len(origin.Header.Policies) == 0 {
		return passCheck()
	}
	if len(c.t.Pins) == 0 {
		return unknownCheck("M-5/policy-pins-missing")
	}
	for _, p := range origin.Header.Policies {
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
	return passCheck()
}

// --- M-5 roster branch (A4) ---

func findRosterRole(body *record.RosterBody, name string) (record.RosterRole, bool) {
	if body == nil {
		return record.RosterRole{}, false
	}
	for _, r := range body.Roles {
		if r.Role == name {
			return r, true
		}
	}
	return record.RosterRole{}, false
}

func checkRosterConditions(stage record.Stage, role record.RosterRole) CheckResult {
	for _, ec := range role.Conditions {
		for _, sc := range stage.Conditions {
			if sc.Name != ec.Name {
				continue
			}
			if !bytes.Equal(ec.Value, sc.Value) {
				return failCheck("M-5/condition-contradicted")
			}
		}
	}
	return passCheck()
}

func (c *checker) checkM5Roster(it *ItemState, acc *AcceptanceState, offer *record.Record) CheckResult {
	r := acc.Rec
	if offer.Header.Type != record.TypeOffer {
		return unknownCheck("M-5/offer-missing", r.Header.OfferDigest)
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
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return unknownCheck("M-5/terms-missing")
	}
	var results []CheckResult

	// Step 1: same roster (issuer and id) on acceptance, offer and origin.
	rr := r.Header.Roster
	or := offer.Header.Roster
	same := it.Origin != nil && it.Origin.Header.Roster.Kind == 1 &&
		or.Kind == 1 && it.Origin.Header.Roster.Issuer == rr.Issuer &&
		or.Issuer == rr.Issuer && it.Origin.Header.Roster.ID == rr.ID && or.ID == rr.ID
	if !same {
		results = append(results, failCheck("M-5/roster-differs"))
	}

	// Step 2: source 2; grants equal the offer's; no single refusal.
	if ab.Permission.Source != 2 {
		results = append(results, failCheck("M-5/source-mismatch"))
	}
	if !digestSetEqual(ab.Permission.Grants, ob.Grants) {
		results = append(results, failCheck("M-5/grants-mismatch"))
	}
	var stage *record.Stage
	stageRole := ""
	if ob.Stage >= uint64(len(terms.Stages)) {
		results = append(results, failCheck("M-5/stage-range"))
	} else {
		st := terms.Stages[ob.Stage]
		stage = &st
		stageRole = st.Role
	}
	var originTerms [32]byte
	if it.Origin != nil {
		originTerms = it.Origin.Header.Terms
		act := grant.Act{
			Item: it.ID, Terms: originTerms, Stage: ob.Stage, Role: stageRole,
			Acceptor: r.Header.Signer, OfferSigner: offer.Header.Signer,
		}
		h := c.histOfItem(it, r.Digest())
		for anc := range h.set {
			ar := it.ByDigest[anc]
			if ar == nil {
				ar = c.getRec(anc)
			}
			if ar != nil && grant.SingleRefusalMatches(ar, act) {
				results = append(results, failCheck("M-5/single-refusal"))
				break
			}
		}
	}

	// Step 3: the acceptor's entry at the version in force, stage A.
	er := c.entryAuth(r, nil)
	authPass := false
	switch er.status {
	case rPass:
		authPass = true
	case rFail:
		results = append(results, CheckResult{Value: "fail", Reason: er.reason, Outside: er.outside})
	default:
		if er.reason == "roster/entry-missing" {
			missing := uniqueDigests(append([][32]byte{r.Header.Roster.Digest}, er.missing...))
			results = append(results, unknownCheck("M-5/roster-entry-missing", missing...))
		} else {
			results = append(results, unknownCheck(er.reason, er.missing...))
		}
	}

	if authPass {
		// Step 4: authority.
		results = append(results, c.m5RosterAuthority(it, r, offer, ab, ob, terms, stageRole, er))
		// Steps 5, 6, 7: role, level, conditions.
		roleE, roleOK := findRosterRole(er.body, stageRole)
		if !roleOK {
			results = append(results, failCheck("M-5/role-not-held"))
		} else {
			X := c.dataExposureLevel(it, offer, r, ab, terms)
			if X > roleE.Level {
				results = append(results, failCheck("M-5/level-above-role"))
			}
			if stage != nil {
				if cr := checkRosterConditions(*stage, roleE); cr.Value != "pass" {
					results = append(results, cr)
				}
			}
		}
		// Step 8: A3 stages B and C for the entry.
		tr := c.entryTimeContradiction(r, entryResult{status: rPass, rec: er.rec, body: er.body, hdr: er.hdr})
		switch tr.status {
		case rFail:
			results = append(results, CheckResult{Value: "fail", Reason: tr.reason, Outside: tr.outside, Missing: tr.missing})
		case rUnknown:
			results = append(results, unknownCheck(tr.reason, tr.missing...))
		}
		// Step 9: binding.
		results = append(results, c.m5RosterBinding(r, er))
	}
	// Step 10: policies.
	if p := c.policiesCheck(it.Origin); p.Value != "pass" {
		results = append(results, p)
	}
	return combineChecks(results)
}

func (c *checker) m5RosterAuthority(it *ItemState, r, offer *record.Record, ab *record.AcceptanceBody,
	ob *record.OfferBody, terms *record.Terms, stageRole string, er entryResult) CheckResult {
	if er.body.Source == ([32]byte{}) {
		// Source zero: the pinned issuer's org authority.
		return passCheck()
	}
	src := er.body.Source
	cited := false
	for _, gd := range ab.Permission.Grants {
		if gd == src {
			cited = true
			break
		}
	}
	if !cited {
		return failCheck("M-5/source-not-cited")
	}
	ref := c.getRef(src)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-5/source-missing", src)
	}
	g := ref.rec
	if g.Header.Type != record.TypeGrant {
		return failCheck("M-5/no-positive-grant")
	}
	br, bmissing := c.bindingCheck(g.Header.Signer, g.Header.Binding)
	switch br.Status {
	case grant.Unknown:
		return unknownCheck("M-5/source-binding-unresolved", bmissing...)
	case grant.Fail:
		return failCheck("M-5/" + br.Reason)
	}
	if !grant.IsPositive(g) || g.Header.Grantee != r.Header.Signer {
		return failCheck("M-5/no-positive-grant")
	}
	if g.Payload == nil {
		return unknownCheck("M-5/body-missing", g.Header.Body)
	}
	gb, ok := g.Payload.(*record.GrantBody)
	if !ok {
		return unknownCheck("M-5/body-missing", g.Header.Body)
	}
	var originTerms [32]byte
	if it.Origin != nil {
		originTerms = it.Origin.Header.Terms
	}
	if gb.Scope.Item != it.ID || gb.Scope.Terms != originTerms {
		return failCheck("M-5/no-positive-grant")
	}
	roleOK := false
	for _, a := range gb.Scope.Acts {
		if a.Act == 1 && (a.Role == nil || *a.Role == stageRole) {
			roleOK = true
		}
	}
	if !roleOK {
		return failCheck("M-5/no-positive-grant")
	}
	var exposed []record.Exposed
	if terms.Envelope != nil {
		for _, d := range terms.Envelope.Limits.Disclosure {
			exposed = append(exposed, record.Exposed{Data: d.Material, Level: d.Level})
		}
	}
	dataSet := map[[32]byte]bool{}
	for _, d := range gb.Scope.Data {
		dataSet[d] = true
	}
	for _, e := range exposed {
		if !dataSet[e.Data] {
			return failCheck("M-5/no-positive-grant")
		}
		cov := false
		for _, a := range gb.Scope.Acts {
			if a.Act == 2 && a.Level != nil && *a.Level >= e.Level {
				cov = true
			}
		}
		if !cov {
			return failCheck("M-5/no-positive-grant")
		}
	}
	if g.Header.GrantCount == 1 || gb.Target != nil {
		t := gb.Target
		if t == nil || t.Item != it.ID || t.Terms != originTerms ||
			t.Stage != ob.Stage || t.Act != 1 || t.Key != r.Header.Signer {
			return failCheck("M-5/no-positive-grant")
		}
	}
	act := grant.Act{
		Item: it.ID, Terms: originTerms, Stage: ob.Stage, Role: stageRole,
		Acceptor: r.Header.Signer, OfferSigner: offer.Header.Signer, Exposed: exposed,
	}
	h := c.histOfItem(it, r.Digest())
	uses := c.grantUses(it, g, r, true)
	q := c.grantQuery(&act, r.Digest(), h.set, uses)
	sr := grant.Standing(g, q)
	switch sr.Status {
	case grant.Pass:
		return passCheck()
	case grant.Mismatch:
		return CheckResult{Value: "fail", Reason: "M-5/no-positive-grant", Mismatch: true}
	case grant.Fail:
		if sr.Outside {
			return CheckResult{Value: "fail", Reason: "M-5/no-positive-grant", Outside: true}
		}
		return failCheck("M-5/no-positive-grant")
	default:
		return unknownCheck("M-5/"+sr.Reason, g.Digest())
	}
}

func (c *checker) m5RosterBinding(r *record.Record, er entryResult) CheckResult {
	bd := r.Header.Binding
	ref := c.getRef(bd)
	if ref == nil || ref.rec == nil {
		return unknownCheck("M-5/binding-missing", bd)
	}
	b := ref.rec
	br, missing := c.bindingCheck(r.Header.Signer, bd)
	switch br.Status {
	case grant.Fail:
		return failCheck("M-5/binding-differs")
	case grant.Unknown:
		return unknownCheck("M-5/binding-missing", missing...)
	}
	if b.Header.Type != record.TypeBinding || b.Header.Roster.Kind != 1 || er.hdr == nil ||
		!rosterTupleEqual(b.Header.Roster, er.hdr.Roster) {
		return failCheck("M-5/binding-differs")
	}
	bb, ok := b.Payload.(*record.BindingBody)
	if !ok || len(bb.Facts) != 6 {
		return failCheck("M-5/binding-differs")
	}
	pf := bb.Facts[1]
	if pf.Mark != 1 || pf.Evidence == nil || !bytes.Equal(pf.Value, []byte(er.hdr.Principal)) {
		return failCheck("M-5/binding-differs")
	}
	mr := c.verifyMarkEvidence(b, *pf.Evidence, markPrincipal, "", "", pf.Value)
	switch mr.status {
	case rPass:
		return passCheck()
	case rFail:
		if mr.outside {
			return CheckResult{Value: "fail", Reason: "M-5/binding-differs", Outside: true}
		}
		return failCheck("M-5/binding-differs")
	default:
		return unknownCheck("M-5/binding-missing", *pf.Evidence)
	}
}
