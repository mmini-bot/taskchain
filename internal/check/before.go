package check

import (
	"crypto/rand"
	"fmt"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/grant"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

// BeforeOptions are the inputs of the "before acting" check (DESIGN.md 6.8).
type BeforeOptions struct {
	Item        string
	Stage       uint64
	Role        string
	Act         string // "accept-role" or "read-data" ("" defaults to accept-role)
	Data        [][32]byte
	Level       byte
	LevelSet    bool
	Category    string
	Policy      [32]byte
	PolicySet   bool
	HumanOnly   bool
	At          [32]byte
	AtSet       bool
	EmitOutside bool
}

// BeforeResult is the canonical JSON outcome of Before plus its exit code.
type BeforeResult struct {
	JSON            []byte
	ExitCode        int
	Decision        string
	Reason          string
	OutsideEnvelope []byte // signed report record bytes when emitted
	ReportDigest    string
}

type beforeAnswer struct {
	value    string // pass, fail, unknown
	reason   string
	mismatch bool
}

func parseBeforeAct(s string) (byte, string, error) {
	switch s {
	case "", "accept-role", "accept", "1":
		return 1, "accept-role", nil
	case "read-data", "read", "2":
		return 2, "read-data", nil
	}
	return 0, "", fmt.Errorf("before: unknown act %q", s)
}

// termsBelowG3 is the single below-G3 predicate: terms 13 envelope absent, or
// terms 11 names a dangerous category with a person decider. Terms 8 grade
// text is a plain field and is never compared. The origin floor, the M-4
// claim threshold and the before-acting stop all use it.
func termsBelowG3(terms *record.Terms) bool {
	return terms.Envelope == nil || (len(terms.Dangerous.Categories) > 0 && terms.Dangerous.Decider != nil)
}

func scopeHasReadLevel(g *record.Record, level byte) bool {
	if g == nil || g.Header.Type != record.TypeGrant || g.Payload == nil {
		return false
	}
	gb, ok := g.Payload.(*record.GrantBody)
	if !ok {
		return false
	}
	for _, a := range gb.Scope.Acts {
		if a.Act == 2 && a.Level != nil && *a.Level >= level {
			return true
		}
	}
	return false
}

// beforeGrants returns every held grant record for the item, digest-sorted.
func (c *checker) beforeGrants(item string) []*record.Record {
	var ds [][32]byte
	for d, ref := range c.records {
		if ref == nil || ref.rec == nil || ref.rec.Header.Type != record.TypeGrant {
			continue
		}
		ds = append(ds, d)
	}
	sortDigests(ds)
	out := make([]*record.Record, 0, len(ds))
	for _, d := range ds {
		r := c.getRec(d)
		if r == nil || r.Header.Type != record.TypeGrant {
			continue
		}
		if r.Header.Item != item {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (c *checker) beforeSignerAuthorised(it *ItemState, signer [32]byte) bool {
	if it.Owner.Key != "" && it.Owner.Key == hexKey(signer) {
		return true
	}
	if it.Final.Kind == "assignee" && len(it.Final.Keys) == 1 && it.Final.Keys[0] == hexKey(signer) {
		return true
	}
	return false
}

// beforeAuthorisations evaluates positive grants covering the act, each with
// standing established under 5.2. It is used for permission and for the role
// holder half of question 1.
func (c *checker) beforeAuthorisations(it *ItemState, caller [32]byte, actKind byte, stage uint64, role string,
	exposed []record.Exposed, level byte, hist map[[32]byte]bool, atSet bool, at [32]byte) beforeAnswer {
	terms := it.Origin.Header.Terms
	act := grant.Act{
		Item:     it.ID,
		Terms:    terms,
		Stage:    stage,
		Role:     role,
		Acceptor: caller,
		Exposed:  exposed,
	}
	// A single refusal in the declared history bars exactly its target.
	if actKind == 1 && hist != nil && len(hist) > 0 {
		var histDigests [][32]byte
		for d := range hist {
			histDigests = append(histDigests, d)
		}
		sortDigests(histDigests)
		for _, d := range histDigests {
			r := c.getRec(d)
			if r != nil && grant.SingleRefusalMatches(r, act) {
				return beforeAnswer{value: "fail", reason: "M-5/single-refusal"}
			}
		}
	}
	passAny := false
	unknownAny := false
	unknownReason := ""
	insideReason := ""
	outsideReason := ""
	mismatchReason := ""
	for _, g := range c.beforeGrants(it.ID) {
		if !grant.IsPositive(g) {
			continue
		}
		if g.Header.Grantee != caller {
			continue
		}
		if !c.beforeSignerAuthorised(it, g.Header.Signer) {
			continue
		}
		ag := act
		ag.OfferSigner = g.Header.Signer
		ma := grant.MatchesAct(g, ag)
		if ma.Status == grant.Unknown {
			if !unknownAny {
				unknownReason = "M-5/" + ma.Reason
			}
			unknownAny = true
			continue
		}
		if ma.Status != grant.Pass {
			continue
		}
		if actKind == 2 && !scopeHasReadLevel(g, level) {
			continue
		}
		var actDigest [32]byte
		if atSet {
			actDigest = at
		}
		uses := c.grantUses(it, g, nil, false)
		q := c.grantQuery(&ag, actDigest, hist, uses)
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
		}
	}
	if mismatchReason != "" {
		return beforeAnswer{value: "fail", reason: mismatchReason, mismatch: true}
	}
	if passAny {
		return beforeAnswer{value: "pass"}
	}
	if unknownAny {
		return beforeAnswer{value: "unknown", reason: unknownReason}
	}
	if insideReason != "" {
		return beforeAnswer{value: "fail", reason: insideReason}
	}
	if outsideReason != "" {
		return beforeAnswer{value: "fail", reason: outsideReason}
	}
	return beforeAnswer{value: "fail", reason: "grant/no-permission-grant"}
}

// beforeCategory resolves the act's category by the cited policy (6.8 (3)).
func (c *checker) beforeCategory(terms *record.Terms, opts BeforeOptions) (value, reason string, dangerous, humanOnly bool) {
	if opts.Category != "" && opts.Category != "none" {
		for _, cat := range terms.Dangerous.Categories {
			if cat == opts.Category {
				dangerous = true
				break
			}
		}
	}
	humanOnly = opts.HumanOnly || (terms.Dangerous.Decider != nil && dangerous)
	if opts.Category == "" {
		return "unknown", "grant/category-unstated", dangerous, humanOnly
	}
	var pol *record.Policy
	if opts.PolicySet {
		for i := range terms.Policies {
			if terms.Policies[i].Digest == opts.Policy {
				pol = &terms.Policies[i]
				break
			}
		}
	} else if len(terms.Policies) == 1 {
		pol = &terms.Policies[0]
	}
	if pol == nil {
		return "unknown", "grant/category-policy-uncited", dangerous, humanOnly
	}
	if c.t == nil || len(c.t.Pins) == 0 {
		return "unknown", "grant/category-policy-unpinned", dangerous, humanOnly
	}
	pinned := false
	for _, pin := range c.t.Pins {
		if pin.ID == pol.ID && pin.Version == int64(pol.Version) && pin.Digest == pol.Digest {
			pinned = true
			break
		}
	}
	if !pinned {
		return "unknown", "grant/category-policy-unpinned", dangerous, humanOnly
	}
	return "pass", "", dangerous, humanOnly
}

func (c *checker) buildOutsideEnvelopeReport(it *ItemState, key *keys.Key, reason string) (*record.Record, []byte, error) {
	if it.Origin == nil {
		return nil, nil, fmt.Errorf("outside-envelope report: no origin")
	}
	caller := key.Public()
	var bindingDigest [32]byte
	foundBinding := false
	var bds [][32]byte
	for d, ref := range c.records {
		if ref != nil && ref.rec != nil && ref.rec.Header.Type == record.TypeBinding {
			bds = append(bds, d)
		}
	}
	sortDigests(bds)
	for _, d := range bds {
		b := c.getRec(d)
		if b != nil && b.Header.Signer == caller && b.Verify() == nil {
			bindingDigest = d
			foundBinding = true
			break
		}
	}
	if !foundBinding {
		return nil, nil, fmt.Errorf("outside-envelope report: no binding for caller")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	originDigest := it.Origin.Digest()
	h := record.Header{
		V: 1, Type: record.TypeReport, Item: it.ID, Terms: it.Origin.Header.Terms,
		Signer: caller, Binding: bindingDigest, Prev: [][32]byte{originDigest},
		Roster: it.Origin.Header.Roster, HLevel: 1, BLevel: 1,
		ReportPoint: "outside-envelope", Basis: originDigest,
	}
	rec, err := record.Sign(h, &record.ReportBody{Salt: salt, Text: []byte(reason)}, key)
	if err != nil {
		return nil, nil, err
	}
	enc, err := rec.Encode()
	if err != nil {
		return nil, nil, err
	}
	return rec, enc, nil
}

func encodeBeforeJSON(m map[string]any) ([]byte, error) {
	return canon.EncodeJSON(m)
}

// Before answers the three questions of DESIGN.md 6.8 before an act: settled
// assignee or role holder; permission with standing under 5.2; category
// resolved by the cited policy. It is the library entry point behind the
// `before` command.
func Before(b *bundle.Bundle, t *trust.Trust, key *keys.Key, opts BeforeOptions) (*BeforeResult, error) {
	if key == nil {
		return nil, fmt.Errorf("before: nil key")
	}
	caller := key.Public()
	actKind, actName, err := parseBeforeAct(opts.Act)
	if err != nil {
		return nil, err
	}
	level := opts.Level
	if !opts.LevelSet {
		level = 1
	}
	out := map[string]any{
		"v":                 1,
		"decision":          "block",
		"reason":            "",
		"caller":            hexKey(caller),
		"item":              opts.Item,
		"stage":             int(opts.Stage),
		"role":              opts.Role,
		"act":               actName,
		"settled_assignee":  "unknown",
		"role_holder":       "unknown",
		"permission":        "unknown",
		"permission_reason": "",
		"category":          "unknown",
		"category_reason":   "",
		"stop":              "none",
		"report":            "",
	}
	finish := func(decision, reason string, exit int) (*BeforeResult, error) {
		out["decision"] = decision
		out["reason"] = reason
		data, err := encodeBeforeJSON(out)
		if err != nil {
			return nil, err
		}
		return &BeforeResult{JSON: data, ExitCode: exit, Decision: decision, Reason: reason}, nil
	}
	c, err := newChecker(b, t, Options{MaxLevel: 3})
	if err != nil {
		return nil, err
	}
	c.collectItems()
	if len(c.errors) > 0 {
		return finish("block", "grant/input-format", 4)
	}
	itemID := opts.Item
	if itemID == "" {
		if len(c.itemOrder) == 1 {
			itemID = c.itemOrder[0]
			out["item"] = itemID
		} else {
			return finish("block", "grant/no-item", 1)
		}
	}
	it := c.items[itemID]
	if it == nil {
		return finish("block", "grant/no-item", 1)
	}
	c.processItem(it)
	if it.Origin == nil {
		return finish("block", "grant/no-origin", 1)
	}
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return finish("block", "grant/no-origin", 1)
	}
	stage := opts.Stage
	if stage >= uint64(len(terms.Stages)) {
		return finish("refuse", "grant/stage-range", 2)
	}
	role := opts.Role
	if role == "" {
		role = terms.Stages[stage].Role
	}
	out["role"] = role
	out["stage"] = int(stage)

	var exposed []record.Exposed
	for _, d := range opts.Data {
		exposed = append(exposed, record.Exposed{Data: d, Level: level})
	}
	var hist map[[32]byte]bool
	if opts.AtSet {
		if h := c.history(opts.At, nil); h != nil {
			hist = h.set
		}
	}

	// Question 1: settled assignee or role holder.
	settled := beforeAnswer{value: "fail", reason: "grant/not-assignee"}
	switch {
	case it.Final.Kind == "assignee" && len(it.Final.Keys) == 1 && it.Final.Keys[0] == hexKey(caller):
		settled = beforeAnswer{value: "pass"}
	case it.Final.Kind == "unavailable" || it.Final.Kind == "":
		settled = beforeAnswer{value: "unknown", reason: "grant/assignee-unavailable"}
	}
	roleHolder := c.beforeAuthorisations(it, caller, 1, stage, role, nil, level, hist, opts.AtSet, opts.At)
	out["settled_assignee"] = settled.value
	out["role_holder"] = roleHolder.value

	// Question 2: permission with each authorisation's standing under 5.2.
	permission := c.beforeAuthorisations(it, caller, actKind, stage, role, exposed, level, hist, opts.AtSet, opts.At)
	out["permission"] = permission.value
	out["permission_reason"] = permission.reason

	// Question 3: category resolved by the cited policy.
	catVal, catReason, dangerous, humanOnly := c.beforeCategory(terms, opts)
	out["category"] = catVal
	out["category_reason"] = catReason

	stopKind := ""
	if termsBelowG3(terms) {
		if humanOnly {
			stopKind = "human-only"
		} else if dangerous {
			stopKind = "dangerous"
		}
	}
	out["stop"] = "none"
	if stopKind == "" {
		// keep none
	} else {
		out["stop"] = stopKind
	}

	// Precedence: outside-envelope stop, then mismatch, then definite refusal,
	// then unknown block, then allow.
	if stopKind == "" && (permission.mismatch || roleHolder.mismatch) {
		reason := permission.reason
		if reason == "" {
			reason = roleHolder.reason
		}
		return finish("mismatch", reason, 3)
	}
	if stopKind != "" {
		reason := "grant/dangerous-below-g3"
		if stopKind == "human-only" {
			reason = "grant/human-only-below-g3"
		}
		if opts.EmitOutside {
			rec, enc, err := c.buildOutsideEnvelopeReport(it, key, reason)
			if err != nil {
				return nil, err
			}
			out["report"] = hexDigest(rec.Digest())
			out["decision"] = "refuse"
			out["reason"] = reason
			outData, err := encodeBeforeJSON(out)
			if err != nil {
				return nil, err
			}
			return &BeforeResult{
				JSON: outData, ExitCode: 2, Decision: "refuse", Reason: reason,
				OutsideEnvelope: enc, ReportDigest: hexDigest(rec.Digest()),
			}, nil
		}
		return finish("refuse", reason, 2)
	}
	q1Pass := settled.value == "pass" || roleHolder.value == "pass"
	q1Unknown := !q1Pass && (settled.value == "unknown" || roleHolder.value == "unknown")
	q1Reason := ""
	switch {
	case q1Pass:
		q1Reason = ""
	case settled.value == "unknown":
		q1Reason = settled.reason
	case roleHolder.value == "unknown":
		q1Reason = roleHolder.reason
	default:
		q1Reason = "grant/not-assignee"
	}
	if q1Pass && permission.value == "pass" && catVal == "pass" {
		return finish("allow", "", 0)
	}
	// A definite failure refuses (exit 2); pending evidence blocks (exit 1).
	if !q1Pass && !q1Unknown {
		return finish("refuse", q1Reason, 2)
	}
	if permission.value == "fail" {
		return finish("refuse", permission.reason, 2)
	}
	if catVal == "fail" {
		return finish("refuse", catReason, 2)
	}
	reason := ""
	switch {
	case !q1Pass:
		reason = q1Reason
	case permission.value != "pass":
		reason = permission.reason
	case catVal != "pass":
		reason = catReason
	}
	return finish("block", reason, 1)
}

// beforeStage is stashed on ItemState for the duration of a Before call.
// (Removed: stage is passed explicitly.)
