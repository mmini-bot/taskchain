package check

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/grant"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

func newChecker(b *bundle.Bundle, t *trust.Trust, opts Options) (*checker, error) {
	if b == nil {
		b = &bundle.Bundle{Records: map[[32]byte]*bundle.Entry{}}
	}
	if t == nil {
		t = &trust.Trust{
			Assertions: map[[32]byte]*trust.Entry{},
			Grants:     map[[32]byte]*trust.Entry{},
			Rosters:    map[[32]byte]*trust.Entry{},
			Bindings:   map[[32]byte]*trust.Entry{},
		}
	}
	level := opts.MaxLevel
	if level == 0 {
		level = 3
	}
	if level < 1 || level > 3 {
		return nil, fmt.Errorf("check: max level must be 1..3")
	}
	c := &checker{
		b:             b,
		t:             t,
		opts:          opts,
		level:         level,
		records:       map[[32]byte]*recordRef{},
		bundleEntries: map[[32]byte]*bundle.Entry{},
		histCache:     map[[32]byte]*historyInfo{},
		histVisiting:  map[[32]byte]bool{},
		items:         map[string]*ItemState{},
		reliedSet:     map[[32]byte]bool{},
		entryCache:    map[[32]byte]*entryResult{},
	}
	for _, rs := range opts.Relied {
		d, ok := parseHexDigest(rs)
		if !ok {
			return nil, fmt.Errorf("check: bad relied digest %q", rs)
		}
		c.reliedSet[d] = true
	}
	for d, e := range b.Records {
		c.bundleEntries[d] = e
		c.records[d] = &recordRef{rec: e.Record, bodyPresent: e.BodyPresent, file: "bundle/" + e.File}
	}
	for d, e := range t.Grants {
		if _, ok := c.records[d]; !ok {
			c.records[d] = &recordRef{rec: e.Record, bodyPresent: e.BodyPresent, fromTrust: true, file: "trust/" + e.File}
		}
		if e.Record != nil && e.Record.Header.Type == record.TypeWithdrawal {
			c.withdrawals = append(c.withdrawals, e.Record)
		}
	}
	for d, e := range t.Assertions {
		if _, ok := c.records[d]; !ok {
			c.records[d] = &recordRef{rec: e.Record, bodyPresent: e.BodyPresent, fromTrust: true, file: "trust/" + e.File}
		}
	}
	for d, e := range t.Rosters {
		if _, ok := c.records[d]; !ok {
			c.records[d] = &recordRef{rec: e.Record, bodyPresent: e.BodyPresent, fromTrust: true, file: "trust/" + e.File}
		}
	}
	for d, e := range t.Bindings {
		if _, ok := c.records[d]; !ok {
			c.records[d] = &recordRef{rec: e.Record, bodyPresent: e.BodyPresent, fromTrust: true, file: "trust/" + e.File}
		}
	}
	for _, e := range b.Records {
		if e.Record.Header.Type == record.TypeWithdrawal {
			c.withdrawals = append(c.withdrawals, e.Record)
		}
	}
	for _, de := range b.Errors {
		c.errors = append(c.errors, diag{Code: de.Code, File: "bundle/" + de.File, Offset: de.Offset})
	}
	for _, de := range t.Errors {
		c.errors = append(c.errors, diag{Code: de.Code, File: "trust/" + de.File, Offset: de.Offset})
	}
	for _, ig := range b.Ignored {
		c.ignored = append(c.ignored, ignoredRow{File: "bundle/" + ig.File, Reason: ig.Reason})
	}
	for _, ig := range t.Ignored {
		c.ignored = append(c.ignored, ignoredRow{File: "trust/" + ig.File, Reason: ig.Reason})
	}
	// Compute histories and detect cycles across all held bundle records.
	var allDigests [][32]byte
	for d := range b.Records {
		allDigests = append(allDigests, d)
	}
	sortDigests(allDigests)
	for _, d := range allDigests {
		h := c.history(d, nil)
		if h != nil && h.cycle {
			e := b.Records[d]
			file := ""
			if e != nil {
				file = "bundle/" + e.File
			}
			c.errors = append(c.errors, diag{Code: "F17", File: file, Offset: 0})
		}
	}
	return c, nil
}

func (c *checker) getRef(d [32]byte) *recordRef {
	return c.records[d]
}

func (c *checker) getRec(d [32]byte) *record.Record {
	if r := c.records[d]; r != nil {
		return r.rec
	}
	return nil
}

func extractCitations(rec *record.Record) [][32]byte {
	if rec == nil {
		return nil
	}
	var out [][32]byte
	out = append(out, rec.Header.Prev...)
	switch rec.Header.Type {
	case record.TypeOffer:
		out = append(out, rec.Header.OfferBasis)
		if b, ok := rec.Payload.(*record.OfferBody); ok {
			out = append(out, b.Grants...)
		}
	case record.TypeAcceptance:
		out = append(out, rec.Header.OfferDigest)
		if b, ok := rec.Payload.(*record.AcceptanceBody); ok {
			out = append(out, b.Permission.Grants...)
		}
	case record.TypeRefusal, record.TypeReleaseRequest:
		out = append(out, rec.Header.OfferDigest)
	case record.TypeRelease:
		out = append(out, rec.Header.OfferDigest)
		if rec.Header.ReleaseRequestSet {
			out = append(out, rec.Header.ReleaseRequest)
		}
	case record.TypeCompletion:
		out = append(out, rec.Header.Basis)
	case record.TypeReport:
		out = append(out, rec.Header.Basis)
	case record.TypeClosure:
		out = append(out, rec.Header.Basis)
	case record.TypeGrant:
		if rec.Header.GrantSource != ([32]byte{}) {
			out = append(out, rec.Header.GrantSource)
		}
	case record.TypeWithdrawal:
		out = append(out, rec.Header.Grant)
	}
	var zero [32]byte
	seen := map[[32]byte]bool{}
	var uniq [][32]byte
	for _, d := range out {
		if d == zero || seen[d] {
			continue
		}
		seen[d] = true
		uniq = append(uniq, d)
	}
	return uniq
}

func (c *checker) history(d [32]byte, stack map[[32]byte]bool) *historyInfo {
	if h, ok := c.histCache[d]; ok && stack == nil {
		return h
	}
	if stack == nil {
		stack = map[[32]byte]bool{}
	}
	h := &historyInfo{set: map[[32]byte]bool{d: true}}
	rec := c.getRec(d)
	if rec == nil {
		return h
	}
	if stack[d] {
		h.cycle = true
		return h
	}
	stack[d] = true
	defer delete(stack, d)
	rootItem := ""
	if !rec.Header.Type.IsStanding() {
		rootItem = rec.Header.Item
	}
	var missing [][32]byte
	cross := false
	cycle := false
	for _, cite := range extractCitations(rec) {
		ref := c.getRef(cite)
		if ref == nil || ref.rec == nil {
			missing = append(missing, cite)
			continue
		}
		if rootItem != "" && !ref.rec.Header.Type.IsStanding() && ref.rec.Header.Item != rootItem {
			cross = true
		}
		if stack[cite] {
			cycle = true
			continue
		}
		var child *historyInfo
		if hc, ok := c.histCache[cite]; ok {
			child = hc
		} else {
			child = c.history(cite, stack)
			if child != nil && !child.cycle {
				c.histCache[cite] = child
			}
		}
		if child == nil {
			continue
		}
		if child.cycle {
			cycle = true
		}
		if child.crossItem {
			cross = true
		}
		missing = append(missing, child.missing...)
		for k := range child.set {
			h.set[k] = true
		}
	}
	h.missing = uniqueDigests(missing)
	h.crossItem = cross
	h.cycle = cycle
	if !cycle && len(stack) == 0 {
		c.histCache[d] = h
	}
	return h
}

func uniqueDigests(ds [][32]byte) [][32]byte {
	if len(ds) == 0 {
		return nil
	}
	cp := sortDigests(ds)
	out := cp[:0]
	for i, d := range cp {
		if i == 0 || d != cp[i-1] {
			out = append(out, d)
		}
	}
	return out
}

func (c *checker) originForItem(it *ItemState) *record.Record {
	var origins []*record.Record
	for _, r := range it.Records {
		if r.Header.Type == record.TypeOrigin {
			origins = append(origins, r)
		}
	}
	if len(origins) == 0 {
		return nil
	}
	sort.Slice(origins, func(i, j int) bool {
		a, b := origins[i].Digest(), origins[j].Digest()
		return bytes.Compare(a[:], b[:]) < 0
	})
	it.OriginCount = len(origins)
	return origins[0]
}

func (c *checker) collectItems() {
	byItem := map[string][]*record.Record{}
	var itemIDs []string
	for d, e := range c.b.Records {
		r := e.Record
		if r == nil || r.Header.Type.IsStanding() {
			continue
		}
		_ = d
		id := r.Header.Item
		if _, ok := byItem[id]; !ok {
			itemIDs = append(itemIDs, id)
		}
		byItem[id] = append(byItem[id], r)
	}
	sort.Strings(itemIDs)
	for _, id := range itemIDs {
		it := &ItemState{
			ID:           id,
			ByDigest:     map[[32]byte]*record.Record{},
			TopoIndex:    map[[32]byte]int{},
			ValidLocal:   map[[32]byte]ValResult{},
			ValidFinal:   map[[32]byte]ValResult{},
			VerdictLocal: map[[32]byte]string{},
			VerdictFinal: map[[32]byte]string{},
			ForkLocal:    map[[32]byte]bool{},
			ForkFinal:    map[[32]byte]bool{},
			ForkSetLocal: map[[32]byte]bool{},
			ForkSetFinal: map[[32]byte]bool{},
		}
		recs := byItem[id]
		sort.Slice(recs, func(i, j int) bool {
			a, b := recs[i].Digest(), recs[j].Digest()
			return bytes.Compare(a[:], b[:]) < 0
		})
		it.Records = recs
		for _, r := range recs {
			it.ByDigest[r.Digest()] = r
		}
		it.Origin = c.originForItem(it)
		if it.Origin != nil {
			it.Reporter = it.Origin.Header.Signer
			it.RosterKind = it.Origin.Header.Roster.Kind
			it.OriginLevel = it.Origin.Header.HLevel
			if ob, ok := it.Origin.Payload.(*record.OriginBody); ok {
				t := ob.Terms
				it.Terms = &t
				it.OwnerKind = t.Owner.Kind
			}
		}
		it.Topo = c.topoOrder(it)
		for i, d := range it.Topo {
			it.TopoIndex[d] = i
		}
		c.items[id] = it
		c.itemOrder = append(c.itemOrder, id)
	}
}

func (c *checker) topoOrder(it *ItemState) [][32]byte {
	indeg := map[[32]byte]int{}
	adj := map[[32]byte][][32]byte{}
	for _, r := range it.Records {
		d := r.Digest()
		if _, ok := indeg[d]; !ok {
			indeg[d] = 0
		}
		for _, cite := range extractCitations(r) {
			if _, ok := it.ByDigest[cite]; ok {
				adj[cite] = append(adj[cite], d)
				indeg[d]++
			}
		}
	}
	var out [][32]byte
	done := map[[32]byte]bool{}
	for len(out) < len(it.ByDigest) {
		var avail [][32]byte
		for d, n := range indeg {
			if !done[d] && n == 0 {
				avail = append(avail, d)
			}
		}
		if len(avail) == 0 {
			// Cycle: append remaining deterministically.
			var rem [][32]byte
			for d := range it.ByDigest {
				if !done[d] {
					rem = append(rem, d)
				}
			}
			sortDigests(rem)
			for _, d := range rem {
				if !done[d] {
					out = append(out, d)
					done[d] = true
				}
			}
			break
		}
		sortDigests(avail)
		pick := avail[0]
		done[pick] = true
		out = append(out, pick)
		for _, nxt := range adj[pick] {
			indeg[nxt]--
		}
	}
	return out
}

func (c *checker) histOfItem(it *ItemState, d [32]byte) *historyInfo {
	h := c.history(d, nil)
	if h == nil {
		return &historyInfo{set: map[[32]byte]bool{d: true}}
	}
	return h
}

// bindingCheck verifies a binding record for key.
func (c *checker) bindingCheck(key [32]byte, digest [32]byte) (grant.Result, [][32]byte) {
	if digest == ([32]byte{}) {
		return grant.Result{Status: grant.Unknown, Reason: "binding-missing"}, nil
	}
	ref := c.getRef(digest)
	if ref == nil || ref.rec == nil {
		return grant.Result{Status: grant.Unknown, Reason: "binding-missing"}, [][32]byte{digest}
	}
	r := ref.rec
	if r.Digest() != digest {
		return grant.Result{Status: grant.Fail, Reason: "binding-digest-mismatch"}, nil
	}
	if r.Header.Type != record.TypeBinding {
		return grant.Result{Status: grant.Fail, Reason: "binding-invalid"}, nil
	}
	if r.Header.Signer != key {
		return grant.Result{Status: grant.Fail, Reason: "binding-wrong-signer"}, nil
	}
	if err := r.Verify(); err != nil {
		return grant.Result{Status: grant.Fail, Reason: "binding-invalid"}, nil
	}
	return grant.Result{Status: grant.Pass}, nil
}

func (c *checker) grantBinding(key [32]byte, digest [32]byte) grant.Result {
	r, _ := c.bindingCheck(key, digest)
	return r
}

// assigneeFromSet derives the unique assignee over a restricted record set.
func (c *checker) assigneeFromSet(it *ItemState, set map[[32]byte]bool, local bool) ([32]byte, bool, string) {
	var zero [32]byte
	verdicts := it.VerdictLocal
	validity := it.ValidLocal
	if !local {
		verdicts = it.VerdictFinal
		validity = it.ValidFinal
	}
	var tips [][32]byte
	for d := range set {
		r := it.ByDigest[d]
		if r == nil || r.Header.Type != record.TypeAcceptance {
			continue
		}
		v := verdicts[d]
		if v != "accepted" && v != "mismatch" {
			continue
		}
		if vr, ok := validity[d]; ok && vr.State == Invalid {
			continue
		}
		tips = append(tips, d)
	}
	// Keep maximal tips (not an ancestor of another tip).
	var maximal [][32]byte
	for _, a := range tips {
		aRec := it.ByDigest[a]
		if aRec == nil {
			continue
		}
		aHist := c.histOfItem(it, a).set
		dominated := false
		for _, b := range tips {
			if a == b {
				continue
			}
			bHist := c.histOfItem(it, b).set
			if bHist[a] && !aHist[b] {
				dominated = true
				break
			}
		}
		if !dominated {
			maximal = append(maximal, a)
		}
	}
	if len(maximal) > 1 {
		return zero, false, "position-undetermined"
	}
	if len(maximal) == 1 {
		r := it.ByDigest[maximal[0]]
		return r.Header.Signer, true, ""
	}
	if it.Origin != nil {
		if vr, ok := validity[it.Origin.Digest()]; ok && vr.State == Invalid {
			return zero, false, "position-undetermined"
		}
		return it.Origin.Header.Signer, true, ""
	}
	return zero, false, "no-origin"
}

func hasAfterClosure(c *checker, it *ItemState, d [32]byte, local bool) bool {
	h := c.histOfItem(it, d)
	validity := it.ValidLocal
	if !local {
		validity = it.ValidFinal
	}
	for anc := range h.set {
		if anc == d {
			continue
		}
		r := it.ByDigest[anc]
		if r == nil || r.Header.Type != record.TypeClosure {
			continue
		}
		if vr, ok := validity[anc]; ok && vr.State == Valid {
			return true
		}
	}
	return false
}

func (c *checker) termsOfOrigin(it *ItemState) (*record.Terms, bool) {
	if it.Terms != nil {
		return it.Terms, true
	}
	if it.Origin == nil {
		return nil, false
	}
	if ob, ok := it.Origin.Payload.(*record.OriginBody); ok {
		t := ob.Terms
		it.Terms = &t
		it.OwnerKind = t.Owner.Kind
		return it.Terms, true
	}
	return nil, false
}

func (c *checker) evalValidity(it *ItemState, d [32]byte, local bool) ValResult {
	cache := it.ValidLocal
	if !local {
		cache = it.ValidFinal
	}
	if v, ok := cache[d]; ok {
		return v
	}
	r := it.ByDigest[d]
	if r == nil {
		if ref := c.getRef(d); ref != nil {
			r = ref.rec
		}
	}
	if r == nil {
		return ValResult{State: Unknown, Reason: "record-missing"}
	}
	var res ValResult
	// Records after a valid closure in their declared history do not count.
	if r.Header.Type != record.TypeOrigin &&
		r.Header.Type != record.TypeBinding && !r.Header.Type.IsStanding() {
		if hasAfterClosure(c, it, d, local) {
			res = ValResult{State: Invalid, Reason: r.Header.Type.Name() + "/after-closure"}
			cache[d] = res
			return res
		}
	}
	switch r.Header.Type {
	case record.TypeOrigin:
		res = c.validOrigin(it, r)
	case record.TypeOffer:
		res = c.validOffer(it, r, local)
	case record.TypeAcceptance:
		res = c.validAcceptance(it, r, local)
	case record.TypeRefusal:
		res = c.validRefusalRelease(it, r, local, false)
	case record.TypeReleaseRequest:
		res = c.validReleaseRequest(it, r, local)
	case record.TypeRelease:
		res = c.validRefusalRelease(it, r, local, true)
	case record.TypeCompletion:
		res = c.validCompletionReport(it, r, local, false)
	case record.TypeReport:
		res = c.validCompletionReport(it, r, local, true)
	case record.TypeClosure:
		res = c.validClosure(it, r, local)
	case record.TypeBinding:
		res = ValResult{State: Valid}
	case record.TypeGrant, record.TypeWithdrawal, record.TypeAssertion, record.TypeRoster:
		res = ValResult{State: Valid}
	default:
		res = ValResult{State: Invalid, Reason: r.Header.Type.Name() + "/unknown-type"}
	}
	if res.State == Valid {
		if reason := c.rosterRefValidity(r); reason != "" {
			res = ValResult{State: Invalid, Reason: reason}
		}
	}
	if h := c.histOfItem(it, d); h.crossItem {
		res = ValResult{State: Invalid, Reason: r.Header.Type.Name() + "/cross-item"}
	} else if res.State == Valid && len(h.missing) > 0 {
		// A missing ancestor leaves dependent rules unknown (3.5).
		res = ValResult{State: Unknown, Reason: r.Header.Type.Name() + "/history-missing", Missing: h.missing}
	}
	if !c.noCache {
		cache[d] = res
	}
	return res
}

func (c *checker) validOrigin(it *ItemState, r *record.Record) ValResult {
	if it.OriginCount > 1 {
		return ValResult{State: Unknown, Reason: "origin/multiple-origins"}
	}
	if r.Payload == nil {
		return ValResult{State: Unknown, Reason: "origin/body-missing"}
	}
	ob, ok := r.Payload.(*record.OriginBody)
	if !ok {
		return ValResult{State: Unknown, Reason: "origin/body-missing"}
	}
	t := ob.Terms
	it.Terms = &t
	it.OwnerKind = t.Owner.Kind
	encoded, err := record.EncodeTerms(t)
	if err != nil || record.TermsDigest(encoded) != r.Header.Terms {
		return ValResult{State: Invalid, Reason: "origin/terms-mismatch"}
	}
	// Header cited policies appear in terms 12.
	for _, p := range r.Header.Policies {
		found := false
		for _, tp := range t.Policies {
			if tp.ID == p.ID && tp.Version == p.Version && tp.Digest == p.Digest {
				found = true
				break
			}
		}
		if !found {
			return ValResult{State: Invalid, Reason: "origin/policy-not-in-terms"}
		}
	}
	if len(r.Header.Policies) > 0 {
		if len(c.t.Pins) == 0 {
			return ValResult{State: Unknown, Reason: "origin/policy-pins-missing"}
		}
		for _, p := range r.Header.Policies {
			var pins []trust.Pin
			for _, pin := range c.t.Pins {
				if pin.ID == p.ID {
					pins = append(pins, pin)
				}
			}
			if len(pins) == 0 {
				return ValResult{State: Unknown, Reason: "origin/policy-pin-missing"}
			}
			match := false
			for _, pin := range pins {
				if int64(p.Version) == pin.Version && pin.Digest == p.Digest {
					match = true
					break
				}
			}
			if !match {
				return ValResult{State: Invalid, Reason: "origin/policy-mismatch"}
			}
		}
	}
	if t.Owner.Kind == 2 {
		if r.Header.Roster.Kind == 0 {
			return ValResult{State: Invalid, Reason: "origin/owner-not-reporter"}
		}
	}
	// Origin floor: G1 in the envelope; G3 where terms name a dangerous
	// category with a person decider or have no envelope (2.2, A5).
	needF := 1
	if t.Envelope == nil || (len(t.Dangerous.Categories) > 0 && t.Dangerous.Decider != nil) {
		needF = 3
	}
	gr := c.gradeEvidence(r, r.Header.Signer, needF, 0)
	switch gr.status {
	case rPass:
	case rFail:
		return ValResult{State: Invalid, Reason: "origin/" + gr.reason}
	default:
		return ValResult{State: Unknown, Reason: "origin/" + gr.reason, Missing: gr.missing}
	}
	return ValResult{State: Valid}
}

func (c *checker) validAcceptance(it *ItemState, r *record.Record, local bool) ValResult {
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return ValResult{State: Unknown, Reason: "acceptance/offer-missing", Missing: [][32]byte{r.Header.OfferDigest}}
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer || offer.Header.Item != r.Header.Item || offer.Header.Terms != r.Header.Terms {
		return ValResult{State: Invalid, Reason: "acceptance/offer-mismatch"}
	}
	if r.Header.Signer != offer.Header.OfferReceiver {
		return ValResult{State: Invalid, Reason: "acceptance/not-receiver"}
	}
	return ValResult{State: Valid}
}

func (c *checker) validOffer(it *ItemState, r *record.Record, local bool) ValResult {
	if r.Header.OfferPrior != r.Header.Signer {
		return ValResult{State: Invalid, Reason: "offer/prior-not-signer"}
	}
	if r.Header.OfferReceiver == r.Header.Signer {
		return ValResult{State: Invalid, Reason: "offer/receiver-is-signer"}
	}
	// Basis resolves to the origin or an acceptance making the issuer assignee.
	bref := c.getRef(r.Header.OfferBasis)
	if bref == nil || bref.rec == nil {
		return ValResult{State: Unknown, Reason: "offer/basis-missing", Missing: [][32]byte{r.Header.OfferBasis}}
	}
	basis := bref.rec
	if (basis.Header.Type != record.TypeOrigin && basis.Header.Type != record.TypeAcceptance) ||
		basis.Header.Item != r.Header.Item || basis.Header.Terms != r.Header.Terms {
		return ValResult{State: Invalid, Reason: "offer/basis-invalid"}
	}
	bv := c.evalValidity(it, basis.Digest(), local)
	if bv.State == Invalid {
		return ValResult{State: Invalid, Reason: "offer/basis-invalid"}
	}
	if bv.State == Unknown {
		return ValResult{State: Unknown, Reason: "offer/basis-undetermined", Missing: bv.Missing}
	}
	var assignee [32]byte
	if basis.Header.Type == record.TypeOrigin {
		assignee = basis.Header.Signer
	} else {
		if local {
			v := it.VerdictLocal[basis.Digest()]
			if v == "accepted" || v == "mismatch" {
				assignee = basis.Header.Signer
			} else if v == "rejected" {
				return ValResult{State: Invalid, Reason: "offer/basis-rejected"}
			} else {
				return ValResult{State: Unknown, Reason: "offer/basis-pending"}
			}
		} else {
			v := it.VerdictFinal[basis.Digest()]
			if v == "accepted" || v == "mismatch" {
				assignee = basis.Header.Signer
			} else if v == "rejected" {
				return ValResult{State: Invalid, Reason: "offer/basis-rejected"}
			} else {
				return ValResult{State: Unknown, Reason: "offer/basis-pending"}
			}
		}
	}
	if r.Header.Signer != assignee {
		return ValResult{State: Invalid, Reason: "offer/signer-not-assignee"}
	}
	// Nothing in the declared history moved the work away before this offer.
	h := c.histOfItem(it, r.Digest())
	before := map[[32]byte]bool{}
	for k := range h.set {
		if k != r.Digest() {
			before[k] = true
		}
	}
	if len(before) > 0 {
		key, ok, reason := c.assigneeFromSet(it, before, local)
		if ok {
			if key != r.Header.Signer {
				return ValResult{State: Invalid, Reason: "offer/signer-not-assignee"}
			}
		} else if reason != "no-origin" {
			return ValResult{State: Unknown, Reason: "offer/position-undetermined"}
		}
	}
	// Origin terms.
	if it.Origin == nil {
		return ValResult{State: Unknown, Reason: "offer/origin-missing"}
	}
	if it.OriginCount > 1 {
		return ValResult{State: Unknown, Reason: "offer/multiple-origins"}
	}
	if it.Origin.Header.Terms != r.Header.Terms {
		return ValResult{State: Invalid, Reason: "offer/terms-mismatch"}
	}
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return ValResult{State: Unknown, Reason: "offer/terms-missing"}
	}
	if r.Payload == nil {
		return ValResult{State: Unknown, Reason: "offer/body-missing"}
	}
	ob, ok := r.Payload.(*record.OfferBody)
	if !ok {
		return ValResult{State: Unknown, Reason: "offer/body-missing"}
	}
	if ob.Stage >= uint64(len(terms.Stages)) {
		return ValResult{State: Invalid, Reason: "offer/stage-out-of-range"}
	}
	if r.Header.OfferKind == 2 {
		pointOK := false
		for _, p := range terms.Points {
			if p.Name == r.Header.OfferPoint && p.Return == 1 {
				pointOK = true
				break
			}
		}
		if !pointOK || !r.Header.OfferPointSet {
			return ValResult{State: Invalid, Reason: "offer/return-point"}
		}
		if terms.Owner.Kind == 1 {
			ownerKey := it.Origin.Header.Signer
			if r.Header.OfferReceiver != ownerKey {
				return ValResult{State: Invalid, Reason: "offer/return-not-owner"}
			}
		} else {
			return ValResult{State: Unknown, Reason: "offer/owner-unavailable"}
		}
	}
	return ValResult{State: Valid}
}

func (c *checker) offerOpenInHistory(it *ItemState, r *record.Record, offerDigest [32]byte, local bool) ValResult {
	h := c.histOfItem(it, r.Digest())
	validity := it.ValidLocal
	verdicts := it.VerdictLocal
	if !local {
		validity = it.ValidFinal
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
			if ar.Header.OfferDigest != offerDigest {
				continue
			}
			vr, ok := validity[anc]
			if !ok {
				continue
			}
			if vr.State == Valid {
				return ValResult{State: Invalid, Reason: "offer-closed"}
			}
			if vr.State == Unknown {
				return ValResult{State: Unknown, Reason: "offer-state-undetermined", Missing: vr.Missing}
			}
		case record.TypeAcceptance:
			if ar.Header.OfferDigest != offerDigest || anc == r.Digest() {
				continue
			}
			v := verdicts[anc]
			if v == "accepted" || v == "mismatch" {
				return ValResult{State: Invalid, Reason: "already-accepted"}
			}
			if v == "pending" {
				return ValResult{State: Unknown, Reason: "other-acceptance-undetermined"}
			}
		case record.TypeClosure:
			vr, ok := validity[anc]
			if ok && vr.State == Valid {
				return ValResult{State: Invalid, Reason: "closed"}
			}
			if ok && vr.State == Unknown {
				return ValResult{State: Unknown, Reason: "closure-undetermined", Missing: vr.Missing}
			}
		}
	}
	return ValResult{State: Valid}
}

func (c *checker) validRefusalRelease(it *ItemState, r *record.Record, local bool, isRelease bool) ValResult {
	typ := r.Header.Type.Name()
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return ValResult{State: Unknown, Reason: typ + "/offer-missing", Missing: [][32]byte{r.Header.OfferDigest}}
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer || offer.Header.Item != r.Header.Item || offer.Header.Terms != r.Header.Terms {
		return ValResult{State: Invalid, Reason: typ + "/offer-mismatch"}
	}
	if r.Header.Signer != offer.Header.OfferReceiver {
		return ValResult{State: Invalid, Reason: typ + "/not-receiver"}
	}
	if isRelease {
		if !r.Header.ReleaseRequestSet {
			return ValResult{State: Invalid, Reason: typ + "/request-missing"}
		}
		rref := c.getRef(r.Header.ReleaseRequest)
		if rref == nil || rref.rec == nil {
			return ValResult{State: Unknown, Reason: typ + "/request-missing", Missing: [][32]byte{r.Header.ReleaseRequest}}
		}
		req := rref.rec
		if req.Header.Type != record.TypeReleaseRequest || req.Header.Item != r.Header.Item ||
			req.Header.Terms != r.Header.Terms || req.Header.OfferDigest != r.Header.OfferDigest {
			return ValResult{State: Invalid, Reason: typ + "/request-mismatch"}
		}
		rv := c.evalValidity(it, req.Digest(), local)
		if rv.State == Invalid {
			return ValResult{State: Invalid, Reason: typ + "/request-invalid"}
		}
		if rv.State == Unknown {
			return ValResult{State: Unknown, Reason: typ + "/request-undetermined", Missing: rv.Missing}
		}
	}
	open := c.offerOpenInHistory(it, r, r.Header.OfferDigest, local)
	if open.State == Invalid {
		return ValResult{State: Invalid, Reason: typ + "/" + open.Reason}
	}
	if open.State == Unknown {
		return ValResult{State: Unknown, Reason: typ + "/" + open.Reason, Missing: open.Missing}
	}
	return ValResult{State: Valid}
}

func (c *checker) validReleaseRequest(it *ItemState, r *record.Record, local bool) ValResult {
	ref := c.getRef(r.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return ValResult{State: Unknown, Reason: "release-request/offer-missing", Missing: [][32]byte{r.Header.OfferDigest}}
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer || offer.Header.Item != r.Header.Item || offer.Header.Terms != r.Header.Terms {
		return ValResult{State: Invalid, Reason: "release-request/offer-mismatch"}
	}
	if r.Header.Signer != offer.Header.Signer {
		return ValResult{State: Invalid, Reason: "release-request/not-issuer"}
	}
	return ValResult{State: Valid}
}

func (c *checker) validCompletionReport(it *ItemState, r *record.Record, local bool, isReport bool) ValResult {
	typ := r.Header.Type.Name()
	bref := c.getRef(r.Header.Basis)
	if bref == nil || bref.rec == nil {
		return ValResult{State: Unknown, Reason: typ + "/basis-missing", Missing: [][32]byte{r.Header.Basis}}
	}
	basis := bref.rec
	if (basis.Header.Type != record.TypeOrigin && basis.Header.Type != record.TypeAcceptance) ||
		basis.Header.Item != r.Header.Item || basis.Header.Terms != r.Header.Terms {
		return ValResult{State: Invalid, Reason: typ + "/basis-invalid"}
	}
	bv := c.evalValidity(it, basis.Digest(), local)
	if bv.State == Invalid {
		return ValResult{State: Invalid, Reason: typ + "/basis-invalid"}
	}
	if bv.State == Unknown {
		return ValResult{State: Unknown, Reason: typ + "/basis-undetermined", Missing: bv.Missing}
	}
	if basis.Header.Type == record.TypeAcceptance {
		v := it.VerdictLocal[basis.Digest()]
		if !local {
			v = it.VerdictFinal[basis.Digest()]
		}
		switch v {
		case "rejected":
			return ValResult{State: Invalid, Reason: typ + "/basis-invalid"}
		case "pending", "":
			// The basis acceptance is Pending (or not yet decided in the
			// final pass): the settled assignee is not known, so this record
			// is undetermined (2.2).
			return ValResult{State: Unknown, Reason: typ + "/basis-undetermined"}
		}
	}
	key, ok, reason := c.assigneeFromSet(it, c.histOfItem(it, r.Digest()).set, local)
	if !ok {
		return ValResult{State: Unknown, Reason: typ + "/" + reason}
	}
	if r.Header.Signer != key {
		return ValResult{State: Invalid, Reason: typ + "/not-assignee"}
	}
	if isReport {
		terms, ok := c.termsOfOrigin(it)
		if !ok {
			return ValResult{State: Unknown, Reason: "report/terms-missing"}
		}
		pt := r.Header.ReportPoint
		pointOK := pt == "outside-envelope"
		if !pointOK {
			if terms.Points == nil {
				pointOK = pt == "completion"
			} else {
				for _, p := range terms.Points {
					if p.Name == pt {
						pointOK = true
						break
					}
				}
			}
		}
		if !pointOK {
			return ValResult{State: Invalid, Reason: "report/bad-point"}
		}
	}
	return ValResult{State: Valid}
}

func (c *checker) ownerKey(it *ItemState) ([32]byte, bool, string) {
	var zero [32]byte
	if it.Origin == nil {
		return zero, false, "unavailable: no origin"
	}
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return zero, false, "unavailable: origin body withheld"
	}
	if terms.Owner.Kind == 1 {
		return it.Origin.Header.Signer, true, ""
	}
	if it.RosterKind != 0 {
		return zero, false, "unavailable: alternate owner unsupported in v1"
	}
	return zero, false, "unavailable: alternate owner unsupported in v1"
}

func (c *checker) validClosure(it *ItemState, r *record.Record, local bool) ValResult {
	bref := c.getRef(r.Header.Basis)
	if bref == nil || bref.rec == nil {
		return ValResult{State: Unknown, Reason: "closure/basis-missing", Missing: [][32]byte{r.Header.Basis}}
	}
	basis := bref.rec
	if basis.Header.Type.IsStanding() || basis.Header.Item != r.Header.Item || basis.Header.Terms != r.Header.Terms {
		return ValResult{State: Invalid, Reason: "closure/basis-invalid"}
	}
	bv := c.evalValidity(it, basis.Digest(), local)
	if bv.State == Invalid {
		return ValResult{State: Invalid, Reason: "closure/basis-not-qualifying"}
	}
	if bv.State == Unknown {
		return ValResult{State: Unknown, Reason: "closure/basis-undetermined", Missing: bv.Missing}
	}
	ownerKey, ownerOK, _ := c.ownerKey(it)
	if !ownerOK {
		return ValResult{State: Unknown, Reason: "closure/owner-unavailable"}
	}
	if r.Header.Signer == ownerKey {
		// (a) by owner: valid report at a report point, or Accepted acceptance
		// of a return at a point marked return.
		if basis.Header.Type == record.TypeReport {
			if basis.Header.ReportPoint == "outside-envelope" {
				return ValResult{State: Invalid, Reason: "closure/basis-not-qualifying"}
			}
			return ValResult{State: Valid}
		}
		if basis.Header.Type == record.TypeAcceptance {
			off := c.getRec(basis.Header.OfferDigest)
			if off == nil || off.Header.Type != record.TypeOffer {
				return ValResult{State: Unknown, Reason: "closure/offer-missing"}
			}
			if off.Header.OfferKind == 2 {
				terms, ok := c.termsOfOrigin(it)
				if !ok {
					return ValResult{State: Unknown, Reason: "closure/terms-missing"}
				}
				pointReturn := false
				for _, p := range terms.Points {
					if p.Name == off.Header.OfferPoint && p.Return == 1 {
						pointReturn = true
						break
					}
				}
				if pointReturn {
					var v string
					if local {
						v = it.VerdictLocal[basis.Digest()]
					} else {
						v = it.VerdictFinal[basis.Digest()]
					}
					if v == "accepted" {
						return ValResult{State: Valid}
					}
					if v == "rejected" || v == "mismatch" {
						return ValResult{State: Invalid, Reason: "closure/basis-not-qualifying"}
					}
					return ValResult{State: Unknown, Reason: "closure/basis-undetermined"}
				}
			}
		}
		// Not a (a) closure; when the signer is also the settled assignee,
		// (b) below may still allow a completion closure (2.2).
	}
	// (b) by the settled assignee after any transfers: own valid completion,
	// only where terms state an explicit empty report-point list.
	terms, ok := c.termsOfOrigin(it)
	if !ok {
		return ValResult{State: Unknown, Reason: "closure/terms-missing"}
	}
	if terms.Points == nil {
		return ValResult{State: Invalid, Reason: "closure/report-points-required"}
	}
	if len(terms.Points) != 0 {
		return ValResult{State: Invalid, Reason: "closure/report-points-exist"}
	}
	if basis.Header.Type != record.TypeCompletion {
		return ValResult{State: Invalid, Reason: "closure/basis-not-qualifying"}
	}
	if basis.Header.Signer != r.Header.Signer {
		return ValResult{State: Invalid, Reason: "closure/completion-not-own"}
	}
	key, ok2, reason := c.assigneeFromSet(it, c.histOfItem(it, r.Digest()).set, local)
	if !ok2 {
		return ValResult{State: Unknown, Reason: "closure/" + reason}
	}
	if r.Header.Signer != key {
		return ValResult{State: Invalid, Reason: "closure/not-assignee"}
	}
	return ValResult{State: Valid}
}
