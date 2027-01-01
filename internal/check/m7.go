package check

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/mmini-bot/taskchain/internal/canon"
)

type peerReport struct {
	Index        int
	Bytes        []byte
	Digest       [32]byte
	Authority    string
	Level        int
	ScopeRecords map[[32]byte]bool
	ScopeBodies  map[[32]byte]bool
	Items        map[string]*peerItem
	ItemIDs      []string
}

type peerItem struct {
	ID          string
	Local       Position
	Pending     []Pending
	Owner       Owner
	Acceptances map[[32]byte]*peerAcceptance
}

type peerAcceptance struct {
	Record  [32]byte
	Local   string
	After   Position
	Verdict string
	Owner   Owner
}

func exactKeys(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func asMap(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}
func asList(v any) ([]any, bool) {
	a, ok := v.([]any)
	return a, ok
}
func asStr(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}
func asInt(v any) (int64, bool) {
	n, ok := v.(int64)
	return n, ok
}

func validatePosition(v any) (Position, bool) {
	m, ok := asMap(v)
	if !ok || !exactKeys(m, "keys", "kind", "last_common", "reason") {
		return Position{}, false
	}
	ks, ok := asList(m["keys"])
	if !ok {
		return Position{}, false
	}
	var keys []string
	for _, k := range ks {
		s, ok := asStr(k)
		if !ok {
			return Position{}, false
		}
		if _, ok := parseHexDigest(s); !ok {
			return Position{}, false
		}
		keys = append(keys, s)
	}
	kind, ok1 := asStr(m["kind"])
	lc, ok2 := asStr(m["last_common"])
	reason, ok3 := asStr(m["reason"])
	if !ok1 || !ok2 || !ok3 {
		return Position{}, false
	}
	if kind != "assignee" && kind != "candidates" && kind != "unavailable" {
		return Position{}, false
	}
	if lc != "" {
		if _, ok := parseHexDigest(lc); !ok {
			return Position{}, false
		}
	}
	return Position{Keys: keys, Kind: kind, LastCommon: lc, Reason: reason}, true
}

func validateOwner(v any) (Owner, bool) {
	m, ok := asMap(v)
	if !ok || !exactKeys(m, "key", "reason") {
		return Owner{}, false
	}
	key, ok1 := asStr(m["key"])
	reason, ok2 := asStr(m["reason"])
	if !ok1 || !ok2 {
		return Owner{}, false
	}
	if key != "" {
		if _, ok := parseHexDigest(key); !ok {
			return Owner{}, false
		}
	}
	return Owner{Key: key, Reason: reason}, true
}

func validatePendingArray(v any) ([]Pending, bool) {
	arr, ok := asList(v)
	if !ok {
		return nil, false
	}
	var out []Pending
	for _, x := range arr {
		m, ok := asMap(x)
		if !ok || !exactKeys(m, "as", "key", "record") {
			return nil, false
		}
		as, ok1 := asStr(m["as"])
		key, ok2 := asStr(m["key"])
		rec, ok3 := asStr(m["record"])
		if !ok1 || !ok2 || !ok3 || (as != "receiver" && as != "acceptor") {
			return nil, false
		}
		if _, ok := parseHexDigest(key); !ok {
			return nil, false
		}
		if _, ok := parseHexDigest(rec); !ok {
			return nil, false
		}
		out = append(out, Pending{As: as, Key: key, Record: rec})
	}
	return out, true
}

func validateRecReasonArray(v any) bool {
	arr, ok := asList(v)
	if !ok {
		return false
	}
	for _, x := range arr {
		m, ok := asMap(x)
		if !ok || !exactKeys(m, "reason", "record") {
			return false
		}
		if _, ok := asStr(m["reason"]); !ok {
			return false
		}
		rs, ok := asStr(m["record"])
		if !ok {
			return false
		}
		if _, ok := parseHexDigest(rs); !ok {
			return false
		}
	}
	return true
}

func validateCheckArray(v any) bool {
	arr, ok := asList(v)
	if !ok {
		return false
	}
	for _, x := range arr {
		m, ok := asMap(x)
		if !ok || !exactKeys(m, "check", "kind", "missing", "reason", "value") {
			return false
		}
		if _, ok := asStr(m["check"]); !ok {
			return false
		}
		if _, ok := asStr(m["kind"]); !ok {
			return false
		}
		miss, ok := asList(m["missing"])
		if !ok {
			return false
		}
		for _, d := range miss {
			ds, ok := asStr(d)
			if !ok {
				return false
			}
			if _, ok := parseHexDigest(ds); !ok {
				return false
			}
		}
		if _, ok := asStr(m["reason"]); !ok {
			return false
		}
		if _, ok := asStr(m["value"]); !ok {
			return false
		}
	}
	return true
}

func validateReportErrorArray(v any) bool {
	arr, ok := asList(v)
	if !ok {
		return false
	}
	for _, x := range arr {
		m, ok := asMap(x)
		if !ok || !exactKeys(m, "code", "file", "offset") {
			return false
		}
		if _, ok := asStr(m["code"]); !ok {
			return false
		}
		if _, ok := asStr(m["file"]); !ok {
			return false
		}
		if _, ok := asInt(m["offset"]); !ok {
			return false
		}
	}
	return true
}

func validateIgnoredArray(v any) bool {
	arr, ok := asList(v)
	if !ok {
		return false
	}
	for _, x := range arr {
		m, ok := asMap(x)
		if !ok || !exactKeys(m, "file", "reason") {
			return false
		}
		if _, ok := asStr(m["file"]); !ok {
			return false
		}
		if _, ok := asStr(m["reason"]); !ok {
			return false
		}
	}
	return true
}

func validateObjectArrayWithKeys(v any, keys ...string) bool {
	arr, ok := asList(v)
	if !ok {
		return false
	}
	for _, x := range arr {
		m, ok := asMap(x)
		if !ok || !exactKeys(m, keys...) {
			return false
		}
		for k, val := range m {
			_ = val
			if k == "offset" || k == "class" || k == "level" || k == "v" {
				if _, ok := asInt(val); !ok {
					return false
				}
			} else {
				if _, ok := asStr(val); !ok {
					return false
				}
			}
		}
	}
	return true
}

func parsePeerReport(index int, data []byte) (*peerReport, error) {
	v, err := canon.ParseJSON(data)
	if err != nil {
		return nil, err
	}
	root, ok := asMap(v)
	if !ok || !exactKeys(root, "v", "authority", "level", "scope", "errors", "ignored", "comparisons", "alignment", "items") {
		return nil, fmt.Errorf("bad report top level")
	}
	ver, ok := asInt(root["v"])
	if !ok || ver != 1 {
		return nil, fmt.Errorf("bad report version")
	}
	authority, ok := asStr(root["authority"])
	if !ok || (authority != "checked" && authority != "suppressed" && authority != "diagnostic") {
		return nil, fmt.Errorf("bad authority")
	}
	level, ok := asInt(root["level"])
	if !ok || level < 1 || level > 3 {
		return nil, fmt.Errorf("bad level")
	}
	scope, ok := asMap(root["scope"])
	if !ok || !exactKeys(scope, "records", "bodies", "trust") {
		return nil, fmt.Errorf("bad scope")
	}
	recsArr, ok := asList(scope["records"])
	if !ok {
		return nil, fmt.Errorf("bad scope records")
	}
	scopeRecords := map[[32]byte]bool{}
	for _, x := range recsArr {
		s, ok := asStr(x)
		if !ok {
			return nil, fmt.Errorf("bad scope record")
		}
		d, ok := parseHexDigest(s)
		if !ok {
			return nil, fmt.Errorf("bad scope record digest")
		}
		scopeRecords[d] = true
	}
	bodiesArr, ok := asList(scope["bodies"])
	if !ok {
		return nil, fmt.Errorf("bad scope bodies")
	}
	scopeBodies := map[[32]byte]bool{}
	for _, x := range bodiesArr {
		s, ok := asStr(x)
		if !ok {
			return nil, fmt.Errorf("bad scope body")
		}
		d, ok := parseHexDigest(s)
		if !ok {
			return nil, fmt.Errorf("bad scope body digest")
		}
		scopeBodies[d] = true
	}
	if !validateObjectArrayWithKeys(scope["trust"], "digest", "file") {
		return nil, fmt.Errorf("bad scope trust")
	}
	if !validateReportErrorArray(root["errors"]) {
		return nil, fmt.Errorf("bad errors")
	}
	if !validateIgnoredArray(root["ignored"]) {
		return nil, fmt.Errorf("bad ignored")
	}
	if !validateObjectArrayWithKeys(root["comparisons"], "acceptance", "item", "reason", "report", "result") {
		return nil, fmt.Errorf("bad comparisons")
	}
	if !validateObjectArrayWithKeys(root["alignment"], "report", "result", "reason") {
		return nil, fmt.Errorf("bad alignment")
	}
	itemsArr, ok := asList(root["items"])
	if !ok {
		return nil, fmt.Errorf("bad items")
	}
	pr := &peerReport{
		Index:        index,
		Bytes:        append([]byte(nil), data...),
		Digest:       reportDigest(data),
		Authority:    authority,
		Level:        int(level),
		ScopeRecords: scopeRecords,
		ScopeBodies:  scopeBodies,
		Items:        map[string]*peerItem{},
	}
	for _, itv := range itemsArr {
		im, ok := asMap(itv)
		if !ok || !exactKeys(im, "id", "reporter", "owner", "local", "position", "pending", "state", "invalid", "undetermined", "acceptances") {
			return nil, fmt.Errorf("bad item")
		}
		id, ok := asStr(im["id"])
		if !ok {
			return nil, fmt.Errorf("bad item id")
		}
		if _, ok := asStr(im["reporter"]); !ok {
			return nil, fmt.Errorf("bad reporter")
		}
		owner, ok := validateOwner(im["owner"])
		if !ok {
			return nil, fmt.Errorf("bad owner")
		}
		local, ok := validatePosition(im["local"])
		if !ok {
			return nil, fmt.Errorf("bad local position")
		}
		if _, ok := validatePosition(im["position"]); !ok {
			return nil, fmt.Errorf("bad position")
		}
		pending, ok := validatePendingArray(im["pending"])
		if !ok {
			return nil, fmt.Errorf("bad pending")
		}
		if _, ok := asStr(im["state"]); !ok {
			return nil, fmt.Errorf("bad state")
		}
		if !validateRecReasonArray(im["invalid"]) || !validateRecReasonArray(im["undetermined"]) {
			return nil, fmt.Errorf("bad invalid/undetermined")
		}
		accArr, ok := asList(im["acceptances"])
		if !ok {
			return nil, fmt.Errorf("bad acceptances")
		}
		pi := &peerItem{ID: id, Local: local, Pending: pending, Owner: owner, Acceptances: map[[32]byte]*peerAcceptance{}}
		for _, av := range accArr {
			am, ok := asMap(av)
			if !ok || !exactKeys(am, "after", "checks", "class", "local", "record", "relying", "verdict") {
				return nil, fmt.Errorf("bad acceptance")
			}
			after, ok := validatePosition(am["after"])
			if !ok {
				return nil, fmt.Errorf("bad after position")
			}
			if !validateCheckArray(am["checks"]) {
				return nil, fmt.Errorf("bad checks")
			}
			if _, ok := asInt(am["class"]); !ok {
				return nil, fmt.Errorf("bad class")
			}
			localV, ok := asStr(am["local"])
			if !ok {
				return nil, fmt.Errorf("bad local verdict")
			}
			recS, ok := asStr(am["record"])
			if !ok {
				return nil, fmt.Errorf("bad acceptance record")
			}
			recD, ok := parseHexDigest(recS)
			if !ok {
				return nil, fmt.Errorf("bad acceptance digest")
			}
			relArr, ok := asList(am["relying"])
			if !ok {
				return nil, fmt.Errorf("bad relying")
			}
			for _, x := range relArr {
				s, ok := asStr(x)
				if !ok {
					return nil, fmt.Errorf("bad relying digest")
				}
				if _, ok := parseHexDigest(s); !ok {
					return nil, fmt.Errorf("bad relying digest")
				}
			}
			verdict, ok := asStr(am["verdict"])
			if !ok {
				return nil, fmt.Errorf("bad verdict")
			}
			pi.Acceptances[recD] = &peerAcceptance{Record: recD, Local: localV, After: after, Verdict: verdict, Owner: owner}
		}
		pr.Items[id] = pi
		pr.ItemIDs = append(pr.ItemIDs, id)
	}
	return pr, nil
}

func (c *checker) parseReports(raws [][]byte) {
	for i, data := range raws {
		pr, err := parsePeerReport(i+1, data)
		if err != nil {
			c.errors = append(c.errors, diag{Code: "F19", File: fmt.Sprintf("report/%d", i+1), Offset: 0})
			continue
		}
		c.peers = append(c.peers, pr)
	}
}

func (c *checker) displayID(it *ItemState) string {
	if it.Origin != nil && int(it.OriginLevel) > c.level {
		return "redacted:" + hexDigest(it.Origin.Digest())
	}
	return it.ID
}

func (p *peerReport) findItem(it *ItemState, display string) *peerItem {
	candidates := []string{display, it.ID}
	if it.Origin != nil {
		candidates = append(candidates, "redacted:"+hexDigest(it.Origin.Digest()))
	}
	for _, id := range candidates {
		if pi := p.Items[id]; pi != nil {
			return pi
		}
	}
	return nil
}

func keysEqual(a, b []string) bool {
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	if len(sa) != len(sb) {
		return false
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func positionEqualFull(a, b Position) bool {
	return a.Kind == b.Kind && a.LastCommon == b.LastCommon && a.Reason == b.Reason && keysEqual(a.Keys, b.Keys)
}

func (c *checker) evalM7PerPeer(it *ItemState, acc *AcceptanceState, peer *peerReport) CheckResult {
	if peer.Authority != "checked" {
		return CheckResult{Value: "unavailable", Reason: "M-7/report-suppressed"}
	}
	display := c.displayID(it)
	pi := peer.findItem(it, display)
	if pi == nil {
		return CheckResult{Value: "unavailable", Reason: "M-7/item-missing"}
	}
	// Common evidence: records in both scopes, less any whose body only one holds.
	common := map[[32]byte]bool{}
	for d, ref := range c.records {
		if !peer.ScopeRecords[d] {
			continue
		}
		ourBody := ref.bodyPresent
		peerBody := peer.ScopeBodies[d]
		if ourBody != peerBody {
			continue
		}
		common[d] = true
	}
	h := c.histOfItem(it, acc.Digest)
	for x := range h.set {
		if !common[x] {
			return CheckResult{Value: "unavailable", Reason: "M-7/outside-common"}
		}
	}
	pa := pi.Acceptances[acc.Digest]
	if pa == nil {
		return CheckResult{Value: "fail", Reason: "M-7/differs"}
	}
	if pa.Local != acc.Local {
		return CheckResult{Value: "fail", Reason: "M-7/differs"}
	}
	if !positionEqualFull(pa.After, acc.After) {
		return CheckResult{Value: "fail", Reason: "M-7/differs"}
	}
	if pi.Owner.Key != it.Owner.Key || pi.Owner.Reason != it.Owner.Reason {
		return CheckResult{Value: "fail", Reason: "M-7/differs"}
	}
	return CheckResult{Value: "pass"}
}

func (c *checker) evalM7(it *ItemState, acc *AcceptanceState) CheckResult {
	if len(c.peers) == 0 {
		if c.opts.Exchanged {
			return CheckResult{Value: "unavailable", Reason: "M-7/report-missing"}
		}
		return deferredCheck()
	}
	type res struct {
		d [32]byte
		r CheckResult
	}
	var results []res
	for _, p := range c.peers {
		r := c.evalM7PerPeer(it, acc, p)
		results = append(results, res{d: p.Digest, r: r})
	}
	sort.Slice(results, func(i, j int) bool {
		return bytes.Compare(results[i].d[:], results[j].d[:]) < 0
	})
	anyUnavailable := ""
	for _, x := range results {
		if x.r.Value == "fail" {
			return x.r
		}
		if x.r.Value == "unavailable" && anyUnavailable == "" {
			anyUnavailable = x.r.Reason
		}
	}
	if anyUnavailable != "" {
		return CheckResult{Value: "unavailable", Reason: anyUnavailable}
	}
	return CheckResult{Value: "pass"}
}

type alignmentRow struct {
	ReportIndex int
	Report      string
	Result      string
	Reason      string
}

func (c *checker) computeAlignment() ([]alignmentRow, bool) {
	var rows []alignmentRow
	failed := false
	if len(c.peers) == 0 {
		return rows, false
	}
	for _, p := range c.peers {
		row := alignmentRow{ReportIndex: p.Index, Report: hexDigest(p.Digest)}
		switch {
		case !c.opts.Exchanged:
			row.Result = "unavailable"
			row.Reason = "M-7/not-exchanged"
		case p.Authority != "checked":
			row.Result = "unavailable"
			row.Reason = "M-7/report-suppressed"
		default:
			match := true
			checkedAny := false
			for _, id := range c.itemOrder {
				if c.opts.Item != "" && id != c.opts.Item {
					continue
				}
				it := c.items[id]
				if it == nil || it.Acceptances == nil {
					// Processed items always have Acceptances non-nil? empty slice could be nil.
				}
				if it == nil {
					continue
				}
				checkedAny = true
				display := c.displayID(it)
				pi := p.findItem(it, display)
				if pi == nil {
					match = false
					break
				}
				if it.Local.Kind != pi.Local.Kind || !keysEqual(it.Local.Keys, pi.Local.Keys) {
					match = false
					break
				}
				ours := pendingSet(it.LocalPending)
				theirs := pendingSet(pi.Pending)
				if !stringSetEqual(ours, theirs) {
					match = false
					break
				}
				if it.Owner.Key != pi.Owner.Key || it.Owner.Reason != pi.Owner.Reason {
					match = false
					break
				}
			}
			_ = checkedAny
			if match {
				row.Result = "pass"
				row.Reason = ""
			} else {
				row.Result = "fail"
				row.Reason = "M-7/position-differs"
				failed = true
			}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ReportIndex < rows[j].ReportIndex })
	return rows, failed
}

func pendingSet(ps []Pending) map[string]bool {
	m := map[string]bool{}
	for _, p := range ps {
		m[p.As+"\x00"+p.Key] = true
	}
	return m
}

func stringSetEqual(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

type comparisonRow struct {
	ReportIndex int
	Acceptance  string
	Item        string
	Reason      string
	Report      string
	Result      string
}

func (c *checker) computeComparisons() []comparisonRow {
	var rows []comparisonRow
	for _, p := range c.peers {
		for _, id := range c.itemOrder {
			if c.opts.Item != "" && id != c.opts.Item {
				continue
			}
			it := c.items[id]
			if it == nil {
				continue
			}
			for _, acc := range it.Acceptances {
				r := c.evalM7PerPeer(it, acc, p)
				result := r.Value
				if result != "pass" && result != "fail" && result != "unavailable" {
					result = "unavailable"
				}
				rows = append(rows, comparisonRow{
					ReportIndex: p.Index,
					Acceptance:  hexDigest(acc.Digest),
					Item:        c.displayID(it),
					Reason:      r.Reason,
					Report:      hexDigest(p.Digest),
					Result:      result,
				})
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ReportIndex != rows[j].ReportIndex {
			return rows[i].ReportIndex < rows[j].ReportIndex
		}
		return rows[i].Acceptance < rows[j].Acceptance
	})
	return rows
}
