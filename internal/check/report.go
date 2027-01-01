package check

import (
	"bytes"
	"sort"
	"strings"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/trust"
)

// Run is an alias for Check.
func Run(b *bundle.Bundle, t *trust.Trust, reports [][]byte, opts Options) (*Result, error) {
	return Check(b, t, reports, opts)
}

// Check runs the M1 checker on a bundle and trust evidence with optional
// comparison reports, returning the canonical JSON report and exit code.
func Check(b *bundle.Bundle, t *trust.Trust, reports [][]byte, opts Options) (*Result, error) {
	c, err := newChecker(b, t, opts)
	if err != nil {
		return nil, err
	}
	c.parseReports(reports)
	c.collectItems()
	c.processAllItems()

	// Errors are always sorted by file, offset, code (3.10).
	sort.Slice(c.errors, func(i, j int) bool {
		if c.errors[i].File != c.errors[j].File {
			return c.errors[i].File < c.errors[j].File
		}
		if c.errors[i].Offset != c.errors[j].Offset {
			return c.errors[i].Offset < c.errors[j].Offset
		}
		return c.errors[i].Code < c.errors[j].Code
	})
	// Ignored sorted by file then offset; offset is always zero here.
	sort.Slice(c.ignored, func(i, j int) bool {
		if c.ignored[i].File != c.ignored[j].File {
			return c.ignored[i].File < c.ignored[j].File
		}
		return c.ignored[i].Reason < c.ignored[j].Reason
	})
	// Deduplicate ignored rows.
	if len(c.ignored) > 1 {
		var out []ignoredRow
		for _, r := range c.ignored {
			if len(out) > 0 && out[len(out)-1] == r {
				continue
			}
			out = append(out, r)
		}
		c.ignored = out
	}

	hasErrors := len(c.errors) > 0
	authority := "checked"
	if hasErrors {
		authority = "suppressed"
		if c.opts.Diagnose {
			authority = "diagnostic"
		}
	}
	derive := !hasErrors || c.opts.Diagnose

	// Build scope.
	recordsArr := make([]string, 0, len(c.records))
	bodiesArr := []string{}
	for d, ref := range c.records {
		recordsArr = append(recordsArr, hexDigest(d))
		if ref.bodyPresent {
			bodiesArr = append(bodiesArr, hexDigest(d))
		}
	}
	sort.Strings(recordsArr)
	sort.Strings(bodiesArr)
	trustRows := make([]map[string]any, 0, len(c.t.Files))
	for _, f := range c.t.Files {
		trustRows = append(trustRows, map[string]any{
			"digest": hexDigest(f.Digest),
			"file":   "trust/" + f.File,
		})
	}
	sortMaps(trustRows)

	errorRows := make([]map[string]any, 0, len(c.errors))
	for _, e := range c.errors {
		errorRows = append(errorRows, map[string]any{
			"code":   e.Code,
			"file":   e.File,
			"offset": e.Offset,
		})
	}
	ignoredRows := make([]map[string]any, 0, len(c.ignored))
	for _, ig := range c.ignored {
		ignoredRows = append(ignoredRows, map[string]any{
			"file":   ig.File,
			"reason": ig.Reason,
		})
	}

	itemsOut := []any{}
	comparisonsOut := []any{}
	alignmentOut := []any{}
	alignmentFailed := false
	if derive {
		comps := c.computeComparisons()
		for _, r := range comps {
			comparisonsOut = append(comparisonsOut, map[string]any{
				"acceptance": r.Acceptance,
				"item":       r.Item,
				"reason":     r.Reason,
				"report":     r.Report,
				"result":     r.Result,
			})
		}
		align, failed := c.computeAlignment()
		alignmentFailed = failed
		for _, r := range align {
			alignmentOut = append(alignmentOut, map[string]any{
				"report": r.Report,
				"result": r.Result,
				"reason": r.Reason,
			})
		}
		itemsOut = c.buildItems()
	}

	report := map[string]any{
		"v":         1,
		"authority": authority,
		"level":     c.level,
		"scope": map[string]any{
			"records": recordsArr,
			"bodies":  bodiesArr,
			"trust":   trustRows,
		},
		"errors":      errorRows,
		"ignored":     ignoredRows,
		"comparisons": comparisonsOut,
		"alignment":   alignmentOut,
		"items":       itemsOut,
	}
	data, err := canon.EncodeJSON(report)
	if err != nil {
		return nil, err
	}
	parsed, err := canon.ParseJSON(data)
	if err != nil {
		return nil, err
	}
	exit := 0
	if hasErrors {
		exit = 4
	} else {
		exit = c.exitCode(alignmentFailed)
	}
	return &Result{JSON: data, ExitCode: exit, Report: parsed.(map[string]any)}, nil
}

func sortMaps(ms []map[string]any) {
	if len(ms) < 2 {
		return
	}
	keys := make([][]byte, len(ms))
	for i, m := range ms {
		b, _ := canon.EncodeJSON(m)
		keys[i] = b
	}
	idx := make([]int, len(ms))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool { return bytes.Compare(keys[idx[i]], keys[idx[j]]) < 0 })
	out := make([]map[string]any, len(ms))
	for i, k := range idx {
		out[i] = ms[k]
	}
	copy(ms, out)
}

func positionMap(p Position) map[string]any {
	keys := p.Keys
	if keys == nil {
		keys = []string{}
	}
	return map[string]any{
		"keys":        keys,
		"kind":        p.Kind,
		"last_common": p.LastCommon,
		"reason":      p.Reason,
	}
}

func ownerMap(o Owner) map[string]any {
	return map[string]any{"key": o.Key, "reason": o.Reason}
}

func pendingMaps(ps []Pending) []any {
	out := make([]any, 0, len(ps))
	for _, p := range ps {
		out = append(out, map[string]any{
			"as":     p.As,
			"key":    p.Key,
			"record": p.Record,
		})
	}
	return out
}

func recReasonMaps(rs []RecReason) []any {
	out := make([]any, 0, len(rs))
	for _, r := range rs {
		out = append(out, map[string]any{
			"reason": r.Reason,
			"record": r.Record,
		})
	}
	return out
}

func checkMap(ch CheckResult, index int) map[string]any {
	kind := "verdict"
	if ch.Value == "unknown" || ch.Value == "unavailable" {
		kind = "unavailable"
	}
	reason := ch.Reason
	if ch.Value == "pass" {
		reason = ""
	}
	return map[string]any{
		"check":   "M-" + itoa(index+1),
		"kind":    kind,
		"missing": digestStrings(ch.Missing),
		"reason":  reason,
		"value":   ch.Value,
	}
}

func itoa(n int) string {
	if n < 10 {
		return string(byte('0' + n))
	}
	return string([]byte{byte('0' + n/10), byte('0' + n%10)})
}

func acceptanceMap(a *AcceptanceState) map[string]any {
	checks := make([]any, 0, len(a.Checks))
	for i, ch := range a.Checks {
		checks = append(checks, checkMap(ch, i))
	}
	return map[string]any{
		"after":   positionMap(a.After),
		"checks":  checks,
		"class":   a.Class,
		"local":   a.Local,
		"record":  hexDigest(a.Digest),
		"relying": digestStrings(a.Relying),
		"verdict": a.Verdict,
	}
}

func (c *checker) buildItems() []any {
	var list []*ItemState
	for _, id := range c.itemOrder {
		if c.opts.Item != "" && id != c.opts.Item {
			continue
		}
		if it := c.items[id]; it != nil {
			list = append(list, it)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		return c.displayID(list[i]) < c.displayID(list[j])
	})
	out := make([]any, 0, len(list))
	for _, it := range list {
		accMaps := make([]map[string]any, 0, len(it.Acceptances))
		for _, a := range it.Acceptances {
			accMaps = append(accMaps, acceptanceMap(a))
		}
		sortMaps(accMaps)
		accArr := make([]any, 0, len(accMaps))
		for _, m := range accMaps {
			accArr = append(accArr, m)
		}
		out = append(out, map[string]any{
			"id":           c.displayID(it),
			"reporter":     hexKey(it.Reporter),
			"owner":        ownerMap(it.Owner),
			"local":        positionMap(it.Local),
			"position":     positionMap(it.Final),
			"pending":      pendingMaps(it.FinalPending),
			"state":        it.State,
			"invalid":      recReasonMaps(it.Invalid),
			"undetermined": recReasonMaps(it.Undetermined),
			"acceptances":  accArr,
		})
	}
	return out
}

func (c *checker) exitCode(alignmentFailed bool) int {
	highest := 0
	stateChanging := map[string]bool{
		"origin": true, "offer": true, "acceptance": true,
		"refusal": true, "release": true, "closure": true,
	}
	for _, id := range c.itemOrder {
		if c.opts.Item != "" && id != c.opts.Item {
			continue
		}
		it := c.items[id]
		if it == nil {
			continue
		}
		for _, a := range it.Acceptances {
			switch a.Verdict {
			case "mismatch":
				if highest < 3 {
					highest = 3
				}
			case "rejected":
				if highest < 2 {
					highest = 2
				}
			case "pending":
				if highest < 1 {
					highest = 1
				}
			}
		}
		for _, inv := range it.Invalid {
			typ := inv.Reason
			if i := strings.IndexByte(typ, '/'); i >= 0 {
				typ = typ[:i]
			}
			if stateChanging[typ] && highest < 2 {
				highest = 2
			}
		}
		if len(it.Undetermined) > 0 && highest < 1 {
			highest = 1
		}
		if (it.Owner.Key == "" && it.Owner.Reason != "") && highest < 1 {
			highest = 1
		}
		if (it.Final.Kind == "unavailable" || it.Local.Kind == "unavailable") && highest < 1 {
			highest = 1
		}
	}
	if alignmentFailed && highest < 3 {
		highest = 3
	}
	return highest
}
