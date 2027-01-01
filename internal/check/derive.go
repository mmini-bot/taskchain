package check

import (
	"bytes"
	"sort"

	"github.com/mmini-bot/taskchain/internal/record"
)

func (c *checker) acceptanceStates(it *ItemState) map[[32]byte]*AcceptanceState {
	m := map[[32]byte]*AcceptanceState{}
	for _, r := range it.Records {
		if r.Header.Type != record.TypeAcceptance {
			continue
		}
		d := r.Digest()
		m[d] = &AcceptanceState{Digest: d, Rec: r}
	}
	return m
}

func (c *checker) processItem(it *ItemState) {
	states := c.acceptanceStates(it)
	// Stable order for output.
	var accs []*AcceptanceState
	for _, r := range it.Records {
		if s := states[r.Digest()]; s != nil {
			accs = append(accs, s)
		}
	}
	sort.Slice(accs, func(i, j int) bool {
		return bytes.Compare(accs[i].Digest[:], accs[j].Digest[:]) < 0
	})

	// --- (1) local ---
	for _, d := range it.Topo {
		r := it.ByDigest[d]
		vr := c.evalValidity(it, d, true)
		it.ValidLocal[d] = vr
		if r.Header.Type != record.TypeAcceptance {
			continue
		}
		acc := states[d]
		acc.Validity = vr
		checks := make([]CheckResult, 8)
		for i := 1; i <= 8; i++ {
			if i == 7 {
				checks[i-1] = deferredCheck()
				continue
			}
			checks[i-1] = c.evalCheck(it, acc, i, true)
		}
		acc.LocalChecks = checks
		v, class := verdictFromChecks(checks, true, c.reliedSet[d], false, deferredCheck())
		if vr.State == Invalid && v == "accepted" {
			v, class = "rejected", 0
		}
		it.VerdictLocal[d] = v
		acc.Local = v
		acc.Class = class
	}
	// Local forks (6.4(c)).
	c.detectForks(it, true, it.ValidLocal, it.VerdictLocal, states)
	it.Local = c.derivePosition(it, mapKeys(it.ByDigest), true)
	it.LocalPending = c.derivePending(it, true)
	it.Owner, it.OwnerKey = c.deriveOwner(it)
	for _, acc := range accs {
		h := c.histOfItem(it, acc.Digest)
		acc.After = c.derivePosition(it, h.set, true)
	}

	// --- (2)/(3) final ---
	for _, d := range it.Topo {
		r := it.ByDigest[d]
		vr := c.evalValidity(it, d, false)
		it.ValidFinal[d] = vr
		if r.Header.Type != record.TypeAcceptance {
			continue
		}
		acc := states[d]
		acc.FinalValidity = vr
		local := acc.LocalChecks
		checks := make([]CheckResult, 8)
		checks[0] = local[0] // M-1
		checks[1] = c.evalCheck(it, acc, 2, false)
		checks[2] = local[2] // M-3
		checks[3] = local[3] // M-4
		checks[4] = local[4] // M-5
		checks[5] = c.evalCheck(it, acc, 6, false)
		checks[6] = c.m7ForAcceptance(it, acc)
		checks[7] = local[7] // M-8
		acc.Checks = checks
		reliance := c.reliedSet[d] || c.anyHistoryCites(d)
		v, class := verdictFromChecks(checks, false, reliance, false, checks[6])
		if vr.State == Invalid && v == "accepted" {
			v, class = "rejected", 0
		}
		it.VerdictFinal[d] = v
		acc.Verdict = v
		acc.Class = class
	}
	// Final forks.
	c.detectForks(it, false, it.ValidFinal, it.VerdictFinal, states)
	it.Final = c.derivePosition(it, mapKeys(it.ByDigest), false)
	it.FinalPending = c.derivePending(it, false)
	it.State = c.deriveState(it)

	// Relying digests and final validity lists.
	for _, acc := range accs {
		acc.Relying = c.relyingOn(it, acc.Digest)
	}
	var invalid, undetermined []RecReason
	for _, r := range it.Records {
		d := r.Digest()
		vr := it.ValidFinal[d]
		switch vr.State {
		case Invalid:
			invalid = append(invalid, RecReason{Reason: vr.Reason, Record: hexDigest(d)})
		case Unknown:
			undetermined = append(undetermined, RecReason{Reason: vr.Reason, Record: hexDigest(d)})
		}
	}
	canonSort(invalid, func(x RecReason) map[string]any {
		return map[string]any{"reason": x.Reason, "record": x.Record}
	})
	canonSort(undetermined, func(x RecReason) map[string]any {
		return map[string]any{"reason": x.Reason, "record": x.Record}
	})
	it.Invalid = invalid
	it.Undetermined = undetermined
	it.Acceptances = accs
}

func mapKeys(m map[[32]byte]*record.Record) map[[32]byte]bool {
	out := map[[32]byte]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}

func (c *checker) anyHistoryCites(d [32]byte) bool {
	for rd := range c.b.Records {
		if rd == d {
			continue
		}
		h := c.history(rd, nil)
		if h != nil && h.set[d] {
			return true
		}
	}
	return false
}

func (c *checker) detectForks(it *ItemState, local bool, validity map[[32]byte]ValResult, verdicts map[[32]byte]string, states map[[32]byte]*AcceptanceState) {
	forkSet := it.ForkSetLocal
	forkFlags := it.ForkLocal
	if !local {
		forkSet = it.ForkSetFinal
		forkFlags = it.ForkFinal
	}
	var accDigests [][32]byte
	for d := range states {
		if validity[d].State != Valid {
			continue
		}
		if verdicts[d] != "accepted" {
			continue
		}
		accDigests = append(accDigests, d)
	}
	sortDigests(accDigests)
	hist := map[[32]byte]map[[32]byte]bool{}
	for _, d := range accDigests {
		hist[d] = c.histOfItem(it, d).set
	}
	for i := 0; i < len(accDigests); i++ {
		for j := i + 1; j < len(accDigests); j++ {
			a, b := accDigests[i], accDigests[j]
			if hist[a][b] || hist[b][a] {
				continue
			}
			forkFlags[a] = true
			forkFlags[b] = true
			forkSet[a] = true
			forkSet[b] = true
		}
	}
	for _, d := range accDigests {
		if !forkFlags[d] {
			continue
		}
		verdicts[d] = "mismatch"
		if s := states[d]; s != nil {
			if local {
				s.Local = "mismatch"
				s.LocalFork = true
			} else {
				s.Verdict = "mismatch"
				s.FinalFork = true
			}
			s.Class = 3
		}
	}
}

func (c *checker) derivePosition(it *ItemState, set map[[32]byte]bool, local bool) Position {
	unavail := func(reason string) Position {
		return Position{Keys: []string{}, Kind: "unavailable", LastCommon: "", Reason: reason}
	}
	if it.OriginCount > 1 {
		return unavail("unavailable: two origins")
	}
	if it.Origin == nil {
		return unavail("unavailable: no origin")
	}
	validity := it.ValidLocal
	verdicts := it.VerdictLocal
	forkSet := it.ForkSetLocal
	if !local {
		validity = it.ValidFinal
		verdicts = it.VerdictFinal
		forkSet = it.ForkSetFinal
	}
	if ov := validity[it.Origin.Digest()]; ov.State == Invalid {
		return unavail("unavailable: invalid origin")
	}
	if it.OwnerKind == 2 && it.RosterKind != 0 {
		return unavail("unavailable: alternate owner unsupported in v1")
	}
	var tips [][32]byte
	for d := range set {
		r := it.ByDigest[d]
		if r == nil || r.Header.Type != record.TypeAcceptance {
			continue
		}
		if vr, ok := validity[d]; ok && vr.State == Invalid {
			continue
		}
		v := verdicts[d]
		if v == "accepted" || (v == "mismatch" && forkSet[d]) {
			tips = append(tips, d)
		}
	}
	if len(tips) == 0 {
		return Position{
			Keys:       []string{hexKey(it.Origin.Header.Signer)},
			Kind:       "assignee",
			LastCommon: "",
			Reason:     "",
		}
	}
	hist := map[[32]byte]map[[32]byte]bool{}
	for _, d := range tips {
		hist[d] = c.histOfItem(it, d).set
	}
	var maximal [][32]byte
	for _, a := range tips {
		dominated := false
		for _, b := range tips {
			if a == b {
				continue
			}
			if hist[b][a] && !hist[a][b] {
				dominated = true
				break
			}
		}
		if !dominated {
			maximal = append(maximal, a)
		}
	}
	if len(maximal) == 1 {
		r := it.ByDigest[maximal[0]]
		return Position{
			Keys:       []string{hexKey(r.Header.Signer)},
			Kind:       "assignee",
			LastCommon: "",
			Reason:     "",
		}
	}
	keySet := map[string]bool{}
	for _, d := range maximal {
		keySet[hexKey(it.ByDigest[d].Header.Signer)] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// Longest/latest common item record among all branch histories.
	common := map[[32]byte]bool{}
	first := true
	for _, d := range maximal {
		if first {
			for k := range hist[d] {
				common[k] = true
			}
			first = false
		} else {
			for k := range common {
				if !hist[d][k] {
					delete(common, k)
				}
			}
		}
	}
	lastCommon := ""
	bestIdx := -1
	for d := range common {
		if _, ok := it.ByDigest[d]; !ok {
			continue
		}
		idx := it.TopoIndex[d]
		if idx > bestIdx {
			bestIdx = idx
			lastCommon = hexDigest(d)
		}
	}
	return Position{Keys: keys, Kind: "candidates", LastCommon: lastCommon, Reason: ""}
}

func (c *checker) deriveOwner(it *ItemState) (Owner, [32]byte) {
	key, ok, reason := c.ownerKey(it)
	if !ok {
		return Owner{Key: "", Reason: reason}, [32]byte{}
	}
	return Owner{Key: hexKey(key), Reason: ""}, key
}

func (c *checker) derivePending(it *ItemState, local bool) []Pending {
	validity := it.ValidLocal
	verdicts := it.VerdictLocal
	forkSet := it.ForkSetLocal
	if !local {
		validity = it.ValidFinal
		verdicts = it.VerdictFinal
		forkSet = it.ForkSetFinal
	}
	closed := false
	for _, r := range it.Records {
		if r.Header.Type == record.TypeClosure {
			if vr := validity[r.Digest()]; vr.State == Valid {
				closed = true
				break
			}
		}
	}
	if closed {
		return []Pending{}
	}
	var out []Pending
	seen := map[string]bool{}
	add := func(p Pending) {
		k := p.As + "\x00" + p.Key + "\x00" + p.Record
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, p)
	}
	// Open offers: receiver pending.
	for _, r := range it.Records {
		if r.Header.Type != record.TypeOffer {
			continue
		}
		d := r.Digest()
		if vr := validity[d]; vr.State == Invalid {
			continue
		}
		offClosed := false
		for _, other := range it.Records {
			od := other.Digest()
			switch other.Header.Type {
			case record.TypeRefusal, record.TypeRelease:
				if other.Header.OfferDigest == d && validity[od].State == Valid {
					offClosed = true
				}
			case record.TypeAcceptance:
				if other.Header.OfferDigest == d {
					v := verdicts[od]
					if v == "accepted" || (v == "mismatch" && forkSet[od]) {
						offClosed = true
					}
				}
			}
		}
		if !offClosed {
			add(Pending{As: "receiver", Key: hexKey(r.Header.OfferReceiver), Record: hexDigest(d)})
		}
	}
	// Pending acceptances: acceptor pending.
	for _, r := range it.Records {
		if r.Header.Type != record.TypeAcceptance {
			continue
		}
		d := r.Digest()
		if verdicts[d] == "pending" && validity[d].State != Invalid {
			add(Pending{As: "acceptor", Key: hexKey(r.Header.Signer), Record: hexDigest(d)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri := 0
		if out[i].As == "acceptor" {
			ri = 1
		}
		rj := 0
		if out[j].As == "acceptor" {
			rj = 1
		}
		if ri != rj {
			return ri < rj
		}
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].Record < out[j].Record
	})
	return out
}

func (c *checker) deriveState(it *ItemState) string {
	var closure *record.Record
	for _, d := range it.Topo {
		r := it.ByDigest[d]
		if r.Header.Type != record.TypeClosure {
			continue
		}
		if it.ValidFinal[d].State == Valid {
			closure = r
		}
	}
	if closure != nil {
		switch closure.Header.Outcome {
		case 1:
			return "closed-satisfied"
		case 2:
			return "closed-unsatisfied"
		case 3:
			return "closed-abandoned"
		}
	}
	for _, d := range it.Topo {
		r := it.ByDigest[d]
		if r.Header.Type == record.TypeCompletion && it.ValidFinal[d].State == Valid {
			return "completed"
		}
	}
	for _, p := range it.FinalPending {
		if p.As == "receiver" {
			return "offered"
		}
	}
	return "open"
}

func (c *checker) relyingOn(it *ItemState, accDigest [32]byte) [][32]byte {
	var out [][32]byte
	for rd, e := range c.b.Records {
		if rd == accDigest || e.Record == nil {
			continue
		}
		h := c.history(rd, nil)
		if h == nil || !h.set[accDigest] {
			continue
		}
		r := e.Record
		if r.Header.Type.IsStanding() {
			out = append(out, rd)
			continue
		}
		if r.Header.Item != it.ID {
			continue
		}
		if it.ValidFinal[rd].State == Valid {
			out = append(out, rd)
		}
	}
	if c.reliedSet[accDigest] {
		out = append(out, accDigest)
	}
	return sortDigests(out)
}

func (c *checker) processAllItems() {
	for _, id := range c.itemOrder {
		if c.opts.Item != "" && id != c.opts.Item {
			continue
		}
		c.processItem(c.items[id])
	}
}
