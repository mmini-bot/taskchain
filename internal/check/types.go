package check

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"sort"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

// Options are the checker switches of DESIGN.md 6 and 7.3.
type Options struct {
	Exchanged bool
	Item      string
	Relied    []string
	MaxLevel  int // 1..3; zero means 3
	Diagnose  bool
}

// Result is the output report as canonical JSON plus its exit code.
type Result struct {
	JSON     []byte
	ExitCode int
	Report   map[string]any
}

// ValState is three-valued record validity.
type ValState int

const (
	Valid ValState = iota
	Invalid
	Unknown
)

// ValResult is a record validity judgement.
type ValResult struct {
	State   ValState
	Reason  string
	Missing [][32]byte
}

// CheckResult is one M-1..M-8 check value.
type CheckResult struct {
	Value    string // pass, fail, unknown (M-7: pass, fail, deferred, unavailable)
	Reason   string
	Missing  [][32]byte
	Outside  bool // fail rests only on records outside the act's history
	Mismatch bool // a conflict that makes the verdict Mismatch (class 3)
}

// Position is a derived position (6.2, 6.3).
type Position struct {
	Keys       []string
	Kind       string // assignee, candidates, unavailable
	LastCommon string
	Reason     string
}

// Owner is the derived item owner (6.2, 2.3).
type Owner struct {
	Key    string
	Reason string
}

// Pending is one pending party row.
type Pending struct {
	As     string // receiver, acceptor
	Key    string
	Record string
}

// RecReason is an invalid/undetermined row.
type RecReason struct {
	Reason string
	Record string
}

// AcceptanceState holds one acceptance's local and final state.
type AcceptanceState struct {
	Digest        [32]byte
	Rec           *record.Record
	Local         string
	Verdict       string
	Class         int
	After         Position
	Checks        []CheckResult // final checks M-1..M-8
	LocalChecks   []CheckResult
	Relying       [][32]byte
	LocalFork     bool
	FinalFork     bool
	Validity      ValResult
	FinalValidity ValResult
}

// ItemState is the checker's state for one item.
type ItemState struct {
	ID           string
	Reporter     [32]byte
	Origin       *record.Record
	OriginLevel  uint8
	Owner        Owner
	OwnerKey     [32]byte
	OwnerKind    byte
	Local        Position
	Final        Position
	LocalPending []Pending
	FinalPending []Pending
	State        string
	Invalid      []RecReason
	Undetermined []RecReason
	Acceptances  []*AcceptanceState
	Terms        *record.Terms
	TermsErr     bool
	RosterKind   byte
	OriginCount  int
	Records      []*record.Record
	ByDigest     map[[32]byte]*record.Record
	Topo         [][32]byte
	TopoIndex    map[[32]byte]int
	ValidLocal   map[[32]byte]ValResult
	ValidFinal   map[[32]byte]ValResult
	VerdictLocal map[[32]byte]string
	VerdictFinal map[[32]byte]string
	ForkLocal    map[[32]byte]bool
	ForkFinal    map[[32]byte]bool
	ForkSetLocal map[[32]byte]bool
	ForkSetFinal map[[32]byte]bool
}

type recordRef struct {
	rec         *record.Record
	bodyPresent bool
	fromTrust   bool
	file        string
}

type historyInfo struct {
	set       map[[32]byte]bool
	missing   [][32]byte
	crossItem bool
	cycle     bool
	order     [][32]byte // item records in this history, topological-ish
}

type checker struct {
	b             *bundle.Bundle
	t             *trust.Trust
	opts          Options
	level         int
	records       map[[32]byte]*recordRef // bundle + trust grants/assertions
	bundleEntries map[[32]byte]*bundle.Entry
	histCache     map[[32]byte]*historyInfo
	histVisiting  map[[32]byte]bool
	errors        []diag
	ignored       []ignoredRow
	items         map[string]*ItemState
	itemOrder     []string
	peers         []*peerReport
	reportErrors  []diag
	reliedSet     map[[32]byte]bool
	withdrawals   []*record.Record
	entryCache    map[[32]byte]*entryResult
	noCache       bool
}

type diag struct {
	Code   string
	File   string
	Offset int
}

type ignoredRow struct {
	File   string
	Reason string
}

func hexDigest(d [32]byte) string { return hex.EncodeToString(d[:]) }
func hexKey(k [32]byte) string    { return hex.EncodeToString(k[:]) }

func parseHexDigest(s string) ([32]byte, bool) {
	var out [32]byte
	if len(s) != 64 {
		return out, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

func digestStrings(ds [][32]byte) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, hexDigest(d))
	}
	sort.Strings(out)
	// Deduplicate.
	uniq := out[:0]
	for _, s := range out {
		if len(uniq) == 0 || uniq[len(uniq)-1] != s {
			uniq = append(uniq, s)
		}
	}
	return uniq
}

func sortDigests(ds [][32]byte) [][32]byte {
	out := append([][32]byte(nil), ds...)
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i][:], out[j][:]) < 0
	})
	return out
}

func canonSort[T any](items []T, toMap func(T) map[string]any) {
	if len(items) < 2 {
		return
	}
	keys := make([][]byte, len(items))
	for i, it := range items {
		b, _ := canon.EncodeJSON(toMap(it))
		keys[i] = b
	}
	idx := make([]int, len(items))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool { return bytes.Compare(keys[idx[i]], keys[idx[j]]) < 0 })
	out := make([]T, len(items))
	for i, k := range idx {
		out[i] = items[k]
	}
	copy(items, out)
}

func reportDigest(data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("taskchain/v1/report"))
	h.Write([]byte{0})
	h.Write(data)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
