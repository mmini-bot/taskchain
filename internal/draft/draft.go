// Package draft implements the JSON draft format for taskchain records and
// embedded structs, and turns drafts into signed TC1 records (DESIGN.md 3.3,
// 3.8, 4.1, 5.1, 7.3).
//
// A draft is canonical JSON (3.8): UTF-8, object keys sorted bytewise and
// unique, no whitespace, integers only, lowercase hex, final LF. Field names
// are the DESIGN.md 3.3 field names in lowercase, with the same optionality
// as the encoded schema. Header fields sit at the top level and body fields
// sit under "body"; nested structs are nested objects and lists/sets are
// arrays.
//
// Value encodings: text fields are JSON strings; uint and enum fields are JSON
// integers; bytes fields are lowercase hex strings (any even length); digest
// and key fields are exactly 64 lowercase hex digits. The header "type" field
// is the record type name as a string ("origin", "offer", "acceptance",
// "refusal", "release-request", "release", "completion", "report", "closure",
// "binding", "grant", "withdrawal", "assertion"). The declaration fields
// E-1..E-5 are written "e-1".."e-5". Optional fields are omitted when absent
// (there is no null); an empty array is an empty list or set.
//
// The signer fills header fields the draft leaves out: "v" defaults to 1,
// "signer" defaults to the signing key, "body" (the body digest) is computed
// from the encoded body, and "binding" defaults to zero for a binding record
// (it must be supplied for every other type). For origin and standing records
// "prev" and "roster" may be omitted (empty and kind 0); "item" defaults to
// "-" and "terms" to zero for binding and assertion records. Every salt
// (body, terms, offer-terms) is optional in a draft and is generated from
// crypto/rand when omitted; specifying it reproduces fixtures (8.1).
//
// Validation failures are format diagnostics (*record.Error) using the codes
// of DESIGN.md 3.10: F05 unknown field, F06 missing required field, F09 wrong
// JSON value kind, F11 value out of range or malformed hex, F12 duplicate set
// element, and F18 when the input is not canonical JSON. Encoder-level checks
// keep their own codes.
package draft

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

const maxUint = uint64(1<<63 - 1)

func errAt(code, path, format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	if path != "" {
		msg = path + ": " + msg
	}
	return &record.Error{Code: code, Offset: 0, Msg: msg}
}

func wrapErr(err error) error {
	if err == nil {
		return nil
	}
	switch e := err.(type) {
	case *record.Error:
		return e
	case *canon.Error:
		return &record.Error{Code: e.Code, Offset: e.Offset, Msg: e.Msg}
	default:
		return &record.Error{Code: "F11", Offset: 0, Msg: err.Error()}
	}
}

func parseJSONObject(data []byte) (map[string]any, error) {
	v, err := canon.ParseJSON(data)
	if err != nil {
		return nil, &record.Error{Code: "F18", Offset: 0, Msg: "draft JSON: " + err.Error()}
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errAt("F09", "", "draft root must be an object")
	}
	return m, nil
}

func checkKeys(m map[string]any, path string, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		set[k] = true
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !set[k] {
			p := k
			if path != "" {
				p = path + "." + k
			}
			return errAt("F05", p, "unknown field %q", k)
		}
	}
	return nil
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func toMap(v any, path string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errAt("F09", path, "expected object")
	}
	return m, nil
}

func toArray(v any, path string) ([]any, error) {
	a, ok := v.([]any)
	if !ok {
		return nil, errAt("F09", path, "expected array")
	}
	return a, nil
}

func toString(v any, path string) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errAt("F09", path, "expected string")
	}
	return s, nil
}

func toUint(v any, path string, min, max uint64) (uint64, error) {
	n, ok := v.(int64)
	if !ok {
		return 0, errAt("F09", path, "expected integer")
	}
	if n < 0 {
		return 0, errAt("F11", path, "integer out of range")
	}
	u := uint64(n)
	if u < min || u > max {
		return 0, errAt("F11", path, "integer %d out of range %d..%d", u, min, max)
	}
	return u, nil
}

func toEnum(v any, path string, min, max uint64) (byte, error) {
	u, err := toUint(v, path, min, max)
	if err != nil {
		return 0, err
	}
	return byte(u), nil
}

func toHex(v any, path string) ([]byte, error) {
	s, ok := v.(string)
	if !ok {
		return nil, errAt("F09", path, "expected hexadecimal string")
	}
	if len(s)%2 != 0 {
		return nil, errAt("F11", path, "hex string must have even length")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errAt("F11", path, "hex digits must be lowercase 0-9a-f")
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, errAt("F11", path, "invalid hex: %v", err)
	}
	if b == nil {
		b = []byte{}
	}
	return b, nil
}

func toDigest(v any, path string) ([32]byte, error) {
	var out [32]byte
	b, err := toHex(v, path)
	if err != nil {
		return out, err
	}
	if len(b) != 32 {
		return out, errAt("F11", path, "digest/key must be 32 bytes (64 hex digits), got %d", len(b))
	}
	copy(out[:], b)
	return out, nil
}

func toKey(v any, path string) ([32]byte, error) {
	k, err := toDigest(v, path)
	if err != nil {
		return k, err
	}
	if k == ([32]byte{}) {
		return k, errAt("F11", path, "zero key is not a valid Ed25519 public key")
	}
	return k, nil
}

// --- field accessors ---

func reqStr(m map[string]any, key, path string) (string, error) {
	v, ok := m[key]
	if !ok {
		return "", errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toString(v, join(path, key))
}

func optStr(m map[string]any, key, path string) (string, bool, error) {
	v, ok := m[key]
	if !ok {
		return "", false, nil
	}
	s, err := toString(v, join(path, key))
	if err != nil {
		return "", false, err
	}
	return s, true, nil
}

func reqUint(m map[string]any, key, path string, min, max uint64) (uint64, error) {
	v, ok := m[key]
	if !ok {
		return 0, errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toUint(v, join(path, key), min, max)
}

func optUint(m map[string]any, key, path string, min, max uint64) (uint64, bool, error) {
	v, ok := m[key]
	if !ok {
		return 0, false, nil
	}
	u, err := toUint(v, join(path, key), min, max)
	if err != nil {
		return 0, false, err
	}
	return u, true, nil
}

func reqEnum(m map[string]any, key, path string, min, max uint64) (byte, error) {
	v, ok := m[key]
	if !ok {
		return 0, errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toEnum(v, join(path, key), min, max)
}

func optEnum(m map[string]any, key, path string, min, max uint64) (byte, bool, error) {
	v, ok := m[key]
	if !ok {
		return 0, false, nil
	}
	e, err := toEnum(v, join(path, key), min, max)
	if err != nil {
		return 0, false, err
	}
	return e, true, nil
}

func reqDigest(m map[string]any, key, path string) ([32]byte, error) {
	v, ok := m[key]
	if !ok {
		return [32]byte{}, errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toDigest(v, join(path, key))
}

func optDigest(m map[string]any, key, path string) ([32]byte, bool, error) {
	v, ok := m[key]
	if !ok {
		return [32]byte{}, false, nil
	}
	d, err := toDigest(v, join(path, key))
	if err != nil {
		return [32]byte{}, false, err
	}
	return d, true, nil
}

func reqKey(m map[string]any, key, path string) ([32]byte, error) {
	v, ok := m[key]
	if !ok {
		return [32]byte{}, errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toKey(v, join(path, key))
}

func optKey(m map[string]any, key, path string) ([32]byte, bool, error) {
	v, ok := m[key]
	if !ok {
		return [32]byte{}, false, nil
	}
	k, err := toKey(v, join(path, key))
	if err != nil {
		return [32]byte{}, false, err
	}
	return k, true, nil
}

func reqBytes(m map[string]any, key, path string) ([]byte, error) {
	v, ok := m[key]
	if !ok {
		return nil, errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toHex(v, join(path, key))
}

func optBytes(m map[string]any, key, path string) ([]byte, bool, error) {
	v, ok := m[key]
	if !ok {
		return nil, false, nil
	}
	b, err := toHex(v, join(path, key))
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

func reqArr(m map[string]any, key, path string) ([]any, error) {
	v, ok := m[key]
	if !ok {
		return nil, errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toArray(v, join(path, key))
}

func optArr(m map[string]any, key, path string) ([]any, bool, error) {
	v, ok := m[key]
	if !ok {
		return nil, false, nil
	}
	a, err := toArray(v, join(path, key))
	if err != nil {
		return nil, false, err
	}
	return a, true, nil
}

func reqObj(m map[string]any, key, path string) (map[string]any, error) {
	v, ok := m[key]
	if !ok {
		return nil, errAt("F06", join(path, key), "missing required field %q", key)
	}
	return toMap(v, join(path, key))
}

func optObj(m map[string]any, key, path string) (map[string]any, bool, error) {
	v, ok := m[key]
	if !ok {
		return nil, false, nil
	}
	o, err := toMap(v, join(path, key))
	if err != nil {
		return nil, false, err
	}
	return o, true, nil
}

func parseSalt(m map[string]any, path string) ([]byte, error) {
	if v, ok := m["salt"]; ok {
		b, err := toHex(v, join(path, "salt"))
		if err != nil {
			return nil, err
		}
		if len(b) != 16 {
			return nil, errAt("F11", join(path, "salt"), "salt must be 16 bytes, got %d", len(b))
		}
		return b, nil
	}
	out := make([]byte, 16)
	if _, err := rand.Read(out); err != nil {
		return nil, errAt("F18", join(path, "salt"), "random salt: %v", err)
	}
	return out, nil
}

// --- shared structs ---

func parsePolicyValue(v any, path string) (record.Policy, error) {
	var p record.Policy
	m, err := toMap(v, path)
	if err != nil {
		return p, err
	}
	if err := checkKeys(m, path, "id", "version", "digest"); err != nil {
		return p, err
	}
	if p.ID, err = reqStr(m, "id", path); err != nil {
		return p, err
	}
	if p.Version, err = reqUint(m, "version", path, 0, maxUint); err != nil {
		return p, err
	}
	if p.Digest, err = reqDigest(m, "digest", path); err != nil {
		return p, err
	}
	return p, nil
}

func parsePoliciesValue(v any, path string) ([]record.Policy, error) {
	arr, err := toArray(v, path)
	if err != nil {
		return nil, err
	}
	out := make([]record.Policy, 0, len(arr))
	for i, e := range arr {
		p, err := parsePolicyValue(e, fmt.Sprintf("%s[%d]", path, i))
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func parsePointValue(v any, path string) (record.Point, error) {
	var p record.Point
	m, err := toMap(v, path)
	if err != nil {
		return p, err
	}
	if err := checkKeys(m, path, "name", "return"); err != nil {
		return p, err
	}
	if p.Name, err = reqStr(m, "name", path); err != nil {
		return p, err
	}
	if p.Return, err = reqEnum(m, "return", path, 0, 1); err != nil {
		return p, err
	}
	return p, nil
}

func parsePointsValue(v any, path string) ([]record.Point, error) {
	arr, err := toArray(v, path)
	if err != nil {
		return nil, err
	}
	out := make([]record.Point, 0, len(arr))
	for i, e := range arr {
		p, err := parsePointValue(e, fmt.Sprintf("%s[%d]", path, i))
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func parseDeclarationsValue(v any, path string) (record.Declarations, error) {
	var d record.Declarations
	m, err := toMap(v, path)
	if err != nil {
		return d, err
	}
	if err := checkKeys(m, path, "e-1", "e-2", "e-3", "e-4", "e-5"); err != nil {
		return d, err
	}
	if d.E1, err = reqEnum(m, "e-1", path, 0, 1); err != nil {
		return d, err
	}
	if d.E2, err = reqEnum(m, "e-2", path, 0, 1); err != nil {
		return d, err
	}
	if d.E3, err = reqEnum(m, "e-3", path, 0, 1); err != nil {
		return d, err
	}
	if d.E4, err = reqEnum(m, "e-4", path, 0, 1); err != nil {
		return d, err
	}
	if d.E5, err = reqEnum(m, "e-5", path, 0, 1); err != nil {
		return d, err
	}
	return d, nil
}

func parseLimitsValue(v any, path string, termsEnvelope bool) (record.Limits, error) {
	var l record.Limits
	m, err := toMap(v, path)
	if err != nil {
		return l, err
	}
	if err := checkKeys(m, path, "effort", "time", "disclosure", "loss"); err != nil {
		return l, err
	}
	effortPath := join(path, "effort")
	em, err := reqObj(m, "effort", path)
	if err != nil {
		return l, err
	}
	if err := checkKeys(em, effortPath, "amount", "unit", "includes-checking"); err != nil {
		return l, err
	}
	amount, err := reqUint(em, "amount", effortPath, 0, maxUint)
	if err != nil {
		return l, err
	}
	unit, err := reqEnum(em, "unit", effortPath, 1, 2)
	if err != nil {
		return l, err
	}
	incl, err := reqEnum(em, "includes-checking", effortPath, 0, 1)
	if err != nil {
		return l, err
	}
	l.Effort = record.Effort{Amount: amount, Unit: unit, IncludesChecking: incl}

	timePath := join(path, "time")
	tm, err := reqObj(m, "time", path)
	if err != nil {
		return l, err
	}
	if err := checkKeys(tm, timePath, "kind", "clock", "value"); err != nil {
		return l, err
	}
	tk, err := reqEnum(tm, "kind", timePath, 1, 2)
	if err != nil {
		return l, err
	}
	clock, clockSet, err := optStr(tm, "clock", timePath)
	if err != nil {
		return l, err
	}
	tval, err := reqStr(tm, "value", timePath)
	if err != nil {
		return l, err
	}
	tl := record.TimeLimit{Kind: tk, Value: tval}
	if clockSet {
		c := clock
		tl.Clock = &c
	}
	l.Time = tl

	discPath := join(path, "disclosure")
	da, err := reqArr(m, "disclosure", path)
	if err != nil {
		return l, err
	}
	discs := make([]record.Disclosure, 0, len(da))
	for i, e := range da {
		p := fmt.Sprintf("%s[%d]", discPath, i)
		dm, err := toMap(e, p)
		if err != nil {
			return l, err
		}
		if err := checkKeys(dm, p, "material", "level", "keys"); err != nil {
			return l, err
		}
		mat, err := reqDigest(dm, "material", p)
		if err != nil {
			return l, err
		}
		level, err := reqEnum(dm, "level", p, 0, 3)
		if err != nil {
			return l, err
		}
		ka, err := reqArr(dm, "keys", p)
		if err != nil {
			return l, err
		}
		ks := make([][32]byte, 0, len(ka))
		for j, ke := range ka {
			k, err := toKey(ke, fmt.Sprintf("%s.keys[%d]", p, j))
			if err != nil {
				return l, err
			}
			ks = append(ks, k)
		}
		if termsEnvelope && len(ks) != 0 {
			return l, errAt("F11", join(p, "keys"), "disclosure keys must be empty inside terms envelope")
		}
		discs = append(discs, record.Disclosure{Material: mat, Level: level, Keys: ks})
	}
	l.Disclosure = discs
	loss, err := reqBytes(m, "loss", path)
	if err != nil {
		return l, err
	}
	l.Loss = loss
	return l, nil
}

func parseTermsValue(v any, path string) (record.Terms, error) {
	var t record.Terms
	m, err := toMap(v, path)
	if err != nil {
		return t, err
	}
	if err := checkKeys(m, path,
		"identifier", "salt", "outcome", "stages", "owner", "same-authority",
		"change-permission", "grade", "points", "reassignment", "dangerous",
		"policies", "envelope", "refusal-allowance", "overlap", "dispute"); err != nil {
		return t, err
	}
	if t.Identifier, err = reqStr(m, "identifier", path); err != nil {
		return t, err
	}
	if t.Salt, err = parseSalt(m, path); err != nil {
		return t, err
	}
	if t.Outcome, err = reqBytes(m, "outcome", path); err != nil {
		return t, err
	}
	sa, err := reqArr(m, "stages", path)
	if err != nil {
		return t, err
	}
	if len(sa) == 0 {
		return t, errAt("F11", join(path, "stages"), "terms need at least one stage")
	}
	stages := make([]record.Stage, 0, len(sa))
	for i, e := range sa {
		sp := fmt.Sprintf("%s.stages[%d]", path, i)
		sm, err := toMap(e, sp)
		if err != nil {
			return t, err
		}
		if err := checkKeys(sm, sp, "role", "conditions", "floor"); err != nil {
			return t, err
		}
		role, err := reqStr(sm, "role", sp)
		if err != nil {
			return t, err
		}
		ca, err := reqArr(sm, "conditions", sp)
		if err != nil {
			return t, err
		}
		conds := make([]record.StageCondition, 0, len(ca))
		for j, ce := range ca {
			cp := fmt.Sprintf("%s.conditions[%d]", sp, j)
			cm, err := toMap(ce, cp)
			if err != nil {
				return t, err
			}
			if err := checkKeys(cm, cp, "name", "need", "value"); err != nil {
				return t, err
			}
			name, err := reqStr(cm, "name", cp)
			if err != nil {
				return t, err
			}
			need, err := reqEnum(cm, "need", cp, 1, 2)
			if err != nil {
				return t, err
			}
			val, err := reqBytes(cm, "value", cp)
			if err != nil {
				return t, err
			}
			conds = append(conds, record.StageCondition{Name: name, Need: need, Value: val})
		}
		floor, err := reqEnum(sm, "floor", sp, 0, 4)
		if err != nil {
			return t, err
		}
		stages = append(stages, record.Stage{Role: role, Conditions: conds, Floor: floor})
	}
	t.Stages = stages

	op := join(path, "owner")
	om, err := reqObj(m, "owner", path)
	if err != nil {
		return t, err
	}
	if err := checkKeys(om, op, "kind", "key"); err != nil {
		return t, err
	}
	okind, err := reqEnum(om, "kind", op, 1, 2)
	if err != nil {
		return t, err
	}
	t.Owner = record.Owner{Kind: okind}
	if k, set, err := optKey(om, "key", op); err != nil {
		return t, err
	} else if set {
		kk := k
		t.Owner.Key = &kk
	}

	if b, set, err := optBytes(m, "same-authority", path); err != nil {
		return t, err
	} else if set {
		t.SameAuthority = b
	}
	if t.ChangePermission, err = reqEnum(m, "change-permission", path, 0, 2); err != nil {
		return t, err
	}
	if t.Grade, err = reqStr(m, "grade", path); err != nil {
		return t, err
	}
	if a, set, err := optArr(m, "points", path); err != nil {
		return t, err
	} else if set {
		pts, err := parsePointsValue(a, join(path, "points"))
		if err != nil {
			return t, err
		}
		t.Points = pts
	}
	if t.Reassignment, err = reqEnum(m, "reassignment", path, 0, 0); err != nil {
		return t, err
	}
	dp := join(path, "dangerous")
	dm, err := reqObj(m, "dangerous", path)
	if err != nil {
		return t, err
	}
	if err := checkKeys(dm, dp, "categories", "decider"); err != nil {
		return t, err
	}
	catA, err := reqArr(dm, "categories", dp)
	if err != nil {
		return t, err
	}
	cats := make([]string, 0, len(catA))
	for i, ce := range catA {
		s, err := toString(ce, fmt.Sprintf("%s.categories[%d]", dp, i))
		if err != nil {
			return t, err
		}
		cats = append(cats, s)
	}
	t.Dangerous = record.Dangerous{Categories: cats}
	if k, set, err := optKey(dm, "decider", dp); err != nil {
		return t, err
	} else if set {
		kk := k
		t.Dangerous.Decider = &kk
	}
	pa, err := reqArr(m, "policies", path)
	if err != nil {
		return t, err
	}
	if t.Policies, err = parsePoliciesValue(pa, join(path, "policies")); err != nil {
		return t, err
	}
	if envVal, set, err := optObj(m, "envelope", path); err != nil {
		return t, err
	} else if set {
		ep := join(path, "envelope")
		if err := checkKeys(envVal, ep, "declarations", "limits"); err != nil {
			return t, err
		}
		dv, err := reqObj(envVal, "declarations", ep)
		if err != nil {
			return t, err
		}
		decl, err := parseDeclarationsValue(dv, join(ep, "declarations"))
		if err != nil {
			return t, err
		}
		lv, err := reqObj(envVal, "limits", ep)
		if err != nil {
			return t, err
		}
		lim, err := parseLimitsValue(lv, join(ep, "limits"), true)
		if err != nil {
			return t, err
		}
		t.Envelope = &record.Envelope{Declarations: decl, Limits: lim}
	}
	if t.RefusalAllowance, err = reqUint(m, "refusal-allowance", path, 0, maxUint); err != nil {
		return t, err
	}
	if b, set, err := optBytes(m, "overlap", path); err != nil {
		return t, err
	} else if set {
		t.Overlap = b
	}
	if t.Dispute, err = reqStr(m, "dispute", path); err != nil {
		return t, err
	}
	return t, nil
}

func parseOfferTermsValue(v any, path string) (record.OfferTerms, error) {
	var ot record.OfferTerms
	m, err := toMap(v, path)
	if err != nil {
		return ot, err
	}
	if err := checkKeys(m, path,
		"salt", "task", "outcome", "role", "points", "declarations",
		"limits", "exposed", "end", "dispute", "retention", "overlap"); err != nil {
		return ot, err
	}
	if ot.Salt, err = parseSalt(m, path); err != nil {
		return ot, err
	}
	if ot.Task, err = reqBytes(m, "task", path); err != nil {
		return ot, err
	}
	if ot.Outcome, err = reqBytes(m, "outcome", path); err != nil {
		return ot, err
	}
	if ot.Role, err = reqStr(m, "role", path); err != nil {
		return ot, err
	}
	if a, set, err := optArr(m, "points", path); err != nil {
		return ot, err
	} else if set {
		pts, err := parsePointsValue(a, join(path, "points"))
		if err != nil {
			return ot, err
		}
		ot.Points = pts
	}
	dv, err := reqObj(m, "declarations", path)
	if err != nil {
		return ot, err
	}
	if ot.Declarations, err = parseDeclarationsValue(dv, join(path, "declarations")); err != nil {
		return ot, err
	}
	lv, err := reqObj(m, "limits", path)
	if err != nil {
		return ot, err
	}
	if ot.Limits, err = parseLimitsValue(lv, join(path, "limits"), false); err != nil {
		return ot, err
	}
	ea, err := reqArr(m, "exposed", path)
	if err != nil {
		return ot, err
	}
	exp := make([]record.Exposed, 0, len(ea))
	for i, e := range ea {
		ep := fmt.Sprintf("%s.exposed[%d]", path, i)
		em, err := toMap(e, ep)
		if err != nil {
			return ot, err
		}
		if err := checkKeys(em, ep, "data", "level"); err != nil {
			return ot, err
		}
		dd, err := reqDigest(em, "data", ep)
		if err != nil {
			return ot, err
		}
		lvl, err := reqEnum(em, "level", ep, 0, 3)
		if err != nil {
			return ot, err
		}
		exp = append(exp, record.Exposed{Data: dd, Level: lvl})
	}
	ot.Exposed = exp
	if ot.End, err = reqStr(m, "end", path); err != nil {
		return ot, err
	}
	if ot.Dispute, err = reqStr(m, "dispute", path); err != nil {
		return ot, err
	}
	if ot.Retention, err = reqStr(m, "retention", path); err != nil {
		return ot, err
	}
	if b, set, err := optBytes(m, "overlap", path); err != nil {
		return ot, err
	} else if set {
		ot.Overlap = b
	}
	return ot, nil
}

// --- roster ---

func parseRosterObject(m map[string]any, path string) (record.Roster, error) {
	var r record.Roster
	if err := checkKeys(m, path, "kind", "issuer", "id", "version", "digest", "entry"); err != nil {
		return r, err
	}
	kind, err := reqEnum(m, "kind", path, 0, 2)
	if err != nil {
		return r, err
	}
	r.Kind = kind
	switch kind {
	case 0:
		for _, forbidden := range []string{"issuer", "id", "version", "digest", "entry"} {
			if _, ok := m[forbidden]; ok {
				return r, errAt("F09", join(path, forbidden), "roster field not allowed for kind 0")
			}
		}
	case 1:
		if r.Issuer, err = reqKey(m, "issuer", path); err != nil {
			return r, err
		}
		if r.ID, err = reqStr(m, "id", path); err != nil {
			return r, err
		}
		if r.Version, err = reqUint(m, "version", path, 0, maxUint); err != nil {
			return r, err
		}
		if r.Digest, err = reqDigest(m, "digest", path); err != nil {
			return r, err
		}
		if r.Entry, err = reqStr(m, "entry", path); err != nil {
			return r, err
		}
	case 2:
		if _, ok := m["issuer"]; ok {
			return r, errAt("F09", join(path, "issuer"), "roster field not allowed for kind 2")
		}
		if r.ID, err = reqStr(m, "id", path); err != nil {
			return r, err
		}
		if r.Version, err = reqUint(m, "version", path, 0, maxUint); err != nil {
			return r, err
		}
		if r.Digest, err = reqDigest(m, "digest", path); err != nil {
			return r, err
		}
		if r.Entry, err = reqStr(m, "entry", path); err != nil {
			return r, err
		}
	}
	return r, nil
}

// ParseRosterJSON parses a canonical JSON roster object (header field 8).
func ParseRosterJSON(data []byte) (record.Roster, error) {
	m, err := parseJSONObject(data)
	if err != nil {
		return record.Roster{}, err
	}
	return parseRosterObject(m, "roster")
}

// ValidateRoster checks the field presence rules of header field 8.
func ValidateRoster(r record.Roster) error {
	switch r.Kind {
	case 0:
		if r.Issuer != ([32]byte{}) || r.ID != "" || r.Version != 0 || r.Digest != ([32]byte{}) || r.Entry != "" {
			return errAt("F09", "roster", "roster kind 0 must have no subfields")
		}
	case 1:
		if r.Issuer == ([32]byte{}) {
			return errAt("F06", "roster.issuer", "missing required field for roster kind 1")
		}
		if r.ID == "" || r.Entry == "" {
			return errAt("F06", "roster", "id and entry are required for roster kind 1")
		}
	case 2:
		if r.Issuer != ([32]byte{}) {
			return errAt("F09", "roster.issuer", "roster kind 2 must not have issuer")
		}
		if r.ID == "" || r.Entry == "" {
			return errAt("F06", "roster", "id and entry are required for roster kind 2")
		}
	default:
		return errAt("F11", "roster.kind", "roster kind %d out of range", r.Kind)
	}
	return nil
}

// --- record draft ---

// RecordDraft is a parsed record draft ready to sign.
type RecordDraft struct {
	Type    record.Type
	Header  record.Header
	Payload any
}

var typeByName = map[string]record.Type{
	"origin":          record.TypeOrigin,
	"offer":           record.TypeOffer,
	"acceptance":      record.TypeAcceptance,
	"refusal":         record.TypeRefusal,
	"release-request": record.TypeReleaseRequest,
	"release":         record.TypeRelease,
	"completion":      record.TypeCompletion,
	"report":          record.TypeReport,
	"closure":         record.TypeClosure,
	"binding":         record.TypeBinding,
	"grant":           record.TypeGrant,
	"withdrawal":      record.TypeWithdrawal,
	"assertion":       record.TypeAssertion,
	"roster":          record.TypeRoster,
}

// TypeByName resolves a record type name to its TC1 type number.
func TypeByName(name string) (record.Type, bool) {
	t, ok := typeByName[name]
	return t, ok
}

func typeHeaderKeys(t record.Type) []string {
	switch t {
	case record.TypeOrigin:
		return []string{"policies"}
	case record.TypeOffer:
		return []string{"kind", "basis", "prior", "receiver", "point"}
	case record.TypeAcceptance, record.TypeRefusal, record.TypeReleaseRequest:
		return []string{"offer"}
	case record.TypeRelease:
		return []string{"offer", "request"}
	case record.TypeCompletion:
		return []string{"basis"}
	case record.TypeReport:
		return []string{"point", "basis"}
	case record.TypeClosure:
		return []string{"outcome", "basis"}
	case record.TypeBinding:
		return []string{"party", "node"}
	case record.TypeGrant:
		return []string{"grantee", "count", "source", "revocation", "lifetime"}
	case record.TypeWithdrawal:
		return []string{"grant"}
	case record.TypeAssertion, record.TypeRoster:
		return []string{"subject", "principal", "kind", "node"}
	}
	return nil
}

// ParseRecord parses a full record draft (header fields plus "body").
func ParseRecord(data []byte) (*RecordDraft, error) {
	root, err := parseJSONObject(data)
	if err != nil {
		return nil, err
	}
	typeVal, ok := root["type"]
	if !ok {
		return nil, errAt("F06", "type", "missing required field %q", "type")
	}
	typeName, err := toString(typeVal, "type")
	if err != nil {
		return nil, err
	}
	typ, ok := typeByName[typeName]
	if !ok {
		return nil, errAt("F11", "type", "unknown record type %q", typeName)
	}
	allowed := append([]string{"v", "type", "item", "terms", "signer", "binding", "prev", "roster", "hlevel", "blevel", "body"}, typeHeaderKeys(typ)...)
	if err := checkKeys(root, "", allowed...); err != nil {
		return nil, err
	}
	d := &RecordDraft{Type: typ}
	h := record.Header{V: 1, Type: typ}

	if v, ok := root["v"]; ok {
		n, err := toUint(v, "v", 1, 1)
		if err != nil {
			return nil, err
		}
		h.V = n
	}
	if item, ok, err := optStr(root, "item", ""); err != nil {
		return nil, err
	} else if ok {
		h.Item = item
	} else if typ == record.TypeBinding || typ == record.TypeAssertion || typ == record.TypeRoster {
		h.Item = "-"
	} else {
		return nil, errAt("F06", "item", "missing required field %q", "item")
	}
	if tm, ok, err := optDigest(root, "terms", ""); err != nil {
		return nil, err
	} else if ok {
		h.Terms = tm
	} else if typ == record.TypeBinding || typ == record.TypeAssertion || typ == record.TypeRoster {
		h.Terms = [32]byte{}
	} else {
		return nil, errAt("F06", "terms", "missing required field %q", "terms")
	}
	if s, ok, err := optKey(root, "signer", ""); err != nil {
		return nil, err
	} else if ok {
		h.Signer = s
	}
	if b, ok, err := optDigest(root, "binding", ""); err != nil {
		return nil, err
	} else if ok {
		if typ == record.TypeBinding && b != ([32]byte{}) {
			return nil, errAt("F11", "binding", "binding digest must be zero in a binding")
		}
		h.Binding = b
	} else if typ != record.TypeBinding {
		return nil, errAt("F06", "binding", "missing required field %q", "binding")
	}
	if pa, set, err := optArr(root, "prev", ""); err != nil {
		return nil, err
	} else if set {
		prev := make([][32]byte, 0, len(pa))
		for i, e := range pa {
			dg, err := toDigest(e, fmt.Sprintf("prev[%d]", i))
			if err != nil {
				return nil, err
			}
			prev = append(prev, dg)
		}
		h.Prev = prev
	}
	if rv, set, err := optObj(root, "roster", ""); err != nil {
		return nil, err
	} else if set {
		r, err := parseRosterObject(rv, "roster")
		if err != nil {
			return nil, err
		}
		h.Roster = r
	}
	if h.HLevel, err = reqEnum(root, "hlevel", "", 1, 3); err != nil {
		return nil, err
	}
	if h.BLevel, err = reqEnum(root, "blevel", "", 0, 3); err != nil {
		return nil, err
	}

	switch typ {
	case record.TypeOrigin:
		pv, err := reqArr(root, "policies", "")
		if err != nil {
			return nil, err
		}
		if h.Policies, err = parsePoliciesValue(pv, "policies"); err != nil {
			return nil, err
		}
	case record.TypeOffer:
		if h.OfferKind, err = reqEnum(root, "kind", "", 1, 2); err != nil {
			return nil, err
		}
		if h.OfferBasis, err = reqDigest(root, "basis", ""); err != nil {
			return nil, err
		}
		if h.OfferPrior, err = reqKey(root, "prior", ""); err != nil {
			return nil, err
		}
		if h.OfferReceiver, err = reqKey(root, "receiver", ""); err != nil {
			return nil, err
		}
		if pt, ok, err := optStr(root, "point", ""); err != nil {
			return nil, err
		} else if ok {
			h.OfferPoint = pt
			h.OfferPointSet = true
		} else if h.OfferKind == 2 {
			return nil, errAt("F06", "point", "point is required on a return offer")
		}
	case record.TypeAcceptance, record.TypeRefusal, record.TypeReleaseRequest:
		if h.OfferDigest, err = reqDigest(root, "offer", ""); err != nil {
			return nil, err
		}
	case record.TypeRelease:
		if h.OfferDigest, err = reqDigest(root, "offer", ""); err != nil {
			return nil, err
		}
		if rq, ok, err := optDigest(root, "request", ""); err != nil {
			return nil, err
		} else if ok {
			h.ReleaseRequest = rq
			h.ReleaseRequestSet = true
		}
	case record.TypeCompletion:
		if h.Basis, err = reqDigest(root, "basis", ""); err != nil {
			return nil, err
		}
	case record.TypeReport:
		if h.ReportPoint, err = reqStr(root, "point", ""); err != nil {
			return nil, err
		}
		if h.Basis, err = reqDigest(root, "basis", ""); err != nil {
			return nil, err
		}
	case record.TypeClosure:
		if h.Outcome, err = reqEnum(root, "outcome", "", 1, 3); err != nil {
			return nil, err
		}
		if h.Basis, err = reqDigest(root, "basis", ""); err != nil {
			return nil, err
		}
	case record.TypeBinding:
		if h.Party, err = reqStr(root, "party", ""); err != nil {
			return nil, err
		}
		if nd, ok, err := optStr(root, "node", ""); err != nil {
			return nil, err
		} else if ok {
			h.Node = nd
			h.NodeSet = true
		}
	case record.TypeGrant:
		if h.Grantee, err = reqKey(root, "grantee", ""); err != nil {
			return nil, err
		}
		if h.GrantCount, err = reqEnum(root, "count", "", 1, 3); err != nil {
			return nil, err
		}
		if h.GrantSource, err = reqDigest(root, "source", ""); err != nil {
			return nil, err
		}
		if h.Revocation, err = reqEnum(root, "revocation", "", 1, 1); err != nil {
			return nil, err
		}
		lm, err := reqObj(root, "lifetime", "")
		if err != nil {
			return nil, err
		}
		if err := checkKeys(lm, "lifetime", "kind", "clock", "point"); err != nil {
			return nil, err
		}
		lk, err := reqEnum(lm, "kind", "lifetime", 0, 1)
		if err != nil {
			return nil, err
		}
		lt := record.Lifetime{Kind: lk}
		if c, ok, err := optStr(lm, "clock", "lifetime"); err != nil {
			return nil, err
		} else if ok {
			cc := c
			lt.Clock = &cc
		}
		if p, ok, err := optStr(lm, "point", "lifetime"); err != nil {
			return nil, err
		} else if ok {
			pp := p
			lt.Point = &pp
		}
		h.Lifetime = lt
	case record.TypeWithdrawal:
		if h.Grant, err = reqDigest(root, "grant", ""); err != nil {
			return nil, err
		}
	case record.TypeAssertion, record.TypeRoster:
		if h.Subject, err = reqKey(root, "subject", ""); err != nil {
			return nil, err
		}
		if h.Principal, err = reqStr(root, "principal", ""); err != nil {
			return nil, err
		}
		if h.AssertionKind, err = reqEnum(root, "kind", "", 1, 2); err != nil {
			return nil, err
		}
		if nd, ok, err := optStr(root, "node", ""); err != nil {
			return nil, err
		} else if ok {
			h.Node = nd
			h.NodeSet = true
		}
	}
	d.Header = h

	bodyVal, ok := root["body"]
	if !ok {
		return nil, errAt("F06", "body", "missing required field %q", "body")
	}
	bm, err := toMap(bodyVal, "body")
	if err != nil {
		return nil, err
	}
	payload, err := parseBody(typ, bm)
	if err != nil {
		return nil, err
	}
	d.Payload = payload
	return d, nil
}

// Sign fills the header defaults the draft left out, builds and signs the
// record, and verifies that the encoded record parses.
func (d *RecordDraft) Sign(key *keys.Key) (*record.Record, []byte, error) {
	if d == nil {
		return nil, nil, errAt("F09", "", "nil draft")
	}
	if key == nil {
		return nil, nil, errAt("F09", "", "nil signing key")
	}
	h := d.Header
	h.V = 1
	if h.Signer == ([32]byte{}) {
		h.Signer = key.Public()
	} else if h.Signer != key.Public() {
		return nil, nil, errAt("F11", "signer", "draft signer does not match the signing key")
	}
	rec, err := record.Sign(h, d.Payload, key)
	if err != nil {
		return nil, nil, wrapErr(err)
	}
	enc, err := rec.Encode()
	if err != nil {
		return nil, nil, wrapErr(err)
	}
	parsed, err := record.Parse(enc)
	if err != nil {
		return nil, nil, wrapErr(err)
	}
	return parsed, enc, nil
}

// --- binding facts draft ---

// FactsDraft is the JSON draft input of the bind subcommand: the binding
// body's salt and six facts plus optional header levels (defaults 1 and 1).
type FactsDraft struct {
	Salt   []byte
	Facts  []record.Fact
	HLevel uint8
	BLevel uint8
}

// ParseFacts parses a binding facts draft: {"facts":[6 facts],
// "salt"?: hex, "hlevel"?: 1..3, "blevel"?: 0..3}.
func ParseFacts(data []byte) (*FactsDraft, error) {
	m, err := parseJSONObject(data)
	if err != nil {
		return nil, err
	}
	if err := checkKeys(m, "", "salt", "hlevel", "blevel", "facts"); err != nil {
		return nil, err
	}
	fd := &FactsDraft{HLevel: 1, BLevel: 1}
	if fd.Salt, err = parseSalt(m, ""); err != nil {
		return nil, err
	}
	if h, ok, err := optEnum(m, "hlevel", "", 1, 3); err != nil {
		return nil, err
	} else if ok {
		fd.HLevel = h
	}
	if b, ok, err := optEnum(m, "blevel", "", 0, 3); err != nil {
		return nil, err
	} else if ok {
		fd.BLevel = b
	}
	fa, err := reqArr(m, "facts", "")
	if err != nil {
		return nil, err
	}
	if len(fa) != 6 {
		return nil, errAt("F11", "facts", "binding facts must list exactly 6 entries, got %d", len(fa))
	}
	facts := make([]record.Fact, 0, 6)
	for i, e := range fa {
		p := fmt.Sprintf("facts[%d]", i)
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
	fd.Facts = facts
	return fd, nil
}

// SignBinding builds and signs a binding statement (DESIGN.md 4.1) from the
// binding facts draft, the signer key, the party and optional node, and the
// roster header descriptor.
func SignBinding(key *keys.Key, party string, node *string, roster record.Roster, fd *FactsDraft) (*record.Record, []byte, error) {
	if key == nil {
		return nil, nil, errAt("F09", "", "nil signing key")
	}
	if fd == nil {
		return nil, nil, errAt("F09", "", "nil facts draft")
	}
	if err := ValidateRoster(roster); err != nil {
		return nil, nil, err
	}
	h := record.Header{
		V: 1, Type: record.TypeBinding, Item: "-",
		Signer: key.Public(), Roster: roster,
		HLevel: fd.HLevel, BLevel: fd.BLevel,
		Party: party,
	}
	if node != nil && *node != "" {
		h.Node = *node
		h.NodeSet = true
	}
	d := &RecordDraft{
		Type:    record.TypeBinding,
		Header:  h,
		Payload: &record.BindingBody{Salt: fd.Salt, Facts: fd.Facts},
	}
	return d.Sign(key)
}
