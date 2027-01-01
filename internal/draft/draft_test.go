package draft

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := canon.EncodeJSON(v)
	if err != nil {
		t.Fatalf("encode draft JSON: %v", err)
	}
	return data
}

func fixtureKey(t *testing.T, fixture, party string) *keys.Key {
	t.Helper()
	seed := record.Digest("taskchain/v1/fixture-seed", []byte(fixture+"\x00"+party))
	k, err := keys.FromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func fixtureSalt(fixture, label, field string) []byte {
	d := record.Digest("taskchain/v1/fixture-salt", []byte(fixture+"\x00"+label+"\x00"+field))
	return append([]byte(nil), d[:16]...)
}

func fixtureMaterial(fixture, label, name string, material []byte) [32]byte {
	return record.MaterialDigest(fixtureSalt(fixture, label, "material:"+name), material)
}

func assertRecordFile(t *testing.T, bytes []byte, rec *record.Record) {
	t.Helper()
	fixture := "f004-g1-transfer"
	dg := rec.Digest()
	path := filepath.Join("..", "..", "testdata", "fixtures", fixture,
		"readers", "H", "1", "bundle", "records", hex.EncodeToString(dg[:])+".tcr")
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("fixture record %s: %v", path, err)
	}
	if string(bytes) != string(want) {
		t.Fatalf("signed record bytes differ from fixture %s", path)
	}
}

// TestFixtureDraft reproduces f004's binding and origin records from hand
// written JSON drafts using the fixture seed and salt conventions of 8.1.
func TestFixtureDraft(t *testing.T) {
	const fixture = "f004-g1-transfer"
	h := fixtureKey(t, fixture, "H")

	// Binding statement bH.
	facts := map[string]any{
		"salt": hex.EncodeToString(fixtureSalt(fixture, "bH", "body")),
		"facts": []any{
			map[string]any{"mark": 2}, map[string]any{"mark": 2},
			map[string]any{"mark": 2}, map[string]any{"mark": 2},
			map[string]any{"mark": 2}, map[string]any{"mark": 2},
		},
	}
	fd, err := ParseFacts(mustJSON(t, facts))
	if err != nil {
		t.Fatalf("parse facts draft: %v", err)
	}
	bH, bHBytes, err := SignBinding(h, "H", nil, record.Roster{Kind: 0}, fd)
	if err != nil {
		t.Fatalf("sign binding: %v", err)
	}
	assertRecordFile(t, bHBytes, bH)

	// Build the fixture terms to obtain the terms digest the draft cites.
	policyDigest := record.Digest("taskchain/v1/fixture-policy", []byte(fixture+"\x00p1"))
	discMat := fixtureMaterial(fixture, "r1", "disc", []byte("disclosure material"))
	dataDig := fixtureMaterial(fixture, "r1", "data", []byte("exposed data"))
	policy := record.Policy{ID: "p1", Version: 1, Digest: policyDigest}
	terms := record.Terms{
		Identifier: "task-1",
		Salt:       fixtureSalt(fixture, "r0", "terms"),
		Outcome:    []byte("outcome"),
		Stages: []record.Stage{{
			Role:       "analyst",
			Conditions: []record.StageCondition{{Name: "c1", Need: 1, Value: []byte("v1")}},
			Floor:      1,
		}},
		Owner:            record.Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G1",
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Policies:         []record.Policy{policy},
		Envelope: &record.Envelope{
			Declarations: record.Declarations{E1: 1, E2: 1, E3: 1, E4: 1, E5: 1},
			Limits: record.Limits{
				Effort: record.Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
				Time:   record.TimeLimit{Kind: 1, Value: "event"},
				Disclosure: []record.Disclosure{{
					Material: discMat, Level: 1,
				}},
				Loss: []byte("loss"),
			},
		},
		RefusalAllowance: 0,
		Dispute:          "none",
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		t.Fatal(err)
	}
	termsDig := record.TermsDigest(termsBytes)

	policyJSON := map[string]any{
		"id": "p1", "version": 1, "digest": hex.EncodeToString(policyDigest[:]),
	}
	originDraft := map[string]any{
		"type":     "origin",
		"item":     "task-1",
		"terms":    hex.EncodeToString(termsDig[:]),
		"binding":  hex.EncodeToString(func() []byte { d := bH.Digest(); return d[:] }()),
		"hlevel":   1,
		"blevel":   1,
		"policies": []any{policyJSON},
		"body": map[string]any{
			"salt": hex.EncodeToString(fixtureSalt(fixture, "r0", "body")),
			"terms": map[string]any{
				"identifier": "task-1",
				"salt":       hex.EncodeToString(fixtureSalt(fixture, "r0", "terms")),
				"outcome":    hex.EncodeToString([]byte("outcome")),
				"stages": []any{map[string]any{
					"role": "analyst",
					"conditions": []any{map[string]any{
						"name": "c1", "need": 1, "value": hex.EncodeToString([]byte("v1")),
					}},
					"floor": 1,
				}},
				"owner":             map[string]any{"kind": 1},
				"change-permission": 0,
				"grade":             "G1",
				"reassignment":      0,
				"dangerous":         map[string]any{"categories": []any{"none"}},
				"policies":          []any{policyJSON},
				"refusal-allowance": 0,
				"dispute":           "none",
				"envelope": map[string]any{
					"declarations": map[string]any{
						"e-1": 1, "e-2": 1, "e-3": 1, "e-4": 1, "e-5": 1,
					},
					"limits": map[string]any{
						"effort": map[string]any{
							"amount": 10, "unit": 1, "includes-checking": 1,
						},
						"time": map[string]any{"kind": 1, "value": "event"},
						"disclosure": []any{map[string]any{
							"material": hex.EncodeToString(discMat[:]),
							"level":    1,
							"keys":     []any{},
						}},
						"loss": hex.EncodeToString([]byte("loss")),
					},
				},
			},
		},
	}
	_ = dataDig
	d, err := ParseRecord(mustJSON(t, originDraft))
	if err != nil {
		t.Fatalf("parse origin draft: %v", err)
	}
	rec, enc, err := d.Sign(h)
	if err != nil {
		t.Fatalf("sign origin draft: %v", err)
	}
	if rec.Header.Type != record.TypeOrigin {
		t.Fatalf("type %v", rec.Header.Type)
	}
	if rec.Header.Signer != h.Public() {
		t.Fatal("signer was not filled from key")
	}
	assertRecordFile(t, enc, rec)
}

func TestDraftValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		code string
	}{
		{
			name: "not canonical JSON",
			data: []byte("{\n\"type\":\"origin\"\n}\n"),
			code: "F18",
		},
		{
			name: "unknown field",
			data: mustJSON(t, map[string]any{"type": "origin", "bogus": 1}),
			code: "F05",
		},
		{
			name: "missing required field",
			data: mustJSON(t, map[string]any{"type": "origin"}),
			code: "F06",
		},
		{
			name: "wrong JSON kind",
			data: mustJSON(t, map[string]any{"type": 3}),
			code: "F09",
		},
		{
			name: "unknown type",
			data: mustJSON(t, map[string]any{"type": "nonsense"}),
			code: "F11",
		},
		{
			name: "bad digest hex",
			data: mustJSON(t, map[string]any{
				"type": "report", "item": "i", "terms": "zz",
			}),
			code: "F11",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseRecord(tc.data)
			if err == nil {
				t.Fatal("expected error")
			}
			var re *record.Error
			if !errors.As(err, &re) {
				t.Fatalf("not a format diagnostic: %v", err)
			}
			if re.Code != tc.code {
				t.Fatalf("code %s, want %s (%v)", re.Code, tc.code, err)
			}
		})
	}
}

func TestDraftOutOfRangeAndDuplicateSet(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"type":    "withdrawal",
			"item":    "task-1",
			"terms":   hex.EncodeToString(make([]byte, 32)),
			"binding": hex.EncodeToString(append([]byte{1}, make([]byte, 31)...)),
			"hlevel":  1,
			"blevel":  1,
			"grant":   hex.EncodeToString(make([]byte, 32)),
			"body":    map[string]any{},
		}
	}
	// Out-of-range enum.
	m := base()
	m["hlevel"] = 9
	_, err := ParseRecord(mustJSON(t, m))
	var re *record.Error
	if !errors.As(err, &re) || re.Code != "F11" {
		t.Fatalf("hlevel out of range: %v", err)
	}
	// Missing binding on a non-binding record.
	m = base()
	delete(m, "binding")
	_, err = ParseRecord(mustJSON(t, m))
	if !errors.As(err, &re) || re.Code != "F06" {
		t.Fatalf("missing binding: %v", err)
	}
	// Duplicate set element (two identical policies) is caught by the encoder.
	origin, err := ParseRecord(mustJSON(t, minimalOriginDraft(true)))
	if err != nil {
		t.Fatalf("base origin draft: %v", err)
	}
	if origin.Type != record.TypeOrigin {
		t.Fatal("wrong type")
	}
	dup, err := ParseRecord(mustJSON(t, minimalOriginDraft(false)))
	if err != nil {
		t.Fatalf("parse duplicate draft: %v", err)
	}
	k := fixtureKey(t, "f004-g1-transfer", "H")
	_, _, err = dup.Sign(k)
	if !errors.As(err, &re) || re.Code != "F12" {
		t.Fatalf("duplicate policies: %v", err)
	}
}

func minimalOriginDraft(sortable bool) map[string]any {
	pol := map[string]any{
		"id": "p", "version": 1, "digest": hex.EncodeToString(make([]byte, 32)),
	}
	policies := []any{pol}
	if !sortable {
		policies = []any{pol, pol}
	}
	return map[string]any{
		"type":     "origin",
		"item":     "task-1",
		"terms":    hex.EncodeToString(make([]byte, 32)),
		"binding":  hex.EncodeToString(append([]byte{1}, make([]byte, 31)...)),
		"hlevel":   1,
		"blevel":   1,
		"policies": policies,
		"body": map[string]any{
			"salt": hex.EncodeToString(make([]byte, 16)),
			"terms": map[string]any{
				"identifier": "task-1",
				"salt":       hex.EncodeToString(make([]byte, 16)),
				"outcome":    hex.EncodeToString([]byte("out")),
				"stages": []any{map[string]any{
					"role": "analyst", "conditions": []any{}, "floor": 1,
				}},
				"owner":             map[string]any{"kind": 1},
				"change-permission": 0,
				"grade":             "G1",
				"reassignment":      0,
				"dangerous":         map[string]any{"categories": []any{}},
				"policies":          policies,
				"refusal-allowance": 0,
				"dispute":           "none",
			},
		},
	}
}

func TestSignWithoutSaltGeneratesSalt(t *testing.T) {
	k := fixtureKey(t, "f004-g1-transfer", "H")
	facts := map[string]any{
		"facts": []any{
			map[string]any{"mark": 2}, map[string]any{"mark": 2},
			map[string]any{"mark": 2}, map[string]any{"mark": 2},
			map[string]any{"mark": 2}, map[string]any{"mark": 2},
		},
	}
	fd, err := ParseFacts(mustJSON(t, facts))
	if err != nil {
		t.Fatal(err)
	}
	if len(fd.Salt) != 16 {
		t.Fatalf("generated salt length %d", len(fd.Salt))
	}
	_, enc, err := SignBinding(k, "H", nil, record.Roster{Kind: 0}, fd)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.Parse(enc); err != nil {
		t.Fatalf("signed record does not parse: %v", err)
	}
}

func TestRosterDraftSigns(t *testing.T) {
	k := fixtureKey(t, "f001-ordinary-g3", "coordinator")
	kpub := k.Public()
	h := hex.EncodeToString(kpub[:])
	draft := map[string]any{
		"type":    "roster",
		"binding": hex.EncodeToString(append([]byte{1}, make([]byte, 31)...)),
		"roster": map[string]any{
			"kind": 1, "issuer": h, "id": "fleet", "version": 1,
			"digest": hex.EncodeToString(append([]byte{2}, make([]byte, 31)...)),
			"entry":  "A",
		},
		"hlevel":    1,
		"blevel":    1,
		"subject":   hex.EncodeToString(append([]byte{3}, make([]byte, 31)...)),
		"principal": "node1/A",
		"kind":      2,
		"node":      "node1",
		"body": map[string]any{
			"salt":     hex.EncodeToString(make([]byte, 16)),
			"grade":    2,
			"anchored": 1,
			"roles": []any{map[string]any{
				"role": "analyst", "level": 1,
				"conditions": []any{map[string]any{"name": "c1", "need": 2, "value": hex.EncodeToString([]byte("v1"))}},
			}},
			"source":    hex.EncodeToString(make([]byte, 32)),
			"freshness": map[string]any{"clock": "c", "until": "t1"},
			"effective": map[string]any{"clock": "c", "point": "p1"},
		},
	}
	fd, err := ParseRecord(mustJSON(t, draft))
	if err != nil {
		t.Fatal(err)
	}
	if fd.Type != record.TypeRoster {
		t.Fatalf("type %v", fd.Type)
	}
	rec, enc, err := fd.Sign(k)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.Item != "-" || rec.Header.Terms != ([32]byte{}) {
		t.Fatalf("roster header defaults: %+v", rec.Header)
	}
	parsed, err := record.Parse(enc)
	if err != nil {
		t.Fatalf("signed roster does not parse: %v", err)
	}
	body, ok := parsed.Payload.(*record.RosterBody)
	if !ok || body.Grade != 2 || body.Anchored == nil || body.Freshness == nil || body.Effective == nil ||
		len(body.Roles) != 1 || len(body.Roles[0].Conditions) != 1 {
		t.Fatalf("roster body lost: %+v", parsed.Payload)
	}
}
