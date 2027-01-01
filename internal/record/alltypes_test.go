package record

import (
	"bytes"
	"testing"

	"github.com/mmini-bot/taskchain/internal/keys"
)

// TestAllRecordTypesRoundTrip builds, signs, verifies and re-encodes one
// record of every v1 type with all optional fields exercised both ways.
func TestAllRecordTypesRoundTrip(t *testing.T) {
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	d := func(v byte) [32]byte { return arr(filled(32, v)) }

	base := func(typ Type) Header {
		return Header{
			V:       1,
			Type:    typ,
			Item:    "item-1",
			Terms:   d(1),
			Signer:  pub,
			Binding: d(2),
			Prev:    [][32]byte{d(3)},
			Roster:  Roster{Kind: 0},
			HLevel:  1,
			BLevel:  1,
		}
	}

	// Origin
	originBody := &OriginBody{Salt: filled(16, 1), Terms: Terms{
		Identifier: "id", Salt: filled(16, 2), Outcome: []byte("o"),
		Stages: []Stage{{Role: "analyst", Conditions: []StageCondition{{Name: "c", Need: 1, Value: []byte{1}}}, Floor: 1}},
		Owner:  Owner{Kind: 1}, ChangePermission: 0, Grade: "G1",
		Reassignment: 0, Dangerous: Dangerous{Categories: []string{"cat"}},
		Dispute: "none",
	}}
	hOrigin := base(TypeOrigin)
	hOrigin.Policies = []Policy{{ID: "p", Version: 1, Digest: d(4)}}
	rt(t, key, hOrigin, originBody)

	// Offer without roster (offer-terms required)
	ot := OfferTerms{
		Salt: filled(16, 3), Task: []byte("t"), Outcome: []byte("o"), Role: "analyst",
		Points:       []Point{{Name: "p1", Return: 1}},
		Declarations: Declarations{E1: 1, E2: 1, E3: 1, E4: 1, E5: 1},
		Limits: Limits{
			Effort: Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
			Time:   TimeLimit{Kind: 1, Value: "event"},
			Disclosure: []Disclosure{{
				Material: d(5), Level: 1, Keys: [][32]byte{d(6), d(7)},
			}},
			Loss: []byte("loss"),
		},
		Exposed: []Exposed{{Data: d(8), Level: 1}},
		End:     "end", Dispute: "dispute", Retention: "retention",
	}
	hOffer := base(TypeOffer)
	hOffer.OfferKind = 1
	hOffer.OfferBasis = d(9)
	hOffer.OfferPrior = d(10)
	hOffer.OfferReceiver = d(11)
	rt(t, key, hOffer, &OfferBody{
		Salt: filled(16, 4), Stage: 0, Role: "analyst",
		OfferTerms: &ot, Grants: [][32]byte{d(12)},
		Window: &Window{Clock: "clock", Point: "pt"},
	})

	// Acceptance without roster
	hAccept := base(TypeAcceptance)
	hAccept.OfferDigest = d(13)
	ev := d(14)
	checking := byte(1)
	otDigest := d(13)
	rt(t, key, hAccept, &AcceptanceBody{
		Salt: filled(16, 5), Role: "analyst",
		Conditions: []AcceptanceCondition{{Name: "c", Value: []byte{1}, Mark: 1, Evidence: &ev}},
		Permission: Permission{Source: 1, Grants: [][32]byte{d(15)}},
		Claim: &Claim{Role: "analyst", Conditions: []AcceptanceCondition{{Name: "c", Value: []byte{1}, Mark: 1}},
			Kind: 1, Origin: []byte("o"), Controllers: []byte("c")},
		OfferTerms: &otDigest, Checking: &checking, Synthesis: []byte("s"),
	})

	// Refusal, release-request, release
	hRefusal := base(TypeRefusal)
	hRefusal.OfferDigest = d(16)
	rt(t, key, hRefusal, &ReasonBody{Salt: filled(16, 6), Reason: []byte("no")})

	hRelReq := base(TypeReleaseRequest)
	hRelReq.OfferDigest = d(16)
	rt(t, key, hRelReq, &ReasonBody{Salt: filled(16, 7)})

	hRelease := base(TypeRelease)
	hRelease.OfferDigest = d(16)
	hRelease.ReleaseRequestSet = true
	hRelease.ReleaseRequest = d(17)
	rt(t, key, hRelease, &ReasonBody{Salt: filled(16, 8), Reason: []byte("r")})

	// Completion
	hComp := base(TypeCompletion)
	hComp.Basis = d(18)
	rt(t, key, hComp, &CompletionBody{Salt: filled(16, 9), Result: d(19), Criteria: []string{"a", "b"}})

	// Report
	hReport := base(TypeReport)
	hReport.ReportPoint = "completion"
	hReport.Basis = d(20)
	rt(t, key, hReport, &ReportBody{Salt: filled(16, 10), Text: []byte("done"), Refs: [][32]byte{d(21)}})

	// Closure
	hClosure := base(TypeClosure)
	hClosure.Outcome = 1
	hClosure.Basis = d(22)
	rt(t, key, hClosure, &ClosureBody{Salt: filled(16, 11), Note: []byte("ok")})

	// Binding
	hBinding := Header{
		V: 1, Type: TypeBinding, Item: "-", Signer: pub,
		Roster: Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		Party: "party", Node: "node", NodeSet: true,
	}
	facts := make([]Fact, 6)
	for i := range facts {
		facts[i] = Fact{Mark: 2}
	}
	ev2 := d(23)
	facts[0] = Fact{Value: []byte("v"), Mark: 1, Evidence: &ev2}
	rt(t, key, hBinding, &BindingBody{Salt: filled(16, 12), Facts: facts})

	// Grant
	role := "analyst"
	lvl := byte(1)
	hGrant := base(TypeGrant)
	hGrant.Grantee = d(24)
	hGrant.GrantCount = 1
	hGrant.GrantSource = [32]byte{}
	hGrant.Revocation = 1
	clock := "clock"
	hGrant.Lifetime = Lifetime{Kind: 1, Clock: &clock}
	rt(t, key, hGrant, &GrantBody{
		Salt: filled(16, 13),
		Scope: Scope{Item: "item-1", Terms: d(1),
			Acts: []GrantAct{{Act: 1, Role: &role, Level: &lvl}},
			Data: [][32]byte{d(25)},
		},
		Target: &Target{Item: "item-1", Terms: d(1), Stage: 0, Act: 1, Key: d(26)},
	})

	// Withdrawal
	hWith := base(TypeWithdrawal)
	hWith.Grant = d(27)
	rt(t, key, hWith, &WithdrawalBody{Salt: filled(16, 14), Reason: []byte("because")})

	// Assertion
	hAssert := Header{
		V: 1, Type: TypeAssertion, Item: "-", Signer: pub,
		Binding: d(28), Roster: Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		Subject: d(29), Principal: "human-1", AssertionKind: 1,
		Node: "node", NodeSet: true,
	}
	rt(t, key, hAssert, &AssertionBody{Salt: filled(16, 15), Freshness: &Freshness{Clock: "c", Until: "u"}})

	// Roster (type 20)
	hRoster := Header{
		V: 1, Type: TypeRoster, Item: "-", Signer: pub,
		Binding: d(30),
		Roster:  Roster{Kind: 1, Issuer: pub, ID: "fleet", Version: 1, Digest: d(31), Entry: "E"},
		HLevel:  1, BLevel: 1,
		Subject: d(32), Principal: "node1/A", AssertionKind: 2,
		Node: "node1", NodeSet: true,
	}
	anchored := byte(1)
	rt(t, key, hRoster, &RosterBody{
		Salt: filled(16, 16), Grade: 2, Anchored: &anchored,
		Roles: []RosterRole{{
			Role: "analyst", Level: 1,
			Conditions: []RosterCondition{{Name: "c1", Need: 2, Value: []byte("v1")}},
		}},
		Source:    d(33),
		Freshness: &Freshness{Clock: "c", Until: "u"},
		Effective: &Effective{Clock: "c", Point: "p"},
	})
	// Roster without optional fields
	hRoster2 := hRoster
	hRoster2.Subject = d(34)
	hRoster2.Principal = "H"
	hRoster2.AssertionKind = 1
	hRoster2.Node = ""
	hRoster2.NodeSet = false
	rt(t, key, hRoster2, &RosterBody{
		Salt:  filled(16, 17),
		Grade: 3,
		Roles: []RosterRole{{Role: "owner", Level: 1}},
	})
}

func rt(t *testing.T, key *keys.Key, h Header, payload any) *Record {
	t.Helper()
	rec, err := Sign(h, payload, key)
	if err != nil {
		t.Fatalf("%s sign: %v", h.Type.Name(), err)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatalf("%s encode: %v", h.Type.Name(), err)
	}
	parsed, err := Verify(file)
	if err != nil {
		t.Fatalf("%s verify: %v", h.Type.Name(), err)
	}
	if parsed.Header.Type != h.Type {
		t.Fatalf("%s type mismatch", h.Type.Name())
	}
	// Re-encoding the parsed record must be byte-identical.
	file2, err := parsed.Encode()
	if err != nil {
		t.Fatalf("%s re-encode: %v", h.Type.Name(), err)
	}
	if !bytes.Equal(file, file2) {
		t.Fatalf("%s re-encode differs", h.Type.Name())
	}
	// Header digest matches the recalculated digest.
	if parsed.digest != RecordDigest(h.Type, parsed.HeaderBytes()) {
		t.Fatalf("%s digest mismatch", h.Type.Name())
	}
	return parsed
}
