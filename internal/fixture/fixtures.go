package fixture

import (
	"fmt"
	"strings"

	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

// fixtureDef builds evidence files and declares expected cases.
type fixtureDef struct {
	name  string
	build func(*Builder)
}

var defs = []fixtureDef{
	{name: "f001-ordinary-g3", build: buildF001},
	{name: "f002-v42-enquiry", build: buildF002},
	{name: "f003-v55-receipt", build: buildF003},
	{name: "f004-g1-transfer", build: buildF004},
	{name: "f005-two-readers", build: buildF005},
	{name: "f006-conflicting-acceptance", build: buildF006},
	{name: "f007-single-use", build: buildF007},
	{name: "f008-single-refusal", build: buildF008},
	{name: "f009-roster-negatives", build: buildF009},
	{name: "f142-v042-keyed-job-no-roster", build: buildF142},
	{name: "f143-v043-stuck-assignee", build: buildF143},
	{name: "f144-v044-delayed-acceptance", build: buildF144},
	{name: "f149-v049-unreachable-owner", build: buildF149},
	{name: "f153-v053-single-use-chat-line", build: buildF153V53ChatLine},
	{name: "f153-v053-single-use-used-twice", build: buildF153V53UsedTwice},
	{name: "f153-v053-single-use-mutually-unseen", build: buildF153V53MutuallyUnseen},
	{name: "f153-v053-single-use-no-report-points", build: buildF153V53NoReportPoints},
	{name: "f153-v053-single-use-completion-reported", build: buildF153V53CompletionReported},
	{name: "f154-v054-both-gone", build: buildF154V54BothGone},
	{name: "f154-v054-both-gone-v", build: buildF154V54BothGoneV},
	{name: "f156-v063-grant-cascade-expiry", build: buildF156},
}

// Names returns the fixture directory names in order.
func Names() []string {
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.name
	}
	return out
}

// Cases returns the frozen report cases for fixture name (directory name).
func Cases(name string) ([]ExpectedCase, error) {
	full, err := ResolveName(name)
	if err != nil {
		return nil, err
	}
	for _, d := range defs {
		if d.name != full {
			continue
		}
		b := newBuilder(full)
		d.build(b)
		return b.expectedCasesOnly(), nil
	}
	return nil, fmt.Errorf("unknown fixture %q", name)
}

func (b *Builder) expectedCasesOnly() []ExpectedCase {
	out := make([]ExpectedCase, 0, len(b.expected))
	for _, c := range b.expected {
		peer := c.peerReport
		if strings.HasPrefix(peer, "@self:") {
			peer = strings.TrimPrefix(peer, "@self:")
		}
		out = append(out, ExpectedCase{
			Fixture:    b.name,
			Reader:     c.reader,
			Step:       c.step,
			Report:     c.report,
			PeerReport: peer,
			Exchanged:  c.exchanged,
			Relied:     c.relied,
			Exit:       c.exit,
		})
	}
	return out
}

// Build writes fixture name (short fNNN or full directory name) to outDir.
func Build(name, outDir string) error {
	full, err := ResolveName(name)
	if err != nil {
		return err
	}
	for _, d := range defs {
		if d.name != full {
			continue
		}
		b := newBuilder(full)
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("fixture %s: %v", full, r)
				}
			}()
			d.build(b)
			b.addFile("README", []byte(b.readme), 0o644)
			if err := b.writeFiles(outDir); err != nil {
				return err
			}
			return b.freezeExpectedInPlace(outDir)
		}()
		return err
	}
	return fmt.Errorf("fixture %q: not found", full)
}

// --- shared terms helpers ---

func condV1() []record.StageCondition {
	return []record.StageCondition{{Name: "c1", Need: 1, Value: []byte("v1")}}
}

func acceptCondV1() []record.AcceptanceCondition {
	return []record.AcceptanceCondition{{Name: "c1", Value: []byte("v1"), Mark: 2}}
}

func disclosures(discMat [32]byte, keys [][32]byte) []record.Disclosure {
	return []record.Disclosure{{
		Material: discMat,
		Level:    1,
		Keys:     keys,
	}}
}

func limits(discMat [32]byte, keys [][32]byte) record.Limits {
	return record.Limits{
		Effort:     record.Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
		Time:       record.TimeLimit{Kind: 1, Value: "event"},
		Disclosure: disclosures(discMat, keys),
		Loss:       []byte("loss"),
	}
}

// termsLimits builds the limits of a terms envelope. DESIGN.md 3.3 (terms 13)
// requires disclosure keys to be empty there: each offer's declaration names
// its issuer and receiver.
func termsLimits(discMat [32]byte) record.Limits {
	return limits(discMat, nil)
}

// offerLimits builds offer-terms limits with the issuer and receiver as the
// explicit disclosure keys (DESIGN.md 5.3 / 3.3 offer-terms 7).
func offerLimits(discMat [32]byte, issuer, receiver [32]byte) record.Limits {
	return limits(discMat, [][32]byte{issuer, receiver})
}

func declarations() record.Declarations {
	return record.Declarations{E1: 1, E2: 1, E3: 1, E4: 1, E5: 1}
}

func g1Terms(b *Builder, label, id string, stages []record.Stage, points []record.Point,
	policies []record.Policy, discMat [32]byte) record.Terms {
	return record.Terms{
		Identifier:       id,
		Salt:             b.Salt(label, "terms"),
		Outcome:          []byte("outcome"),
		Stages:           stages,
		Owner:            record.Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G1",
		Points:           points,
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Policies:         policies,
		Envelope: &record.Envelope{
			Declarations: declarations(),
			Limits:       termsLimits(discMat),
		},
		RefusalAllowance: 0,
		Dispute:          "none",
	}
}

func offerTerms(b *Builder, label, role string, points []record.Point, discMat [32]byte,
	issuer, receiver [32]byte, exposedLevel byte, dataDigest [32]byte) record.OfferTerms {
	return record.OfferTerms{
		Salt:         b.Salt(label, "offer-terms"),
		Task:         []byte("task"),
		Outcome:      []byte("outcome"),
		Role:         role,
		Points:       points,
		Declarations: declarations(),
		Limits:       offerLimits(discMat, issuer, receiver),
		Exposed:      []record.Exposed{{Data: dataDigest, Level: exposedLevel}},
		End:          "end",
		Dispute:      "none",
		Retention:    "ret",
	}
}

func claimFor(role string) *record.Claim {
	return &record.Claim{
		Role:       role,
		Conditions: acceptCondV1(),
		Kind:       1,
	}
}

func standingGrant(b *Builder, label string, granter *keys.Key, granterBinding [32]byte,
	grantee [32]byte, item string, terms [32]byte, role string, level byte, data [][32]byte) *record.Record {
	roleCopy := role
	levelCopy := level
	h := record.Header{
		V: 1, Type: record.TypeGrant, Item: item, Terms: terms,
		Signer: granter.Public(), Binding: granterBinding, Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Grantee: grantee, GrantCount: 3, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 0},
	}
	body := &record.GrantBody{
		Salt: b.Salt(label, "body"),
		Scope: record.Scope{
			Item:  item,
			Terms: terms,
			Acts: []record.GrantAct{
				{Act: 1, Role: &roleCopy},
				{Act: 2, Level: &levelCopy},
			},
			Data: data,
		},
	}
	return sign(granter, h, body)
}
