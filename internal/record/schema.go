package record

import "github.com/mmini-bot/taskchain/internal/canon"

// Type is a TC1 record type number.
type Type byte

const (
	TypeOrigin         Type = 1
	TypeOffer          Type = 2
	TypeAcceptance     Type = 3
	TypeRefusal        Type = 4
	TypeReleaseRequest Type = 5
	TypeRelease        Type = 6
	TypeCompletion     Type = 7
	TypeReport         Type = 8
	TypeClosure        Type = 9
	TypeBinding        Type = 16
	TypeGrant          Type = 17
	TypeWithdrawal     Type = 18
	TypeAssertion      Type = 19
	TypeRoster         Type = 20
)

var typeNames = map[Type]string{
	TypeOrigin:         "origin",
	TypeOffer:          "offer",
	TypeAcceptance:     "acceptance",
	TypeRefusal:        "refusal",
	TypeReleaseRequest: "release-request",
	TypeRelease:        "release",
	TypeCompletion:     "completion",
	TypeReport:         "report",
	TypeClosure:        "closure",
	TypeBinding:        "binding",
	TypeGrant:          "grant",
	TypeWithdrawal:     "withdrawal",
	TypeAssertion:      "assertion",
	TypeRoster:         "roster",
}

// Name returns the record type's name used in signing and digest domains.
func (t Type) Name() string { return typeNames[t] }

// Valid reports whether t is one of the v1 record types.
func (t Type) Valid() bool {
	_, ok := typeNames[t]
	return ok
}

// IsStanding reports whether t is a standing record (binding, grant,
// withdrawal, assertion, roster), which may have an empty prev list.
func (t Type) IsStanding() bool {
	switch t {
	case TypeBinding, TypeGrant, TypeWithdrawal, TypeAssertion, TypeRoster:
		return true
	}
	return false
}

var validTypes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17, 18, 19, 20}

func specPolicies() []canon.Spec {
	return []canon.Spec{
		canon.TextSpec(1, "id", false),
		canon.UintSpec(2, "version", false, false, 0, 0),
		canon.DigestSpec(3, "digest", false),
	}
}

func specPoints() []canon.Spec {
	return []canon.Spec{
		canon.TextSpec(1, "name", false),
		canon.EnumSpec(2, "return", false, 0, 1),
	}
}

func specDeclarations() []canon.Spec {
	return []canon.Spec{
		canon.EnumSpec(1, "E-1", false, 0, 1),
		canon.EnumSpec(2, "E-2", false, 0, 1),
		canon.EnumSpec(3, "E-3", false, 0, 1),
		canon.EnumSpec(4, "E-4", false, 0, 1),
		canon.EnumSpec(5, "E-5", false, 0, 1),
	}
}

func specEffort() []canon.Spec {
	return []canon.Spec{
		canon.UintSpec(1, "amount", false, false, 0, 0),
		canon.EnumSpec(2, "unit", false, 1, 2),
		canon.EnumSpec(3, "includes-checking", false, 0, 1),
	}
}

func specTimeLimit() []canon.Spec {
	return []canon.Spec{
		canon.EnumSpec(1, "kind", false, 1, 2),
		canon.TextSpec(2, "clock", true),
		canon.TextSpec(3, "value", false),
	}
}

func specDisclosure() []canon.Spec {
	return []canon.Spec{
		canon.DigestSpec(1, "material", false),
		canon.EnumSpec(2, "level", false, 0, 1, 2, 3),
		canon.ListSpec(3, "keys", false, true, canon.KindKey, 0),
	}
}

// specDisclosureEmptyKeys is disclosure inside a terms envelope, where keys
// are always empty (DESIGN.md 3.3, terms 13 limits; each offer supplies its
// issuer and receiver).
func specDisclosureEmptyKeys() []canon.Spec {
	keys := canon.ListSpec(3, "keys", false, true, canon.KindKey, 0)
	keys.MaxItems = 0
	keys.MaxItemsSet = true
	return []canon.Spec{
		canon.DigestSpec(1, "material", false),
		canon.EnumSpec(2, "level", false, 0, 1, 2, 3),
		keys,
	}
}

func specLimits() []canon.Spec {
	return specLimitsWith(specDisclosure())
}

func specTermsEnvelopeLimits() []canon.Spec {
	return specLimitsWith(specDisclosureEmptyKeys())
}

func specLimitsWith(disclosure []canon.Spec) []canon.Spec {
	return []canon.Spec{
		canon.StructSpec(1, "effort", false, specEffort()),
		canon.StructSpec(2, "time", false, specTimeLimit()),
		canon.StructListSpec(3, "disclosure", false, true, 0, 0, disclosure),
		canon.BytesSpec(4, "loss", false),
	}
}

func specTerms() []canon.Spec {
	overlap := canon.BytesSpec(15, "overlap", true)
	overlap.AllowAnyKind = true
	stageCondition := []canon.Spec{
		canon.TextSpec(1, "name", false),
		canon.EnumSpec(2, "need", false, 1, 2),
		canon.BytesSpec(3, "value", false),
	}
	stage := []canon.Spec{
		canon.TextSpec(1, "role", false),
		canon.StructListSpec(2, "conditions", false, true, 0, 0, stageCondition),
		canon.EnumSpec(3, "floor", false, 0, 1, 2, 3, 4),
	}
	owner := []canon.Spec{
		canon.EnumSpec(1, "kind", false, 1, 2),
		canon.KeySpec(2, "key", true),
	}
	dangerous := []canon.Spec{
		canon.ListSpec(1, "categories", false, true, canon.KindText, 0),
		canon.KeySpec(2, "decider", true),
	}
	envelope := []canon.Spec{
		canon.StructSpec(1, "declarations", false, specDeclarations()),
		canon.StructSpec(2, "limits", false, specTermsEnvelopeLimits()),
	}
	salt := canon.BytesSpec(2, "salt", false)
	salt.FixedLen = 16
	return []canon.Spec{
		canon.TextSpec(1, "identifier", false),
		salt,
		canon.BytesSpec(3, "outcome", false),
		canon.StructListSpec(4, "stages", false, false, 1, 0, stage),
		canon.StructSpec(5, "owner", false, owner),
		canon.BytesSpec(6, "same-authority", true),
		canon.EnumSpec(7, "change-permission", false, 0, 1, 2),
		canon.TextSpec(8, "grade", false),
		canon.StructListSpec(9, "points", true, false, 0, 0, specPoints()),
		canon.EnumSpec(10, "reassignment", false, 0),
		canon.StructSpec(11, "dangerous", false, dangerous),
		canon.StructListSpec(12, "policies", false, true, 0, 0, specPolicies()),
		canon.StructSpec(13, "envelope", true, envelope),
		canon.UintSpec(14, "refusal-allowance", false, false, 0, 0),
		overlap,
		canon.TextSpec(16, "dispute", false),
	}
}

func specOfferTerms() []canon.Spec {
	overlap := canon.BytesSpec(12, "overlap", true)
	overlap.AllowAnyKind = true
	exposed := []canon.Spec{
		canon.DigestSpec(1, "data", false),
		canon.EnumSpec(2, "level", false, 0, 1, 2, 3),
	}
	salt := canon.BytesSpec(1, "salt", false)
	salt.FixedLen = 16
	return []canon.Spec{
		salt,
		canon.BytesSpec(2, "task", false),
		canon.BytesSpec(3, "outcome", false),
		canon.TextSpec(4, "role", false),
		canon.StructListSpec(5, "points", true, false, 0, 0, specPoints()),
		canon.StructSpec(6, "declarations", false, specDeclarations()),
		canon.StructSpec(7, "limits", false, specLimits()),
		canon.StructListSpec(8, "exposed", false, true, 0, 0, exposed),
		canon.TextSpec(9, "end", false),
		canon.TextSpec(10, "dispute", false),
		canon.TextSpec(11, "retention", false),
		overlap,
	}
}

func specRoster() []canon.Spec {
	return []canon.Spec{
		canon.EnumSpec(1, "kind", false, 0, 1, 2),
		canon.KeySpec(2, "issuer", true),
		canon.TextSpec(3, "id", true),
		canon.UintSpec(4, "version", true, false, 0, 0),
		canon.DigestSpec(5, "digest", true),
		canon.TextSpec(6, "entry", true),
	}
}

func specLifetime() []canon.Spec {
	return []canon.Spec{
		canon.EnumSpec(1, "kind", false, 0, 1),
		canon.TextSpec(2, "clock", true),
		canon.TextSpec(3, "point", true),
	}
}

// headerSpecs returns the full header schema for a record type.
func headerSpecs(t Type) []canon.Spec {
	s := []canon.Spec{
		canon.UintSpec(1, "v", false, true, 1, 1),
		canon.EnumSpec(2, "type", false, validTypes...),
		canon.TextSpec(3, "item", false),
		canon.DigestSpec(4, "terms", false),
		canon.KeySpec(5, "signer", false),
		canon.DigestSpec(6, "binding", false),
		canon.ListSpec(7, "prev", false, true, canon.KindDigest, 0),
		canon.StructSpec(8, "roster", false, specRoster()),
		canon.EnumSpec(9, "hlevel", false, 1, 2, 3),
		canon.EnumSpec(10, "blevel", false, 0, 1, 2, 3),
		canon.DigestSpec(11, "body", false),
	}
	switch t {
	case TypeOrigin:
		s = append(s, canon.StructListSpec(16, "policies", false, true, 0, 0, specPolicies()))
	case TypeOffer:
		s = append(s,
			canon.EnumSpec(16, "kind", false, 1, 2),
			canon.DigestSpec(17, "basis", false),
			canon.KeySpec(18, "prior", false),
			canon.KeySpec(19, "receiver", false),
			canon.TextSpec(20, "point", true),
		)
	case TypeAcceptance:
		s = append(s, canon.DigestSpec(16, "offer", false))
	case TypeRefusal, TypeReleaseRequest:
		s = append(s, canon.DigestSpec(16, "offer", false))
	case TypeRelease:
		s = append(s, canon.DigestSpec(16, "offer", false), canon.DigestSpec(17, "request", true))
	case TypeCompletion:
		s = append(s, canon.DigestSpec(16, "basis", false))
	case TypeReport:
		s = append(s, canon.TextSpec(16, "point", false), canon.DigestSpec(17, "basis", false))
	case TypeClosure:
		s = append(s, canon.EnumSpec(16, "outcome", false, 1, 2, 3), canon.DigestSpec(17, "basis", false))
	case TypeBinding:
		s = append(s, canon.TextSpec(16, "party", false), canon.TextSpec(17, "node", true))
	case TypeGrant:
		s = append(s,
			canon.KeySpec(16, "grantee", false),
			canon.EnumSpec(17, "count", false, 1, 2, 3),
			canon.DigestSpec(18, "source", false),
			canon.EnumSpec(19, "revocation", false, 1),
			canon.StructSpec(20, "lifetime", false, specLifetime()),
		)
	case TypeWithdrawal:
		s = append(s, canon.DigestSpec(16, "grant", false))
	case TypeAssertion, TypeRoster:
		s = append(s,
			canon.KeySpec(16, "subject", false),
			canon.TextSpec(17, "principal", false),
			canon.EnumSpec(18, "kind", false, 1, 2),
			canon.TextSpec(19, "node", true),
		)
	}
	return s
}

// bodySpecs returns the full body schema for a record type. Every body starts
// with field 1, a 16-byte salt.
func bodySpecs(t Type) []canon.Spec {
	salt := canon.BytesSpec(1, "salt", false)
	salt.FixedLen = 16
	s := []canon.Spec{salt}
	switch t {
	case TypeOrigin:
		s = append(s, canon.StructSpec(2, "terms", false, specTerms()))
	case TypeOffer:
		window := []canon.Spec{
			canon.TextSpec(1, "clock", false),
			canon.TextSpec(2, "point", false),
		}
		s = append(s,
			canon.UintSpec(2, "stage", false, false, 0, 0),
			canon.TextSpec(3, "role", false),
			canon.StructSpec(4, "offer-terms", true, specOfferTerms()),
			specGrantsSet(5, "grants"),
			canon.StructSpec(6, "window", true, window),
		)
	case TypeAcceptance:
		cond := []canon.Spec{
			canon.TextSpec(1, "name", false),
			canon.BytesSpec(2, "value", false),
			canon.EnumSpec(3, "mark", false, 1, 2, 3),
			canon.DigestSpec(4, "evidence", true),
		}
		permission := []canon.Spec{
			canon.EnumSpec(1, "source", false, 1, 2, 3),
			specGrantsSet(2, "grants"),
		}
		claim := []canon.Spec{
			canon.TextSpec(1, "role", false),
			canon.StructListSpec(2, "conditions", false, true, 0, 0, cond),
			canon.EnumSpec(3, "kind", false, 0, 1, 2),
			canon.BytesSpec(4, "origin", true),
			canon.BytesSpec(5, "controllers", true),
		}
		s = append(s,
			canon.TextSpec(2, "role", false),
			canon.StructListSpec(3, "conditions", false, true, 0, 0, cond),
			canon.StructSpec(4, "permission", false, permission),
			canon.StructSpec(5, "claim", true, claim),
			canon.DigestSpec(6, "offer-terms", true),
			canon.EnumSpec(7, "checking", true, 1),
			canon.BytesSpec(8, "synthesis", true),
		)
	case TypeRefusal, TypeReleaseRequest, TypeRelease:
		s = append(s, canon.BytesSpec(2, "reason", true))
	case TypeCompletion:
		s = append(s,
			canon.DigestSpec(2, "result", false),
			canon.ListSpec(3, "criteria", false, true, canon.KindText, 0),
		)
	case TypeReport:
		s = append(s,
			canon.BytesSpec(2, "text", true),
			canon.ListSpec(3, "refs", true, true, canon.KindDigest, 0),
		)
	case TypeClosure:
		s = append(s, canon.BytesSpec(2, "note", true))
	case TypeBinding:
		fact := []canon.Spec{
			canon.BytesSpec(1, "value", true),
			canon.EnumSpec(2, "mark", false, 1, 2, 3),
			canon.DigestSpec(3, "evidence", true),
		}
		s = append(s, canon.StructListSpec(2, "facts", false, false, 6, 6, fact))
	case TypeGrant:
		act := []canon.Spec{
			canon.EnumSpec(1, "act", false, 1, 2),
			canon.TextSpec(2, "role", true),
			canon.EnumSpec(3, "level", true, 0, 1, 2, 3),
		}
		scope := []canon.Spec{
			canon.TextSpec(1, "item", false),
			canon.DigestSpec(2, "terms", false),
			canon.StructListSpec(3, "acts", false, true, 0, 0, act),
			specGrantsSet(4, "data"),
		}
		target := []canon.Spec{
			canon.TextSpec(1, "item", false),
			canon.DigestSpec(2, "terms", false),
			canon.UintSpec(3, "stage", false, false, 0, 0),
			canon.EnumSpec(4, "act", false, 1, 2),
			canon.KeySpec(5, "key", false),
		}
		s = append(s,
			canon.StructSpec(2, "scope", false, scope),
			canon.StructSpec(3, "target", true, target),
		)
	case TypeWithdrawal:
		s = append(s, canon.BytesSpec(2, "reason", true))
	case TypeAssertion:
		freshness := []canon.Spec{
			canon.TextSpec(1, "clock", false),
			canon.TextSpec(2, "until", false),
		}
		s = append(s, canon.StructSpec(2, "freshness", true, freshness))
	case TypeRoster:
		cond := []canon.Spec{
			canon.TextSpec(1, "name", false),
			canon.EnumSpec(2, "need", false, 1, 2),
			canon.BytesSpec(3, "value", false),
		}
		role := []canon.Spec{
			canon.TextSpec(1, "role", false),
			canon.EnumSpec(2, "level", false, 0, 1, 2, 3),
			canon.StructListSpec(3, "conditions", false, true, 0, 0, cond),
		}
		freshness := []canon.Spec{
			canon.TextSpec(1, "clock", false),
			canon.TextSpec(2, "until", false),
		}
		effective := []canon.Spec{
			canon.TextSpec(1, "clock", false),
			canon.TextSpec(2, "point", false),
		}
		s = append(s,
			canon.EnumSpec(2, "grade", false, 0, 1, 2, 3, 4),
			canon.EnumSpec(3, "anchored", true, 1),
			canon.StructListSpec(4, "roles", false, true, 0, 0, role),
			canon.DigestSpec(5, "source", false),
			canon.StructSpec(6, "freshness", true, freshness),
			canon.StructSpec(7, "effective", true, effective),
		)
	}
	return s
}

func specGrantsSet(tag byte, name string) canon.Spec {
	return canon.ListSpec(tag, name, false, true, canon.KindDigest, 0)
}
