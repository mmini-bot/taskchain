package record

import (
	"fmt"

	"github.com/mmini-bot/taskchain/internal/canon"
)

// Typed payloads for record bodies and embedded structures.

type Policy struct {
	ID      string
	Version uint64
	Digest  [32]byte
}

type Point struct {
	Name   string
	Return byte
}

type StageCondition struct {
	Name  string
	Need  byte
	Value []byte
}

type Stage struct {
	Role       string
	Conditions []StageCondition
	Floor      byte
}

type Owner struct {
	Kind byte
	Key  *[32]byte
}

type Dangerous struct {
	Categories []string
	Decider    *[32]byte
}

type Exposed struct {
	Data  [32]byte
	Level byte
}

type Declarations struct {
	E1, E2, E3, E4, E5 byte
}

type Effort struct {
	Amount           uint64
	Unit             byte
	IncludesChecking byte
}

type TimeLimit struct {
	Kind  byte
	Clock *string
	Value string
}

type Disclosure struct {
	Material [32]byte
	Level    byte
	Keys     [][32]byte
}

type Limits struct {
	Effort     Effort
	Time       TimeLimit
	Disclosure []Disclosure
	Loss       []byte
}

type Envelope struct {
	Declarations Declarations
	Limits       Limits
}

type Terms struct {
	Identifier       string
	Salt             []byte
	Outcome          []byte
	Stages           []Stage
	Owner            Owner
	SameAuthority    []byte // nil means absent
	ChangePermission byte
	Grade            string
	Points           []Point // nil means absent; non-nil empty means empty
	Reassignment     byte
	Dangerous        Dangerous
	Policies         []Policy
	Envelope         *Envelope
	RefusalAllowance uint64
	Overlap          []byte // nil means absent
	Dispute          string
}

type OfferTerms struct {
	Salt         []byte
	Task         []byte
	Outcome      []byte
	Role         string
	Points       []Point // nil means absent; non-nil empty means empty
	Declarations Declarations
	Limits       Limits
	Exposed      []Exposed
	End          string
	Dispute      string
	Retention    string
	Overlap      []byte // nil means absent
}

type Window struct {
	Clock string
	Point string
}

type OfferBody struct {
	Salt       []byte
	Stage      uint64
	Role       string
	OfferTerms *OfferTerms
	Grants     [][32]byte
	Window     *Window
}

type AcceptanceCondition struct {
	Name     string
	Value    []byte
	Mark     byte
	Evidence *[32]byte
}

type Permission struct {
	Source byte
	Grants [][32]byte
}

type Claim struct {
	Role        string
	Conditions  []AcceptanceCondition
	Kind        byte
	Origin      []byte
	Controllers []byte
}

type AcceptanceBody struct {
	Salt       []byte
	Role       string
	Conditions []AcceptanceCondition
	Permission Permission
	Claim      *Claim
	OfferTerms *[32]byte
	Checking   *byte
	Synthesis  []byte
}

type ReasonBody struct {
	Salt   []byte
	Reason []byte
}

type CompletionBody struct {
	Salt     []byte
	Result   [32]byte
	Criteria []string
}

type ReportBody struct {
	Salt []byte
	Text []byte
	Refs [][32]byte // nil means absent
}

type ClosureBody struct {
	Salt []byte
	Note []byte
}

type Fact struct {
	Value    []byte
	Mark     byte
	Evidence *[32]byte
}

type BindingBody struct {
	Salt  []byte
	Facts []Fact
}

type GrantAct struct {
	Act   byte
	Role  *string
	Level *byte
}

type Scope struct {
	Item  string
	Terms [32]byte
	Acts  []GrantAct
	Data  [][32]byte
}

type Target struct {
	Item  string
	Terms [32]byte
	Stage uint64
	Act   byte
	Key   [32]byte
}

type GrantBody struct {
	Salt   []byte
	Scope  Scope
	Target *Target
}

type WithdrawalBody struct {
	Salt   []byte
	Reason []byte
}

type Freshness struct {
	Clock string
	Until string
}

type AssertionBody struct {
	Salt      []byte
	Freshness *Freshness
}

// RosterCondition is one condition an entry's role states.
type RosterCondition struct {
	Name  string
	Need  byte
	Value []byte
}

// RosterRole is one role an entry grants, with its data level and conditions.
type RosterRole struct {
	Role       string
	Level      byte
	Conditions []RosterCondition
}

// Effective is the point where a roster version takes effect.
type Effective struct {
	Clock string
	Point string
}

// RosterBody is the body of a type 20 roster extract record (entry).
type RosterBody struct {
	Salt      []byte
	Grade     byte
	Anchored  *byte
	Roles     []RosterRole
	Source    [32]byte
	Freshness *Freshness
	Effective *Effective
}

type OriginBody struct {
	Salt  []byte
	Terms Terms
}

// --- field construction helpers ---

func optBytes(tag byte, b []byte) canon.Field {
	if b == nil {
		return canon.FAbsent(tag)
	}
	return canon.FBytes(tag, b)
}

func optText(tag byte, p *string) canon.Field {
	if p == nil {
		return canon.FAbsent(tag)
	}
	return canon.FText(tag, *p)
}

func optDigest(tag byte, p *[32]byte) canon.Field {
	if p == nil {
		return canon.FAbsent(tag)
	}
	return canon.FDigest(tag, *p)
}

func optKey(tag byte, p *[32]byte) canon.Field {
	if p == nil {
		return canon.FAbsent(tag)
	}
	return canon.FKey(tag, *p)
}

func optEnum(tag byte, p *byte) canon.Field {
	if p == nil {
		return canon.FAbsent(tag)
	}
	return canon.FEnum(tag, *p)
}

func digestElems(ds [][32]byte) []canon.Field {
	out := make([]canon.Field, len(ds))
	for i, d := range ds {
		out[i] = canon.ElemDigest(d)
	}
	return out
}

func textElems(ss []string) []canon.Field {
	out := make([]canon.Field, len(ss))
	for i, s := range ss {
		out[i] = canon.ElemText(s)
	}
	return out
}

func sortDigestSet(ds [][32]byte) ([]canon.Field, error) {
	return canon.SortSet(digestElems(ds))
}

func sortTextSet(ss []string) ([]canon.Field, error) {
	return canon.SortSet(textElems(ss))
}

// --- encode typed structures to field lists ---

func declarationsFields(d Declarations) []canon.Field {
	return []canon.Field{
		canon.FEnum(1, d.E1),
		canon.FEnum(2, d.E2),
		canon.FEnum(3, d.E3),
		canon.FEnum(4, d.E4),
		canon.FEnum(5, d.E5),
	}
}

func limitsFields(l Limits) ([]canon.Field, error) {
	discElems := make([]canon.Field, 0, len(l.Disclosure))
	for _, d := range l.Disclosure {
		keyElems := make([]canon.Field, len(d.Keys))
		for i, k := range d.Keys {
			keyElems[i] = canon.ElemKey(k)
		}
		keysSorted, err := canon.SortSet(keyElems)
		if err != nil {
			return nil, err
		}
		discElems = append(discElems, canon.ElemStruct(
			canon.FDigest(1, d.Material),
			canon.FEnum(2, d.Level),
			canon.FList(3, keysSorted...),
		))
	}
	discSorted, err := canon.SortSet(discElems)
	if err != nil {
		return nil, err
	}
	return []canon.Field{
		canon.FStruct(1,
			canon.FUint(1, l.Effort.Amount),
			canon.FEnum(2, l.Effort.Unit),
			canon.FEnum(3, l.Effort.IncludesChecking),
		),
		canon.FStruct(2,
			canon.FEnum(1, l.Time.Kind),
			optText(2, l.Time.Clock),
			canon.FText(3, l.Time.Value),
		),
		canon.FList(3, discSorted...),
		canon.FBytes(4, l.Loss),
	}, nil
}

func pointsField(tag byte, pts []Point) (canon.Field, error) {
	if pts == nil {
		return canon.FAbsent(tag), nil
	}
	elems := make([]canon.Field, len(pts))
	for i, p := range pts {
		elems[i] = canon.ElemStruct(canon.FText(1, p.Name), canon.FEnum(2, p.Return))
	}
	return canon.FList(tag, elems...), nil
}

func policiesFields(policies []Policy) ([]canon.Field, error) {
	elems := make([]canon.Field, len(policies))
	for i, p := range policies {
		elems[i] = canon.ElemStruct(
			canon.FText(1, p.ID),
			canon.FUint(2, p.Version),
			canon.FDigest(3, p.Digest),
		)
	}
	return canon.SortSet(elems)
}

func termsFields(t Terms) ([]canon.Field, error) {
	if len(t.Stages) == 0 {
		return nil, fmt.Errorf("record: terms must have at least one stage")
	}
	stageElems := make([]canon.Field, 0, len(t.Stages))
	for _, st := range t.Stages {
		condElems := make([]canon.Field, len(st.Conditions))
		for i, c := range st.Conditions {
			condElems[i] = canon.ElemStruct(
				canon.FText(1, c.Name),
				canon.FEnum(2, c.Need),
				canon.FBytes(3, c.Value),
			)
		}
		condSorted, err := canon.SortSet(condElems)
		if err != nil {
			return nil, err
		}
		stageElems = append(stageElems, canon.ElemStruct(
			canon.FText(1, st.Role),
			canon.FList(2, condSorted...),
			canon.FEnum(3, st.Floor),
		))
	}
	pointsFieldVal, err := pointsField(9, t.Points)
	if err != nil {
		return nil, err
	}
	catsSorted, err := sortTextSet(t.Dangerous.Categories)
	if err != nil {
		return nil, err
	}
	policiesSorted, err := policiesFields(t.Policies)
	if err != nil {
		return nil, err
	}
	var envelopeField canon.Field
	if t.Envelope == nil {
		envelopeField = canon.FAbsent(13)
	} else {
		lim := t.Envelope.Limits
		if len(lim.Disclosure) > 0 {
			// Terms-envelope disclosure keys are always empty (DESIGN.md
			// 3.3, terms 13); each offer supplies its issuer and receiver.
			discs := make([]Disclosure, len(lim.Disclosure))
			for i, d := range lim.Disclosure {
				d.Keys = nil
				discs[i] = d
			}
			lim.Disclosure = discs
		}
		lf, err := limitsFields(lim)
		if err != nil {
			return nil, err
		}
		envelopeField = canon.FStruct(13,
			canon.FStruct(1, declarationsFields(t.Envelope.Declarations)...),
			canon.FStruct(2, lf...),
		)
	}
	return []canon.Field{
		canon.FText(1, t.Identifier),
		canon.FBytes(2, t.Salt),
		canon.FBytes(3, t.Outcome),
		canon.FList(4, stageElems...),
		canon.FStruct(5,
			canon.FEnum(1, t.Owner.Kind),
			optKey(2, t.Owner.Key),
		),
		optBytes(6, t.SameAuthority),
		canon.FEnum(7, t.ChangePermission),
		canon.FText(8, t.Grade),
		pointsFieldVal,
		canon.FEnum(10, t.Reassignment),
		canon.FStruct(11,
			canon.FList(1, catsSorted...),
			optKey(2, t.Dangerous.Decider),
		),
		canon.FList(12, policiesSorted...),
		envelopeField,
		canon.FUint(14, t.RefusalAllowance),
		optBytes(15, t.Overlap),
		canon.FText(16, t.Dispute),
	}, nil
}

func offerTermsFields(ot OfferTerms) ([]canon.Field, error) {
	pointsFieldVal, err := pointsField(5, ot.Points)
	if err != nil {
		return nil, err
	}
	lf, err := limitsFields(ot.Limits)
	if err != nil {
		return nil, err
	}
	expElems := make([]canon.Field, len(ot.Exposed))
	for i, e := range ot.Exposed {
		expElems[i] = canon.ElemStruct(canon.FDigest(1, e.Data), canon.FEnum(2, e.Level))
	}
	expSorted, err := canon.SortSet(expElems)
	if err != nil {
		return nil, err
	}
	return []canon.Field{
		canon.FBytes(1, ot.Salt),
		canon.FBytes(2, ot.Task),
		canon.FBytes(3, ot.Outcome),
		canon.FText(4, ot.Role),
		pointsFieldVal,
		canon.FStruct(6, declarationsFields(ot.Declarations)...),
		canon.FStruct(7, lf...),
		canon.FList(8, expSorted...),
		canon.FText(9, ot.End),
		canon.FText(10, ot.Dispute),
		canon.FText(11, ot.Retention),
		optBytes(12, ot.Overlap),
	}, nil
}

// EncodeTerms returns the canonical encoding of a terms structure (its
// untagged field sequence). D("taskchain/v1/terms", this) is the terms digest.
func EncodeTerms(t Terms) ([]byte, error) {
	fields, err := termsFields(t)
	if err != nil {
		return nil, err
	}
	return canon.EncodeWithSchema(fields, specTerms())
}

// EncodeOfferTerms returns the canonical encoding of an offer-terms structure.
func EncodeOfferTerms(ot OfferTerms) ([]byte, error) {
	fields, err := offerTermsFields(ot)
	if err != nil {
		return nil, err
	}
	return canon.EncodeWithSchema(fields, specOfferTerms())
}

func acceptanceConditionsElems(cs []AcceptanceCondition) ([]canon.Field, error) {
	elems := make([]canon.Field, len(cs))
	for i, c := range cs {
		elems[i] = canon.ElemStruct(
			canon.FText(1, c.Name),
			canon.FBytes(2, c.Value),
			canon.FEnum(3, c.Mark),
			optDigest(4, c.Evidence),
		)
	}
	return canon.SortSet(elems)
}

func bodyFields(t Type, payload any) ([]canon.Field, error) {
	saltField := func(salt []byte) canon.Field { return canon.FBytes(1, salt) }
	switch t {
	case TypeOrigin:
		var b OriginBody
		switch v := payload.(type) {
		case *OriginBody:
			b = *v
		case OriginBody:
			b = v
		default:
			return nil, fmt.Errorf("record: origin body payload has type %T", payload)
		}
		tf, err := termsFields(b.Terms)
		if err != nil {
			return nil, err
		}
		return []canon.Field{saltField(b.Salt), canon.FStruct(2, tf...)}, nil

	case TypeOffer:
		var b OfferBody
		switch v := payload.(type) {
		case *OfferBody:
			b = *v
		case OfferBody:
			b = v
		default:
			return nil, fmt.Errorf("record: offer body payload has type %T", payload)
		}
		var otField canon.Field
		if b.OfferTerms == nil {
			otField = canon.FAbsent(4)
		} else {
			otf, err := offerTermsFields(*b.OfferTerms)
			if err != nil {
				return nil, err
			}
			otField = canon.FStruct(4, otf...)
		}
		grantsSorted, err := sortDigestSet(b.Grants)
		if err != nil {
			return nil, err
		}
		var windowField canon.Field
		if b.Window == nil {
			windowField = canon.FAbsent(6)
		} else {
			windowField = canon.FStruct(6,
				canon.FText(1, b.Window.Clock),
				canon.FText(2, b.Window.Point),
			)
		}
		return []canon.Field{
			saltField(b.Salt),
			canon.FUint(2, b.Stage),
			canon.FText(3, b.Role),
			otField,
			canon.FList(5, grantsSorted...),
			windowField,
		}, nil

	case TypeAcceptance:
		var b AcceptanceBody
		switch v := payload.(type) {
		case *AcceptanceBody:
			b = *v
		case AcceptanceBody:
			b = v
		default:
			return nil, fmt.Errorf("record: acceptance body payload has type %T", payload)
		}
		condSorted, err := acceptanceConditionsElems(b.Conditions)
		if err != nil {
			return nil, err
		}
		permGrants, err := sortDigestSet(b.Permission.Grants)
		if err != nil {
			return nil, err
		}
		var claimField canon.Field
		if b.Claim == nil {
			claimField = canon.FAbsent(5)
		} else {
			cc, err := acceptanceConditionsElems(b.Claim.Conditions)
			if err != nil {
				return nil, err
			}
			claimField = canon.FStruct(5,
				canon.FText(1, b.Claim.Role),
				canon.FList(2, cc...),
				canon.FEnum(3, b.Claim.Kind),
				optBytes(4, b.Claim.Origin),
				optBytes(5, b.Claim.Controllers),
			)
		}
		return []canon.Field{
			saltField(b.Salt),
			canon.FText(2, b.Role),
			canon.FList(3, condSorted...),
			canon.FStruct(4,
				canon.FEnum(1, b.Permission.Source),
				canon.FList(2, permGrants...),
			),
			claimField,
			optDigest(6, b.OfferTerms),
			optEnum(7, b.Checking),
			optBytes(8, b.Synthesis),
		}, nil

	case TypeRefusal, TypeReleaseRequest, TypeRelease:
		var b ReasonBody
		switch v := payload.(type) {
		case *ReasonBody:
			b = *v
		case ReasonBody:
			b = v
		default:
			return nil, fmt.Errorf("record: %s body payload has type %T", t.Name(), payload)
		}
		return []canon.Field{saltField(b.Salt), optBytes(2, b.Reason)}, nil

	case TypeCompletion:
		var b CompletionBody
		switch v := payload.(type) {
		case *CompletionBody:
			b = *v
		case CompletionBody:
			b = v
		default:
			return nil, fmt.Errorf("record: completion body payload has type %T", payload)
		}
		crit, err := sortTextSet(b.Criteria)
		if err != nil {
			return nil, err
		}
		return []canon.Field{
			saltField(b.Salt),
			canon.FDigest(2, b.Result),
			canon.FList(3, crit...),
		}, nil

	case TypeReport:
		var b ReportBody
		switch v := payload.(type) {
		case *ReportBody:
			b = *v
		case ReportBody:
			b = v
		default:
			return nil, fmt.Errorf("record: report body payload has type %T", payload)
		}
		var refsField canon.Field
		if b.Refs == nil {
			refsField = canon.FAbsent(3)
		} else {
			refs, err := sortDigestSet(b.Refs)
			if err != nil {
				return nil, err
			}
			refsField = canon.FList(3, refs...)
		}
		return []canon.Field{
			saltField(b.Salt),
			optBytes(2, b.Text),
			refsField,
		}, nil

	case TypeClosure:
		var b ClosureBody
		switch v := payload.(type) {
		case *ClosureBody:
			b = *v
		case ClosureBody:
			b = v
		default:
			return nil, fmt.Errorf("record: closure body payload has type %T", payload)
		}
		return []canon.Field{saltField(b.Salt), optBytes(2, b.Note)}, nil

	case TypeBinding:
		var b BindingBody
		switch v := payload.(type) {
		case *BindingBody:
			b = *v
		case BindingBody:
			b = v
		default:
			return nil, fmt.Errorf("record: binding body payload has type %T", payload)
		}
		factElems := make([]canon.Field, len(b.Facts))
		for i, f := range b.Facts {
			factElems[i] = canon.ElemStruct(
				optBytes(1, f.Value),
				canon.FEnum(2, f.Mark),
				optDigest(3, f.Evidence),
			)
		}
		return []canon.Field{saltField(b.Salt), canon.FList(2, factElems...)}, nil

	case TypeGrant:
		var b GrantBody
		switch v := payload.(type) {
		case *GrantBody:
			b = *v
		case GrantBody:
			b = v
		default:
			return nil, fmt.Errorf("record: grant body payload has type %T", payload)
		}
		actElems := make([]canon.Field, len(b.Scope.Acts))
		for i, a := range b.Scope.Acts {
			actElems[i] = canon.ElemStruct(
				canon.FEnum(1, a.Act),
				optText(2, a.Role),
				optEnum(3, a.Level),
			)
		}
		actsSorted, err := canon.SortSet(actElems)
		if err != nil {
			return nil, err
		}
		dataSorted, err := sortDigestSet(b.Scope.Data)
		if err != nil {
			return nil, err
		}
		var targetField canon.Field
		if b.Target == nil {
			targetField = canon.FAbsent(3)
		} else {
			targetField = canon.FStruct(3,
				canon.FText(1, b.Target.Item),
				canon.FDigest(2, b.Target.Terms),
				canon.FUint(3, b.Target.Stage),
				canon.FEnum(4, b.Target.Act),
				canon.FKey(5, b.Target.Key),
			)
		}
		return []canon.Field{
			saltField(b.Salt),
			canon.FStruct(2,
				canon.FText(1, b.Scope.Item),
				canon.FDigest(2, b.Scope.Terms),
				canon.FList(3, actsSorted...),
				canon.FList(4, dataSorted...),
			),
			targetField,
		}, nil

	case TypeWithdrawal:
		var b WithdrawalBody
		switch v := payload.(type) {
		case *WithdrawalBody:
			b = *v
		case WithdrawalBody:
			b = v
		default:
			return nil, fmt.Errorf("record: withdrawal body payload has type %T", payload)
		}
		return []canon.Field{saltField(b.Salt), optBytes(2, b.Reason)}, nil

	case TypeAssertion:
		var b AssertionBody
		switch v := payload.(type) {
		case *AssertionBody:
			b = *v
		case AssertionBody:
			b = v
		default:
			return nil, fmt.Errorf("record: assertion body payload has type %T", payload)
		}
		var freshField canon.Field
		if b.Freshness == nil {
			freshField = canon.FAbsent(2)
		} else {
			freshField = canon.FStruct(2,
				canon.FText(1, b.Freshness.Clock),
				canon.FText(2, b.Freshness.Until),
			)
		}
		return []canon.Field{saltField(b.Salt), freshField}, nil

	case TypeRoster:
		var b RosterBody
		switch v := payload.(type) {
		case *RosterBody:
			b = *v
		case RosterBody:
			b = v
		default:
			return nil, fmt.Errorf("record: roster body payload has type %T", payload)
		}
		roleElems := make([]canon.Field, 0, len(b.Roles))
		for _, role := range b.Roles {
			condElems := make([]canon.Field, 0, len(role.Conditions))
			for _, c := range role.Conditions {
				condElems = append(condElems, canon.ElemStruct(
					canon.FText(1, c.Name),
					canon.FEnum(2, c.Need),
					canon.FBytes(3, c.Value),
				))
			}
			condsSorted, err := canon.SortSet(condElems)
			if err != nil {
				return nil, err
			}
			roleElems = append(roleElems, canon.ElemStruct(
				canon.FText(1, role.Role),
				canon.FEnum(2, role.Level),
				canon.FList(3, condsSorted...),
			))
		}
		rolesSorted, err := canon.SortSet(roleElems)
		if err != nil {
			return nil, err
		}
		var freshField canon.Field
		if b.Freshness == nil {
			freshField = canon.FAbsent(6)
		} else {
			freshField = canon.FStruct(6,
				canon.FText(1, b.Freshness.Clock),
				canon.FText(2, b.Freshness.Until),
			)
		}
		var effField canon.Field
		if b.Effective == nil {
			effField = canon.FAbsent(7)
		} else {
			effField = canon.FStruct(7,
				canon.FText(1, b.Effective.Clock),
				canon.FText(2, b.Effective.Point),
			)
		}
		return []canon.Field{
			saltField(b.Salt),
			canon.FEnum(2, b.Grade),
			optEnum(3, b.Anchored),
			canon.FList(4, rolesSorted...),
			canon.FDigest(5, b.Source),
			freshField,
			effField,
		}, nil
	}
	return nil, fmt.Errorf("record: unknown record type %d", t)
}

func encodeBody(t Type, payload any) ([]byte, error) {
	fields, err := bodyFields(t, payload)
	if err != nil {
		return nil, err
	}
	return canon.EncodeWithSchema(fields, bodySpecs(t))
}

// --- decode field lists to typed structures ---

func findField(fields []canon.Field, tag byte) canon.Field {
	for _, f := range fields {
		if f.Tag == tag {
			return f
		}
	}
	return canon.Field{}
}

func bytesOf(f canon.Field) []byte {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	out := make([]byte, len(f.Bytes))
	copy(out, f.Bytes)
	return out
}

func digestOf(f canon.Field) [32]byte {
	var d [32]byte
	copy(d[:], f.Bytes)
	return d
}

func digestPtrOf(f canon.Field) *[32]byte {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	d := digestOf(f)
	return &d
}

func keyOf(f canon.Field) [32]byte { return digestOf(f) }

func keyPtrOf(f canon.Field) *[32]byte {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	d := keyOf(f)
	return &d
}

func textOf(f canon.Field) string { return string(f.Bytes) }

func textPtrOf(f canon.Field) *string {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	s := string(f.Bytes)
	return &s
}

func enumPtrOf(f canon.Field) *byte {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	v := f.Enum
	return &v
}

func digestList(f canon.Field) [][32]byte {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	out := make([][32]byte, len(f.Elems))
	for i, e := range f.Elems {
		out[i] = digestOf(e)
	}
	return out
}

func keyList(f canon.Field) [][32]byte {
	out := make([][32]byte, len(f.Elems))
	for i, e := range f.Elems {
		out[i] = keyOf(e)
	}
	return out
}

func textList(f canon.Field) []string {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	out := make([]string, len(f.Elems))
	for i, e := range f.Elems {
		out[i] = textOf(e)
	}
	return out
}

func decodeDeclarations(fields []canon.Field) Declarations {
	return Declarations{
		E1: findField(fields, 1).Enum,
		E2: findField(fields, 2).Enum,
		E3: findField(fields, 3).Enum,
		E4: findField(fields, 4).Enum,
		E5: findField(fields, 5).Enum,
	}
}

func decodeLimits(fields []canon.Field) Limits {
	eff := findField(fields, 1).Fields
	tim := findField(fields, 2).Fields
	discField := findField(fields, 3)
	disc := make([]Disclosure, len(discField.Elems))
	for i, e := range discField.Elems {
		ef := e.Fields
		disc[i] = Disclosure{
			Material: digestOf(findField(ef, 1)),
			Level:    findField(ef, 2).Enum,
			Keys:     keyList(findField(ef, 3)),
		}
	}
	return Limits{
		Effort: Effort{
			Amount:           findField(eff, 1).Uint,
			Unit:             findField(eff, 2).Enum,
			IncludesChecking: findField(eff, 3).Enum,
		},
		Time: TimeLimit{
			Kind:  findField(tim, 1).Enum,
			Clock: textPtrOf(findField(tim, 2)),
			Value: textOf(findField(tim, 3)),
		},
		Disclosure: disc,
		Loss:       bytesOf(findField(fields, 4)),
	}
}

func decodePoints(f canon.Field) []Point {
	if f.Kind == canon.KindAbsent {
		return nil
	}
	out := make([]Point, len(f.Elems))
	for i, e := range f.Elems {
		ef := e.Fields
		out[i] = Point{
			Name:   textOf(findField(ef, 1)),
			Return: findField(ef, 2).Enum,
		}
	}
	return out
}

func decodePolicies(f canon.Field) []Policy {
	out := make([]Policy, len(f.Elems))
	for i, e := range f.Elems {
		ef := e.Fields
		out[i] = Policy{
			ID:      textOf(findField(ef, 1)),
			Version: findField(ef, 2).Uint,
			Digest:  digestOf(findField(ef, 3)),
		}
	}
	return out
}

func decodeTermsFields(fields []canon.Field) Terms {
	var stages []Stage
	stageField := findField(fields, 4)
	stages = make([]Stage, len(stageField.Elems))
	for i, e := range stageField.Elems {
		ef := e.Fields
		condField := findField(ef, 2)
		conds := make([]StageCondition, len(condField.Elems))
		for j, ce := range condField.Elems {
			cf := ce.Fields
			conds[j] = StageCondition{
				Name:  textOf(findField(cf, 1)),
				Need:  findField(cf, 2).Enum,
				Value: bytesOf(findField(cf, 3)),
			}
		}
		stages[i] = Stage{
			Role:       textOf(findField(ef, 1)),
			Conditions: conds,
			Floor:      findField(ef, 3).Enum,
		}
	}
	ownerFields := findField(fields, 5).Fields
	dangerousFields := findField(fields, 11).Fields
	var env *Envelope
	ef := findField(fields, 13)
	if ef.Kind != canon.KindAbsent {
		efs := ef.Fields
		declFields := findField(efs, 1).Fields
		limitFields := findField(efs, 2).Fields
		env = &Envelope{
			Declarations: decodeDeclarations(declFields),
			Limits:       decodeLimits(limitFields),
		}
	}
	return Terms{
		Identifier: textOf(findField(fields, 1)),
		Salt:       bytesOf(findField(fields, 2)),
		Outcome:    bytesOf(findField(fields, 3)),
		Stages:     stages,
		Owner: Owner{
			Kind: findField(ownerFields, 1).Enum,
			Key:  keyPtrOf(findField(ownerFields, 2)),
		},
		SameAuthority:    bytesOf(findField(fields, 6)),
		ChangePermission: findField(fields, 7).Enum,
		Grade:            textOf(findField(fields, 8)),
		Points:           decodePoints(findField(fields, 9)),
		Reassignment:     findField(fields, 10).Enum,
		Dangerous: Dangerous{
			Categories: textList(findField(dangerousFields, 1)),
			Decider:    keyPtrOf(findField(dangerousFields, 2)),
		},
		Policies:         decodePolicies(findField(fields, 12)),
		Envelope:         env,
		RefusalAllowance: findField(fields, 14).Uint,
		Overlap:          bytesOf(findField(fields, 15)),
		Dispute:          textOf(findField(fields, 16)),
	}
}

// ParseTerms decodes and validates a canonical terms structure.
func ParseTerms(data []byte) (Terms, error) {
	fields, err := canon.DecodeWithSchema(data, specTerms())
	if err != nil {
		return Terms{}, err
	}
	return decodeTermsFields(fields), nil
}

func decodeOfferTermsFields(fields []canon.Field) OfferTerms {
	exposedField := findField(fields, 8)
	exposed := make([]Exposed, len(exposedField.Elems))
	for i, e := range exposedField.Elems {
		ef := e.Fields
		exposed[i] = Exposed{
			Data:  digestOf(findField(ef, 1)),
			Level: findField(ef, 2).Enum,
		}
	}
	return OfferTerms{
		Salt:         bytesOf(findField(fields, 1)),
		Task:         bytesOf(findField(fields, 2)),
		Outcome:      bytesOf(findField(fields, 3)),
		Role:         textOf(findField(fields, 4)),
		Points:       decodePoints(findField(fields, 5)),
		Declarations: decodeDeclarations(findField(fields, 6).Fields),
		Limits:       decodeLimits(findField(fields, 7).Fields),
		Exposed:      exposed,
		End:          textOf(findField(fields, 9)),
		Dispute:      textOf(findField(fields, 10)),
		Retention:    textOf(findField(fields, 11)),
		Overlap:      bytesOf(findField(fields, 12)),
	}
}

// ParseOfferTerms decodes and validates a canonical offer-terms structure.
func ParseOfferTerms(data []byte) (OfferTerms, error) {
	fields, err := canon.DecodeWithSchema(data, specOfferTerms())
	if err != nil {
		return OfferTerms{}, err
	}
	return decodeOfferTermsFields(fields), nil
}

func decodeAcceptanceConditions(f canon.Field) []AcceptanceCondition {
	out := make([]AcceptanceCondition, len(f.Elems))
	for i, e := range f.Elems {
		ef := e.Fields
		out[i] = AcceptanceCondition{
			Name:     textOf(findField(ef, 1)),
			Value:    bytesOf(findField(ef, 2)),
			Mark:     findField(ef, 3).Enum,
			Evidence: digestPtrOf(findField(ef, 4)),
		}
	}
	return out
}

func decodeBodyFields(t Type, fields []canon.Field) (any, error) {
	salt := bytesOf(findField(fields, 1))
	switch t {
	case TypeOrigin:
		return &OriginBody{
			Salt:  salt,
			Terms: decodeTermsFields(findField(fields, 2).Fields),
		}, nil
	case TypeOffer:
		b := &OfferBody{
			Salt:   salt,
			Stage:  findField(fields, 2).Uint,
			Role:   textOf(findField(fields, 3)),
			Grants: digestList(findField(fields, 5)),
		}
		ot := findField(fields, 4)
		if ot.Kind != canon.KindAbsent {
			v := decodeOfferTermsFields(ot.Fields)
			b.OfferTerms = &v
		}
		wf := findField(fields, 6)
		if wf.Kind != canon.KindAbsent {
			wfs := wf.Fields
			b.Window = &Window{
				Clock: textOf(findField(wfs, 1)),
				Point: textOf(findField(wfs, 2)),
			}
		}
		return b, nil
	case TypeAcceptance:
		permFields := findField(fields, 4).Fields
		b := &AcceptanceBody{
			Salt:       salt,
			Role:       textOf(findField(fields, 2)),
			Conditions: decodeAcceptanceConditions(findField(fields, 3)),
			Permission: Permission{
				Source: findField(permFields, 1).Enum,
				Grants: digestList(findField(permFields, 2)),
			},
			OfferTerms: digestPtrOf(findField(fields, 6)),
			Checking:   enumPtrOf(findField(fields, 7)),
			Synthesis:  bytesOf(findField(fields, 8)),
		}
		cf := findField(fields, 5)
		if cf.Kind != canon.KindAbsent {
			cfs := cf.Fields
			b.Claim = &Claim{
				Role:        textOf(findField(cfs, 1)),
				Conditions:  decodeAcceptanceConditions(findField(cfs, 2)),
				Kind:        findField(cfs, 3).Enum,
				Origin:      bytesOf(findField(cfs, 4)),
				Controllers: bytesOf(findField(cfs, 5)),
			}
		}
		return b, nil
	case TypeRefusal, TypeReleaseRequest, TypeRelease:
		return &ReasonBody{Salt: salt, Reason: bytesOf(findField(fields, 2))}, nil
	case TypeCompletion:
		return &CompletionBody{
			Salt:     salt,
			Result:   digestOf(findField(fields, 2)),
			Criteria: textList(findField(fields, 3)),
		}, nil
	case TypeReport:
		return &ReportBody{
			Salt: salt,
			Text: bytesOf(findField(fields, 2)),
			Refs: digestList(findField(fields, 3)),
		}, nil
	case TypeClosure:
		return &ClosureBody{Salt: salt, Note: bytesOf(findField(fields, 2))}, nil
	case TypeBinding:
		factField := findField(fields, 2)
		facts := make([]Fact, len(factField.Elems))
		for i, e := range factField.Elems {
			ef := e.Fields
			facts[i] = Fact{
				Value:    bytesOf(findField(ef, 1)),
				Mark:     findField(ef, 2).Enum,
				Evidence: digestPtrOf(findField(ef, 3)),
			}
		}
		return &BindingBody{Salt: salt, Facts: facts}, nil
	case TypeGrant:
		sf := findField(fields, 2).Fields
		actsField := findField(sf, 3)
		acts := make([]GrantAct, len(actsField.Elems))
		for i, e := range actsField.Elems {
			ef := e.Fields
			acts[i] = GrantAct{
				Act:   findField(ef, 1).Enum,
				Role:  textPtrOf(findField(ef, 2)),
				Level: enumPtrOf(findField(ef, 3)),
			}
		}
		b := &GrantBody{
			Salt: salt,
			Scope: Scope{
				Item:  textOf(findField(sf, 1)),
				Terms: digestOf(findField(sf, 2)),
				Acts:  acts,
				Data:  digestList(findField(sf, 4)),
			},
		}
		tf := findField(fields, 3)
		if tf.Kind != canon.KindAbsent {
			tfs := tf.Fields
			b.Target = &Target{
				Item:  textOf(findField(tfs, 1)),
				Terms: digestOf(findField(tfs, 2)),
				Stage: findField(tfs, 3).Uint,
				Act:   findField(tfs, 4).Enum,
				Key:   keyOf(findField(tfs, 5)),
			}
		}
		return b, nil
	case TypeWithdrawal:
		return &WithdrawalBody{Salt: salt, Reason: bytesOf(findField(fields, 2))}, nil
	case TypeAssertion:
		b := &AssertionBody{Salt: salt}
		ff := findField(fields, 2)
		if ff.Kind != canon.KindAbsent {
			ffs := ff.Fields
			b.Freshness = &Freshness{
				Clock: textOf(findField(ffs, 1)),
				Until: textOf(findField(ffs, 2)),
			}
		}
		return b, nil
	case TypeRoster:
		b := &RosterBody{
			Salt:     salt,
			Grade:    findField(fields, 2).Enum,
			Anchored: enumPtrOf(findField(fields, 3)),
			Source:   digestOf(findField(fields, 5)),
		}
		rolesField := findField(fields, 4)
		b.Roles = make([]RosterRole, 0, len(rolesField.Elems))
		for _, re := range rolesField.Elems {
			rf := re.Fields
			condField := findField(rf, 3)
			conds := make([]RosterCondition, 0, len(condField.Elems))
			for _, ce := range condField.Elems {
				cf := ce.Fields
				conds = append(conds, RosterCondition{
					Name:  textOf(findField(cf, 1)),
					Need:  findField(cf, 2).Enum,
					Value: bytesOf(findField(cf, 3)),
				})
			}
			b.Roles = append(b.Roles, RosterRole{
				Role:       textOf(findField(rf, 1)),
				Level:      findField(rf, 2).Enum,
				Conditions: conds,
			})
		}
		if ff := findField(fields, 6); ff.Kind != canon.KindAbsent {
			ffs := ff.Fields
			b.Freshness = &Freshness{
				Clock: textOf(findField(ffs, 1)),
				Until: textOf(findField(ffs, 2)),
			}
		}
		if ef := findField(fields, 7); ef.Kind != canon.KindAbsent {
			efs := ef.Fields
			b.Effective = &Effective{
				Clock: textOf(findField(efs, 1)),
				Point: textOf(findField(efs, 2)),
			}
		}
		return b, nil
	}
	return nil, fmt.Errorf("record: unknown record type %d", t)
}
