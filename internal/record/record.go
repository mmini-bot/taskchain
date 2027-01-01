// Package record implements the TC1 record framing, typed schemas, digests
// and signing/verification for taskchain records (DESIGN.md sections 3 and 4).
//
// Decoding reports the first error by lowest byte offset, then lowest format
// code: header schema and semantic errors precede signature, body and trailing
// framing errors, and an invalid signature (F14) precedes body errors because
// the signature field sits before the body. All LEB128 lengths, both framing
// lengths and TLV field lengths (package canon), must be minimal and at most
// three bytes; a violation reports F10 at its first byte. Truncated framing
// lengths report F02 for the header length and F03 for the signature/body
// length; out-of-range or overrunning framing lengths report F02 or F03.
package record

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
)

// Error is a record format diagnostic with a byte offset.
type Error struct {
	Code   string
	Offset int
	Msg    string
}

func (e *Error) Error() string {
	if e.Msg == "" {
		return fmt.Sprintf("%s at offset %d", e.Code, e.Offset)
	}
	return fmt.Sprintf("%s at offset %d: %s", e.Code, e.Offset, e.Msg)
}

func errCode(code string, off int, msg string) error {
	return &Error{Code: code, Offset: off, Msg: msg}
}

func shiftErr(err error, base int) error {
	if err == nil {
		return nil
	}
	switch e := err.(type) {
	case *Error:
		return &Error{Code: e.Code, Offset: e.Offset + base, Msg: e.Msg}
	case *canon.Error:
		return &Error{Code: e.Code, Offset: e.Offset + base, Msg: e.Msg}
	default:
		return err
	}
}

// pickErrors selects the diagnostic with the lowest offset, then the lowest
// format code, across canon and record errors. Non-format errors are ignored
// here and returned by callers that expect them.
func pickErrors(errs []error) error {
	var best *Error
	for _, err := range errs {
		var e *Error
		switch x := err.(type) {
		case *Error:
			e = x
		case *canon.Error:
			e = &Error{Code: x.Code, Offset: x.Offset, Msg: x.Msg}
		default:
			continue
		}
		if e == nil {
			continue
		}
		if best == nil || e.Offset < best.Offset || (e.Offset == best.Offset && e.Code < best.Code) {
			best = e
		}
	}
	if best == nil {
		return nil
	}
	return best
}

func canonErrs(errs []error) []error {
	out := make([]error, 0, len(errs))
	for _, err := range errs {
		if ce, ok := err.(*canon.Error); ok {
			out = append(out, &Error{Code: ce.Code, Offset: ce.Offset, Msg: ce.Msg})
		} else if err != nil {
			out = append(out, err)
		}
	}
	return out
}

// Roster is the header roster descriptor (tag 8).
type Roster struct {
	Kind    byte // 0 none, 1 org, 2 task
	Issuer  [32]byte
	ID      string
	Version uint64
	Digest  [32]byte
	Entry   string
}

// Lifetime is a grant lifetime (grant header field 20).
type Lifetime struct {
	Kind  byte // 0 none, 1 until
	Clock *string
	Point *string
}

// Header holds the common header fields (tags 1..11) and the type-specific
// fields (tags 16..20) used by Header.Type.
type Header struct {
	V       uint64
	Type    Type
	Item    string
	Terms   [32]byte
	Signer  [32]byte
	Binding [32]byte
	Prev    [][32]byte
	Roster  Roster
	HLevel  uint8
	BLevel  uint8
	Body    [32]byte

	// Type-specific fields.
	Policies []Policy // origin 16

	OfferKind     byte     // offer 16
	OfferBasis    [32]byte // offer 17
	OfferPrior    [32]byte // offer 18
	OfferReceiver [32]byte // offer 19
	OfferPoint    string   // offer 20
	OfferPointSet bool

	OfferDigest [32]byte // acceptance/refusal/release-request/release 16

	Basis       [32]byte // completion 16, report 17, closure 17
	ReportPoint string   // report 16
	Outcome     byte     // closure 16

	Party   string // binding 16
	Node    string // binding 17, assertion 19
	NodeSet bool

	ReleaseRequest    [32]byte // release 17
	ReleaseRequestSet bool

	Grantee       [32]byte // grant 16
	GrantCount    byte     // grant 17
	GrantSource   [32]byte // grant 18
	Revocation    byte     // grant 19
	Lifetime      Lifetime // grant 20
	Grant         [32]byte // withdrawal 16
	Subject       [32]byte // assertion 16
	Principal     string   // assertion 17
	AssertionKind byte     // assertion 18
}

// Digest computes D(dom, x) = SHA-256(dom || 0x00 || x).
func Digest(dom string, x []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(dom))
	h.Write([]byte{0})
	h.Write(x)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SigningInput builds S = "taskchain/v1/rec/" || type name || 0x00 || header.
func SigningInput(t Type, headerBytes []byte) []byte {
	prefix := "taskchain/v1/rec/" + t.Name() + "\x00"
	out := make([]byte, 0, len(prefix)+len(headerBytes))
	out = append(out, prefix...)
	out = append(out, headerBytes...)
	return out
}

// RecordDigest returns SHA-256(S), the record digest excluding the signature.
func RecordDigest(t Type, headerBytes []byte) [32]byte {
	return sha256.Sum256(SigningInput(t, headerBytes))
}

// BodyDigest returns D("taskchain/v1/body/" || type name, body).
func BodyDigest(t Type, body []byte) [32]byte {
	return Digest("taskchain/v1/body/"+t.Name(), body)
}

// TermsDigest returns D("taskchain/v1/terms", terms).
func TermsDigest(terms []byte) [32]byte {
	return Digest("taskchain/v1/terms", terms)
}

// OfferTermsDigest returns D("taskchain/v1/offer-terms", offerTerms).
func OfferTermsDigest(offerTerms []byte) [32]byte {
	return Digest("taskchain/v1/offer-terms", offerTerms)
}

// MaterialDigest returns D("taskchain/v1/material", salt || material).
func MaterialDigest(salt, material []byte) [32]byte {
	buf := make([]byte, 0, len(salt)+len(material))
	buf = append(buf, salt...)
	buf = append(buf, material...)
	return Digest("taskchain/v1/material", buf)
}

// --- header encoding/decoding ---

func rosterFields(r Roster) []canon.Field {
	f2 := canon.FAbsent(2)
	f3 := canon.FAbsent(3)
	f4 := canon.FAbsent(4)
	f5 := canon.FAbsent(5)
	f6 := canon.FAbsent(6)
	switch r.Kind {
	case 1:
		f2 = canon.FKey(2, r.Issuer)
		f3 = canon.FText(3, r.ID)
		f4 = canon.FUint(4, r.Version)
		f5 = canon.FDigest(5, r.Digest)
		f6 = canon.FText(6, r.Entry)
	case 2:
		f3 = canon.FText(3, r.ID)
		f4 = canon.FUint(4, r.Version)
		f5 = canon.FDigest(5, r.Digest)
		f6 = canon.FText(6, r.Entry)
	}
	return []canon.Field{canon.FEnum(1, r.Kind), f2, f3, f4, f5, f6}
}

func headerFields(h Header) ([]canon.Field, error) {
	if !h.Type.Valid() {
		return nil, fmt.Errorf("record: invalid record type %d", h.Type)
	}
	prevElems := digestElems(h.Prev)
	prevSorted, err := canon.SortSet(prevElems)
	if err != nil {
		return nil, err
	}
	fields := []canon.Field{
		canon.FUint(1, h.V),
		canon.FEnum(2, byte(h.Type)),
		canon.FText(3, h.Item),
		canon.FDigest(4, h.Terms),
		canon.FKey(5, h.Signer),
		canon.FDigest(6, h.Binding),
		canon.FList(7, prevSorted...),
		canon.FStruct(8, rosterFields(h.Roster)...),
		canon.FEnum(9, h.HLevel),
		canon.FEnum(10, h.BLevel),
		canon.FDigest(11, h.Body),
	}
	switch h.Type {
	case TypeOrigin:
		pol, err := policiesFields(h.Policies)
		if err != nil {
			return nil, err
		}
		fields = append(fields, canon.FList(16, pol...))
	case TypeOffer:
		var point canon.Field
		if h.OfferPointSet {
			point = canon.FText(20, h.OfferPoint)
		} else {
			point = canon.FAbsent(20)
		}
		fields = append(fields,
			canon.FEnum(16, h.OfferKind),
			canon.FDigest(17, h.OfferBasis),
			canon.FKey(18, h.OfferPrior),
			canon.FKey(19, h.OfferReceiver),
			point,
		)
	case TypeAcceptance, TypeRefusal, TypeReleaseRequest, TypeRelease:
		fields = append(fields, canon.FDigest(16, h.OfferDigest))
		if h.Type == TypeRelease {
			fields = append(fields, optDigest(17, digestOpt(h.ReleaseRequestSet, h.ReleaseRequest)))
		}
	case TypeCompletion:
		fields = append(fields, canon.FDigest(16, h.Basis))
	case TypeReport:
		fields = append(fields,
			canon.FText(16, h.ReportPoint),
			canon.FDigest(17, h.Basis),
		)
	case TypeClosure:
		fields = append(fields,
			canon.FEnum(16, h.Outcome),
			canon.FDigest(17, h.Basis),
		)
	case TypeBinding:
		var node canon.Field
		if h.NodeSet {
			node = canon.FText(17, h.Node)
		} else {
			node = canon.FAbsent(17)
		}
		fields = append(fields,
			canon.FText(16, h.Party),
			node,
		)
	case TypeGrant:
		fields = append(fields,
			canon.FKey(16, h.Grantee),
			canon.FEnum(17, h.GrantCount),
			canon.FDigest(18, h.GrantSource),
			canon.FEnum(19, h.Revocation),
			canon.FStruct(20,
				canon.FEnum(1, h.Lifetime.Kind),
				optText(2, h.Lifetime.Clock),
				optText(3, h.Lifetime.Point),
			),
		)
	case TypeWithdrawal:
		fields = append(fields, canon.FDigest(16, h.Grant))
	case TypeAssertion, TypeRoster:
		var node canon.Field
		if h.NodeSet {
			node = canon.FText(19, h.Node)
		} else {
			node = canon.FAbsent(19)
		}
		fields = append(fields,
			canon.FKey(16, h.Subject),
			canon.FText(17, h.Principal),
			canon.FEnum(18, h.AssertionKind),
			node,
		)
	}
	return fields, nil
}

func digestOpt(set bool, d [32]byte) *[32]byte {
	if !set {
		return nil
	}
	return &d
}

func decodeHeaderFields(fields []canon.Field, typ Type) Header {
	h := Header{Type: typ}
	h.V = findField(fields, 1).Uint
	h.Item = textOf(findField(fields, 3))
	h.Terms = digestOf(findField(fields, 4))
	h.Signer = keyOf(findField(fields, 5))
	h.Binding = digestOf(findField(fields, 6))
	h.Prev = digestList(findField(fields, 7))
	rf := findField(fields, 8).Fields
	h.Roster = Roster{
		Kind:    findField(rf, 1).Enum,
		Issuer:  keyOf(findField(rf, 2)),
		ID:      textOf(findField(rf, 3)),
		Version: findField(rf, 4).Uint,
		Digest:  digestOf(findField(rf, 5)),
		Entry:   textOf(findField(rf, 6)),
	}
	h.HLevel = findField(fields, 9).Enum
	h.BLevel = findField(fields, 10).Enum
	h.Body = digestOf(findField(fields, 11))
	switch typ {
	case TypeOrigin:
		h.Policies = decodePolicies(findField(fields, 16))
	case TypeOffer:
		h.OfferKind = findField(fields, 16).Enum
		h.OfferBasis = digestOf(findField(fields, 17))
		h.OfferPrior = keyOf(findField(fields, 18))
		h.OfferReceiver = keyOf(findField(fields, 19))
		if f := findField(fields, 20); f.Kind != canon.KindAbsent {
			h.OfferPoint = textOf(f)
			h.OfferPointSet = true
		}
	case TypeAcceptance, TypeRefusal, TypeReleaseRequest:
		h.OfferDigest = digestOf(findField(fields, 16))
	case TypeRelease:
		h.OfferDigest = digestOf(findField(fields, 16))
		if f := findField(fields, 17); f.Kind != canon.KindAbsent {
			h.ReleaseRequest = digestOf(f)
			h.ReleaseRequestSet = true
		}
	case TypeCompletion:
		h.Basis = digestOf(findField(fields, 16))
	case TypeReport:
		h.ReportPoint = textOf(findField(fields, 16))
		h.Basis = digestOf(findField(fields, 17))
	case TypeClosure:
		h.Outcome = findField(fields, 16).Enum
		h.Basis = digestOf(findField(fields, 17))
	case TypeBinding:
		h.Party = textOf(findField(fields, 16))
		if f := findField(fields, 17); f.Kind != canon.KindAbsent {
			h.Node = textOf(f)
			h.NodeSet = true
		}
	case TypeGrant:
		h.Grantee = keyOf(findField(fields, 16))
		h.GrantCount = findField(fields, 17).Enum
		h.GrantSource = digestOf(findField(fields, 18))
		h.Revocation = findField(fields, 19).Enum
		lf := findField(fields, 20).Fields
		h.Lifetime = Lifetime{
			Kind:  findField(lf, 1).Enum,
			Clock: textPtrOf(findField(lf, 2)),
			Point: textPtrOf(findField(lf, 3)),
		}
	case TypeWithdrawal:
		h.Grant = digestOf(findField(fields, 16))
	case TypeAssertion, TypeRoster:
		h.Subject = keyOf(findField(fields, 16))
		h.Principal = textOf(findField(fields, 17))
		h.AssertionKind = findField(fields, 18).Enum
		if f := findField(fields, 19); f.Kind != canon.KindAbsent {
			h.Node = textOf(f)
			h.NodeSet = true
		}
	}
	return h
}

func validItemID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func headerSemanticsErrors(fields []canon.Field, h *Header, typ Type) []error {
	var errs []error
	var zero [32]byte
	f3 := findField(fields, 3)
	if f3.Tag == 3 && f3.Kind == canon.KindText {
		if typ == TypeBinding || typ == TypeAssertion || typ == TypeRoster {
			if h.Item != "-" {
				errs = append(errs, errCode("F11", f3.Offset(), `item must be "-" for binding, assertion and roster`))
			}
		} else if h.Item == "-" || !validItemID(h.Item) {
			errs = append(errs, errCode("F11", f3.Offset(), "invalid item id"))
		}
	}
	f4 := findField(fields, 4)
	if (typ == TypeBinding || typ == TypeAssertion || typ == TypeRoster) && f4.Tag == 4 && f4.Kind == canon.KindDigest {
		if h.Terms != zero {
			errs = append(errs, errCode("F11", f4.Offset(), "terms digest must be zero for binding, assertion and roster"))
		}
	}
	f6 := findField(fields, 6)
	if f6.Tag == 6 && f6.Kind == canon.KindDigest {
		if typ == TypeBinding {
			if h.Binding != zero {
				errs = append(errs, errCode("F11", f6.Offset(), "binding digest must be zero in a binding"))
			}
		} else if h.Binding == zero {
			errs = append(errs, errCode("F11", f6.Offset(), "binding digest must not be zero"))
		}
	}
	f7 := findField(fields, 7)
	if f7.Tag == 7 && f7.Kind == canon.KindList {
		if len(h.Prev) == 0 && !(typ == TypeOrigin || typ.IsStanding()) {
			errs = append(errs, errCode("F11", f7.Offset(), "prev must not be empty for this record type"))
		}
	}
	// Roster field presence depends on kind: none present for 0, all for 1,
	// tags 3 to 6 for 2.
	f8 := findField(fields, 8)
	if f8.Tag == 8 && f8.Kind == canon.KindStruct {
		rf := f8.Fields
		for _, tag := range []byte{2, 3, 4, 5, 6} {
			presence := findField(rf, tag)
			if presence.Tag != tag {
				continue // schema validation reports the missing subfield
			}
			present := presence.Kind != canon.KindAbsent
			var want bool
			switch h.Roster.Kind {
			case 1:
				want = true
			case 2:
				want = tag >= 3
			default:
				want = false
			}
			if present != want {
				errs = append(errs, errCode("F09", presence.Offset(), "roster subfield presence does not match roster kind"))
			}
		}
		if typ == TypeRoster {
			if h.Roster.Kind != 1 {
				errs = append(errs, errCode("F11", rf[0].Offset(), "roster record must cite an org roster (kind 1)"))
			} else if h.Roster.Issuer != h.Signer {
				errs = append(errs, errCode("F11", findField(rf, 2).Offset(), "roster issuer must be the signer"))
			}
		}
	}
	if typ == TypeOffer && h.OfferKind == 2 && !h.OfferPointSet {
		if f20 := findField(fields, 20); f20.Tag == 20 {
			errs = append(errs, errCode("F09", f20.Offset(), "offer point is required on return"))
		}
	}
	return errs
}

func parseHeaderBytes(data []byte) (*Header, error) {
	fields, err := canon.Decode(data)
	if err != nil {
		return nil, shiftErr(err, 0)
	}
	var errs []error
	tf := findField(fields, 2)
	typ := Type(0)
	typeOK := false
	if tf.Tag != 2 {
		off := len(data)
		for _, f := range fields {
			if f.Tag > 2 {
				off = f.Offset()
				break
			}
		}
		errs = append(errs, errCode("F06", off, "missing header type"))
	} else if tf.Kind != canon.KindEnum {
		errs = append(errs, errCode("F09", tf.Offset(), "header type is not an enum"))
	} else if !Type(tf.Enum).Valid() {
		errs = append(errs, errCode("F11", tf.Offset(), fmt.Sprintf("unknown record type %d", tf.Enum)))
	} else {
		typ = Type(tf.Enum)
		typeOK = true
	}
	specs := headerSpecs(TypeRefusal)
	if typeOK {
		specs = headerSpecs(typ)
	}
	errs = append(errs, canonErrs(canon.ValidateFieldsErrors(fields, specs, len(data)))...)
	if typeOK {
		h := decodeHeaderFields(fields, typ)
		errs = append(errs, headerSemanticsErrors(fields, &h, typ)...)
		if err := pickErrors(errs); err != nil {
			return nil, err
		}
		return &h, nil
	}
	if err := pickErrors(errs); err != nil {
		return nil, err
	}
	return nil, errCode("F11", 0, "invalid header type")
}

func encodeHeader(h Header) ([]byte, error) {
	fields, err := headerFields(h)
	if err != nil {
		return nil, shiftErr(err, 0)
	}
	enc, err := canon.Encode(fields)
	if err != nil {
		return nil, shiftErr(err, 0)
	}
	if len(enc) < 1 || len(enc) > 8192 {
		return nil, errCode("F02", 0, "header length out of range")
	}
	if _, err := parseHeaderBytes(enc); err != nil {
		return nil, err
	}
	return enc, nil
}

func validateBodySemanticsErrors(typ Type, fields []canon.Field, h *Header) []error {
	var errs []error
	switch typ {
	case TypeOffer:
		f4 := findField(fields, 4)
		if f4.Tag == 4 {
			if h.Roster.Kind == 0 {
				if f4.Kind == canon.KindAbsent {
					errs = append(errs, errCode("F09", f4.Offset(), "offer-terms required without roster"))
				}
			} else if f4.Kind != canon.KindAbsent {
				errs = append(errs, errCode("F09", f4.Offset(), "offer-terms must be absent with roster"))
			}
		}
	case TypeAcceptance:
		if h.Roster.Kind == 0 {
			f6 := findField(fields, 6)
			if f6.Tag == 6 && f6.Kind == canon.KindAbsent {
				errs = append(errs, errCode("F09", f6.Offset(), "offer-terms digest required without roster"))
			}
			f7 := findField(fields, 7)
			if f7.Tag == 7 && f7.Kind == canon.KindAbsent {
				errs = append(errs, errCode("F09", f7.Offset(), "checking required without roster"))
			}
		}
	case TypeGrant:
		f3 := findField(fields, 3)
		if (h.GrantCount == 1 || h.GrantCount == 2) && f3.Tag == 3 && f3.Kind == canon.KindAbsent {
			errs = append(errs, errCode("F09", f3.Offset(), "target required on single-count grant"))
		}
		if f2 := findField(fields, 2); f2.Tag == 2 && f2.Kind == canon.KindStruct {
			if fi := findField(f2.Fields, 1); fi.Tag == 1 && fi.Kind == canon.KindText && !validItemID(textOf(fi)) {
				errs = append(errs, errCode("F11", fi.Offset(), "invalid item in grant scope"))
			}
		}
		if f3.Tag == 3 && f3.Kind == canon.KindStruct {
			if fi := findField(f3.Fields, 1); fi.Tag == 1 && fi.Kind == canon.KindText && !validItemID(textOf(fi)) {
				errs = append(errs, errCode("F11", fi.Offset(), "invalid item in grant target"))
			}
		}
	case TypeRoster:
		f3 := findField(fields, 3)
		if f3.Tag == 3 && f3.Kind == canon.KindEnum {
			if grade := findField(fields, 2); grade.Tag == 2 && grade.Enum != 2 {
				errs = append(errs, errCode("F09", f3.Offset(), "anchored is only valid with grade 2"))
			}
		}
	}
	return errs
}

// --- record framing ---

// Record is a parsed or built TC1 record.
type Record struct {
	Header    Header
	Body      []byte // canonical body bytes; empty when withheld
	Payload   any    // typed body payload (*OriginBody, etc.); nil when withheld
	Signature [64]byte

	headerBytes []byte
	digest      [32]byte
	sigOffset   int
}

// HeaderBytes returns a copy of the canonical header encoding.
func (r *Record) HeaderBytes() []byte {
	return append([]byte(nil), r.headerBytes...)
}

// Digest returns the record digest (SHA-256 of the signing input).
func (r *Record) Digest() [32]byte {
	return RecordDigest(r.Header.Type, r.headerBytes)
}

// SigningInput returns S for this record.
func (r *Record) SigningInput() []byte {
	return SigningInput(r.Header.Type, r.headerBytes)
}

// Build encodes a typed payload into a body, fills header field 11 with the
// body digest, encodes the header, and returns an unsigned record. A nil
// payload builds a header-only (withheld-body) record using Header.Body as
// given.
func Build(h Header, payload any) (*Record, error) {
	var bodyBytes []byte
	if payload != nil {
		b, err := encodeBody(h.Type, payload)
		if err != nil {
			return nil, shiftErr(err, 0)
		}
		if len(b) > 1<<20 {
			return nil, errors.New("record: body exceeds 1 MiB")
		}
		bodyBytes = b
		h.Body = BodyDigest(h.Type, bodyBytes)
	}
	hb, err := encodeHeader(h)
	if err != nil {
		return nil, err
	}
	rec := &Record{
		Header:      h,
		Body:        bodyBytes,
		Payload:     payload,
		headerBytes: hb,
	}
	rec.digest = RecordDigest(h.Type, hb)
	return rec, nil
}

// Sign builds and signs a record with key, which must match Header.Signer.
func Sign(h Header, payload any, key *keys.Key) (*Record, error) {
	if key == nil {
		return nil, errors.New("record: nil signing key")
	}
	rec, err := Build(h, payload)
	if err != nil {
		return nil, err
	}
	if err := rec.Sign(key); err != nil {
		return nil, err
	}
	return rec, nil
}

// Sign signs the record with key, which must match Header.Signer.
func (r *Record) Sign(key *keys.Key) error {
	if key == nil {
		return errors.New("record: nil signing key")
	}
	if key.Public() != r.Header.Signer {
		return errors.New("record: signing key does not match header signer")
	}
	sig := key.Sign(r.SigningInput())
	if len(sig) != 64 {
		return errors.New("record: unexpected signature length")
	}
	copy(r.Signature[:], sig)
	return nil
}

// Verify checks the record signature using Header.Signer.
func (r *Record) Verify() error {
	if !keys.Verify(r.Header.Signer[:], r.SigningInput(), r.Signature[:]) {
		return errCode("F14", r.sigOffset, "invalid signature")
	}
	return nil
}

// Parse decodes and verifies a TC1 record file: framing, header schema and
// semantics, signature (F14), body digest (F16) and body schema/semantics.
// Errors are reported at the lowest offset, then the lowest format code, so
// header and signature errors precede body errors.
func Parse(data []byte) (*Record, error) {
	return parseRecord(data, true)
}

// ParseUnverified decodes a TC1 record file with all the checks of Parse
// except signature verification. Bundle loading uses it to keep invalid-
// signature copies as merge candidates and to report F14 separately.
func ParseUnverified(data []byte) (*Record, error) {
	return parseRecord(data, false)
}

func parseRecord(data []byte, verifySig bool) (*Record, error) {
	if len(data) < 3 || string(data[:3]) != "TC1" {
		return nil, errCode("F01", 0, "bad magic")
	}
	pos := 3
	hlen, n, err := readFrameVarint(data, pos, len(data), "F02")
	if err != nil {
		return nil, err
	}
	lenStart := pos
	pos += n
	if hlen < 1 || hlen > 8192 {
		return nil, errCode("F02", lenStart, "header length out of range")
	}
	if int(hlen) > len(data)-pos {
		return nil, errCode("F02", lenStart, "header length overruns file")
	}
	headerStart := pos
	headerEnd := pos + int(hlen)
	headerBytes := data[headerStart:headerEnd]
	pos = headerEnd

	h, err := parseHeaderBytes(headerBytes)
	if err != nil {
		return nil, shiftErr(err, headerStart)
	}

	if len(data)-pos < 64 {
		return nil, errCode("F03", pos, "signature overruns file")
	}
	sigStart := pos
	sigBytes := data[pos : pos+64]
	pos += 64

	rec := &Record{
		Header:      *h,
		Signature:   [64]byte{},
		headerBytes: append([]byte(nil), headerBytes...),
		sigOffset:   sigStart,
	}
	copy(rec.Signature[:], sigBytes)
	rec.digest = RecordDigest(h.Type, rec.headerBytes)
	if verifySig {
		if err := rec.Verify(); err != nil {
			return nil, err
		}
	}

	blen, n, err := readFrameVarint(data, pos, len(data), "F03")
	if err != nil {
		return nil, err
	}
	bodyLenStart := pos
	pos += n
	if blen > 1<<20 {
		return nil, errCode("F03", bodyLenStart, "body length exceeds 1 MiB")
	}
	if int(blen) > len(data)-pos {
		return nil, errCode("F03", bodyLenStart, "body length overruns file")
	}
	bodyStart := pos
	bodyEnd := pos + int(blen)
	bodyBytes := data[bodyStart:bodyEnd]
	pos = bodyEnd

	var errs []error
	var payload any
	if len(bodyBytes) > 0 {
		p, bodyErr := validateBodyBytes(h, bodyBytes)
		if bodyErr != nil {
			errs = append(errs, shiftErr(bodyErr, bodyStart))
		}
		payload = p
	}
	if pos != len(data) {
		errs = append(errs, errCode("F04", pos, "trailing bytes after body"))
	}
	if err := pickErrors(errs); err != nil {
		return nil, err
	}

	if len(bodyBytes) > 0 {
		rec.Body = append([]byte(nil), bodyBytes...)
		rec.Payload = payload
	} else {
		rec.Body = nil
		rec.Payload = nil
	}
	return rec, nil
}

// validateBodyBytes checks the body digest, schema and semantics, returning
// the first error by offset then code (offsets relative to the body).
func validateBodyBytes(h *Header, bodyBytes []byte) (any, error) {
	var errs []error
	if BodyDigest(h.Type, bodyBytes) != h.Body {
		errs = append(errs, errCode("F16", 0, "body digest does not match header field 11"))
	}
	fields, err := canon.Decode(bodyBytes)
	if err != nil {
		errs = append(errs, shiftErr(err, 0))
		return nil, pickErrors(errs)
	}
	errs = append(errs, canonErrs(canon.ValidateFieldsErrors(fields, bodySpecs(h.Type), len(bodyBytes)))...)
	errs = append(errs, validateBodySemanticsErrors(h.Type, fields, h)...)
	if err := pickErrors(errs); err != nil {
		return nil, err
	}
	payload, err := decodeBodyFields(h.Type, fields)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// Verify parses and verifies the record signature.
func Verify(data []byte) (*Record, error) {
	return parseRecord(data, true)
}

// Encode serializes the record as a TC1 file.
func (r *Record) Encode() ([]byte, error) {
	hb, err := encodeHeader(r.Header)
	if err != nil {
		return nil, err
	}
	body := r.Body
	if len(body) > 1<<20 {
		return nil, errors.New("record: body exceeds 1 MiB")
	}
	out := make([]byte, 0, 3+3+len(hb)+64+3+len(body))
	out = append(out, "TC1"...)
	out = appendFrameVarint(out, len(hb))
	out = append(out, hb...)
	out = append(out, r.Signature[:]...)
	out = appendFrameVarint(out, len(body))
	out = append(out, body...)
	return out, nil
}

func readFrameVarint(data []byte, pos, end int, code string) (uint64, int, error) {
	var v uint64
	for i := 0; i < 3; i++ {
		if pos+i >= end {
			return 0, 0, errCode(code, pos, "truncated length")
		}
		b := data[pos+i]
		v |= uint64(b&0x7f) << (7 * uint(i))
		if b&0x80 == 0 {
			if i > 0 && b == 0 {
				return 0, 0, errCode("F10", pos, "non-minimal length")
			}
			return v, i + 1, nil
		}
	}
	return 0, 0, errCode("F10", pos, "length exceeds 3 bytes")
}

func appendFrameVarint(dst []byte, v int) []byte {
	var tmp [3]byte
	n := 0
	u := uint64(v)
	for {
		b := byte(u & 0x7f)
		u >>= 7
		if u != 0 {
			b |= 0x80
		}
		tmp[n] = b
		n++
		if u == 0 {
			break
		}
	}
	return append(dst, tmp[:n]...)
}
