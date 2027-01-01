package canon

import (
	"bytes"
	"fmt"
)

// Spec describes one field of a schema: its tag, kind, optionality, and any
// constraints on its value.
type Spec struct {
	Tag      byte
	Name     string
	Kind     Kind
	Optional bool

	// Enum lists the allowed values for kind enum. A nil or empty slice
	// accepts any one-byte enum value.
	Enum []byte

	// HasRange, Min and Max bound a uint value.
	HasRange bool
	Min, Max uint64

	// FixedLen, when greater than zero, requires a bytes value of that length.
	FixedLen int

	// List fields: ListSet orders and deduplicates elements; ElemKind is the
	// required kind of every element; ElemStruct validates struct elements;
	// MinItems and MaxItems bound the element count. MaxItems only applies
	// when MaxItemsSet is true (or MaxItems is greater than zero, for
	// compatibility with callers that use 0 as "unbounded").
	ListSet     bool
	ElemKind    Kind
	ElemStruct  []Spec
	MinItems    int
	MaxItems    int
	MaxItemsSet bool

	// Struct fields: Struct lists the nested field specs.
	Struct []Spec

	// AllowAnyKind accepts any non-absent value kind (used for optional
	// fields whose schema kind is not fixed in v1).
	AllowAnyKind bool
}

// DecodeWithSchema decodes data as a bare top-level sequence and validates it
// against specs.
func DecodeWithSchema(data []byte, specs []Spec) ([]Field, error) {
	fields, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if err := ValidateFields(fields, specs, len(data)); err != nil {
		return nil, err
	}
	return fields, nil
}

// ValidateFields validates decoded (or constructed) fields against specs and
// returns the first error by lowest offset, then lowest code. endOffset is the
// offset reported for a missing field after the last field.
func ValidateFields(fields []Field, specs []Spec, endOffset int) error {
	return FirstError(ValidateFieldsErrors(fields, specs, endOffset))
}

// ValidateFieldsErrors returns every schema error found while validating
// fields against specs. Callers that also perform semantic checks can merge
// these with their own diagnostics and select the lowest offset, then code.
func ValidateFieldsErrors(fields []Field, specs []Spec, endOffset int) []error {
	var errs []error
	specByTag := make(map[byte]*Spec, len(specs))
	for i := range specs {
		specByTag[specs[i].Tag] = &specs[i]
	}
	for _, f := range fields {
		if _, ok := specByTag[f.Tag]; !ok {
			errs = append(errs, errAt("F05", f.off, fmt.Sprintf("unknown tag %d", f.Tag)))
		}
	}
	// Check tag order for constructed fields too.
	for i := 1; i < len(fields); i++ {
		if fields[i].Tag == fields[i-1].Tag {
			errs = append(errs, errAt("F07", fields[i].off, fmt.Sprintf("repeated tag %d", fields[i].Tag)))
		} else if fields[i].Tag < fields[i-1].Tag {
			errs = append(errs, errAt("F08", fields[i].off, fmt.Sprintf("misordered tag %d", fields[i].Tag)))
		}
	}
	for i := range specs {
		sp := &specs[i]
		var f *Field
		for j := range fields {
			if fields[j].Tag == sp.Tag {
				f = &fields[j]
				break
			}
		}
		if f == nil {
			off := endOffset
			for _, other := range fields {
				if other.Tag > sp.Tag {
					off = other.off
					break
				}
			}
			errs = append(errs, errAt("F06", off, fmt.Sprintf("missing tag %d (%s)", sp.Tag, sp.Name)))
			continue
		}
		errs = append(errs, validateFieldErrors(f, sp)...)
	}
	return errs
}

// FirstError selects the lowest offset, then the lowest code, from errs.
func FirstError(errs []error) error {
	var best *Error
	for _, err := range errs {
		e, ok := err.(*Error)
		if !ok || e == nil {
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

func validateFieldErrors(f *Field, sp *Spec) []error {
	if f.Kind == KindAbsent {
		if !sp.Optional {
			return []error{errAt("F09", f.off, fmt.Sprintf("required field %d (%s) is absent", f.Tag, sp.Name))}
		}
		return nil
	}
	if sp.Kind == KindAbsent {
		return []error{errAt("F09", f.off, fmt.Sprintf("field %d (%s) must be absent", f.Tag, sp.Name))}
	}
	if sp.AllowAnyKind {
		return nil
	}
	if f.Kind != sp.Kind {
		return []error{errAt("F09", f.off, fmt.Sprintf("field %d (%s): wrong kind", f.Tag, sp.Name))}
	}
	var errs []error
	switch sp.Kind {
	case KindUint:
		if sp.HasRange && (f.Uint < sp.Min || f.Uint > sp.Max) {
			errs = append(errs, errAt("F11", f.off, fmt.Sprintf("field %d (%s) out of range", f.Tag, sp.Name)))
		}
	case KindEnum:
		if len(sp.Enum) > 0 && !containsByte(sp.Enum, f.Enum) {
			errs = append(errs, errAt("F11", f.off, fmt.Sprintf("field %d (%s): enum value %d out of range", f.Tag, sp.Name, f.Enum)))
		}
	case KindList:
		elemKind := sp.ElemKind
		if sp.ElemStruct != nil {
			elemKind = KindStruct
		}
		if len(f.Elems) < sp.MinItems {
			errs = append(errs, errAt("F11", f.off, fmt.Sprintf("field %d (%s): too few list elements", f.Tag, sp.Name)))
		}
		if (sp.MaxItemsSet || sp.MaxItems > 0) && len(f.Elems) > sp.MaxItems {
			errs = append(errs, errAt("F11", f.off, fmt.Sprintf("field %d (%s): too many list elements", f.Tag, sp.Name)))
		}
		var prev []byte
		for i := range f.Elems {
			e := &f.Elems[i]
			if e.Tag != 0 {
				errs = append(errs, errAt("F05", e.off, fmt.Sprintf("list element tag %d is not 0", e.Tag)))
			}
			if e.Kind != elemKind {
				errs = append(errs, errAt("F09", e.off, fmt.Sprintf("field %d (%s): wrong list element kind", f.Tag, sp.Name)))
				continue
			}
			if sp.ListSet {
				enc, err := encodeValue(*e, 1)
				if err != nil {
					errs = append(errs, err)
				} else {
					if i > 0 && prev != nil {
						cmp := bytes.Compare(enc, prev)
						if cmp == 0 {
							errs = append(errs, errAt("F12", e.off, fmt.Sprintf("field %d (%s): duplicate set element", f.Tag, sp.Name)))
						} else if cmp < 0 {
							errs = append(errs, errAt("F12", e.off, fmt.Sprintf("field %d (%s): set elements out of order", f.Tag, sp.Name)))
						}
					}
					prev = enc
				}
			}
			if elemKind == KindStruct && sp.ElemStruct != nil {
				end := e.end
				if end == 0 {
					end = e.off
				}
				errs = append(errs, ValidateFieldsErrors(e.Fields, sp.ElemStruct, end)...)
			}
		}
	case KindStruct:
		end := f.end
		if end == 0 {
			end = f.off
		}
		errs = append(errs, ValidateFieldsErrors(f.Fields, sp.Struct, end)...)
	}
	if sp.FixedLen > 0 && sp.Kind == KindBytes && len(f.Bytes) != sp.FixedLen {
		errs = append(errs, errAt("F11", f.off, fmt.Sprintf("field %d (%s): length must be %d", f.Tag, sp.Name, sp.FixedLen)))
	}
	return errs
}

func containsByte(list []byte, v byte) bool {
	for _, b := range list {
		if b == v {
			return true
		}
	}
	return false
}

// EncodeWithSchema validates fields against specs and returns the canonical
// encoding.
func EncodeWithSchema(fields []Field, specs []Spec) ([]byte, error) {
	enc, err := Encode(fields)
	if err != nil {
		return nil, err
	}
	if _, err := DecodeWithSchema(enc, specs); err != nil {
		return nil, err
	}
	return enc, nil
}

// Helper constructors for specs.

// EnumSpec makes an enum spec.
func EnumSpec(tag byte, name string, optional bool, values ...byte) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindEnum, Optional: optional, Enum: values}
}

// TextSpec makes a text spec.
func TextSpec(tag byte, name string, optional bool) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindText, Optional: optional}
}

// BytesSpec makes a bytes spec.
func BytesSpec(tag byte, name string, optional bool) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindBytes, Optional: optional}
}

// DigestSpec makes a digest spec.
func DigestSpec(tag byte, name string, optional bool) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindDigest, Optional: optional}
}

// KeySpec makes a key spec.
func KeySpec(tag byte, name string, optional bool) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindKey, Optional: optional}
}

// UintSpec makes a uint spec with an optional inclusive range.
func UintSpec(tag byte, name string, optional bool, hasRange bool, min, max uint64) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindUint, Optional: optional, HasRange: hasRange, Min: min, Max: max}
}

// ListSpec makes a list or set spec of scalar elements.
func ListSpec(tag byte, name string, optional bool, isSet bool, elemKind Kind, minItems int) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindList, Optional: optional, ListSet: isSet, ElemKind: elemKind, MinItems: minItems}
}

// StructListSpec makes a list or set spec of struct elements.
func StructListSpec(tag byte, name string, optional bool, isSet bool, minItems, maxItems int, elem []Spec) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindList, Optional: optional, ListSet: isSet, ElemKind: KindStruct, ElemStruct: elem, MinItems: minItems, MaxItems: maxItems}
}

// StructSpec makes a struct spec.
func StructSpec(tag byte, name string, optional bool, fields []Spec) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindStruct, Optional: optional, Struct: fields}
}

// AbsentSpec makes an optional field that must be absent in v1.
func AbsentSpec(tag byte, name string) Spec {
	return Spec{Tag: tag, Name: name, Kind: KindAbsent, Optional: true}
}
