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
	// MinItems and MaxItems bound the element count.
	ListSet    bool
	ElemKind   Kind
	ElemStruct []Spec
	MinItems   int
	MaxItems   int

	// Struct fields: Struct lists the nested field specs.
	Struct []Spec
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

// ValidateFields validates decoded (or constructed) fields against specs.
// endOffset is the offset reported for a missing field after the last field.
func ValidateFields(fields []Field, specs []Spec, endOffset int) error {
	specByTag := make(map[byte]*Spec, len(specs))
	for i := range specs {
		specByTag[specs[i].Tag] = &specs[i]
	}
	for _, f := range fields {
		if _, ok := specByTag[f.Tag]; !ok {
			return errAt("F05", f.off, fmt.Sprintf("unknown tag %d", f.Tag))
		}
	}
	// Check tag order for constructed fields too.
	for i := 1; i < len(fields); i++ {
		if fields[i].Tag == fields[i-1].Tag {
			return errAt("F07", fields[i].off, fmt.Sprintf("repeated tag %d", fields[i].Tag))
		}
		if fields[i].Tag < fields[i-1].Tag {
			return errAt("F08", fields[i].off, fmt.Sprintf("misordered tag %d", fields[i].Tag))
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
			return errAt("F06", off, fmt.Sprintf("missing tag %d (%s)", sp.Tag, sp.Name))
		}
		if err := validateField(f, sp); err != nil {
			return err
		}
	}
	return nil
}

func validateField(f *Field, sp *Spec) error {
	if f.Kind == KindAbsent {
		if !sp.Optional {
			return errAt("F09", f.off, fmt.Sprintf("required field %d (%s) is absent", f.Tag, sp.Name))
		}
		if sp.Kind == KindAbsent {
			return nil
		}
		return nil
	}
	if sp.Kind == KindAbsent {
		return errAt("F09", f.off, fmt.Sprintf("field %d (%s) must be absent", f.Tag, sp.Name))
	}
	if f.Kind != sp.Kind {
		return errAt("F09", f.off, fmt.Sprintf("field %d (%s): wrong kind", f.Tag, sp.Name))
	}
	switch sp.Kind {
	case KindUint:
		if sp.HasRange && (f.Uint < sp.Min || f.Uint > sp.Max) {
			return errAt("F11", f.off, fmt.Sprintf("field %d (%s) out of range", f.Tag, sp.Name))
		}
	case KindEnum:
		if len(sp.Enum) > 0 && !containsByte(sp.Enum, f.Enum) {
			return errAt("F11", f.off, fmt.Sprintf("field %d (%s): enum value %d out of range", f.Tag, sp.Name, f.Enum))
		}
	case KindList:
		elemKind := sp.ElemKind
		if sp.ElemStruct != nil {
			elemKind = KindStruct
		}
		if len(f.Elems) < sp.MinItems {
			return errAt("F11", f.off, fmt.Sprintf("field %d (%s): too few list elements", f.Tag, sp.Name))
		}
		if sp.MaxItems > 0 && len(f.Elems) > sp.MaxItems {
			return errAt("F11", f.off, fmt.Sprintf("field %d (%s): too many list elements", f.Tag, sp.Name))
		}
		var prev []byte
		for i := range f.Elems {
			e := &f.Elems[i]
			if e.Tag != 0 {
				return errAt("F05", e.off, fmt.Sprintf("list element tag %d is not 0", e.Tag))
			}
			if e.Kind != elemKind {
				return errAt("F09", e.off, fmt.Sprintf("field %d (%s): wrong list element kind", f.Tag, sp.Name))
			}
			if sp.ListSet {
				enc, err := encodeValue(*e, 1)
				if err != nil {
					return err
				}
				if i > 0 {
					cmp := bytes.Compare(enc, prev)
					if cmp == 0 {
						return errAt("F12", e.off, fmt.Sprintf("field %d (%s): duplicate set element", f.Tag, sp.Name))
					}
					if cmp < 0 {
						return errAt("F12", e.off, fmt.Sprintf("field %d (%s): set elements out of order", f.Tag, sp.Name))
					}
				}
				prev = enc
			}
			if elemKind == KindStruct && sp.ElemStruct != nil {
				end := e.end
				if end == 0 {
					end = e.off
				}
				if err := ValidateFields(e.Fields, sp.ElemStruct, end); err != nil {
					return err
				}
			}
		}
	case KindStruct:
		end := f.end
		if end == 0 {
			end = f.off
		}
		if err := ValidateFields(f.Fields, sp.Struct, end); err != nil {
			return err
		}
	}
	if sp.FixedLen > 0 && sp.Kind == KindBytes && len(f.Bytes) != sp.FixedLen {
		return errAt("F11", f.off, fmt.Sprintf("field %d (%s): length must be %d", f.Tag, sp.Name, sp.FixedLen))
	}
	return nil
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
