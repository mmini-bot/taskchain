// Package canon implements the schema-free TC1 canonical encoding (TLV) used
// by taskchain records.
//
// A value is a sequence of fields. Each field is a tag byte (1..127, or 0 for
// list elements), a kind byte (0..8), a minimal unsigned LEB128 length of at
// most three bytes, and the value bytes. A header, a body, or a bare value
// sequence is an implicit depth-1 struct; every struct or list value adds one
// to the nesting depth, up to a maximum of 8.
//
// Lengths are unsigned LEB128. One rule applies to every LEB128 length in a
// record, both the framing lengths (header and body length in package record)
// and the TLV field lengths here: the encoding must be minimal and at most
// three bytes. A non-minimal or overlong LEB128 reports F10 at its first byte.
// Truncated framing lengths report F02 (header) or F03 (signature/body), and
// out-of-range or overrunning framing lengths report F02 or F03 respectively.
//
// Decoding is strict: every value is parsed, validated, re-encoded and
// compared byte-for-byte with the input. Errors carry the format codes of
// DESIGN.md 3.10 and a byte offset into the input. When several errors are
// present, the reported error is the lowest offset, then the lowest code.
package canon

import (
	"bytes"
	"fmt"
)

// Kind is a TC1 field kind.
type Kind byte

const (
	KindAbsent Kind = iota
	KindBytes
	KindText
	KindUint
	KindDigest
	KindKey
	KindEnum
	KindList
	KindStruct
)

// Limits from DESIGN.md 3.2.
const (
	MaxDepth     = 8
	MaxListElems = 256
	MaxTextLen   = 256
	MaxVarintLen = 3
)

// maxLength is the largest length representable by a 3-byte LEB128.
const maxLength = 1<<(7*MaxVarintLen) - 1

// Error is a canonical encoding diagnostic.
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

func errAt(code string, off int, msg string) error {
	return &Error{Code: code, Offset: off, Msg: msg}
}

// Field is a decoded or constructed TLV field. Exactly one value group is
// used depending on Kind: Bytes for bytes/text/digest/key, Uint for uint,
// Enum for enum, Elems for list, and Fields for struct.
type Field struct {
	Tag    byte
	Kind   Kind
	Bytes  []byte
	Uint   uint64
	Enum   byte
	Elems  []Field
	Fields []Field

	// off and end are decoded byte offsets, used for diagnostics.
	off int
	end int
}

// Offset returns the byte offset of the field in the decoded input, or 0 for
// a field that was constructed rather than decoded.
func (f Field) Offset() int { return f.off }

// Constructors for fields inside a sequence (tags 1..127).

func FAbsent(tag byte) Field               { return Field{Tag: tag, Kind: KindAbsent} }
func FBytes(tag byte, b []byte) Field      { return Field{Tag: tag, Kind: KindBytes, Bytes: b} }
func FText(tag byte, s string) Field       { return Field{Tag: tag, Kind: KindText, Bytes: []byte(s)} }
func FUint(tag byte, v uint64) Field       { return Field{Tag: tag, Kind: KindUint, Uint: v} }
func FDigest(tag byte, d [32]byte) Field   { return Field{Tag: tag, Kind: KindDigest, Bytes: d[:]} }
func FKey(tag byte, k [32]byte) Field      { return Field{Tag: tag, Kind: KindKey, Bytes: k[:]} }
func FEnum(tag byte, v byte) Field         { return Field{Tag: tag, Kind: KindEnum, Enum: v} }
func FList(tag byte, elems ...Field) Field { return Field{Tag: tag, Kind: KindList, Elems: elems} }
func FStruct(tag byte, fs ...Field) Field  { return Field{Tag: tag, Kind: KindStruct, Fields: fs} }

// Constructors for list elements (tag 0).

func ElemBytes(b []byte) Field         { f := FBytes(0, b); return f }
func ElemText(s string) Field          { f := FText(0, s); return f }
func ElemUint(v uint64) Field          { f := FUint(0, v); return f }
func ElemDigest(d [32]byte) Field      { f := FDigest(0, d); return f }
func ElemKey(k [32]byte) Field         { f := FKey(0, k); return f }
func ElemEnum(v byte) Field            { f := FEnum(0, v); return f }
func ElemStruct(fields ...Field) Field { f := FStruct(0, fields...); return f }

// Encode encodes a top-level sequence of fields as an implicit depth-1
// struct. Fields must appear in strictly ascending tag order.
func Encode(fields []Field) ([]byte, error) {
	b, err := encodeSequence(fields, 1)
	if err != nil {
		return nil, err
	}
	// A decode round-trip enforces every wire rule, including depth.
	if _, err := Decode(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Decode decodes a bare top-level field sequence (implicit depth-1 struct).
func Decode(data []byte) ([]Field, error) {
	return decodeSequence(data, 0, len(data), 1)
}

func encodeSequence(fields []Field, depth int) ([]byte, error) {
	if depth > MaxDepth {
		off := 0
		if len(fields) > 0 {
			off = fields[0].off
		}
		return nil, errAt("F13", off, "depth exceeds 8")
	}
	var out []byte
	var prev byte
	for i, f := range fields {
		if f.Tag == 0 || f.Tag > 127 {
			return nil, errAt("F05", f.off, fmt.Sprintf("invalid tag %d", f.Tag))
		}
		if i > 0 {
			if f.Tag == prev {
				return nil, errAt("F07", f.off, fmt.Sprintf("repeated tag %d", f.Tag))
			}
			if f.Tag < prev {
				return nil, errAt("F08", f.off, fmt.Sprintf("misordered tag %d after %d", f.Tag, prev))
			}
		}
		prev = f.Tag
		b, err := encodeValue(f, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

// encodeValue encodes tag, kind, length and value of one field. depth is the
// depth of the sequence containing the field.
func encodeValue(f Field, depth int) ([]byte, error) {
	if f.Tag > 127 {
		return nil, errAt("F05", f.off, fmt.Sprintf("invalid tag %d", f.Tag))
	}
	if f.Kind > KindStruct {
		return nil, errAt("F09", f.off, fmt.Sprintf("unknown kind %d", f.Kind))
	}
	var value []byte
	switch f.Kind {
	case KindAbsent:
		// length 0, no value
	case KindBytes:
		if len(f.Bytes) > maxLength {
			return nil, errAt("F11", f.off, "bytes value too long")
		}
		value = f.Bytes
	case KindText:
		if len(f.Bytes) < 1 || len(f.Bytes) > MaxTextLen {
			return nil, errAt("F11", f.off, "text length out of range")
		}
		for i, c := range f.Bytes {
			if c < 0x20 || c > 0x7e {
				return nil, errAt("F11", f.off+i, "text byte out of range")
			}
		}
		value = f.Bytes
	case KindUint:
		if f.Uint != 0 {
			var tmp [8]byte
			v := f.Uint
			i := 8
			for v != 0 {
				i--
				tmp[i] = byte(v)
				v >>= 8
			}
			value = append([]byte(nil), tmp[i:]...)
		}
	case KindDigest:
		if len(f.Bytes) != 32 {
			return nil, errAt("F11", f.off, "digest must be 32 bytes")
		}
		value = f.Bytes
	case KindKey:
		if len(f.Bytes) != 32 {
			return nil, errAt("F11", f.off, "key must be 32 bytes")
		}
		value = f.Bytes
	case KindEnum:
		value = []byte{f.Enum}
	case KindList:
		contentsDepth := depth + 1
		if contentsDepth > MaxDepth {
			return nil, errAt("F13", f.off, "depth exceeds 8")
		}
		if len(f.Elems) > MaxListElems {
			return nil, errAt("F11", f.off, "list has more than 256 elements")
		}
		var elemKind Kind
		for i, e := range f.Elems {
			if e.Tag != 0 {
				return nil, errAt("F05", e.off, fmt.Sprintf("list element tag %d is not 0", e.Tag))
			}
			if e.Kind == KindAbsent {
				return nil, errAt("F09", e.off, "list element cannot be absent")
			}
			if i == 0 {
				elemKind = e.Kind
			} else if e.Kind != elemKind {
				return nil, errAt("F09", e.off, "list elements have different kinds")
			}
			// Recurse with the list contents as the containing sequence.
			eb, err := encodeValue(e, contentsDepth)
			if err != nil {
				return nil, err
			}
			value = append(value, eb...)
		}
		if len(value) > maxLength {
			return nil, errAt("F11", f.off, "list value too long")
		}
	case KindStruct:
		contentsDepth := depth + 1
		if contentsDepth > MaxDepth {
			return nil, errAt("F13", f.off, "depth exceeds 8")
		}
		contents, err := encodeSequence(f.Fields, contentsDepth)
		if err != nil {
			return nil, err
		}
		value = contents
	}
	if len(value) > maxLength {
		return nil, errAt("F11", f.off, "value too long")
	}
	var out []byte
	out = append(out, f.Tag, byte(f.Kind))
	out = appendVarint(out, len(value))
	out = append(out, value...)
	return out, nil
}

func appendVarint(dst []byte, v int) []byte {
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

func decodeSequence(data []byte, start, end, depth int) ([]Field, error) {
	if depth > MaxDepth {
		return nil, errAt("F13", start, "depth exceeds 8")
	}
	var out []Field
	var prev byte
	pos := start
	for pos < end {
		fStart := pos
		if end-pos < 2 {
			return nil, errAt("F03", fStart, "truncated field")
		}
		// Check tag ordering before parsing the rest so the lowest offset wins.
		tag := data[pos]
		if tag == 0 || tag > 127 {
			return nil, errAt("F05", fStart, fmt.Sprintf("invalid tag %d", tag))
		}
		if len(out) > 0 {
			if tag == prev {
				return nil, errAt("F07", fStart, fmt.Sprintf("repeated tag %d", tag))
			}
			if tag < prev {
				return nil, errAt("F08", fStart, fmt.Sprintf("misordered tag %d after %d", tag, prev))
			}
		}
		f, next, err := parseField(data, pos, end, depth)
		if err != nil {
			return nil, err
		}
		prev = tag
		out = append(out, f)
		pos = next
	}
	return out, nil
}

// parseField parses one field starting at pos. depth is the depth of the
// sequence (or list contents) containing the field.
func parseField(data []byte, pos, end, depth int) (Field, int, error) {
	fStart := pos
	if end-pos < 2 {
		return Field{}, 0, errAt("F03", fStart, "truncated field")
	}
	tag := data[pos]
	pos++
	if tag > 127 {
		return Field{}, 0, errAt("F05", fStart, fmt.Sprintf("invalid tag %d", tag))
	}
	kindByte := data[pos]
	pos++
	if kindByte > byte(KindStruct) {
		return Field{}, 0, errAt("F09", fStart, fmt.Sprintf("unknown kind %d", kindByte))
	}
	length, n, err := readVarint(data, pos, end)
	if err != nil {
		return Field{}, 0, err
	}
	pos += n
	if length > uint64(end-pos) {
		return Field{}, 0, errAt("F03", fStart, "field length overruns input")
	}
	valueStart := pos
	valueEnd := pos + int(length)
	pos = valueEnd

	f := Field{Tag: tag, Kind: Kind(kindByte), off: fStart, end: valueEnd}
	switch f.Kind {
	case KindAbsent:
		if length != 0 {
			return Field{}, 0, errAt("F11", valueStart, "absent kind must have length 0")
		}
	case KindBytes:
		f.Bytes = cloneBytes(data[valueStart:valueEnd])
	case KindText:
		if length < 1 || length > MaxTextLen {
			return Field{}, 0, errAt("F11", valueStart, "text length out of range")
		}
		for i := valueStart; i < valueEnd; i++ {
			if data[i] < 0x20 || data[i] > 0x7e {
				return Field{}, 0, errAt("F11", i, "text byte out of range")
			}
		}
		f.Bytes = cloneBytes(data[valueStart:valueEnd])
	case KindUint:
		if length > 8 {
			return Field{}, 0, errAt("F11", valueStart, "uint longer than 8 bytes")
		}
		if length > 0 && data[valueStart] == 0 {
			return Field{}, 0, errAt("F10", valueStart, "uint has leading zero")
		}
		var v uint64
		for i := valueStart; i < valueEnd; i++ {
			v = v<<8 | uint64(data[i])
		}
		f.Uint = v
	case KindDigest:
		if length != 32 {
			return Field{}, 0, errAt("F11", valueStart, "digest must be 32 bytes")
		}
		f.Bytes = cloneBytes(data[valueStart:valueEnd])
	case KindKey:
		if length != 32 {
			return Field{}, 0, errAt("F11", valueStart, "key must be 32 bytes")
		}
		f.Bytes = cloneBytes(data[valueStart:valueEnd])
	case KindEnum:
		if length != 1 {
			return Field{}, 0, errAt("F11", valueStart, "enum must be 1 byte")
		}
		f.Enum = data[valueStart]
	case KindList:
		contentsDepth := depth + 1
		if contentsDepth > MaxDepth {
			return Field{}, 0, errAt("F13", fStart, "depth exceeds 8")
		}
		var elems []Field
		var elemKind Kind
		epos := valueStart
		for epos < valueEnd {
			if len(elems) >= MaxListElems {
				return Field{}, 0, errAt("F11", epos, "list has more than 256 elements")
			}
			eStart := epos
			// List elements must carry tag 0.
			if data[epos] != 0 {
				return Field{}, 0, errAt("F05", eStart, "list element tag is not 0")
			}
			e, next, err := parseField(data, epos, valueEnd, contentsDepth)
			if err != nil {
				return Field{}, 0, err
			}
			if e.Kind == KindAbsent {
				return Field{}, 0, errAt("F09", eStart, "list element cannot be absent")
			}
			if len(elems) == 0 {
				elemKind = e.Kind
			} else if e.Kind != elemKind {
				return Field{}, 0, errAt("F09", eStart, "list elements have different kinds")
			}
			elems = append(elems, e)
			epos = next
		}
		if elems == nil {
			elems = []Field{}
		}
		f.Elems = elems
	case KindStruct:
		contentsDepth := depth + 1
		if contentsDepth > MaxDepth {
			return Field{}, 0, errAt("F13", fStart, "depth exceeds 8")
		}
		fields, err := decodeSequence(data, valueStart, valueEnd, contentsDepth)
		if err != nil {
			return Field{}, 0, err
		}
		f.Fields = fields
	}
	// Decoders re-encode and demand byte equality.
	enc, err := encodeValue(f, depth)
	if err != nil {
		return Field{}, 0, err
	}
	raw := data[fStart:valueEnd]
	if !bytes.Equal(enc, raw) {
		diff := 0
		for diff < len(enc) && diff < len(raw) && enc[diff] == raw[diff] {
			diff++
		}
		return Field{}, 0, errAt("F10", fStart+diff, "non-canonical encoding")
	}
	return f, pos, nil
}

func readVarint(data []byte, pos, end int) (uint64, int, error) {
	var v uint64
	for i := 0; i < MaxVarintLen; i++ {
		if pos+i >= end {
			return 0, 0, errAt("F03", pos, "truncated length")
		}
		b := data[pos+i]
		v |= uint64(b&0x7f) << (7 * uint(i))
		if b&0x80 == 0 {
			if i > 0 && b == 0 {
				return 0, 0, errAt("F10", pos, "non-minimal length")
			}
			return v, i + 1, nil
		}
	}
	return 0, 0, errAt("F10", pos, "length exceeds 3 bytes")
}

func cloneBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// SortSet returns the canonical ordering of a set's element fields: ascending
// bytewise by element encoding, rejecting duplicates.
func SortSet(elems []Field) ([]Field, error) {
	if len(elems) == 0 {
		return []Field{}, nil
	}
	type entry struct {
		f   Field
		enc []byte
	}
	entries := make([]entry, len(elems))
	for i, e := range elems {
		e.Tag = 0
		enc, err := encodeValue(e, 1)
		if err != nil {
			return nil, err
		}
		entries[i] = entry{f: e, enc: enc}
	}
	// Insertion sort keeps this small and stable without importing sort.
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && bytes.Compare(entries[j].enc, entries[j-1].enc) < 0; j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
	out := make([]Field, len(entries))
	for i, e := range entries {
		if i > 0 && bytes.Equal(e.enc, entries[i-1].enc) {
			return nil, errAt("F12", e.f.off, "duplicate set element")
		}
		out[i] = e.f
	}
	return out, nil
}
