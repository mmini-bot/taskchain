package canon

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"unicode/utf8"
)

// This file implements the canonical JSON used for drafts, reports and trust
// files (DESIGN.md 3.8). The canonical form is UTF-8, keys sorted bytewise and
// unique, no whitespace, only quote, backslash and control characters escaped
// (\u00xx), integers only, lowercase hex where applicable, arrays in schema
// order, and a single final LF.

// EncodeJSON encodes v as canonical JSON including the final LF.
//
// Supported values are strings, signed and unsigned integers, slices and
// arrays, and maps with string keys. nil, booleans and floating point values
// are rejected because canonical JSON has no null, booleans or non-integers.
func EncodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeJSONValue(&buf, reflect.ValueOf(v)); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func encodeJSONValue(buf *bytes.Buffer, rv reflect.Value) error {
	if !rv.IsValid() {
		return errors.New("canon: canonical JSON has no null")
	}
	if rv.Kind() == reflect.Interface || rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return errors.New("canon: canonical JSON has no null")
		}
		return encodeJSONValue(buf, rv.Elem())
	}
	switch rv.Kind() {
	case reflect.String:
		return encodeJSONString(buf, rv.String())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		buf.WriteString(strconv.FormatInt(rv.Int(), 10))
		return nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if rv.Uint() > 1<<63-1 {
			return errors.New("canon: integer out of range")
		}
		buf.WriteString(strconv.FormatUint(rv.Uint(), 10))
		return nil
	case reflect.Bool:
		return errors.New("canon: canonical JSON has no booleans")
	case reflect.Float32, reflect.Float64:
		return errors.New("canon: canonical JSON allows integers only")
	case reflect.Slice, reflect.Array:
		if rv.Kind() == reflect.Slice && rv.IsNil() {
			buf.WriteString("[]")
			return nil
		}
		buf.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeJSONValue(buf, rv.Index(i)); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	case reflect.Map:
		if rv.Type().Key().Kind() != reflect.String {
			return errors.New("canon: canonical JSON object keys must be strings")
		}
		keys := make([]string, 0, rv.Len())
		for _, k := range rv.MapKeys() {
			keys = append(keys, k.String())
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeJSONString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encodeJSONValue(buf, rv.MapIndex(reflect.ValueOf(k).Convert(rv.Type().Key()))); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	}
	return fmt.Errorf("canon: unsupported JSON value type %s", rv.Type())
}

func encodeJSONString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("canon: invalid UTF-8 in JSON string")
	}
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			buf.WriteString(`\"`)
		case c == '\\':
			buf.WriteString(`\\`)
		case c < 0x20:
			const hexDigits = "0123456789abcdef"
			buf.WriteString(`\u00`)
			buf.WriteByte(hexDigits[c>>4])
			buf.WriteByte(hexDigits[c&0xf])
		default:
			buf.WriteByte(c)
		}
	}
	buf.WriteByte('"')
	return nil
}

// ParseJSON parses canonical JSON, requiring byte-for-byte canonical form
// including the final LF. Objects become map[string]any, arrays []any,
// strings string and integers int64.
func ParseJSON(data []byte) (any, error) {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, errors.New("canon: JSON must end with LF")
	}
	body := data[:len(data)-1]
	p := &jsonParser{data: body}
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.data) {
		return nil, fmt.Errorf("canon: trailing JSON bytes at offset %d", p.pos)
	}
	// Belt and braces: re-encode and demand equality.
	enc, err := EncodeJSON(v)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(enc, data) {
		return nil, errors.New("canon: JSON is not canonical")
	}
	return v, nil
}

// ValidateJSON checks that data is canonical JSON and returns the parsed value.
func ValidateJSON(data []byte) (any, error) { return ParseJSON(data) }

type jsonParser struct {
	data []byte
	pos  int
}

func (p *jsonParser) value() (any, error) {
	if p.pos >= len(p.data) {
		return nil, errors.New("canon: unexpected end of JSON")
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		return p.string()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.integer()
	default:
		return nil, fmt.Errorf("canon: unsupported JSON value at offset %d", p.pos)
	}
}

func (p *jsonParser) object() (any, error) {
	p.pos++ // {
	out := map[string]any{}
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	var prevKey string
	for {
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, fmt.Errorf("canon: expected object key at offset %d", p.pos)
		}
		key, err := p.string()
		if err != nil {
			return nil, err
		}
		ks := key.(string)
		if len(out) > 0 && ks <= prevKey {
			return nil, fmt.Errorf("canon: object keys not sorted or repeated at offset %d", p.pos)
		}
		prevKey = ks
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, fmt.Errorf("canon: expected ':' at offset %d", p.pos)
		}
		p.pos++
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out[ks] = v
		if p.pos >= len(p.data) {
			return nil, errors.New("canon: unterminated object")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return out, nil
		default:
			return nil, fmt.Errorf("canon: expected ',' or '}' at offset %d", p.pos)
		}
	}
}

func (p *jsonParser) array() (any, error) {
	p.pos++ // [
	out := []any{}
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		if p.pos >= len(p.data) {
			return nil, errors.New("canon: unterminated array")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, fmt.Errorf("canon: expected ',' or ']' at offset %d", p.pos)
		}
	}
}

func (p *jsonParser) string() (any, error) {
	p.pos++ // opening quote
	var buf bytes.Buffer
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			p.pos++
			if !utf8.Valid(buf.Bytes()) {
				return nil, errors.New("canon: invalid UTF-8 in JSON string")
			}
			return buf.String(), nil
		}
		if c < 0x20 {
			return nil, fmt.Errorf("canon: unescaped control character at offset %d", p.pos)
		}
		if c != '\\' {
			buf.WriteByte(c)
			p.pos++
			continue
		}
		p.pos++
		if p.pos >= len(p.data) {
			return nil, errors.New("canon: unterminated escape")
		}
		e := p.data[p.pos]
		p.pos++
		switch e {
		case '"':
			buf.WriteByte('"')
		case '\\':
			buf.WriteByte('\\')
		case 'u':
			if p.pos+4 > len(p.data) {
				return nil, errors.New("canon: truncated \\u escape")
			}
			digits := p.data[p.pos : p.pos+4]
			if digits[0] != '0' || digits[1] != '0' {
				return nil, errors.New("canon: only control characters may be escaped")
			}
			hi, ok1 := lowerHex(digits[2])
			lo, ok2 := lowerHex(digits[3])
			if !ok1 || !ok2 {
				return nil, errors.New("canon: escape must be lowercase hex")
			}
			val := hi<<4 | lo
			if val >= 0x20 {
				return nil, errors.New("canon: only control characters may be escaped")
			}
			buf.WriteByte(val)
			p.pos += 4
		default:
			return nil, fmt.Errorf("canon: unsupported escape \\%c", e)
		}
	}
	return nil, errors.New("canon: unterminated string")
}

func lowerHex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	}
	return 0, false
}

func (p *jsonParser) integer() (any, error) {
	start := p.pos
	neg := false
	if p.data[p.pos] == '-' {
		neg = true
		p.pos++
		if p.pos >= len(p.data) {
			return nil, errors.New("canon: truncated integer")
		}
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if neg {
			return nil, errors.New("canon: negative zero is not canonical")
		}
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return nil, errors.New("canon: leading zero in integer")
		}
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return nil, fmt.Errorf("canon: invalid integer at offset %d", start)
	}
	if p.pos < len(p.data) && (p.data[p.pos] == '.' || p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		return nil, errors.New("canon: canonical JSON allows integers only")
	}
	n, err := strconv.ParseInt(string(p.data[start:p.pos]), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("canon: integer out of range: %v", err)
	}
	return n, nil
}
