package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/check"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

// RFC 8032 test-1 seed (DESIGN.md 3.9).
const rfcSeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

var vectorsKey = func() *keys.Key {
	seed, err := decodeHex(rfcSeedHex)
	if err != nil {
		panic(err)
	}
	k, err := keys.FromSeed(seed)
	if err != nil {
		panic(err)
	}
	return k
}()

func recordTypeByName(name string) (record.Type, bool) {
	switch name {
	case "origin":
		return record.TypeOrigin, true
	case "offer":
		return record.TypeOffer, true
	case "acceptance":
		return record.TypeAcceptance, true
	case "refusal":
		return record.TypeRefusal, true
	case "release-request":
		return record.TypeReleaseRequest, true
	case "release":
		return record.TypeRelease, true
	case "completion":
		return record.TypeCompletion, true
	case "report":
		return record.TypeReport, true
	case "closure":
		return record.TypeClosure, true
	case "binding":
		return record.TypeBinding, true
	case "grant":
		return record.TypeGrant, true
	case "withdrawal":
		return record.TypeWithdrawal, true
	case "assertion":
		return record.TypeAssertion, true
	case "roster":
		return record.TypeRoster, true
	}
	return 0, false
}

// checkVectorsDir verifies every vector file in dir against the
// implementation: decode, encode, digest and signature (RFC 8032 test-1 key).
func checkVectorsDir(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return 0, fmt.Errorf("no vector files in %s", dir)
	}
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return 0, err
		}
		v, err := canon.ParseJSON(data)
		if err != nil {
			return 0, fmt.Errorf("%s: not canonical JSON: %v", name, err)
		}
		m, ok := v.(map[string]any)
		if !ok {
			return 0, fmt.Errorf("%s: vector is not an object", name)
		}
		if err := checkVector(m); err != nil {
			return 0, fmt.Errorf("%s: %v", name, err)
		}
	}
	return len(names), nil
}

func vecString(m map[string]any, key string) (string, bool, error) {
	v, ok := m[key]
	if !ok {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", true, fmt.Errorf("field %q is not a string", key)
	}
	return s, true, nil
}

func vecInt(m map[string]any, key string) (int, bool, error) {
	v, ok := m[key]
	if !ok {
		return 0, false, nil
	}
	n, ok := v.(int64)
	if !ok {
		return 0, true, fmt.Errorf("field %q is not an integer", key)
	}
	return int(n), true, nil
}

func vecHex(m map[string]any, key string, required bool) ([]byte, error) {
	s, present, err := vecString(m, key)
	if err != nil {
		return nil, err
	}
	if !present {
		if required {
			return nil, fmt.Errorf("missing field %q", key)
		}
		return nil, nil
	}
	b, err := decodeHex(s)
	if err != nil {
		return nil, fmt.Errorf("field %q: %v", key, err)
	}
	return b, nil
}

func checkVector(m map[string]any) error {
	kind, _, err := vecString(m, "kind")
	if err != nil {
		return err
	}
	if kind == "" {
		return fmt.Errorf("missing field \"kind\"")
	}
	typ, _, err := vecString(m, "type")
	if err != nil {
		return err
	}
	code, hasCode, err := vecString(m, "code")
	if err != nil {
		return err
	}
	offset, _, err := vecInt(m, "offset")
	if err != nil {
		return err
	}
	switch kind {
	case "record":
		return checkRecordVector(m, typ)
	case "body":
		return checkBodyVector(m, typ, hasCode)
	case "struct":
		return checkStructVector(m, typ)
	case "decoder", "bare":
		return checkDecoderVector(m, code, hasCode, offset)
	case "negative":
		return checkNegativeVector(m, typ, code, hasCode, offset)
	default:
		return fmt.Errorf("unknown kind %q", kind)
	}
}

func checkRecordVector(m map[string]any, typ string) error {
	file, err := vecHex(m, "file_hex", true)
	if err != nil {
		return err
	}
	headerHex, err := vecHex(m, "header_hex", true)
	if err != nil {
		return err
	}
	bodyHex, err := vecHex(m, "body_hex", false)
	if err != nil {
		return err
	}
	wantDigest, _, err := vecString(m, "digest")
	if err != nil {
		return err
	}
	sigStr, _, err := vecString(m, "signature")
	if err != nil {
		return err
	}
	sig, err := decodeHex(sigStr)
	if err != nil || len(sig) != 64 {
		return fmt.Errorf("bad signature hex")
	}
	rt, ok := recordTypeByName(typ)
	if !ok {
		return fmt.Errorf("unknown record type %q", typ)
	}
	rec, err := record.Parse(file)
	if err != nil {
		return fmt.Errorf("parse: %v", err)
	}
	if rec.Header.Type != rt || rec.Header.Type.Name() != typ {
		return fmt.Errorf("type %s, want %s", rec.Header.Type.Name(), typ)
	}
	if !bytes.Equal(rec.HeaderBytes(), headerHex) {
		return fmt.Errorf("header re-encode differs")
	}
	if !bytes.Equal(rec.Body, bodyHex) {
		return fmt.Errorf("body differs")
	}
	if got := hexDigest(rec.Digest()); got != wantDigest {
		return fmt.Errorf("digest %s, want %s", got, wantDigest)
	}
	if !bytes.Equal(rec.Signature[:], sig) {
		return fmt.Errorf("signature differs")
	}
	if rec.Header.Signer != vectorsKey.Public() {
		return fmt.Errorf("record signer is not the RFC 8032 test-1 key")
	}
	if err := rec.Verify(); err != nil {
		return fmt.Errorf("verify: %v", err)
	}
	// Sign with the RFC test seed and compare.
	wantSig := vectorsKey.Sign(rec.SigningInput())
	if !bytes.Equal(wantSig, sig) {
		return fmt.Errorf("re-signing with the RFC test seed differs")
	}
	// Re-encode and require byte equality with the file.
	enc, err := rec.Encode()
	if err != nil {
		return fmt.Errorf("encode: %v", err)
	}
	if !bytes.Equal(enc, file) {
		return fmt.Errorf("re-encode differs from file_hex")
	}
	// Rebuild from the typed payload and compare header, body and digest.
	rebuilt, err := record.Build(rec.Header, rec.Payload)
	if err != nil {
		return fmt.Errorf("rebuild: %v", err)
	}
	if !bytes.Equal(rebuilt.HeaderBytes(), headerHex) {
		return fmt.Errorf("rebuilt header differs")
	}
	if !bytes.Equal(rebuilt.Body, bodyHex) {
		return fmt.Errorf("rebuilt body differs")
	}
	if rebuilt.Digest() != rec.Digest() {
		return fmt.Errorf("rebuilt digest differs")
	}
	return nil
}

func checkBodyVector(m map[string]any, typ string, isNegative bool) error {
	if isNegative {
		return fmt.Errorf("body vector must not carry code")
	}
	bodyHex, err := vecHex(m, "body_hex", true)
	if err != nil {
		return err
	}
	rt, ok := recordTypeByName(typ)
	if !ok {
		return fmt.Errorf("unknown record type %q", typ)
	}
	fields, err := canon.Decode(bodyHex)
	if err != nil {
		return fmt.Errorf("decode body: %v", err)
	}
	enc, err := canon.Encode(fields)
	if err != nil {
		return fmt.Errorf("encode body: %v", err)
	}
	if !bytes.Equal(enc, bodyHex) {
		return fmt.Errorf("body re-encode differs")
	}
	want, present, err := vecString(m, "digest")
	if err != nil {
		return err
	}
	if !present {
		return fmt.Errorf("body vector missing digest")
	}
	got := hexDigest(record.BodyDigest(rt, bodyHex))
	if got != want {
		return fmt.Errorf("body digest %s, want %s", got, want)
	}
	return nil
}

func checkStructVector(m map[string]any, typ string) error {
	bodyHex, err := vecHex(m, "body_hex", true)
	if err != nil {
		return err
	}
	fields, err := canon.Decode(bodyHex)
	if err != nil {
		return fmt.Errorf("decode struct: %v", err)
	}
	enc, err := canon.Encode(fields)
	if err != nil {
		return fmt.Errorf("encode struct: %v", err)
	}
	if !bytes.Equal(enc, bodyHex) {
		return fmt.Errorf("struct re-encode differs")
	}
	want, present, err := vecString(m, "digest")
	if err != nil {
		return err
	}
	if present {
		var got string
		switch typ {
		case "terms":
			got = hexDigest(record.TermsDigest(bodyHex))
		case "offer-terms":
			got = hexDigest(record.OfferTermsDigest(bodyHex))
		default:
			return fmt.Errorf("no digest domain for struct %q", typ)
		}
		if got != want {
			return fmt.Errorf("struct digest %s, want %s", got, want)
		}
	}
	return nil
}

func checkDecoderVector(m map[string]any, code string, hasCode bool, offset int) error {
	raw, err := vecHex(m, "body_hex", true)
	if err != nil {
		return err
	}
	fields, derr := canon.Decode(raw)
	if hasCode {
		if derr == nil {
			return fmt.Errorf("decoded successfully, want %s at %d", code, offset)
		}
		gotCode, gotOff, ok := formatCode(derr)
		if !ok || gotCode != code || gotOff != offset {
			return fmt.Errorf("decode error %v, want %s at %d", derr, code, offset)
		}
		return nil
	}
	if derr != nil {
		return fmt.Errorf("decode: %v", derr)
	}
	enc, err := canon.Encode(fields)
	if err != nil {
		return fmt.Errorf("encode: %v", err)
	}
	if !bytes.Equal(enc, raw) {
		return fmt.Errorf("bare re-encode differs")
	}
	return nil
}

func checkNegativeVector(m map[string]any, typ, code string, hasCode bool, offset int) error {
	if !hasCode {
		return fmt.Errorf("negative vector missing code")
	}
	file, err := vecHex(m, "file_hex", true)
	if err != nil {
		return err
	}
	input, _, err := vecString(m, "input")
	if err != nil {
		return err
	}
	switch input {
	case "filename":
		filename, _, err := vecString(m, "filename")
		if err != nil {
			return err
		}
		if filename == "" || strings.HasPrefix(filename, "/") || strings.Contains(filename, "..") {
			return fmt.Errorf("bad filename %q", filename)
		}
		tmp, err := os.MkdirTemp("", "taskchain-vec-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		path := filepath.Join(tmp, filepath.FromSlash(filename))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, file, 0o644); err != nil {
			return err
		}
		b, err := bundle.Load(tmp)
		if err != nil {
			return err
		}
		if len(b.Errors) == 0 {
			return fmt.Errorf("bundle load had no error, want %s at %d", code, offset)
		}
		if b.Errors[0].Code != code || b.Errors[0].Offset != offset {
			return fmt.Errorf("got %s at %d, want %s at %d", b.Errors[0].Code, b.Errors[0].Offset, code, offset)
		}
		return nil
	case "trust":
		tmp, err := os.MkdirTemp("", "taskchain-vec-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if err := os.WriteFile(filepath.Join(tmp, "issuers.json"), file, 0o644); err != nil {
			return err
		}
		t, err := trust.Load(tmp)
		if err != nil {
			return err
		}
		if len(t.Errors) == 0 {
			return fmt.Errorf("trust load had no error, want %s at %d", code, offset)
		}
		if t.Errors[0].Code != code || t.Errors[0].Offset != offset {
			return fmt.Errorf("got %s at %d, want %s at %d", t.Errors[0].Code, t.Errors[0].Offset, code, offset)
		}
		return nil
	case "report":
		b := &bundle.Bundle{Records: map[[32]byte]*bundle.Entry{}}
		t := &trust.Trust{Assertions: map[[32]byte]*trust.Entry{}, Grants: map[[32]byte]*trust.Entry{}}
		res, err := check.Check(b, t, [][]byte{file}, check.Options{})
		if err != nil {
			return err
		}
		errs, ok := res.Report["errors"].([]any)
		if !ok {
			return fmt.Errorf("report has no errors array")
		}
		for _, row := range errs {
			em, ok := row.(map[string]any)
			if !ok {
				continue
			}
			c, _ := em["code"].(string)
			o, _ := em["offset"].(int64)
			if c == code && int(o) == offset {
				return nil
			}
		}
		return fmt.Errorf("report errors %v, want %s at %d", errs, code, offset)
	case "", "record":
		rec, err := record.Parse(file)
		if err == nil && code == "F14" {
			err = rec.Verify()
		}
		if err == nil {
			return fmt.Errorf("no parse/verify error, want %s at %d", code, offset)
		}
		gotCode, gotOff, ok := formatCode(err)
		if !ok {
			return fmt.Errorf("error %v has no format code, want %s at %d", err, code, offset)
		}
		if gotCode != code || gotOff != offset {
			return fmt.Errorf("got %s at %d, want %s at %d", gotCode, gotOff, code, offset)
		}
		return nil
	default:
		return fmt.Errorf("unknown negative input %q", input)
	}
}
