// Package trust loads taskchain trust evidence (DESIGN.md 7.2). Trust is
// provided explicitly by the reader; it is never merged from a bundle or a
// report. Any malformed trust input is F18.
package trust

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/record"
)

// Diagnostic is a malformed-trust diagnostic, always code F18.
type Diagnostic struct {
	Code   string
	File   string
	Offset int
}

// Ignored is a trust file not read in M1.
type Ignored struct {
	File   string
	Reason string
}

// File is a trust file included in the report scope.
type File struct {
	Digest [32]byte
	File   string
	Bytes  []byte
}

// Issuer is an entry of issuers.json.
type Issuer struct {
	Key  [32]byte
	Name string
}

// Pin is an entry of policies.json.
type Pin struct {
	Digest  [32]byte
	ID      string
	Version int64
}

// Placement is an entry of placements.json.
type Placement struct {
	Clock  string
	Point  string
	Record [32]byte
	Side   string
}

// Entry is a parsed assertion, grant/withdrawal, roster entry or issuer
// binding trust record.
type Entry struct {
	Digest      [32]byte
	File        string
	Record      *record.Record
	BodyPresent bool
}

// Trust is all local trust evidence held by a reader.
type Trust struct {
	Issuers     []Issuer
	Pins        []Pin
	Placements  []Placement
	Assertions  map[[32]byte]*Entry
	Grants      map[[32]byte]*Entry // grants and withdrawals
	Rosters     map[[32]byte]*Entry // type 20 roster entries
	Bindings    map[[32]byte]*Entry // issuer bindings held with rosters
	Files       []File
	Ignored     []Ignored
	Errors      []Diagnostic
	IssuersSet  bool
	PoliciesSet bool
	PlaceSet    bool
}

// Load reads a trust directory. A missing path is an I/O error (7.4); an
// existing empty directory is an empty trust set.
func Load(dir string) (*Trust, error) {
	t := &Trust{
		Assertions: map[[32]byte]*Entry{},
		Grants:     map[[32]byte]*Entry{},
		Rosters:    map[[32]byte]*Entry{},
		Bindings:   map[[32]byte]*Entry{},
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("trust: %s is not a directory", dir)
	}
	var files []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		switch rel {
		case "issuers.json":
			t.IssuersSet = true
			t.addFile(rel, data)
			if err := t.parseIssuers(data); err != nil {
				t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
			}
		case "policies.json":
			t.PoliciesSet = true
			t.addFile(rel, data)
			if err := t.parsePolicies(data); err != nil {
				t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
			}
		case "placements.json":
			t.PlaceSet = true
			t.addFile(rel, data)
			if err := t.parsePlacements(data); err != nil {
				t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
			}
		default:
			switch {
			case strings.HasPrefix(rel, "rosters/") && strings.HasSuffix(rel, ".tcr") && !strings.Contains(strings.TrimPrefix(rel, "rosters/"), "/"):
				t.addTrustRecord(rel, "rosters", data)
			case strings.HasPrefix(rel, "assertions/") && strings.HasSuffix(rel, ".tcr") && !strings.Contains(strings.TrimPrefix(rel, "assertions/"), "/"):
				t.addTrustRecord(rel, "assertions", data)
			case strings.HasPrefix(rel, "grants/") && strings.HasSuffix(rel, ".tcr") && !strings.Contains(strings.TrimPrefix(rel, "grants/"), "/"):
				t.addTrustRecord(rel, "grants", data)
			default:
				t.Ignored = append(t.Ignored, Ignored{File: rel, Reason: "ignored/not-record"})
			}
		}
	}
	sort.Slice(t.Ignored, func(i, j int) bool { return t.Ignored[i].File < t.Ignored[j].File })
	sortTrustErrors(t.Errors)
	sort.Slice(t.Files, func(i, j int) bool { return t.Files[i].File < t.Files[j].File })
	return t, nil
}

func sortTrustErrors(ds []Diagnostic) {
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].File != ds[j].File {
			return ds[i].File < ds[j].File
		}
		if ds[i].Offset != ds[j].Offset {
			return ds[i].Offset < ds[j].Offset
		}
		return ds[i].Code < ds[j].Code
	})
}

// FileDigest returns D("taskchain/v1/trust", path, 0x00, bytes).
func FileDigest(path string, data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("taskchain/v1/trust"))
	h.Write([]byte{0})
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write(data)
	var d [32]byte
	copy(d[:], h.Sum(nil))
	return d
}

func (t *Trust) addFile(rel string, data []byte) {
	t.Files = append(t.Files, File{Digest: FileDigest(rel, data), File: rel, Bytes: append([]byte(nil), data...)})
}

func (t *Trust) addTrustRecord(rel, dir string, data []byte) {
	rec, err := record.Parse(data)
	if err != nil {
		t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
		return
	}
	dg := rec.Digest()
	name := strings.TrimSuffix(strings.TrimPrefix(rel, dir+"/"), ".tcr")
	if name != fmt.Sprintf("%x", dg) {
		t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
		return
	}
	if err := rec.Verify(); err != nil {
		t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
		return
	}
	if dir == "assertions" && rec.Header.Type != record.TypeAssertion {
		t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
		return
	}
	if dir == "grants" && rec.Header.Type != record.TypeGrant && rec.Header.Type != record.TypeWithdrawal {
		t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
		return
	}
	if dir == "rosters" {
		if rec.Header.Type != record.TypeRoster && rec.Header.Type != record.TypeBinding {
			t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
			return
		}
		if len(rec.Body) == 0 {
			t.Errors = append(t.Errors, Diagnostic{Code: "F18", File: rel})
			return
		}
	}
	e := &Entry{Digest: dg, File: rel, Record: rec, BodyPresent: len(rec.Body) > 0}
	switch dir {
	case "assertions":
		t.Assertions[dg] = e
	case "grants":
		t.Grants[dg] = e
	case "rosters":
		if rec.Header.Type == record.TypeRoster {
			t.Rosters[dg] = e
		} else {
			t.Bindings[dg] = e
		}
	}
	t.addFile(rel, data)
}

func parseHex32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 || s != strings.ToLower(s) {
		return out, fmt.Errorf("bad hex digest")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("bad hex digest")
	}
	copy(out[:], b)
	return out, nil
}

func asObject(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func asArray(v any) ([]any, bool) {
	a, ok := v.([]any)
	return a, ok
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asInt(v any) (int64, bool) {
	n, ok := v.(int64)
	return n, ok
}

func exactKeys(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func (t *Trust) parseIssuers(data []byte) error {
	v, err := canon.ParseJSON(data)
	if err != nil {
		return err
	}
	root, ok := asObject(v)
	if !ok || !exactKeys(root, "issuers") {
		return fmt.Errorf("bad issuers schema")
	}
	arr, ok := asArray(root["issuers"])
	if !ok {
		return fmt.Errorf("bad issuers schema")
	}
	seen := map[[32]byte]bool{}
	var list []Issuer
	for _, item := range arr {
		m, ok := asObject(item)
		if !ok || !exactKeys(m, "key", "name") {
			return fmt.Errorf("bad issuer entry")
		}
		ks, ok1 := asString(m["key"])
		name, ok2 := asString(m["name"])
		if !ok1 || !ok2 || name == "" {
			return fmt.Errorf("bad issuer entry")
		}
		k, err := parseHex32(ks)
		if err != nil {
			return err
		}
		if seen[k] {
			return fmt.Errorf("duplicate issuer key")
		}
		seen[k] = true
		list = append(list, Issuer{Key: k, Name: name})
	}
	t.Issuers = list
	return nil
}

func (t *Trust) parsePolicies(data []byte) error {
	v, err := canon.ParseJSON(data)
	if err != nil {
		return err
	}
	root, ok := asObject(v)
	if !ok || !exactKeys(root, "pins") {
		return fmt.Errorf("bad policies schema")
	}
	arr, ok := asArray(root["pins"])
	if !ok {
		return fmt.Errorf("bad policies schema")
	}
	var list []Pin
	for _, item := range arr {
		m, ok := asObject(item)
		if !ok || !exactKeys(m, "digest", "id", "version") {
			return fmt.Errorf("bad pin entry")
		}
		ds, ok1 := asString(m["digest"])
		id, ok2 := asString(m["id"])
		ver, ok3 := asInt(m["version"])
		if !ok1 || !ok2 || !ok3 || id == "" || ver < 0 {
			return fmt.Errorf("bad pin entry")
		}
		d, err := parseHex32(ds)
		if err != nil {
			return err
		}
		list = append(list, Pin{Digest: d, ID: id, Version: ver})
	}
	t.Pins = list
	return nil
}

func (t *Trust) parsePlacements(data []byte) error {
	v, err := canon.ParseJSON(data)
	if err != nil {
		return err
	}
	root, ok := asObject(v)
	if !ok || !exactKeys(root, "placements") {
		return fmt.Errorf("bad placements schema")
	}
	arr, ok := asArray(root["placements"])
	if !ok {
		return fmt.Errorf("bad placements schema")
	}
	var list []Placement
	for _, item := range arr {
		m, ok := asObject(item)
		if !ok || !exactKeys(m, "clock", "point", "record", "side") {
			return fmt.Errorf("bad placement entry")
		}
		clk, ok1 := asString(m["clock"])
		pt, ok2 := asString(m["point"])
		rs, ok3 := asString(m["record"])
		side, ok4 := asString(m["side"])
		if !ok1 || !ok2 || !ok3 || !ok4 || (side != "before" && side != "after") || clk == "" || pt == "" {
			return fmt.Errorf("bad placement entry")
		}
		d, err := parseHex32(rs)
		if err != nil {
			return err
		}
		list = append(list, Placement{Clock: clk, Point: pt, Record: d, Side: side})
	}
	t.Placements = list
	return nil
}
