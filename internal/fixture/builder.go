// Package fixture builds the M1 test fixtures of DESIGN.md section 8.1/8.2
// in memory and writes them to a directory. Every seed and salt derives from
// the fixture name and labels recorded in each fixture's README, so a build
// is byte-for-byte deterministic.
package fixture

import (
	"encoding/hex"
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

// File is one deterministic file of a fixture.
type File struct {
	Path string // slash-separated, relative to the fixture directory
	Data []byte
	Mode os.FileMode
}

// ExpectedCase describes one frozen report and the command that produces it.
type ExpectedCase struct {
	Fixture    string // fixture directory name
	Reader     string // readers/<Reader>
	Step       string // readers/<Step>
	Report     string // expected/<Report>
	PeerReport string // expected/<PeerReport> passed with -c, or ""
	Exchanged  bool   // --exchanged
	Relied     []string
	Exit       int // expected exit code
}

// Builder accumulates fixture files, keys, records and expected cases.
type Builder struct {
	name     string
	files    map[string]File
	dirs     map[string]bool
	seenKey  map[string]bool
	keys     map[string]*keys.Key
	cases    []ExpectedCase
	readme   string
	expected []expectedSpec
}

type expectedSpec struct {
	reader     string
	step       string
	report     string
	peerReport string
	exchanged  bool
	relied     []string
	exit       int
}

// newBuilder starts a fixture builder. name is the fixture directory name,
// e.g. "f001-ordinary-g3".
func newBuilder(name string) *Builder {
	return &Builder{
		name:    name,
		files:   map[string]File{},
		dirs:    map[string]bool{},
		seenKey: map[string]bool{},
		keys:    map[string]*keys.Key{},
	}
}

func (b *Builder) addDir(path string) {
	b.dirs[path] = true
}

func (b *Builder) addFile(path string, data []byte, mode os.FileMode) {
	b.files[path] = File{Path: path, Data: append([]byte(nil), data...), Mode: mode}
}

// Key returns the party key derived as DESIGN.md 8.1 states:
// seed = D("taskchain/v1/fixture-seed", fixture, 0x00, party).
// A party asked for twice gets the same key (a second key instance reuses the
// same seed).
func (b *Builder) Key(party string) *keys.Key {
	if k, ok := b.keys[party]; ok {
		return k
	}
	seed := record.Digest("taskchain/v1/fixture-seed", []byte(b.name+"\x00"+party))
	k, err := keys.FromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	b.keys[party] = k
	if !b.seenKey[party] {
		b.seenKey[party] = true
		content := "taskchain-ed25519-seed-v1\n" + hex.EncodeToString(seed[:]) + "\n"
		b.addFile("keys/"+party+".seed", []byte(content), 0o600)
	}
	return k
}

// Salt returns the first 16 bytes of
// D("taskchain/v1/fixture-salt", fixture, 0x00, label, 0x00, field).
func (b *Builder) Salt(label, field string) []byte {
	d := record.Digest("taskchain/v1/fixture-salt",
		[]byte(b.name+"\x00"+label+"\x00"+field))
	out := make([]byte, 16)
	copy(out, d[:16])
	return out
}

// Material returns D("taskchain/v1/material", salt || material) for the named
// material carried by record label.
func (b *Builder) Material(label, name string, material []byte) [32]byte {
	return record.MaterialDigest(b.Salt(label, "material:"+name), material)
}

// PolicyDigest returns a deterministic opaque policy digest for fixture policy
// id.
func (b *Builder) PolicyDigest(id string) [32]byte {
	return record.Digest("taskchain/v1/fixture-policy", []byte(b.name+"\x00"+id))
}

func sign(k *keys.Key, h record.Header, payload any) *record.Record {
	r, err := record.Sign(h, payload, k)
	if err != nil {
		panic(fmt.Sprintf("fixture record sign %s: %v", h.Type.Name(), err))
	}
	return r
}

func mustEncode(r *record.Record) []byte {
	data, err := r.Encode()
	if err != nil {
		panic(err)
	}
	return data
}

func digestName(r *record.Record) string {
	d := r.Digest()
	return hex.EncodeToString(d[:])
}

// binding builds a signature binding statement for party with record label.
func (b *Builder) binding(k *keys.Key, label, party string) *record.Record {
	facts := make([]record.Fact, 6)
	for i := range facts {
		facts[i] = record.Fact{Mark: 2}
	}
	return b.bindingFacts(k, label, party, record.Roster{Kind: 0}, facts)
}

// bindingFacts builds a binding statement with explicit facts and roster.
func (b *Builder) bindingFacts(k *keys.Key, label, party string, roster record.Roster, facts []record.Fact) *record.Record {
	h := record.Header{
		V: 1, Type: record.TypeBinding, Item: "-", Signer: k.Public(),
		Roster: roster, HLevel: 1, BLevel: 1,
		Party: party,
	}
	return sign(k, h, &record.BindingBody{Salt: b.Salt(label, "body"), Facts: facts})
}

// assertion builds an issuer assertion (trust evidence) for a party key.
func (b *Builder) assertion(issuer *keys.Key, label string, subject [32]byte, principal string) *record.Record {
	return b.assertionFull(issuer, label, subject, principal, 1, "", false)
}

// assertionFull builds an issuer assertion with the given kind and optional node.
func (b *Builder) assertionFull(issuer *keys.Key, label string, subject [32]byte, principal string, kind byte, node string, nodeSet bool) *record.Record {
	h := record.Header{
		V: 1, Type: record.TypeAssertion, Item: "-", Signer: issuer.Public(),
		Binding: record.Digest("taskchain/v1/fixture-binding", []byte(b.name+"\x00"+label)),
		Roster:  record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		Subject: subject, Principal: principal, AssertionKind: kind,
		Node: node, NodeSet: nodeSet,
	}
	return sign(issuer, h, &record.AssertionBody{Salt: b.Salt(label, "body")})
}

// putBundle writes the records of a bundle plus any ignored files (slash
// paths relative to the bundle root) under rel.
func (b *Builder) putBundle(rel string, recs []*record.Record, extra map[string][]byte) {
	b.addDir(rel)
	b.addDir(rel + "/records")
	for _, r := range recs {
		b.addFile(rel+"/records/"+digestName(r)+".tcr", mustEncode(r), 0o644)
	}
	for name, data := range extra {
		b.addFile(rel+"/"+name, data, 0o644)
	}
}

type trustIssuer struct {
	Key  [32]byte
	Name string
}

type trustPin struct {
	Digest  [32]byte
	ID      string
	Version int64
}

type trustConfig struct {
	Issuers         []trustIssuer
	Pins            []trustPin
	Assertions      []*record.Record
	Grants          []*record.Record
	Rosters         []*record.Record // type 20 entries and issuer bindings
	Placements      []trustPlacement
	EmptyPolicies   bool
	EmptyPlacements bool
}

type trustPlacement struct {
	Clock  string
	Point  string
	Record [32]byte
	Side   string
}

func (b *Builder) putTrust(rel string, cfg trustConfig) {
	b.addDir(rel)
	if len(cfg.Issuers) > 0 {
		arr := make([]any, 0, len(cfg.Issuers))
		for _, is := range cfg.Issuers {
			arr = append(arr, map[string]any{
				"key":  hex.EncodeToString(is.Key[:]),
				"name": is.Name,
			})
		}
		data, err := canon.EncodeJSON(map[string]any{"issuers": arr})
		if err != nil {
			panic(err)
		}
		b.addFile(rel+"/issuers.json", data, 0o644)
	}
	if len(cfg.Pins) > 0 || cfg.EmptyPolicies {
		arr := make([]any, 0, len(cfg.Pins))
		for _, p := range cfg.Pins {
			arr = append(arr, map[string]any{
				"digest":  hex.EncodeToString(p.Digest[:]),
				"id":      p.ID,
				"version": p.Version,
			})
		}
		data, err := canon.EncodeJSON(map[string]any{"pins": arr})
		if err != nil {
			panic(err)
		}
		b.addFile(rel+"/policies.json", data, 0o644)
	}
	if cfg.EmptyPlacements || len(cfg.Placements) > 0 {
		arr := make([]any, 0, len(cfg.Placements))
		for _, p := range cfg.Placements {
			arr = append(arr, map[string]any{
				"clock":  p.Clock,
				"point":  p.Point,
				"record": hex.EncodeToString(p.Record[:]),
				"side":   p.Side,
			})
		}
		data, err := canon.EncodeJSON(map[string]any{"placements": arr})
		if err != nil {
			panic(err)
		}
		b.addFile(rel+"/placements.json", data, 0o644)
	}
	if len(cfg.Assertions) > 0 {
		b.addDir(rel + "/assertions")
		for _, r := range cfg.Assertions {
			b.addFile(rel+"/assertions/"+digestName(r)+".tcr", mustEncode(r), 0o644)
		}
	}
	if len(cfg.Grants) > 0 {
		b.addDir(rel + "/grants")
		for _, r := range cfg.Grants {
			b.addFile(rel+"/grants/"+digestName(r)+".tcr", mustEncode(r), 0o644)
		}
	}
	if len(cfg.Rosters) > 0 {
		b.addDir(rel + "/rosters")
		for _, r := range cfg.Rosters {
			b.addFile(rel+"/rosters/"+digestName(r)+".tcr", mustEncode(r), 0o644)
		}
	}
}

func (b *Builder) addCase(c expectedSpec) {
	b.expected = append(b.expected, c)
}

func (b *Builder) setReadme(s string) {
	b.readme = s
}

// writeFiles writes all accumulated files and directories.
func (b *Builder) writeFiles(outDir string) error {
	if err := os.RemoveAll(outDir); err != nil {
		return err
	}
	dirs := make([]string, 0, len(b.dirs))
	for d := range b.dirs {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	for _, d := range dirs {
		full := filepath.Join(outDir, filepath.FromSlash(d))
		if err := os.MkdirAll(full, 0o755); err != nil {
			return err
		}
		// Placeholder so empty directories survive a git checkout; the bundle
		// and trust loaders skip dot files.
		if err := os.WriteFile(filepath.Join(full, ".keep"), nil, 0o644); err != nil {
			return err
		}
	}
	paths := make([]string, 0, len(b.files))
	for p := range b.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		f := b.files[p]
		full := filepath.Join(outDir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
		}
		if err := os.WriteFile(full, f.Data, mode); err != nil {
			return err
		}
		if err := os.Chmod(full, mode); err != nil {
			return err
		}
	}
	return nil
}

// freezeExpected runs the checker on the evidence just written to outDir and
// freezes each expected report. The checker is the same code path as the CLI
// `check` command, so reports are byte-identical.
func (b *Builder) freezeExpected(outDir string) error {
	for _, c := range b.expected {
		bDir := filepath.Join(outDir, "readers", c.reader, c.step, "bundle")
		tDir := filepath.Join(outDir, "readers", c.reader, c.step, "trust")
		bun, err := bundle.Load(bDir)
		if err != nil {
			return fmt.Errorf("load bundle %s/%s: %w", c.reader, c.step, err)
		}
		tr, err := trust.Load(tDir)
		if err != nil {
			return fmt.Errorf("load trust %s/%s: %w", c.reader, c.step, err)
		}
		peerName := c.peerReport
		if strings.HasPrefix(peerName, "@self:") {
			peerName = strings.TrimPrefix(peerName, "@self:")
			peerPath := filepath.Join(outDir, "expected", peerName)
			if _, statErr := os.Stat(peerPath); statErr != nil {
				pres, err := check.Check(bun, tr, nil, check.Options{Exchanged: false, Relied: c.relied})
				if err != nil {
					return fmt.Errorf("check %s/%s peer: %w", c.reader, c.step, err)
				}
				if err := os.MkdirAll(filepath.Join(outDir, "expected"), 0o755); err != nil {
					return err
				}
				if err := os.WriteFile(peerPath, pres.JSON, 0o644); err != nil {
					return err
				}
			}
		}
		var reports [][]byte
		if peerName != "" {
			data, err := os.ReadFile(filepath.Join(outDir, "expected", peerName))
			if err != nil {
				return fmt.Errorf("load peer report %s: %w", peerName, err)
			}
			reports = append(reports, data)
		}
		opts := check.Options{Exchanged: c.exchanged, Relied: c.relied}
		res, err := check.Check(bun, tr, reports, opts)
		if err != nil {
			return fmt.Errorf("check %s/%s: %w", c.reader, c.step, err)
		}
		if res.ExitCode != c.exit {
			return fmt.Errorf("%s %s/%s exit %d, expected %d\n%s",
				b.name, c.reader, c.step, res.ExitCode, c.exit, res.JSON)
		}
		b.addFile("expected/"+c.report, res.JSON, 0o644)
		b.cases = append(b.cases, ExpectedCase{
			Fixture:    b.name,
			Reader:     c.reader,
			Step:       c.step,
			Report:     c.report,
			PeerReport: peerName,
			Exchanged:  c.exchanged,
			Relied:     c.relied,
			Exit:       c.exit,
		})
	}
	return nil
}

// writeSummary writes README, registers cases and writes everything.
func (b *Builder) finalize(outDir string) error {
	if b.readme == "" {
		return fmt.Errorf("fixture %s: missing README", b.name)
	}
	b.addFile("README", []byte(b.readme), 0o644)
	if err := b.writeFiles(outDir); err != nil {
		return err
	}
	if err := b.freezeExpectedInPlace(outDir); err != nil {
		return err
	}
	return nil
}

// freezeExpectedInPlace writes keys whose data was computed during validation.
// freezeExpected stores expected contents through addFile; since writeFiles has
// already run, we write the added expected files directly.
func (b *Builder) freezeExpectedInPlace(outDir string) error {
	for _, c := range b.expected {
		bDir := filepath.Join(outDir, "readers", c.reader, c.step, "bundle")
		tDir := filepath.Join(outDir, "readers", c.reader, c.step, "trust")
		bun, err := bundle.Load(bDir)
		if err != nil {
			return fmt.Errorf("load bundle %s/%s: %w", c.reader, c.step, err)
		}
		tr, err := trust.Load(tDir)
		if err != nil {
			return fmt.Errorf("load trust %s/%s: %w", c.reader, c.step, err)
		}
		peerName := c.peerReport
		if strings.HasPrefix(peerName, "@self:") {
			peerName = strings.TrimPrefix(peerName, "@self:")
			peerPath := filepath.Join(outDir, "expected", peerName)
			if _, statErr := os.Stat(peerPath); statErr != nil {
				pres, err := check.Check(bun, tr, nil, check.Options{Exchanged: false, Relied: c.relied})
				if err != nil {
					return fmt.Errorf("check %s/%s peer: %w", c.reader, c.step, err)
				}
				if err := os.MkdirAll(filepath.Join(outDir, "expected"), 0o755); err != nil {
					return err
				}
				if err := os.WriteFile(peerPath, pres.JSON, 0o644); err != nil {
					return err
				}
			}
		}
		var reports [][]byte
		if peerName != "" {
			data, err := os.ReadFile(filepath.Join(outDir, "expected", peerName))
			if err != nil {
				return fmt.Errorf("load peer report %s: %w", peerName, err)
			}
			reports = append(reports, data)
		}
		res, err := check.Check(bun, tr, reports, check.Options{Exchanged: c.exchanged, Relied: c.relied})
		if err != nil {
			return fmt.Errorf("check %s/%s: %w", c.reader, c.step, err)
		}
		if res.ExitCode != c.exit {
			return fmt.Errorf("%s %s/%s exit %d, expected %d\n%s",
				b.name, c.reader, c.step, res.ExitCode, c.exit, res.JSON)
		}
		expDir := filepath.Join(outDir, "expected")
		if err := os.MkdirAll(expDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(expDir, c.report), res.JSON, 0o644); err != nil {
			return err
		}
		b.cases = append(b.cases, ExpectedCase{
			Fixture:    b.name,
			Reader:     c.reader,
			Step:       c.step,
			Report:     c.report,
			PeerReport: peerName,
			Exchanged:  c.exchanged,
			Relied:     c.relied,
			Exit:       c.exit,
		})
	}
	return nil
}

// ResolveName maps a short fixture name (f001) or full name to its directory
// name.
func ResolveName(name string) (string, error) {
	name = strings.TrimSpace(name)
	for _, full := range Names() {
		if full == name || strings.HasPrefix(full, name+"-") {
			return full, nil
		}
	}
	return "", fmt.Errorf("unknown fixture %q (have %s)", name, strings.Join(Names(), ", "))
}
