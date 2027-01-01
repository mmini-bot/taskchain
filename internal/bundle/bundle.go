// Package bundle loads and merges taskchain record bundles (DESIGN.md 7.1).
package bundle

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmini-bot/taskchain/internal/record"
)

// Diagnostic is a format error found in a bundle input.
type Diagnostic struct {
	Code   string
	File   string // path relative to the bundle root, slash separated
	Offset int
}

// Ignored lists a file that was ignored, with its reason code.
type Ignored struct {
	File   string
	Reason string
}

// Entry is one parsed record file.
type Entry struct {
	Digest      [32]byte
	File        string
	Record      *record.Record
	SigValid    bool
	SigOffset   int
	BodyPresent bool // a body was present and matched header field 11
	BodyCorrupt bool // a body was present but did not match header field 11
	NameOK      bool
}

// Bundle is a set of records with diagnostics and ignored files.
type Bundle struct {
	Records    map[[32]byte]*Entry
	Candidates []*Entry // every parsed header, including recoverable errors
	Ignored    []Ignored
	Errors     []Diagnostic
}

// Load reads a bundle directory. The directory contains records/*.tcr; every
// other regular file is ignored and listed as ignored/not-record. A missing
// records/ directory is treated as an empty bundle.
func Load(dir string) (*Bundle, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("bundle: %s is not a directory", dir)
	}
	b := &Bundle{Records: map[[32]byte]*Entry{}}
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
		if !isRecordPath(rel) {
			b.Ignored = append(b.Ignored, Ignored{File: rel, Reason: "ignored/not-record"})
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		b.addFile(rel, data)
	}
	sort.Slice(b.Ignored, func(i, j int) bool { return b.Ignored[i].File < b.Ignored[j].File })
	sortDiagnostics(b.Errors)
	return b, nil
}

func isRecordPath(rel string) bool {
	if !strings.HasPrefix(rel, "records/") || !strings.HasSuffix(rel, ".tcr") {
		return false
	}
	rest := strings.TrimPrefix(rel, "records/")
	return rest != "" && !strings.Contains(rest, "/")
}

func sortDiagnostics(ds []Diagnostic) {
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

func (b *Bundle) addFile(rel string, data []byte) {
	rec, err := record.ParseUnverified(data)
	if err == nil && rec.Header.Type == record.TypeRoster {
		// A roster extract record in a bundle is trust evidence only: it is
		// ignored and listed (DESIGN-M3 A0, A1).
		b.Ignored = append(b.Ignored, Ignored{File: rel, Reason: "ignored/trust-only"})
		return
	}
	entry := &Entry{File: rel}
	var firstErr *Diagnostic
	parseCode := ""
	parseOffset := 0
	if err != nil {
		if re, ok := err.(*record.Error); ok {
			parseCode, parseOffset = re.Code, re.Offset
		} else {
			parseCode, parseOffset = "F01", 0
		}
		if parseCode != "F16" {
			// A body or framing error at a higher offset must not hide an
			// invalid signature; recover the header and check F14 order.
			if headerOnly, hdrOK := rebuildHeaderOnly(data); hdrOK {
				if hrec, herr := record.ParseUnverified(headerOnly); herr == nil {
					if verr := hrec.Verify(); verr != nil {
						if re, ok := verr.(*record.Error); ok && re.Offset < parseOffset {
							parseCode, parseOffset = re.Code, re.Offset
						}
					}
				}
			}
			b.Errors = append(b.Errors, Diagnostic{Code: parseCode, File: rel, Offset: parseOffset})
			return
		}
		// Recover the valid header for merge; direct checks still report F16.
		headerOnly, hdrOK := rebuildHeaderOnly(data)
		if !hdrOK {
			b.Errors = append(b.Errors, Diagnostic{Code: parseCode, File: rel, Offset: parseOffset})
			return
		}
		rec, err = record.ParseUnverified(headerOnly)
		if err != nil {
			b.Errors = append(b.Errors, Diagnostic{Code: parseCode, File: rel, Offset: parseOffset})
			return
		}
		entry.BodyCorrupt = true
		firstErr = &Diagnostic{Code: "F16", File: rel, Offset: parseOffset}
	}

	entry.Record = rec
	entry.Digest = rec.Digest()
	if len(rec.Body) > 0 {
		entry.BodyPresent = true
	}
	if err := rec.Verify(); err != nil {
		entry.SigValid = false
		if re, ok := err.(*record.Error); ok {
			entry.SigOffset = re.Offset
		}
		if firstErr == nil || entry.SigOffset < firstErr.Offset || (entry.SigOffset == firstErr.Offset && "F14" < firstErr.Code) {
			firstErr = &Diagnostic{Code: "F14", File: rel, Offset: entry.SigOffset}
		}
	} else {
		entry.SigValid = true
	}

	name := strings.TrimPrefix(rel, "records/")
	name = strings.TrimSuffix(name, ".tcr")
	want := fmt.Sprintf("%x", entry.Digest)
	if name != want {
		entry.NameOK = false
		if firstErr == nil || 0 < firstErr.Offset || (firstErr.Offset == 0 && "F15" < firstErr.Code) {
			firstErr = &Diagnostic{Code: "F15", File: rel, Offset: 0}
		}
	} else {
		entry.NameOK = true
	}

	b.Candidates = append(b.Candidates, entry)
	if firstErr != nil {
		b.Errors = append(b.Errors, *firstErr)
		return
	}
	if entry.SigValid && !entry.BodyCorrupt {
		b.Records[entry.Digest] = entry
	}
}

// rebuildHeaderOnly turns a record file with a corrupt body into the same
// header and signature with an empty (withheld) body.
func rebuildHeaderOnly(data []byte) ([]byte, bool) {
	if len(data) < 3+1+64+1 || string(data[:3]) != "TC1" {
		return nil, false
	}
	pos := 3
	hlen, n, ok := readVarint(data, pos)
	if !ok {
		return nil, false
	}
	hlenStart := pos
	pos += n
	if hlen < 1 || hlen > 8192 || int(hlen) > len(data)-pos {
		return nil, false
	}
	headerStart := pos
	pos += int(hlen)
	if len(data)-pos < 64 {
		return nil, false
	}
	sigStart := pos
	pos += 64
	out := make([]byte, 0, 3+n+int(hlen)+64+1)
	out = append(out, "TC1"...)
	out = append(out, data[hlenStart:hlenStart+n]...)
	out = append(out, data[headerStart:headerStart+int(hlen)]...)
	out = append(out, data[sigStart:sigStart+64]...)
	out = append(out, 0)
	return out, true
}

func readVarint(data []byte, pos int) (uint64, int, bool) {
	var v uint64
	for i := 0; i < 3; i++ {
		if pos+i >= len(data) {
			return 0, 0, false
		}
		b := data[pos+i]
		v |= uint64(b&0x7f) << (7 * uint(i))
		if b&0x80 == 0 {
			if i > 0 && b == 0 {
				return 0, 0, false
			}
			return v, i + 1, true
		}
	}
	return 0, 0, false
}

// Merge unions bundles by recomputed record digest, following DESIGN.md 7.1.
// It copies no trust evidence or comparison reports; only records and merge
// diagnostics/ignored rows are returned.
func Merge(bundles ...*Bundle) *Bundle {
	out := &Bundle{Records: map[[32]byte]*Entry{}}
	// Input format diagnostics not re-derived by merge are carried into the
	// result so a format error in any input is listed (7.1, 7.4). F14/F16
	// diagnostics attached to parsed candidates are re-expressed as merge
	// decisions (signature selection and corrupt-body recovery) below;
	// diagnostics for files that never became candidates (unparseable .tcr)
	// and F15 misnamed records are preserved.
	type copyEntry struct {
		e *Entry
	}
	inputDiag := map[*Entry]Diagnostic{}
	var carried []Diagnostic
	byDigest := map[[32]byte][]*Entry{}
	for _, b := range bundles {
		if b == nil {
			continue
		}
		candByFile := map[string][]*Entry{}
		seen := map[*Entry]bool{}
		for _, e := range b.Candidates {
			if e == nil || e.Record == nil || seen[e] {
				continue
			}
			seen[e] = true
			candByFile[e.File] = append(candByFile[e.File], e)
			byDigest[e.Digest] = append(byDigest[e.Digest], e)
		}
		for _, d := range b.Errors {
			cands := candByFile[d.File]
			if len(cands) > 0 {
				if d.Code == "F14" || d.Code == "F16" {
					// Handled by merge below via signature selection or
					// merge/corrupt-body listing.
					for _, e := range cands {
						if _, ok := inputDiag[e]; !ok {
							inputDiag[e] = d
						}
					}
					continue
				}
			}
			carried = append(carried, d)
		}
	}
	out.Errors = append(out.Errors, carried...)
	digests := make([][32]byte, 0, len(byDigest))
	for d := range byDigest {
		digests = append(digests, d)
	}
	sort.Slice(digests, func(i, j int) bool {
		return strings.Compare(fmt.Sprintf("%x", digests[i]), fmt.Sprintf("%x", digests[j])) < 0
	})

	for _, d := range digests {
		copies := byDigest[d]
		var goodBytes []byte
		var goodPayload any
		hasGoodBody := false
		var headerOnly *Entry
		var sigCandidates []*Entry
		for _, e := range copies {
			if e.BodyCorrupt {
				out.Ignored = append(out.Ignored, Ignored{File: e.File, Reason: "merge/corrupt-body"})
			}
			if e.BodyPresent && e.SigValid || e.BodyPresent && !e.BodyCorrupt {
				if !hasGoodBody && e.BodyPresent {
					goodBytes = append([]byte(nil), e.Record.Body...)
					goodPayload = e.Record.Payload
					hasGoodBody = true
				}
			}
			if !e.BodyPresent && !e.BodyCorrupt {
				if headerOnly == nil && e.NameOK {
					headerOnly = e
				}
			}
			sigCandidates = append(sigCandidates, e)
		}
		// Choose the bytewise lowest valid signature; drop invalid copies
		// beside a valid one, otherwise the digest is a format error.
		var validSig []*Entry
		var invalidSig []*Entry
		for _, e := range sigCandidates {
			if e.SigValid {
				validSig = append(validSig, e)
			} else {
				invalidSig = append(invalidSig, e)
			}
		}
		if len(validSig) == 0 {
			for _, e := range copies {
				if d, ok := inputDiag[e]; ok && d.Code != "F14" {
					out.Errors = append(out.Errors, d)
					continue
				}
				out.Errors = append(out.Errors, Diagnostic{Code: "F14", File: e.File, Offset: e.SigOffset})
			}
			continue
		}
		sort.SliceStable(validSig, func(i, j int) bool {
			return string(validSig[i].Record.Signature[:]) < string(validSig[j].Record.Signature[:])
		})
		chosen := validSig[0]
		for _, e := range validSig[1:] {
			if e.Record.Signature != chosen.Record.Signature {
				out.Ignored = append(out.Ignored, Ignored{File: e.File, Reason: "merge/lower-signature-kept"})
			}
		}
		for _, e := range invalidSig {
			out.Ignored = append(out.Ignored, Ignored{File: e.File, Reason: "merge/invalid-copy"})
		}
		var rec *record.Record
		if hasGoodBody {
			// Rebuild the record with the chosen header/signature and the
			// matching body.
			h := chosen.Record.Header
			bld, err := record.Build(h, goodPayload)
			if err != nil {
				// Should not happen for a parsed body; keep header-only.
				rec = chosen.Record
			} else {
				bld.Signature = chosen.Record.Signature
				bld.Body = goodBytes
				bld.Payload = goodPayload
				rec = bld
			}
		} else if headerOnly != nil {
			rec = headerOnly.Record
			if rec.Signature != chosen.Record.Signature {
				// The header-only copy has its own signature; keep the
				// chosen signature if it verifies for the same header.
				if chosen.SigValid {
					rec = chosen.Record
				}
			}
		} else {
			rec = chosen.Record
		}
		e := &Entry{
			Digest:      d,
			File:        fmt.Sprintf("records/%x.tcr", d),
			Record:      rec,
			SigValid:    true,
			BodyPresent: hasGoodBody,
			BodyCorrupt: false,
			NameOK:      true,
		}
		out.Records[d] = e
		out.Candidates = append(out.Candidates, e)
	}
	sort.Slice(out.Ignored, func(i, j int) bool {
		if out.Ignored[i].File != out.Ignored[j].File {
			return out.Ignored[i].File < out.Ignored[j].File
		}
		return out.Ignored[i].Reason < out.Ignored[j].Reason
	})
	sortDiagnostics(out.Errors)
	if len(out.Errors) > 1 {
		var uniq []Diagnostic
		for _, d := range out.Errors {
			if len(uniq) > 0 && uniq[len(uniq)-1] == d {
				continue
			}
			uniq = append(uniq, d)
		}
		out.Errors = uniq
	}
	return out
}

// DigestOfBytes is a small helper used by scope computation for trust files.
func DigestOfBytes(dom string, parts ...[]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(dom))
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
