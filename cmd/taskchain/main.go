// Command taskchain is the M1 command line interface (DESIGN.md 7.3, 7.4).
//
// It is offline: no network and no clock. Reports are written to stdout as
// canonical JSON with a final LF; diagnostics go to stderr.
package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/check"
	"github.com/mmini-bot/taskchain/internal/fixture"
	"github.com/mmini-bot/taskchain/internal/record"
	"github.com/mmini-bot/taskchain/internal/trust"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `usage:
  taskchain digest [-d DOMAIN] FILE...
  taskchain show FILE
  taskchain verify FILE...
  taskchain check BUNDLE [-t TRUST] [-c REPORT]... [--exchanged] [--item ID] [--relied D] [--max-level L] [--diagnose]
  taskchain merge -o OUT BUNDLE...
  taskchain build FIXTURE [OUT]
  taskchain vectors [DIR]
`

func usage(stderr io.Writer) int {
	io.WriteString(stderr, usageText)
	return 5
}

// run executes one command and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "digest":
		return cmdDigest(rest, stdout, stderr)
	case "show":
		return cmdShow(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "check":
		return cmdCheck(rest, stdout, stderr)
	case "merge":
		return cmdMerge(rest, stdout, stderr)
	case "build":
		return cmdBuild(rest, stdout, stderr)
	case "vectors":
		return cmdVectors(rest, stdout, stderr)
	default:
		if cmd == "-h" || cmd == "--help" || cmd == "help" {
			io.WriteString(stderr, usageText)
			return 0
		}
		fmt.Fprintf(stderr, "taskchain: unknown command %q\n", cmd)
		return usage(stderr)
	}
}

// diagError renders a format diagnostic for stderr. It reports the format code
// and byte offset when the error carries them.
func diagError(w io.Writer, file string, err error) {
	var re *record.Error
	var ce *canon.Error
	switch {
	case errors.As(err, &re):
		fmt.Fprintf(w, "%s: %s at offset %d: %s\n", file, re.Code, re.Offset, re.Msg)
	case errors.As(err, &ce):
		fmt.Fprintf(w, "%s: %s at offset %d: %s\n", file, ce.Code, ce.Offset, ce.Msg)
	default:
		fmt.Fprintf(w, "%s: %v\n", file, err)
	}
}

func formatCode(err error) (string, int, bool) {
	var re *record.Error
	if errors.As(err, &re) {
		return re.Code, re.Offset, true
	}
	var ce *canon.Error
	if errors.As(err, &ce) {
		return ce.Code, ce.Offset, true
	}
	return "", 0, false
}

func hexDigest(d [32]byte) string { return hex.EncodeToString(d[:]) }

func decodeHex(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, fmt.Errorf("odd hex length")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// cmdDigest prints hex digests: the record digest of record files, or
// D(domain, file bytes) when -d DOMAIN is given.
func cmdDigest(args []string, stdout, stderr io.Writer) int {
	domain := ""
	hasDomain := false
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-d" || a == "--domain":
			if i+1 >= len(args) {
				return usage(stderr)
			}
			i++
			if args[i] == "" {
				return usage(stderr)
			}
			domain = args[i]
			hasDomain = true
		case strings.HasPrefix(a, "--domain="):
			domain = strings.TrimPrefix(a, "--domain=")
			if domain == "" {
				return usage(stderr)
			}
			hasDomain = true
		case a == "--":
			files = append(files, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "-") && a != "-":
			fmt.Fprintf(stderr, "taskchain digest: unknown flag %q\n", a)
			return usage(stderr)
		default:
			files = append(files, a)
		}
	}
	if len(files) == 0 {
		return usage(stderr)
	}
	exit := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(stderr, "taskchain digest: %v\n", err)
			exit = 5
			continue
		}
		var d [32]byte
		if hasDomain {
			d = record.Digest(domain, data)
		} else {
			rec, err := record.Parse(data)
			if err != nil {
				diagError(stderr, f, err)
				exit = maxExit(exit, 4)
				continue
			}
			d = rec.Digest()
		}
		fmt.Fprintln(stdout, hexDigest(d))
	}
	return exit
}

func maxExit(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// cmdShow decodes and prints one record, reporting F16 for a corrupt body.
func cmdShow(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return usage(stderr)
	}
	file := args[0]
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintf(stderr, "taskchain show: %v\n", err)
		return 5
	}
	rec, err := record.Parse(data)
	if err != nil {
		diagError(stderr, file, err)
		return 4
	}
	out, err := canon.EncodeJSON(recordSummary(rec))
	if err != nil {
		fmt.Fprintf(stderr, "taskchain show: %v\n", err)
		return 5
	}
	stdout.Write(out)
	return 0
}

func optional(m map[string]any, key string, v any) {
	switch x := v.(type) {
	case string:
		if x != "" {
			m[key] = x
		}
	case *string:
		if x != nil {
			m[key] = *x
		}
	case *[32]byte:
		if x != nil {
			m[key] = hexDigest(*x)
		}
	}
}

func recordSummary(rec *record.Record) map[string]any {
	h := rec.Header
	hd := map[string]any{
		"v":       int(h.V),
		"type":    int(h.Type),
		"item":    h.Item,
		"terms":   hexDigest(h.Terms),
		"signer":  hexDigest(h.Signer),
		"binding": hexDigest(h.Binding),
		"hlevel":  int(h.HLevel),
		"blevel":  int(h.BLevel),
		"body":    hexDigest(h.Body),
	}
	prev := make([]string, 0, len(h.Prev))
	for _, p := range h.Prev {
		prev = append(prev, hexDigest(p))
	}
	hd["prev"] = prev
	roster := map[string]any{"kind": int(h.Roster.Kind)}
	if h.Roster.Kind == 1 {
		roster["issuer"] = hexDigest(h.Roster.Issuer)
	}
	if h.Roster.Kind != 0 {
		roster["id"] = h.Roster.ID
		roster["version"] = int(h.Roster.Version)
		roster["digest"] = hexDigest(h.Roster.Digest)
		roster["entry"] = h.Roster.Entry
	}
	hd["roster"] = roster
	switch h.Type {
	case record.TypeOrigin:
		pols := make([]any, 0, len(h.Policies))
		for _, p := range h.Policies {
			pols = append(pols, map[string]any{
				"id": p.ID, "version": int(p.Version), "digest": hexDigest(p.Digest),
			})
		}
		hd["policies"] = pols
	case record.TypeOffer:
		hd["offer_kind"] = int(h.OfferKind)
		hd["offer_basis"] = hexDigest(h.OfferBasis)
		hd["offer_prior"] = hexDigest(h.OfferPrior)
		hd["offer_receiver"] = hexDigest(h.OfferReceiver)
		if h.OfferPointSet {
			hd["offer_point"] = h.OfferPoint
		}
	case record.TypeAcceptance, record.TypeRefusal, record.TypeReleaseRequest:
		hd["offer"] = hexDigest(h.OfferDigest)
	case record.TypeRelease:
		hd["offer"] = hexDigest(h.OfferDigest)
		if h.ReleaseRequestSet {
			hd["request"] = hexDigest(h.ReleaseRequest)
		}
	case record.TypeCompletion:
		hd["basis"] = hexDigest(h.Basis)
	case record.TypeReport:
		hd["point"] = h.ReportPoint
		hd["basis"] = hexDigest(h.Basis)
	case record.TypeClosure:
		hd["outcome"] = int(h.Outcome)
		hd["basis"] = hexDigest(h.Basis)
	case record.TypeBinding:
		hd["party"] = h.Party
		if h.NodeSet {
			hd["node"] = h.Node
		}
	case record.TypeGrant:
		hd["grantee"] = hexDigest(h.Grantee)
		hd["count"] = int(h.GrantCount)
		hd["source"] = hexDigest(h.GrantSource)
		hd["revocation"] = int(h.Revocation)
		lt := map[string]any{"kind": int(h.Lifetime.Kind)}
		optional(lt, "clock", h.Lifetime.Clock)
		optional(lt, "point", h.Lifetime.Point)
		hd["lifetime"] = lt
	case record.TypeWithdrawal:
		hd["grant"] = hexDigest(h.Grant)
	case record.TypeAssertion:
		hd["subject"] = hexDigest(h.Subject)
		hd["principal"] = h.Principal
		hd["assertion_kind"] = int(h.AssertionKind)
		if h.NodeSet {
			hd["node"] = h.Node
		}
	}
	sum := map[string]any{
		"type":   h.Type.Name(),
		"digest": hexDigest(rec.Digest()),
		"header": hd,
	}
	if len(rec.Body) > 0 {
		sum["body"] = bodySummary(rec)
	} else {
		sum["body"] = "withheld"
	}
	return sum
}

func digestList(ds [][32]byte) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, hexDigest(d))
	}
	return out
}

func bodySummary(rec *record.Record) map[string]any {
	m := map[string]any{"bytes": len(rec.Body), "digest": hexDigest(rec.Header.Body)}
	switch p := rec.Payload.(type) {
	case *record.OriginBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		m["identifier"] = p.Terms.Identifier
		m["outcome"] = hex.EncodeToString(p.Terms.Outcome)
		stages := make([]any, 0, len(p.Terms.Stages))
		for _, st := range p.Terms.Stages {
			stages = append(stages, map[string]any{
				"role": st.Role, "floor": int(st.Floor), "conditions": len(st.Conditions),
			})
		}
		m["stages"] = stages
		if enc, err := record.EncodeTerms(p.Terms); err == nil {
			m["terms_digest"] = hexDigest(record.TermsDigest(enc))
		}
	case *record.OfferBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		m["stage"] = int(p.Stage)
		m["role"] = p.Role
		m["grants"] = digestList(p.Grants)
		if p.OfferTerms != nil {
			if enc, err := record.EncodeOfferTerms(*p.OfferTerms); err == nil {
				m["offer_terms_digest"] = hexDigest(record.OfferTermsDigest(enc))
			}
			m["offer_terms_role"] = p.OfferTerms.Role
			m["exposed_count"] = len(p.OfferTerms.Exposed)
		}
		if p.Window != nil {
			m["window"] = p.Window.Clock + "@" + p.Window.Point
		}
	case *record.AcceptanceBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		m["role"] = p.Role
		m["conditions"] = len(p.Conditions)
		m["permission_source"] = int(p.Permission.Source)
		m["grants"] = digestList(p.Permission.Grants)
		if p.Claim != nil {
			m["claim_role"] = p.Claim.Role
			m["claim_kind"] = int(p.Claim.Kind)
		}
		if p.OfferTerms != nil {
			m["offer_terms"] = hexDigest(*p.OfferTerms)
		}
		if p.Checking != nil {
			m["checking"] = int(*p.Checking)
		}
	case *record.ReasonBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		if p.Reason != nil {
			m["reason"] = hex.EncodeToString(p.Reason)
		}
	case *record.CompletionBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		m["result"] = hexDigest(p.Result)
		m["criteria"] = append([]string{}, p.Criteria...)
	case *record.ReportBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		if p.Text != nil {
			m["text"] = hex.EncodeToString(p.Text)
		}
		if p.Refs != nil {
			m["refs"] = digestList(p.Refs)
		}
	case *record.ClosureBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		if p.Note != nil {
			m["note"] = hex.EncodeToString(p.Note)
		}
	case *record.BindingBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		marks := make([]int, 0, len(p.Facts))
		for _, f := range p.Facts {
			marks = append(marks, int(f.Mark))
		}
		m["marks"] = marks
	case *record.GrantBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		m["item"] = p.Scope.Item
		m["terms"] = hexDigest(p.Scope.Terms)
		m["acts"] = len(p.Scope.Acts)
		m["data"] = digestList(p.Scope.Data)
		if p.Target != nil {
			m["target"] = map[string]any{
				"item": p.Target.Item, "terms": hexDigest(p.Target.Terms),
				"stage": int(p.Target.Stage), "act": int(p.Target.Act),
				"key": hexDigest(p.Target.Key),
			}
		}
	case *record.WithdrawalBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		if p.Reason != nil {
			m["reason"] = hex.EncodeToString(p.Reason)
		}
	case *record.AssertionBody:
		m["salt"] = hex.EncodeToString(p.Salt)
		if p.Freshness != nil {
			m["freshness"] = p.Freshness.Clock + "@" + p.Freshness.Until
		}
	}
	return m
}

// cmdVerify parses and verifies record signatures only.
func cmdVerify(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	for _, f := range args {
		if strings.HasPrefix(f, "-") {
			return usage(stderr)
		}
	}
	exit := 0
	for _, f := range args {
		data, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(stderr, "taskchain verify: %v\n", err)
			exit = 5
			continue
		}
		if _, err := record.Verify(data); err != nil {
			diagError(stderr, f, err)
			exit = maxExit(exit, 4)
		}
	}
	return exit
}

// cmdCheck runs the offline checker and prints its canonical JSON report.
func cmdCheck(args []string, stdout, stderr io.Writer) int {
	bundleDir := ""
	trustDir := ""
	var reportFiles []string
	opts := check.Options{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-t" || a == "--trust":
			if i+1 >= len(args) {
				return usage(stderr)
			}
			i++
			trustDir = args[i]
		case strings.HasPrefix(a, "--trust="):
			trustDir = strings.TrimPrefix(a, "--trust=")
		case a == "-c" || a == "--report":
			if i+1 >= len(args) {
				return usage(stderr)
			}
			i++
			reportFiles = append(reportFiles, args[i])
		case a == "--exchanged":
			opts.Exchanged = true
		case a == "--item":
			if i+1 >= len(args) {
				return usage(stderr)
			}
			i++
			opts.Item = args[i]
		case strings.HasPrefix(a, "--item="):
			opts.Item = strings.TrimPrefix(a, "--item=")
		case a == "--relied":
			if i+1 >= len(args) {
				return usage(stderr)
			}
			i++
			opts.Relied = append(opts.Relied, args[i])
		case strings.HasPrefix(a, "--relied="):
			opts.Relied = append(opts.Relied, strings.TrimPrefix(a, "--relied="))
		case a == "--max-level":
			if i+1 >= len(args) {
				return usage(stderr)
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 1 || n > 3 {
				fmt.Fprintf(stderr, "taskchain check: invalid --max-level %q\n", args[i])
				return usage(stderr)
			}
			opts.MaxLevel = n
		case strings.HasPrefix(a, "--max-level="):
			v := strings.TrimPrefix(a, "--max-level=")
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 3 {
				fmt.Fprintf(stderr, "taskchain check: invalid --max-level %q\n", v)
				return usage(stderr)
			}
			opts.MaxLevel = n
		case a == "--diagnose":
			opts.Diagnose = true
		case a == "--":
			i++
			for ; i < len(args); i++ {
				if bundleDir == "" {
					bundleDir = args[i]
				} else {
					return usage(stderr)
				}
			}
		case strings.HasPrefix(a, "-") && a != "-":
			fmt.Fprintf(stderr, "taskchain check: unknown flag %q\n", a)
			return usage(stderr)
		default:
			if bundleDir != "" {
				fmt.Fprintf(stderr, "taskchain check: unexpected argument %q\n", a)
				return usage(stderr)
			}
			bundleDir = a
		}
	}
	if bundleDir == "" {
		return usage(stderr)
	}
	b, err := bundle.Load(bundleDir)
	if err != nil {
		fmt.Fprintf(stderr, "taskchain check: %v\n", err)
		return 5
	}
	var t *trust.Trust
	if trustDir != "" {
		t, err = trust.Load(trustDir)
		if err != nil {
			fmt.Fprintf(stderr, "taskchain check: %v\n", err)
			return 5
		}
	}
	reports := make([][]byte, 0, len(reportFiles))
	for _, rf := range reportFiles {
		data, err := os.ReadFile(rf)
		if err != nil {
			fmt.Fprintf(stderr, "taskchain check: %v\n", err)
			return 5
		}
		reports = append(reports, data)
	}
	res, err := check.Check(b, t, reports, opts)
	if err != nil {
		fmt.Fprintf(stderr, "taskchain check: %v\n", err)
		return 5
	}
	stdout.Write(res.JSON)
	return res.ExitCode
}

// cmdMerge writes the merged bundle directory (records only).
func cmdMerge(args []string, stdout, stderr io.Writer) int {
	out := ""
	var dirs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-o" || a == "--out":
			if i+1 >= len(args) {
				return usage(stderr)
			}
			i++
			out = args[i]
		case strings.HasPrefix(a, "--out="):
			out = strings.TrimPrefix(a, "--out=")
		case a == "--":
			dirs = append(dirs, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "-") && a != "-":
			fmt.Fprintf(stderr, "taskchain merge: unknown flag %q\n", a)
			return usage(stderr)
		default:
			dirs = append(dirs, a)
		}
	}
	if out == "" || len(dirs) == 0 {
		return usage(stderr)
	}
	var bundles []*bundle.Bundle
	for _, d := range dirs {
		b, err := bundle.Load(d)
		if err != nil {
			fmt.Fprintf(stderr, "taskchain merge: %v\n", err)
			return 5
		}
		bundles = append(bundles, b)
	}
	merged := bundle.Merge(bundles...)
	recDir := filepath.Join(out, "records")
	if err := os.MkdirAll(recDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "taskchain merge: %v\n", err)
		return 5
	}
	digests := make([][32]byte, 0, len(merged.Records))
	for d := range merged.Records {
		digests = append(digests, d)
	}
	sort.Slice(digests, func(i, j int) bool {
		return hexDigest(digests[i]) < hexDigest(digests[j])
	})
	for _, d := range digests {
		e := merged.Records[d]
		data, err := e.Record.Encode()
		if err != nil {
			diagError(stderr, hexDigest(d), err)
			return 4
		}
		path := filepath.Join(recDir, hexDigest(d)+".tcr")
		if err := os.WriteFile(path, data, 0o644); err != nil {
			fmt.Fprintf(stderr, "taskchain merge: %v\n", err)
			return 5
		}
	}
	for _, ig := range merged.Ignored {
		fmt.Fprintf(stderr, "%s: %s\n", ig.File, ig.Reason)
	}
	for _, de := range merged.Errors {
		fmt.Fprintf(stderr, "%s: %s at offset %d\n", de.File, de.Code, de.Offset)
	}
	if len(merged.Errors) > 0 {
		return 4
	}
	return 0
}

func cmdBuild(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 || len(args) > 2 || strings.HasPrefix(args[0], "-") {
		usage(stderr)
		return 5
	}
	name, err := fixture.ResolveName(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "taskchain build: %v\n", err)
		return 5
	}
	out := ""
	if len(args) == 2 {
		out = args[1]
		if out == "" || strings.HasPrefix(out, "-") {
			usage(stderr)
			return 5
		}
	} else {
		dir, err := findFixturesDir()
		if err != nil {
			fmt.Fprintf(stderr, "taskchain build: %v\n", err)
			return 5
		}
		out = filepath.Join(dir, name)
	}
	if err := fixture.Build(name, out); err != nil {
		fmt.Fprintf(stderr, "taskchain build: %v\n", err)
		return 5
	}
	return 0
}

// findFixturesDir looks for testdata/fixtures in the working directory and its
// ancestors.
func findFixturesDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for i := 0; i < 8; i++ {
		cand := filepath.Join(dir, "testdata", "fixtures")
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", errors.New("testdata/fixtures not found")
}

func cmdVectors(args []string, stdout, stderr io.Writer) int {
	dir := ""
	if len(args) == 1 {
		dir = args[0]
	} else if len(args) > 1 {
		return usage(stderr)
	}
	if dir == "" {
		var err error
		dir, err = findVectorsDir()
		if err != nil {
			fmt.Fprintf(stderr, "taskchain vectors: %v\n", err)
			return 5
		}
	}
	if info, err := os.Stat(dir); err != nil {
		fmt.Fprintf(stderr, "taskchain vectors: %v\n", err)
		return 5
	} else if !info.IsDir() {
		fmt.Fprintf(stderr, "taskchain vectors: %s is not a directory\n", dir)
		return 5
	}
	n, err := checkVectorsDir(dir)
	if err != nil {
		fmt.Fprintf(stderr, "taskchain vectors: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d vectors\n", n)
	return 0
}

// findVectorsDir looks for testdata/vectors in the working directory and its
// ancestors.
func findVectorsDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for i := 0; i < 8; i++ {
		cand := filepath.Join(dir, "testdata", "vectors")
		if info, err := os.Stat(cand); err == nil && info.IsDir() {
			return cand, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", errors.New("testdata/vectors not found")
}
