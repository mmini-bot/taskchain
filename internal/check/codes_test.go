package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// codePattern is the DESIGN.md 3.10 reason code shape: RULE/slug where RULE is
// a record type or M-1 to M-8 and slug is [a-z0-9-]{1,32}.
var codePattern = regexp.MustCompile(`^(origin|offer|acceptance|refusal|release-request|release|completion|report|closure|binding|grant|withdrawal|assertion|roster|M-[1-8])/([a-z0-9-]{1,32})$`)

// codeCandidatePattern is broader than codePattern: it matches anything that
// looks like an attempt at a reason code, so a malformed slug is reported
// instead of silently ignored.
var codeCandidatePattern = regexp.MustCompile(`^(origin|offer|acceptance|refusal|release-request|release|completion|report|closure|binding|grant|withdrawal|assertion|roster|M-[1-8])/(.+)$`)

type sourceLiterals struct {
	// all holds every string literal in the package sources.
	all []string
	// reason[function] holds literals used as Reason: fields.
	reason map[string][]string
	// returned[function] holds literal results of return statements.
	returned map[string][]string
	// slash[function] holds literals beginning with "/" (dynamic RULE + suffix).
	slash map[string][]string
}

func collectLiterals(t *testing.T, dir string) sourceLiterals {
	t.Helper()
	out := sourceLiterals{
		reason:   map[string][]string{},
		returned: map[string][]string{},
		slash:    map[string][]string{},
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		lit := func(x ast.Expr) (string, bool) {
			bl, ok := x.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return "", false
			}
			s, err := strconv.Unquote(bl.Value)
			if err != nil {
				return "", false
			}
			return s, true
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
				if s, ok := lit(bl); ok {
					out.all = append(out.all, s)
				}
			}
			return true
		})
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fn := fd.Name.Name
			ast.Inspect(fd, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.KeyValueExpr:
					if id, ok := x.Key.(*ast.Ident); ok && id.Name == "Reason" {
						if s, ok := lit(x.Value); ok {
							out.reason[fn] = append(out.reason[fn], s)
						}
					}
				case *ast.ReturnStmt:
					for _, r := range x.Results {
						if s, ok := lit(r); ok {
							out.returned[fn] = append(out.returned[fn], s)
						}
					}
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						if s, ok := lit(x); ok && strings.HasPrefix(s, "/") {
							out.slash[fn] = append(out.slash[fn], s)
						}
					}
				}
				return true
			})
		}
	}
	return out
}

// usedReasonCodes derives the reason codes emitted by internal/check and
// internal/grant from the strings in their sources. It handles both literal
// codes ("M-5/...") and the two dynamic forms: a literal RULE prefix plus a
// reason returned by a helper or by package grant, and literal "/suffix"
// appended to a record type name.
func usedReasonCodes(t *testing.T) map[string]bool {
	t.Helper()
	codes := map[string]bool{}
	add := func(s string) {
		if strings.Contains(s, "%") {
			return
		}
		if codeCandidatePattern.MatchString(s) {
			codes[s] = true
		}
	}
	checkLits := collectLiterals(t, ".")
	grantLits := collectLiterals(t, filepath.Join("..", "grant"))
	for _, s := range checkLits.all {
		add(s)
	}
	for _, s := range grantLits.all {
		add(s)
	}

	// Every bare slug in internal/grant is a grant.Result reason (some are
	// assigned to a variable before being returned); checkM5 always prefixes
	// them with "M-5/".
	bareSlug := regexp.MustCompile(`^[a-z0-9-]+$`)
	for _, s := range grantLits.all {
		if bareSlug.MatchString(s) {
			add("M-5/" + s)
		}
	}
	// bindingCheck reasons are prefixed by validOrigin, checkM5 and checkM8.
	for _, s := range checkLits.reason["bindingCheck"] {
		add("origin/" + s)
		add("M-5/" + s)
		add("M-8/" + s)
	}
	// assigneeFromSet returns bare reasons used under completion/, report/ and
	// closure/ (and mapped explicitly to offer/position-undetermined).
	for _, s := range checkLits.returned["assigneeFromSet"] {
		add("completion/" + s)
		add("report/" + s)
		add("closure/" + s)
	}
	// offerOpenInHistory reasons are prefixed by the refusal and release
	// validity checks.
	for _, s := range checkLits.reason["offerOpenInHistory"] {
		add("refusal/" + s)
		add("release/" + s)
	}
	// Literal "/suffix" concatenated with the record type name.
	for _, s := range checkLits.slash["validRefusalRelease"] {
		add("refusal" + s)
		add("release" + s)
	}
	for _, s := range checkLits.slash["validCompletionReport"] {
		add("completion" + s)
		add("report" + s)
	}
	afterClosureTypes := []string{"offer", "acceptance", "refusal", "release-request", "release", "completion", "report", "closure"}
	crossItemTypes := []string{"origin", "offer", "acceptance", "refusal", "release-request", "release", "completion", "report", "closure", "binding", "grant", "withdrawal", "assertion"}
	historyMissingTypes := []string{"origin", "offer", "acceptance", "refusal", "release-request", "release", "completion", "report", "closure", "binding", "grant", "withdrawal", "assertion"}
	for _, s := range checkLits.slash["evalValidity"] {
		switch s {
		case "/after-closure":
			for _, typ := range afterClosureTypes {
				add(typ + s)
			}
		case "/cross-item":
			for _, typ := range crossItemTypes {
				add(typ + s)
			}
		case "/history-missing":
			for _, typ := range historyMissingTypes {
				add(typ + s)
			}
		case "/unknown-type":
			// Only reachable for a record type whose Name() is empty, which is
			// not a RULE in the v1 code shape.
		default:
			t.Errorf("unexpected dynamic suffix %q in evalValidity", s)
		}
	}
	// Roster stage B step 1 suffixes are formed with the citer's type name.
	for _, list := range checkLits.slash {
		for _, s := range list {
			if s == "/roster-regressed" || s == "/roster-digest-differs" {
				for _, typ := range historyMissingTypes {
					add(typ + s)
				}
			}
		}
	}
	return codes
}

// TestCodesFile checks testdata/codes.txt against the reason codes used by
// internal/check and internal/grant: every used code must be listed and every
// listed code must be used.
func TestCodesFile(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "codes.txt")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	var lines []string
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		if !codePattern.MatchString(line) {
			t.Errorf("%s line %d: %q is not RULE/slug", path, i+1, line)
		}
		if listed[line] {
			t.Errorf("%s line %d: duplicate code %q", path, i+1, line)
		}
		listed[line] = true
		lines = append(lines, line)
	}
	if !sort.StringsAreSorted(lines) {
		t.Errorf("%s is not sorted", path)
	}
	used := usedReasonCodes(t)
	for code := range used {
		if !codePattern.MatchString(code) {
			t.Errorf("implementation reason %q does not match RULE/slug (slug [a-z0-9-]{1,32})", code)
			continue
		}
		if !listed[code] {
			t.Errorf("implementation uses %s, missing from %s", code, path)
		}
	}
	for code := range listed {
		if !used[code] {
			t.Errorf("%s lists %s, never used by the implementation", path, code)
		}
	}
}
