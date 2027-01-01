package fixture

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/mmini-bot/taskchain/internal/bundle"
	"github.com/mmini-bot/taskchain/internal/check"
	"github.com/mmini-bot/taskchain/internal/trust"
)

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..", "testdata", "fixtures")
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		t.Fatalf("testdata/fixtures missing: %v", err)
	}
	return root
}

func readTree(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return out
}

// TestFixturesRebuildByteIdentical rebuilds every fixture into a temp dir and
// compares every file byte-for-byte with the committed fixture.
func TestFixturesRebuildByteIdentical(t *testing.T) {
	committedRoot := fixtureRoot(t)
	for _, name := range Names() {
		name := name
		t.Run(name, func(t *testing.T) {
			tmp := filepath.Join(t.TempDir(), name)
			if err := Build(name, tmp); err != nil {
				t.Fatalf("build %s: %v", name, err)
			}
			committed := readTree(t, filepath.Join(committedRoot, name))
			rebuilt := readTree(t, tmp)
			var paths []string
			seen := map[string]bool{}
			for p := range committed {
				paths = append(paths, p)
				seen[p] = true
			}
			for p := range rebuilt {
				if !seen[p] {
					paths = append(paths, p)
				}
			}
			sort.Strings(paths)
			if len(committed) != len(rebuilt) {
				t.Errorf("file count: committed %d, rebuilt %d", len(committed), len(rebuilt))
			}
			for _, p := range paths {
				c, okc := committed[p]
				r, okr := rebuilt[p]
				if !okc {
					t.Errorf("rebuilt only: %s", p)
					continue
				}
				if !okr {
					t.Errorf("committed only: %s", p)
					continue
				}
				if !bytes.Equal(c, r) {
					t.Errorf("%s differs: committed %d bytes, rebuilt %d bytes", p, len(c), len(r))
				}
			}
		})
	}
}

// TestTwoRunsByteIdentical is the M1 criterion of DESIGN.md 8.3: two runs on
// identical evidence give byte-identical reports, equal to the frozen expected
// reports.
func TestTwoRunsByteIdentical(t *testing.T) {
	committedRoot := fixtureRoot(t)
	for _, name := range Names() {
		cases, err := Cases(name)
		if err != nil {
			t.Fatalf("cases %s: %v", name, err)
		}
		if len(cases) == 0 {
			t.Fatalf("fixture %s has no expected cases", name)
		}
		dir := filepath.Join(committedRoot, name)
		for _, c := range cases {
			c := c
			t.Run(name+"/"+c.Reader+"-"+c.Step, func(t *testing.T) {
				b, err := bundle.Load(filepath.Join(dir, "readers", c.Reader, c.Step, "bundle"))
				if err != nil {
					t.Fatalf("load bundle: %v", err)
				}
				tr, err := trust.Load(filepath.Join(dir, "readers", c.Reader, c.Step, "trust"))
				if err != nil {
					t.Fatalf("load trust: %v", err)
				}
				var reports [][]byte
				if c.PeerReport != "" {
					data, err := os.ReadFile(filepath.Join(dir, "expected", c.PeerReport))
					if err != nil {
						t.Fatalf("peer report: %v", err)
					}
					reports = append(reports, data)
				}
				opts := check.Options{Exchanged: c.Exchanged, Relied: c.Relied}
				first, err := check.Check(b, tr, reports, opts)
				if err != nil {
					t.Fatalf("first check: %v", err)
				}
				second, err := check.Check(b, tr, reports, opts)
				if err != nil {
					t.Fatalf("second check: %v", err)
				}
				if !bytes.Equal(first.JSON, second.JSON) {
					t.Fatalf("two runs differ for %s %s/%s", name, c.Reader, c.Step)
				}
				if first.ExitCode != c.Exit {
					t.Fatalf("exit %d, want %d", first.ExitCode, c.Exit)
				}
				want, err := os.ReadFile(filepath.Join(dir, "expected", c.Report))
				if err != nil {
					t.Fatalf("expected report: %v", err)
				}
				if !bytes.Equal(first.JSON, want) {
					t.Fatalf("report differs from expected/%s", c.Report)
				}
			})
		}
	}
}
