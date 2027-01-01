package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/taskchain/internal/fixture"
)

// TestFixtureCLIReports runs the CLI check command for every frozen fixture
// case and requires byte-for-byte equality with expected/NAME-STEP.json and
// the recorded exit code. It also runs each case twice to check the M1
// determinism criterion of DESIGN.md 8.3.
func TestFixtureCLIReports(t *testing.T) {
	root := filepath.Join("..", "..", "testdata", "fixtures")
	for _, name := range fixture.Names() {
		name := name
		cases, err := fixture.Cases(name)
		if err != nil {
			t.Fatalf("cases %s: %v", name, err)
		}
		dir := filepath.Join(root, name)
		for _, c := range cases {
			c := c
			t.Run(name+"/"+c.Reader+"-"+c.Step, func(t *testing.T) {
				bDir := filepath.Join(dir, "readers", c.Reader, c.Step, "bundle")
				tDir := filepath.Join(dir, "readers", c.Reader, c.Step, "trust")
				args := []string{"check", bDir, "-t", tDir}
				if c.PeerReport != "" {
					args = append(args, "-c", filepath.Join(dir, "expected", c.PeerReport))
				}
				if c.Exchanged {
					args = append(args, "--exchanged")
				}
				for _, r := range c.Relied {
					args = append(args, "--relied", r)
				}
				code, out, errOut := runCLI(args...)
				if code != c.Exit {
					t.Fatalf("check exit %d, want %d: %s\nreport: %s", code, c.Exit, errOut, out)
				}
				want, err := os.ReadFile(filepath.Join(dir, "expected", c.Report))
				if err != nil {
					t.Fatalf("read expected: %v", err)
				}
				if !bytes.Equal([]byte(out), want) {
					t.Fatalf("CLI report differs from expected/%s", c.Report)
				}
				code2, out2, errOut2 := runCLI(args...)
				if code2 != code || out2 != out || errOut2 != errOut {
					t.Fatalf("second run differs: exit %d vs %d", code2, code)
				}
			})
		}
	}
}

// TestF005ReadersIdentical asserts the two readers of f005 produce identical
// reports.
func TestF005ReadersIdentical(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "fixtures", "f005-two-readers", "expected")
	r, err := os.ReadFile(filepath.Join(dir, "R-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.ReadFile(filepath.Join(dir, "S-1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r, s) {
		t.Fatal("f005 reader R and S reports differ")
	}
}
