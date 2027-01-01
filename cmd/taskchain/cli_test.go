package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func mustKey(t *testing.T, seedByte byte) *keys.Key {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = seedByte
	}
	k, err := keys.FromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testSalt(b byte) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = b
	}
	return out
}

func testDigest(b byte) [32]byte {
	var d [32]byte
	for i := range d {
		d[i] = b
	}
	return d
}

func signRec(t *testing.T, k *keys.Key, h record.Header, payload any) *record.Record {
	t.Helper()
	r, err := record.Sign(h, payload, k)
	if err != nil {
		t.Fatalf("sign %s: %v", h.Type.Name(), err)
	}
	return r
}

func buildBindingRec(t *testing.T, k *keys.Key, saltByte byte, party string) *record.Record {
	t.Helper()
	h := record.Header{
		V: 1, Type: record.TypeBinding, Item: "-", Signer: k.Public(),
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		Party: party,
	}
	facts := make([]record.Fact, 6)
	for i := range facts {
		facts[i] = record.Fact{Mark: 2}
	}
	return signRec(t, k, h, &record.BindingBody{Salt: testSalt(saltByte), Facts: facts})
}

// buildBundleFixture creates a small no-roster bundle that passes the checker
// when trust carries the policy pin. It returns the bundle directory and the
// trust directory.
type fixtureOpts struct {
	omitGrant bool
	trust     bool
}

func buildBundleFixture(t *testing.T, opts fixtureOpts) (bundleDir, trustDir string) {
	t.Helper()
	h := mustKey(t, 1)
	a := mustKey(t, 2)
	b := mustKey(t, 3)
	bindH := buildBindingRec(t, h, 10, "H")
	bindA := buildBindingRec(t, a, 11, "A")
	bindB := buildBindingRec(t, b, 12, "B")
	policyDigest := testDigest(44)
	dataDigest := testDigest(55)
	decl := record.Declarations{E1: 1, E2: 1, E3: 1, E4: 1, E5: 1}
	limits := record.Limits{
		Effort: record.Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
		Time:   record.TimeLimit{Kind: 1, Value: "event"},
		Disclosure: []record.Disclosure{{
			Material: testDigest(33), Level: 1, Keys: [][32]byte{h.Public(), a.Public()},
		}},
		Loss: []byte("loss"),
	}
	terms := record.Terms{
		Identifier: "id-1",
		Salt:       testSalt(2),
		Outcome:    []byte("out"),
		Stages: []record.Stage{{
			Role:       "analyst",
			Conditions: []record.StageCondition{{Name: "c1", Need: 1, Value: []byte("v1")}},
			Floor:      1,
		}},
		Owner:            record.Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G1",
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Policies:         []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}},
		Envelope:         &record.Envelope{Declarations: decl, Limits: limits},
		Dispute:          "none",
	}
	ot := record.OfferTerms{
		Salt:         testSalt(3),
		Task:         []byte("task"),
		Outcome:      []byte("out"),
		Role:         "analyst",
		Declarations: decl,
		Limits: record.Limits{
			Effort: record.Effort{Amount: 10, Unit: 1, IncludesChecking: 1},
			Time:   record.TimeLimit{Kind: 1, Value: "event"},
			Disclosure: []record.Disclosure{{
				Material: testDigest(33), Level: 1, Keys: [][32]byte{h.Public(), a.Public()},
			}},
			Loss: []byte("loss"),
		},
		Exposed:   []record.Exposed{{Data: dataDigest, Level: 1}},
		End:       "end",
		Dispute:   "none",
		Retention: "ret",
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		t.Fatal(err)
	}
	termsDig := record.TermsDigest(termsBytes)
	otBytes, err := record.EncodeOfferTerms(ot)
	if err != nil {
		t.Fatal(err)
	}
	otDig := record.OfferTermsDigest(otBytes)
	role := "analyst"
	lvl := byte(1)
	roster := record.Roster{Kind: 0}

	var grantRec *record.Record
	if !opts.omitGrant {
		gh := record.Header{
			V: 1, Type: record.TypeGrant, Item: "item-1", Terms: termsDig,
			Signer: h.Public(), Binding: bindH.Digest(), Roster: roster, HLevel: 1, BLevel: 1,
			Grantee: a.Public(), GrantCount: 3, Revocation: 1,
			Lifetime: record.Lifetime{Kind: 0},
		}
		gb := &record.GrantBody{
			Salt: testSalt(20),
			Scope: record.Scope{
				Item: "item-1", Terms: termsDig,
				Acts: []record.GrantAct{
					{Act: 1, Role: &role},
					{Act: 2, Level: &lvl},
				},
				Data: [][32]byte{dataDigest},
			},
		}
		grantRec = signRec(t, h, gh, gb)
	}

	oh := record.Header{
		V: 1, Type: record.TypeOrigin, Item: "item-1", Terms: termsDig,
		Signer: h.Public(), Binding: bindH.Digest(), Roster: roster, HLevel: 1, BLevel: 1,
		Policies: []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}},
	}
	origin := signRec(t, h, oh, &record.OriginBody{Salt: testSalt(21), Terms: terms})
	originDig := origin.Digest()

	offer := signRec(t, h, record.Header{
		V: 1, Type: record.TypeOffer, Item: "item-1", Terms: termsDig,
		Signer: h.Public(), Binding: bindH.Digest(), Prev: [][32]byte{originDig},
		Roster: roster, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
	}, &record.OfferBody{
		Salt: testSalt(22), Stage: 0, Role: "analyst", OfferTerms: &ot,
		Grants: func() [][32]byte {
			if grantRec == nil {
				return nil
			}
			return [][32]byte{grantRec.Digest()}
		}(),
	})
	offerDig := offer.Digest()

	var grants [][32]byte
	if grantRec != nil {
		grants = [][32]byte{grantRec.Digest()}
	}
	checking := byte(1)
	claim := &record.Claim{
		Role: "analyst",
		Conditions: []record.AcceptanceCondition{
			{Name: "c1", Value: []byte("v1"), Mark: 2},
		},
		Kind: 1,
	}
	acc := signRec(t, a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: "item-1", Terms: termsDig,
		Signer: a.Public(), Binding: bindA.Digest(), Prev: [][32]byte{offerDig, originDig},
		Roster: roster, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
	}, &record.AcceptanceBody{
		Salt: testSalt(25), Role: "analyst",
		Conditions: []record.AcceptanceCondition{{Name: "c1", Value: []byte("v1"), Mark: 2}},
		Permission: record.Permission{Source: 1, Grants: grants},
		Claim:      claim,
		OfferTerms: &otDig,
		Checking:   &checking,
	})

	recs := []*record.Record{bindH, bindA, bindB, origin, offer, acc}
	if grantRec != nil {
		recs = append(recs, grantRec)
	}
	bundleDir = t.TempDir()
	recDir := filepath.Join(bundleDir, "records")
	if err := os.MkdirAll(recDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		writeRecordFile(t, recDir, r)
	}
	trustDir = t.TempDir()
	if opts.trust {
		pins := fmt.Sprintf("{\"pins\":[{\"digest\":\"%s\",\"id\":\"p1\",\"version\":1}]}\n",
			hex.EncodeToString(policyDigest[:]))
		if err := os.WriteFile(filepath.Join(trustDir, "policies.json"), []byte(pins), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return bundleDir, trustDir
}

func writeRecordFile(t *testing.T, recDir string, r *record.Record) string {
	t.Helper()
	data, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%x.tcr", r.Digest())
	path := filepath.Join(recDir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestVectorsCommand(t *testing.T) {
	code, out, errOut := runCLI("vectors")
	if code != 0 {
		t.Fatalf("vectors exit %d: %s", code, errOut)
	}
	if !strings.Contains(out, "ok:") {
		t.Fatalf("unexpected output: %q", out)
	}
	// A missing directory is a usage/I-O error.
	if code, _, _ := runCLI("vectors", filepath.Join(t.TempDir(), "absent")); code != 5 {
		t.Fatalf("missing vectors dir exit %d, want 5", code)
	}
	// A differing vector makes the checker exit non-zero.
	src, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "negative-F01.json"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(src, []byte(`"offset":0`), []byte(`"offset":1`), 1)
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "negative-F01.json"), tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("vectors", badDir); code == 0 {
		t.Fatal("tampered vector passed")
	}
}

func TestDigestShowVerify(t *testing.T) {
	bDir, _ := buildBundleFixture(t, fixtureOpts{trust: true})
	entries, err := os.ReadDir(filepath.Join(bDir, "records"))
	if err != nil || len(entries) == 0 {
		t.Fatalf("records: %v", err)
	}
	path := filepath.Join(bDir, "records", entries[0].Name())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := record.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	// digest of a record file.
	code, out, errOut := runCLI("digest", path)
	if code != 0 {
		t.Fatalf("digest exit %d: %s", code, errOut)
	}
	dg := rec.Digest()
	want := hex.EncodeToString(dg[:])
	if strings.TrimSpace(out) != want {
		t.Fatalf("digest output %q, want %q", strings.TrimSpace(out), want)
	}
	// digest of a raw value with a domain.
	code, out, errOut = runCLI("digest", "-d", "taskchain/v1/terms", path)
	if code != 0 {
		t.Fatalf("digest -d exit %d: %s", code, errOut)
	}
	wantRaw := record.Digest("taskchain/v1/terms", data)
	if strings.TrimSpace(out) != hex.EncodeToString(wantRaw[:]) {
		t.Fatalf("domain digest output %q", strings.TrimSpace(out))
	}
	// digest errors.
	if code, _, _ := runCLI("digest"); code != 5 {
		t.Fatalf("digest no args exit %d, want 5", code)
	}
	bad := filepath.Join(t.TempDir(), "bad.tcr")
	if err := os.WriteFile(bad, []byte("not a record"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("digest", bad); code != 4 || !strings.Contains(errOut, "F01") {
		t.Fatalf("digest bad exit %d (%s), want 4 F01", code, errOut)
	}
	if code, _, _ := runCLI("digest", filepath.Join(t.TempDir(), "missing")); code != 5 {
		t.Fatalf("digest missing exit %d, want 5", code)
	}

	// show a decoded record.
	code, out, errOut = runCLI("show", path)
	if code != 0 {
		t.Fatalf("show exit %d: %s", code, errOut)
	}
	if _, err := canon.ParseJSON([]byte(out)); err != nil {
		t.Fatalf("show output not canonical JSON: %v\n%s", err, out)
	}
	if !strings.Contains(out, `"digest":"`+want+`"`) {
		t.Fatalf("show output missing digest: %s", out)
	}
	if code, _, _ := runCLI("show"); code != 5 {
		t.Fatalf("show no args exit %d, want 5", code)
	}

	// verify valid and invalid signatures.
	if code, _, errOut := runCLI("verify", path); code != 0 {
		t.Fatalf("verify exit %d: %s", code, errOut)
	}
	if code, _, _ := runCLI("verify"); code != 5 {
		t.Fatalf("verify no args exit %d, want 5", code)
	}
	badSig := append([]byte(nil), data...)
	sigOff := len(rec.HeaderBytes()) + 3 + 2
	badSig[sigOff] ^= 0xff
	badSigPath := filepath.Join(t.TempDir(), "badsig.tcr")
	if err := os.WriteFile(badSigPath, badSig, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("verify", badSigPath); code != 4 || !strings.Contains(errOut, "F14") {
		t.Fatalf("verify bad sig exit %d (%s), want 4 F14", code, errOut)
	}

	// show reports F16 for a corrupt body with a valid header.
	// Use the origin record so a body exists; flip its last byte.
	originPath := ""
	for _, e := range entries {
		p := filepath.Join(bDir, "records", e.Name())
		d, _ := os.ReadFile(p)
		r, err := record.Parse(d)
		if err == nil && len(r.Body) > 0 && r.Header.Type == record.TypeOrigin {
			originPath = p
			break
		}
	}
	if originPath == "" {
		t.Fatal("no origin record with body")
	}
	ob, _ := os.ReadFile(originPath)
	corrupt := append([]byte(nil), ob...)
	corrupt[len(corrupt)-1] ^= 0xff
	corruptPath := filepath.Join(t.TempDir(), "corrupt.tcr")
	if err := os.WriteFile(corruptPath, corrupt, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("show", corruptPath); code != 4 || !strings.Contains(errOut, "F16") {
		t.Fatalf("show corrupt body exit %d (%s), want 4 F16", code, errOut)
	}
}

func TestCheckExitCodes(t *testing.T) {
	// Exit 0: clean fixture.
	bDir, tDir := buildBundleFixture(t, fixtureOpts{trust: true})
	code, out, errOut := runCLI("check", bDir, "-t", tDir)
	if code != 0 {
		t.Fatalf("clean check exit %d: %s\nreport: %s", code, errOut, out)
	}
	if !strings.Contains(out, `"authority":"checked"`) {
		t.Fatalf("report authority: %s", out)
	}
	if _, err := canon.ParseJSON([]byte(out)); err != nil {
		t.Fatalf("report not canonical JSON: %v", err)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Fatal("report missing final LF")
	}

	// Exit 1: policy pins missing -> acceptance Pending.
	code, out, errOut = runCLI("check", bDir)
	if code != 1 {
		t.Fatalf("pending check exit %d: %s\nreport: %s", code, errOut, out)
	}
	if !strings.Contains(out, `"verdict":"pending"`) {
		t.Fatalf("expected pending verdict: %s", out)
	}

	// Exit 2: no grant -> M-5 fails -> Rejected.
	bDir2, tDir2 := buildBundleFixture(t, fixtureOpts{omitGrant: true, trust: true})
	code, out, errOut = runCLI("check", bDir2, "-t", tDir2)
	if code != 2 {
		t.Fatalf("rejected check exit %d: %s\nreport: %s", code, errOut, out)
	}
	if !strings.Contains(out, `"verdict":"rejected"`) {
		t.Fatalf("expected rejected verdict: %s", out)
	}

	// Exit 3: comparison report differs -> M-7 fails -> Mismatch.
	baseReport := buildMismatchPeerReport(t, bDir, tDir)
	peerPath := filepath.Join(t.TempDir(), "peer.json")
	if err := os.WriteFile(peerPath, baseReport, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("check", bDir, "-t", tDir, "-c", peerPath, "--exchanged")
	if code != 3 {
		t.Fatalf("mismatch check exit %d: %s\nreport: %s", code, errOut, out)
	}
	if !strings.Contains(out, `"verdict":"mismatch"`) {
		t.Fatalf("expected mismatch verdict: %s", out)
	}

	// Exit 4: format error in the bundle, authority suppressed; --diagnose
	// makes it diagnostic.
	badDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(badDir, "records"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "records", "bad.tcr"), []byte("not a record"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("check", badDir)
	if code != 4 {
		t.Fatalf("format error check exit %d: %s", code, errOut)
	}
	if !strings.Contains(out, `"authority":"suppressed"`) || !strings.Contains(out, `"code":"F01"`) {
		t.Fatalf("suppressed report: %s", out)
	}
	if !strings.Contains(out, `"items":[]`) {
		t.Fatalf("suppressed report should have empty items: %s", out)
	}
	code, out, _ = runCLI("check", badDir, "--diagnose")
	if code != 4 || !strings.Contains(out, `"authority":"diagnostic"`) {
		t.Fatalf("diagnostic check exit %d: %s", code, out)
	}

	// Exit 5: usage and I/O errors with no report.
	code, out, _ = runCLI("check")
	if code != 5 || out != "" {
		t.Fatalf("check no args exit %d out %q, want 5 no report", code, out)
	}
	code, out, _ = runCLI("check", filepath.Join(t.TempDir(), "absent"))
	if code != 5 || out != "" {
		t.Fatalf("check missing bundle exit %d out %q, want 5 no report", code, out)
	}
	code, out, _ = runCLI("check", bDir, "-c", filepath.Join(t.TempDir(), "absent"))
	if code != 5 || out != "" {
		t.Fatalf("check missing report exit %d out %q, want 5 no report", code, out)
	}
	// Malformed comparison report is F19 (exit 4).
	badReport := filepath.Join(t.TempDir(), "badreport.json")
	if err := os.WriteFile(badReport, []byte("not a report\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI("check", bDir, "-c", badReport)
	if code != 4 || !strings.Contains(out, `"code":"F19"`) {
		t.Fatalf("bad report check exit %d: %s", code, out)
	}
}

// buildMismatchPeerReport produces a canonical report for the clean bundle,
// then changes the acceptance's local verdict so M-7 compares unequal.
func buildMismatchPeerReport(t *testing.T, bDir, tDir string) []byte {
	t.Helper()
	code, out, errOut := runCLI("check", bDir, "-t", tDir)
	if code != 0 {
		t.Fatalf("clean check for peer exit %d: %s", code, errOut)
	}
	v, err := canon.ParseJSON([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	root := v.(map[string]any)
	items := root["items"].([]any)
	item := items[0].(map[string]any)
	accs := item["acceptances"].([]any)
	acc := accs[0].(map[string]any)
	acc["local"] = "rejected"
	data, err := canon.EncodeJSON(root)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMergeAndBuild(t *testing.T) {
	bDir, _ := buildBundleFixture(t, fixtureOpts{trust: true})
	entries, err := os.ReadDir(filepath.Join(bDir, "records"))
	if err != nil {
		t.Fatal(err)
	}
	// Split the records across two bundles and merge them.
	aDir := t.TempDir()
	bDir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(aDir, "records"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(bDir2, "records"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i, e := range entries {
		data, err := os.ReadFile(filepath.Join(bDir, "records", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		dst := aDir
		if i%2 == 1 {
			dst = bDir2
		}
		if err := os.WriteFile(filepath.Join(dst, "records", e.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	outDir := filepath.Join(t.TempDir(), "merged")
	code, _, errOut := runCLI("merge", "-o", outDir, aDir, bDir2)
	if code != 0 {
		t.Fatalf("merge exit %d: %s", code, errOut)
	}
	got, err := os.ReadDir(filepath.Join(outDir, "records"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(entries) {
		t.Fatalf("merged records %d, want %d", len(got), len(entries))
	}
	if _, err := os.Stat(filepath.Join(outDir, "trust")); !os.IsNotExist(err) {
		t.Fatalf("merge copied trust evidence")
	}
	// merge usage/I-O errors.
	if code, _, _ := runCLI("merge", aDir); code != 5 {
		t.Fatalf("merge without -o exit %d, want 5", code)
	}
	if code, _, _ := runCLI("merge", "-o", outDir, filepath.Join(t.TempDir(), "absent")); code != 5 {
		t.Fatalf("merge missing bundle exit %d, want 5", code)
	}

	// build writes a fixture deterministically; an unknown fixture is a clear
	// non-zero error with no stdout report.
	buildDir := filepath.Join(t.TempDir(), "f001")
	code2, out, errOut2 := runCLI("build", "f001", buildDir)
	if code2 != 0 || out != "" {
		t.Fatalf("build exit %d out %q err %q", code2, out, errOut2)
	}
	if _, err := os.Stat(filepath.Join(buildDir, "README")); err != nil {
		t.Fatalf("built fixture missing README: %v", err)
	}
	code2, out, errOut2 = runCLI("build", "f999")
	if code2 == 0 || out != "" || !strings.Contains(errOut2, "fixture") {
		t.Fatalf("build unknown exit %d out %q err %q", code2, out, errOut2)
	}
}
