package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests drive the real estate gate (scripts/report_gate.py and the estate's own
// scripts/dupe_gate.py) from the hook, so what is asserted here is what will refuse a report in
// production. Point ARTEX_ESTATE_GATE_SCRIPT at a checkout's scripts/report_gate.py to run them;
// without it the hook has no rules to run and the test says so instead of passing quietly.
func gateForTest(t *testing.T) *Gate {
	t.Helper()
	script := os.Getenv("ARTEX_ESTATE_GATE_SCRIPT")
	if script == "" {
		t.Skip("ARTEX_ESTATE_GATE_SCRIPT is unset: the estate's report_gate.py is not reachable from this checkout")
	}
	root := os.Getenv("ARTEX_ESTATE_TEST_ROOT")
	if root == "" {
		root = t.TempDir()
	} else if err := os.MkdirAll(filepath.Join(root, "gate"), 0o755); err != nil {
		t.Fatalf("test estate root: %v", err)
	}
	return &Gate{
		EstateRoot: root,
		Script:     script,
		DB:         filepath.Join(root, "gate", "report_gate.sqlite3"),
		Timeout:    60e9,
	}
}

const completeReport = `# [HIGH] Cross-tenant read of tenant settings

## Overview
An authenticated tenant administrator can read another tenant's settings by supplying a foreign tenant_id to GET /api/v1/settings.

## Impact
High. Vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N (7.5). Any tenant administrator can read another organisation's settings, which is the first hop of a cross-tenant breach.

## Measured impact
3 of 20 payload variants returned another tenant's settings (15%), executed live.

## Affected scope
GET /api/v1/settings on acme-cloud v2.4.1, parameter tenant_id.

## Reproduction steps
1. Authenticate as a tenant administrator of tenant A.
2. Request GET /api/v1/settings?tenant_id=B with that cookie.
3. Read the response body.

## Evidence
The response for tenant B, verbatim:

` + "```http" + `
HTTP/1.1 200 OK
{"tenant_id":"B"}
` + "```" + `

## PoC
` + "```bash" + `
curl -s -b "session=$A" "https://cloud.example/api/v1/settings?tenant_id=B"
` + "```" + `

## Root cause analysis
settingsHandler reads tenant_id from the query string and never compares it to the session tenant.

## Remediation
- Bind the tenant from the session: tenant := session.TenantID.
- Add a regression test that expects 404 for a foreign tenant.
`

var answered = DupeAnswers{
	DisclosedList: "closed",
	OwnRecord:     "clear",
	Verdict:       "no duplicate",
	Sources:       []string{"hacktivity: 2026-12-15, no match", "_SUBMITTED.md: no match"},
}

// A report saved with no gate row is the failure the gate exists to prevent, so the hook must
// refuse the report the DoD names: one with `## Measured impact` deleted.
func TestGateRefusesReportWithNoMeasuredImpact(t *testing.T) {
	g := gateForTest(t)
	missing := strings.Replace(completeReport,
		"## Measured impact\n3 of 20 payload variants returned another tenant's settings (15%), executed live.\n\n", "", 1)
	if strings.Contains(missing, "## Measured impact") {
		t.Fatal("fixture still carries the section")
	}
	out, err := g.Enforce(context.Background(), GateInput{
		Programme: "acme", Candidate: "tenant-read-nomeasured", FindingID: 1, Report: missing, Dupe: answered,
	})
	if err != nil {
		t.Fatalf("Enforce: %v", err)
	}
	if out.Passed {
		t.Fatal("a report with `## Measured impact` deleted was allowed through")
	}
	if !strings.Contains(out.Refusal, "section:Measured impact") {
		t.Fatalf("refusal does not name the missing section:\n%s", out.Refusal)
	}
	t.Logf("refusal the agent sees:\n%s", out.Refusal)
	if out.RowID == 0 {
		t.Fatalf("refusal stored no gate row:\n%s", out.Refusal)
	}
	live := filepath.Join(g.EstateRoot, "programmes", "acme", "findings", "tenant-read-nomeasured", "REPORT-1.md")
	if _, err := os.Stat(live); !os.IsNotExist(err) {
		t.Fatalf("a refused report is still in the candidate folder: %s", live)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(live), ".gate-refused", "REPORT-1.md")); err != nil {
		t.Fatalf("the refused report was not kept for audit: %v", err)
	}
}

// The duplicate arm is the estate's own gate, so the refusal has to carry its closing line
// rather than a paraphrase: that line is what the next person greps for.
func TestGateRefusesFindingWithNoDuplicateCheck(t *testing.T) {
	g := gateForTest(t)
	out, err := g.Enforce(context.Background(), GateInput{
		Programme: "acme", Candidate: "tenant-read-nodupe", FindingID: 2, Report: completeReport,
		Dupe: DupeAnswers{}, // the reporter answered nothing
	})
	if err != nil {
		t.Fatalf("Enforce: %v", err)
	}
	if out.Passed {
		t.Fatal("a finding whose duplicate check answers nothing was allowed through")
	}
	if !strings.Contains(out.Refusal, "dupe-gate:") {
		t.Fatalf("refusal does not quote dupe_gate.py's closing line:\n%s", out.Refusal)
	}
	if !strings.Contains(out.Refusal, "dupe:dupe_gate.py") {
		t.Fatalf("refusal does not name the duplicate check:\n%s", out.Refusal)
	}
	t.Logf("refusal the agent sees:\n%s", out.Refusal)
}

// And the same report with the reporter's answers passes, with a row: a gate that refuses
// everything is as useless as one that passes everything.
func TestGatePassesAndStoresARow(t *testing.T) {
	g := gateForTest(t)
	out, err := g.Enforce(context.Background(), GateInput{
		Programme: "acme", Candidate: "tenant-read-pass", FindingID: 3, Report: completeReport, Dupe: answered,
	})
	if err != nil {
		t.Fatalf("Enforce: %v", err)
	}
	if !out.Passed {
		t.Fatalf("a complete report with answered duplicate check was refused:\n%s", out.Refusal)
	}
	if out.RowID == 0 {
		t.Fatal("a passing report stored no gate row")
	}
	if len(out.Checks) == 0 {
		t.Fatal("the outcome names no checks")
	}
	live := filepath.Join(g.EstateRoot, "programmes", "acme", "findings", "tenant-read-pass", "REPORT-3.md")
	if _, err := os.Stat(live); err != nil {
		t.Fatalf("the passing report is not in the candidate folder: %v", err)
	}
}
