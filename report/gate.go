package report

// The ARTEX end of the estate's report gate.
//
// The estate owns the rules (scripts/report_gate.py: the nine mandatory report sections of
// ReporterDefaultPrompt plus what a triager rejects, and the estate's own scripts/dupe_gate.py
// for the duplicate arm). ARTEX owns the hook, and this is it: before a report can be written
// to the findings table, the finding is materialised as an estate candidate folder, a
// DUPECHECK.md is written from the reporter's own answers, and the estate gate is run against
// it. A refusal is returned to the agent as the tool error, and the report is not saved.
//
// Why the folder, and not just the linter: dupe_gate.py is not a duplicate detector. It walks
// programmes/<slug>/findings/<candidate>/ and demands a DUPECHECK.md with sources and a verdict
// beside any report-like file. So wiring it means writing that folder and that file first. A
// second duplicate checker inside ARTEX would be a guard existing in two places and enforcing
// in neither.
//
// The gate is armed by the configured estate root (config file estate_root, or ARTEX_ESTATE_ROOT
// over it). When it is set, a report that the gate refuses is not saved: there is no bypass flag,
// because a bypass flag is the log line this replaces.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Gate runs the estate's report gate for one finding.
type Gate struct {
	EstateRoot string        // the estate worktree the candidate folder is written into
	Python     string        // interpreter; "python3" when empty
	Script     string        // path to report_gate.py; <EstateRoot>/scripts/report_gate.py when empty
	DB         string        // gate store; <EstateRoot>/gate/report_gate.sqlite3 when empty
	Timeout    time.Duration // subprocess budget; 60s when zero
}

// DupeAnswers is what the reporter's own duplicate pass returned. It is written verbatim into
// DUPECHECK.md: the gate reads the agent's answers, it does not invent them. An answer left
// empty is written as `open`, which the estate's gate refuses - a report with no duplicate
// check has no duplicate check, and saying so in the file is the point.
type DupeAnswers struct {
	DisclosedList string   // closed | open: what the programme's published reports returned
	OwnRecord     string   // clear | closed | open: what a grep of _SUBMITTED.md and the repo returned
	Verdict       string   // the verdict line, in the estate's vocabulary
	Sources       []string // the sources actually read
}

// GateInput is one report on its way to the findings table.
type GateInput struct {
	Programme string
	Candidate string
	FindingID int64
	Report    string
	Dupe      DupeAnswers
}

// GateCheck is one named check and its pass or fail, as the gate stored it.
type GateCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// CVSS is what the gate computed from the report's own vector: the vector, the score it produces,
// and the band of that score. ARTEX stores these rather than scoring again, so there is one
// implementation of the arithmetic and no way for a stored score and a checked score to drift.
type CVSS struct {
	Vector string  `json:"vector"`
	Score  float64 `json:"score"`
	Band   string  `json:"band"`
}

// GateOutcome is what the caller needs to decide whether the report may be saved.
type GateOutcome struct {
	Passed bool
	RowID  int64
	Checks []GateCheck
	// Refusal is the text returned to the agent when Passed is false. It names every failed
	// check and, when the duplicate arm failed, quotes dupe_gate.py's own closing line.
	Refusal string
	// CVSS is the vector, score and band the gate derived from the report. Nil when the report
	// carried no parseable vector, which is itself a refusal.
	CVSS *CVSS
	// StagedPath is where the report was written before the gate ran.
	StagedPath string
}

// GateFor builds the gate for an estate worktree. A nil gate means the gate is not armed on
// this deployment: no estate root was configured and ARTEX_ESTATE_ROOT is unset. The other
// three variables exist so an operator can point at an interpreter or a gate script without a
// rebuild, and default to <root>/scripts/report_gate.py and <root>/gate/report_gate.sqlite3.
func GateFor(root string) *Gate {
	root = strings.TrimSpace(root)
	if root == "" {
		root = strings.TrimSpace(os.Getenv("ARTEX_ESTATE_ROOT"))
	}
	if root == "" {
		return nil
	}
	return &Gate{
		EstateRoot: root,
		Python:     os.Getenv("ARTEX_ESTATE_PYTHON"),
		Script:     os.Getenv("ARTEX_ESTATE_GATE_SCRIPT"),
		DB:         os.Getenv("ARTEX_ESTATE_GATE_DB"),
	}
}

func safeSlug(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || r == '.' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return s != "." && s != ".." && !strings.Contains(s, "..")
}

// Answered reports whether the reporter actually made a duplicate pass. With no verdict there is
// no check, and the honest file is no file: dupe_gate.py then refuses the report by name, quoting
// its own closing line, instead of reading a DUPECHECK.md that answers nothing.
func (d DupeAnswers) Answered() bool {
	return strings.TrimSpace(d.Verdict) != ""
}

// dupecheck renders the file dupe_gate.py reads. Two machine lines it shape-checks, the two
// prose columns it reads, and the sources the reporter says it read.
func (d DupeAnswers) dupecheck(candidate string, findingID int64) string {
	disclosed := strings.ToLower(strings.TrimSpace(d.DisclosedList))
	if disclosed != "closed" {
		disclosed = "open"
	}
	own := strings.ToLower(strings.TrimSpace(d.OwnRecord))
	if own != "clear" && own != "closed" {
		own = "open"
	}
	verdict := strings.TrimSpace(d.Verdict)
	if verdict == "" {
		verdict = "cannot tell - the reporter supplied no verdict"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# DUPECHECK - %s (finding %d)\n\n", candidate, findingID)
	b.WriteString("written by: artex-report-gate\n\n")
	b.WriteString("Written at report save, from the reporter's own duplicate pass.\n\n")
	fmt.Fprintf(&b, "disclosed list: %s\n", disclosed)
	fmt.Fprintf(&b, "own record: %s\n\n", own)
	b.WriteString("## Sources read\n\n")
	if len(d.Sources) == 0 {
		b.WriteString("- none recorded\n")
	}
	for _, s := range d.Sources {
		fmt.Fprintf(&b, "- %s\n", strings.TrimSpace(s))
	}
	b.WriteString("\n## Verdict\n\n")
	b.WriteString(verdict + "\n")
	if disclosed == "open" || own == "open" {
		b.WriteString("\nOne column is still open: the reporter answered neither what the programme has published " +
			"nor what our own record holds, so this is not a duplicate check.\n")
	}
	return b.String()
}

type gateRow struct {
	ReportPath   string      `json:"report_path"`
	Verdict      string      `json:"verdict"`
	FailedChecks []string    `json:"failed_checks"`
	Checks       []GateCheck `json:"checks"`
	DupeGateLine string      `json:"dupe_gate_line"`
	CVSS         *CVSS       `json:"cvss"`
	ID           int64       `json:"id"`
	OK           bool        `json:"ok"`
}

// Enforce writes the candidate folder, runs the gate, and returns whether the report may be
// saved. It never decides on its own: the verdict and the row come from the estate's gate.
func (g *Gate) Enforce(ctx context.Context, in GateInput) (GateOutcome, error) {
	if g == nil {
		return GateOutcome{}, fmt.Errorf("report gate is not armed")
	}
	if !safeSlug(in.Programme) || !safeSlug(in.Candidate) {
		return GateOutcome{}, fmt.Errorf("report gate needs a programme and a candidate slug "+
			"(letters, digits, dot, dash, underscore), got programme=%q candidate=%q", in.Programme, in.Candidate)
	}
	if strings.TrimSpace(in.Report) == "" {
		return GateOutcome{}, fmt.Errorf("report gate: empty report")
	}
	python, script, db := g.Python, g.Script, g.DB
	if python == "" {
		python = "python3"
	}
	if script == "" {
		script = filepath.Join(g.EstateRoot, "scripts", "report_gate.py")
	}
	if db == "" {
		db = filepath.Join(g.EstateRoot, "gate", "report_gate.sqlite3")
	}
	folder := filepath.Join(g.EstateRoot, "programmes", in.Programme, "findings", in.Candidate)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return GateOutcome{}, fmt.Errorf("report gate: candidate folder: %w", err)
	}
	staged := filepath.Join(folder, fmt.Sprintf("REPORT-%d.md", in.FindingID))
	if err := os.WriteFile(staged, []byte(in.Report), 0o644); err != nil {
		return GateOutcome{}, fmt.Errorf("report gate: staging report: %w", err)
	}
	if in.Dupe.Answered() {
		if err := os.WriteFile(filepath.Join(folder, "DUPECHECK.md"),
			[]byte(in.Dupe.dupecheck(in.Candidate, in.FindingID)), 0o644); err != nil {
			return GateOutcome{}, fmt.Errorf("report gate: writing DUPECHECK.md: %w", err)
		}
	}

	rel, err := filepath.Rel(g.EstateRoot, staged)
	if err != nil {
		rel = staged
	}
	timeout := g.Timeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, python, script, "--root", g.EstateRoot, "--report", rel, "--db", db, "--json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()

	var payload struct {
		Rows    []gateRow `json:"rows"`
		Refused int       `json:"refused"`
		Error   string    `json:"error"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &payload); err != nil || len(payload.Rows) == 0 {
		// The gate did not answer. Fail closed: an unrunnable gate is not a pass.
		return GateOutcome{Passed: false, StagedPath: staged,
			Refusal: fmt.Sprintf("report gate did not run (%v): %s %s",
				runErr, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()))}, nil
	}
	row := payload.Rows[0]
	out := GateOutcome{Passed: row.OK, RowID: row.ID, Checks: row.Checks, StagedPath: staged, CVSS: row.CVSS}
	if row.OK {
		return out, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "report refused by the estate gate (row #%d): %s\n", row.ID, row.ReportPath)
	var dupeFailed bool
	for _, c := range row.Checks {
		if !c.OK {
			fmt.Fprintf(&b, "  FAIL %s - %s\n", c.Name, c.Detail)
			if c.Name == "dupe:dupe_gate.py" {
				dupeFailed = true
			}
		}
	}
	// dupe_gate.py's own closing line, verbatim, and only when that arm is the one that refused:
	// in a refusal from the shape arm it would read as a second, unrelated verdict.
	if dupeFailed && row.DupeGateLine != "" {
		fmt.Fprintf(&b, "  dupe_gate.py said: %s\n", row.DupeGateLine)
	}
	b.WriteString("The report was not saved. Fix the named checks and call update_finding_report again.")
	out.Refusal = b.String()

	// A refused report is not a saved report: move it out of the candidate folder, where
	// dupe_gate.py would otherwise keep seeing it, into a folder that records the attempt.
	refusedDir := filepath.Join(folder, ".gate-refused")
	if err := os.MkdirAll(refusedDir, 0o755); err == nil {
		_ = os.Rename(staged, filepath.Join(refusedDir, fmt.Sprintf("REPORT-%d.md", in.FindingID)))
	}
	return out, nil
}
