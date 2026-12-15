package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A finding must carry a NAMED verification reason the moment report_finding
// writes it. Before the report-time hook the row kept the DB default
// "unverified" with an EMPTY note (db/findings.go COALESCEs a NULL status), which
// is indistinguishable from a finding the verifier assessed and refused. Remove
// the hook and this test fails on the empty note.
func TestReportFindingAssessesVerificationOnReport(t *testing.T) {
	s, initial, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	ctx := context.Background()
	fixture, err := pg.GetFinding(initial.FindingID)
	if err != nil || fixture.TaskID == nil {
		t.Fatalf("fixture finding: %v", err)
	}
	task := s.m.ResolveTask(strconv.FormatInt(*fixture.TaskID, 10))

	ts := agent.NewToolSet(task.Store, "worker")
	ts.SetTaskID(*fixture.TaskID)
	ts.SetFindingRecorder(s.evidenceStore())
	var recordedID int64
	ts.SetFindingRecordedHook(func(hookCtx context.Context, id int64) {
		recordedID = id
		s.assessFindingOnReport(hookCtx, id)
	})
	tools, _, cleanup := agent.AugmentTools(ctx, "worker", ts.WorkerTools())
	defer cleanup()
	report := workflowTool(t, tools, "report_finding")

	workflowCall(t, ctx, report, map[string]any{
		"vulnclass": "TEST", "severity": "low", "summary": "reported without any bound traffic",
	}, false)

	if recordedID == 0 {
		t.Fatal("report_finding did not call the recorded hook with a finding id")
	}
	got, err := pg.GetFinding(recordedID)
	if err != nil {
		t.Fatal(err)
	}
	if got.VerificationStatus != db.VerificationUnverified {
		t.Fatalf("status = %q, want %q", got.VerificationStatus, db.VerificationUnverified)
	}
	if got.VerificationNote == "" {
		t.Fatal("verification_note is empty: the finding was never assessed, which reads the same as a refusal")
	}
	if got.VerificationNote != "no proof traffic bound" {
		t.Fatalf("note = %q, want the first rule's name", got.VerificationNote)
	}

	// SetFindingVerification writes poe_level along with status and note, so the
	// report-time hook must pass the row's own level through instead of a literal 0.
	if err := pg.SetFindingVerification(recordedID, db.VerificationUnverified, 3, "seeded for the POE pass-through check"); err != nil {
		t.Fatal(err)
	}
	s.assessFindingOnReport(ctx, recordedID)
	after, err := pg.GetFinding(recordedID)
	if err != nil {
		t.Fatal(err)
	}
	if after.PoELevel != 3 {
		t.Fatalf("poe_level = %d after a report-time assessment, want 3 (a declared level must survive)", after.PoELevel)
	}
	if after.VerificationNote == "" {
		t.Fatal("verification_note emptied by the report-time assessment")
	}
}
