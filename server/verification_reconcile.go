package server

import (
	"context"
	"log"
	"time"
)

// reconcileFindingVerification closes the gap between report_finding and
// update_finding_report: a finding written by report_finding and never updated
// keeps the DB default status with an empty note, which is indistinguishable
// from a finding the verifier assessed and refused. Every finding therefore gets
// an assessment, and an assessment that cannot be made records a named reason
// instead of an empty string. Verified findings keep their empty note (the
// documented shape); everything else must say why.
func (s *Server) reconcileFindingVerification(ctx context.Context) {
	findings, err := s.m.pg.ListFindings(500)
	if err != nil {
		return
	}
	for _, f := range findings {
		if f.VerificationNote != "" || f.VerificationStatus == "verified" {
			continue
		}
		status, note := s.assessFindingVerification(ctx, f.ID, f.PoELevel, nil)
		if note == "" {
			note = "assessment produced no note"
		}
		if err := s.m.pg.SetFindingVerification(f.ID, status, f.PoELevel, note); err != nil {
			log.Printf("[verify] finding %d: assessment not recorded: %v", f.ID, err)
		}
	}
}

func (s *Server) startVerificationReconciler() {
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
				s.reconcileFindingVerification(s.ctx)
			}
		}
	}()
}
