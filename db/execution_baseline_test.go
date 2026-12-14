package db

import (
	"strings"
	"testing"
)

const (
	baselineExecBody = "HTTP/1.1 200 OK\nuid=1000(app) gid=1000(app)\n62682\n"
	baselineMissBody = "HTTP/1.1 404 Not Found\n{\"error\":\"not found\"}"
)

// The fixture pair that matters: the same bytes served for a path that cannot
// execute and for the proof. Only the background separates them.
func TestExecutionBaselineRejectsIdenticalBackground(t *testing.T) {
	err := ValidateExecutionBaseline(baselineExecBody, baselineExecBody, "62682")
	if err == nil || !strings.Contains(err.Error(), "baseline equals proof") {
		t.Fatalf("identical background: %v", err)
	}
}

func TestExecutionBaselineAcceptsRealDifferential(t *testing.T) {
	if err := ValidateExecutionBaseline(baselineExecBody, baselineMissBody, "62682"); err != nil {
		t.Fatalf("real differential rejected: %v", err)
	}
}

// The hole this exists for: the agent lifts a number out of the page it is
// looking at and records it as the computed answer.
func TestExecutionBaselineRejectsAnswerPresentInBackground(t *testing.T) {
	control := "HTTP/1.1 200 OK\nbuild 62682\nno route here"
	err := ValidateExecutionBaseline(baselineExecBody, control, "62682")
	if err == nil || !strings.Contains(err.Error(), "answer was in the background") {
		t.Fatalf("answer present in background: %v", err)
	}
}

func TestExecutionBaselineRejectsEmptyBackground(t *testing.T) {
	if err := ValidateExecutionBaseline(baselineExecBody, "   ", "62682"); err == nil {
		t.Fatal("empty background accepted")
	}
}

func TestRecordedBaselineMustMatchBound(t *testing.T) {
	sha := BaselineSHA256(baselineMissBody)
	if err := ValidateRecordedBaseline(sha, baselineMissBody); err != nil {
		t.Fatalf("matching baseline rejected: %v", err)
	}
	if err := ValidateRecordedBaseline("", baselineMissBody); err == nil || !strings.Contains(err.Error(), "no control response recorded") {
		t.Fatalf("missing recorded baseline: %v", err)
	}
	if err := ValidateRecordedBaseline(sha, baselineExecBody); err == nil || !strings.Contains(err.Error(), "baseline mismatch") {
		t.Fatalf("mismatched baseline: %v", err)
	}
}
