package db

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Execution-baseline verification.
//
// ValidateExecutionProofBody proves that a bound response carries an answer the
// request never sent. It does not prove the endpoint computed that answer: the
// canary pair is recorded by the agent, so an agent that reads a number off a
// static page can record that number as the answer and pass.
//
// The evidence that closes this is the control response - what the same host
// returns for a path that cannot execute. This estate arrived at that method
// twice in one evening from different directions: the soft-404 signature in the
// BugBountyCI lane (fetch a path that cannot exist, keep its status, length and
// sha256, and treat a matching response as not found whatever its code says) and
// the canary differential in agent/exec_canary.go (control, reflect, compute,
// clock). The verifier is the third place that needs it, and the only one where
// the claim is judged rather than made.
//
// Rule: an execution finding verifies only when the proof differs from the
// background and the answer is absent from the background. Both fail closed.

const baselineHashPrefix = 12

// BaselineSHA256 is the recorded form of a control response body: what a later
// reader compares against the bound baseline without needing the run.
func BaselineSHA256(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func shortHash(h string) string {
	if len(h) > baselineHashPrefix {
		return h[:baselineHashPrefix]
	}
	return h
}

// ValidateRecordedBaseline checks that the control response the run recorded is
// the one now bound to the finding. A recorded hash with no readable bound
// baseline, or a bound baseline that hashes differently, means the differential
// being claimed was measured against something other than the evidence on file.
func ValidateRecordedBaseline(recordedSHA, baselineBody string) error {
	recorded := strings.ToLower(strings.TrimSpace(recordedSHA))
	if recorded == "" {
		return fmt.Errorf("no control response recorded: an execution finding must record the background it was measured against")
	}
	if strings.TrimSpace(baselineBody) == "" {
		return fmt.Errorf("bound control response is empty")
	}
	if got := BaselineSHA256(baselineBody); got != recorded {
		return fmt.Errorf("baseline mismatch: bound control response hashes to %s, not the recorded %s, so the differential was measured against a different response", shortHash(got), shortHash(recorded))
	}
	return nil
}

// ValidateExecutionBaseline checks a proof body against the background it was
// measured against. Two rules, both structural:
//
//	the bytes must differ   a page that answers the control identically is not
//	                        executing anything, whatever its body says
//	the answer must be new  an answer that also sits in the control came from
//	                        the background, not from a computation
func ValidateExecutionBaseline(proofBody, baselineBody, canaryValue string) error {
	if strings.TrimSpace(baselineBody) == "" {
		return fmt.Errorf("no readable control response: an execution finding must carry the background it was measured against")
	}
	proofHash, baseHash := BaselineSHA256(proofBody), BaselineSHA256(baselineBody)
	if proofHash == baseHash {
		return fmt.Errorf("baseline equals proof: the endpoint answers the same for a path that cannot execute (%s)", shortHash(proofHash))
	}
	value := normalizeExecutionText(canaryValue)
	if value != "" && strings.Contains(normalizeExecutionText(baselineBody), value) {
		return fmt.Errorf("answer was in the background: %q also appears in the control response, so the endpoint did not compute it", canaryValue)
	}
	return nil
}
