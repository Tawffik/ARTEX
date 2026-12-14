package db

import (
	"fmt"
	"strings"
)

// Execution-proof verification.
//
// The problem this exists for: a finding that claims command execution is
// currently verified by binding a captured response and quoting a line out of
// it. A page that always returns a shell banner satisfies that test without
// executing anything, so the gate certifies a stored lookalike.
//
// The only evidence that separates the two is a value the server had to compute
// from input the request chose and never supplied the answer to. That value is
// recorded at report time (canary sent, value returned) and checked here against
// the bound body.
//
// This validator fails closed: absent or unusable canary data means the finding
// stays unverified, exactly as ValidateCORSProofHeads fails closed when a CORS
// proof has no Access-Control-Allow-Origin.

// minExecutionCanaryValueRunes keeps a one-character answer ("0", "1") from
// counting as proof: it can appear in any body by accident.
const minExecutionCanaryValueRunes = 3

// IsExecutionFinding reports whether vulnClass identifies a command-execution
// finding. Mirrors IsCORSFinding: class tokens, not task categories.
func IsExecutionFinding(vulnClass string) bool {
	tokens := map[string]bool{}
	for _, token := range strings.FieldsFunc(strings.ToLower(strings.TrimSpace(vulnClass)), func(r rune) bool {
		return r < 'a' || r > 'z'
	}) {
		tokens[token] = true
	}
	// "rce" is matched as a whole token, never as a substring. As a substring it
	// hides inside "resource" and "source", so strings.Contains(vulnClass, "rce")
	// would classify half the estate as code execution. This is the same class of
	// bug as a negation rule that inverts meaning ("not vulnerable" matching
	// "vulnerable"): a match that fabricates or inverts the answer. If you are
	// tempted to simplify this to Contains, those two words are the reason not to.
	if tokens["rce"] {
		return true
	}
	if tokens["command"] && (tokens["injection"] || tokens["execution"]) {
		return true
	}
	if tokens["code"] && tokens["execution"] {
		return true
	}
	if tokens["shell"] && tokens["injection"] {
		return true
	}
	return false
}

// ValidateExecutionProofBody checks that the bound response body carries the
// answer the canary asked for, and not merely the canary that was sent.
//
//	canarySent  the exact input sent to the endpoint, e.g. `echo $((337*186))`
//	canaryValue the answer that was never sent, e.g. `62682`
//	body        the bound proof/verification response body
func ValidateExecutionProofBody(body, canarySent, canaryValue string) error {
	value := normalizeExecutionText(canaryValue)
	if value == "" {
		return fmt.Errorf("no canary value recorded: an execution finding must record the answer that was never sent")
	}
	if len([]rune(value)) < minExecutionCanaryValueRunes {
		return fmt.Errorf("canary value %q is too short to be proof", canaryValue)
	}
	sent := normalizeExecutionText(canarySent)
	normBody := normalizeExecutionText(body)

	if strings.Contains(normBody, value) {
		return nil
	}
	if sent != "" && strings.Contains(normBody, sent) {
		return fmt.Errorf("response returns the canary input, not a computed answer: reflection, not execution")
	}
	return fmt.Errorf("response does not contain the canary answer %q: nothing shows the server computed it", canaryValue)
}

// normalizeExecutionText collapses runs of whitespace and trims, so a body that
// wraps or indents the answer still matches. It deliberately does not strip or
// rewrite characters: the answer must appear as it was returned.
func normalizeExecutionText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
