package db

import (
	"fmt"
	"net/url"
	"strings"
)

// ValidateCanaryInRequest checks that the canary input a finding records was in
// the request that was actually captured.
//
// The answer check proves the body carries a value, and the baseline check
// proves the value is not part of the background. Neither proves the value was
// ever asked for. A model reading "Build 62682" off a static page can record
// "echo $((337*186))" as what it sent and 62682 as the answer: the page carries
// the number, the control does not, and every rule above passes. The captured
// request is the only artefact that ties the claim to a request the run made.
func ValidateCanaryInRequest(reqText, canarySent string) error {
	sent := normalizeExecutionText(canarySent)
	if sent == "" {
		return fmt.Errorf("no canary input recorded: an execution finding must record what it sent")
	}
	if strings.Contains(normalizeExecutionText(reqText), sent) {
		return nil
	}
	if target, ok := requestTarget(reqText); ok {
		if decoded, err := url.QueryUnescape(target); err == nil && strings.Contains(normalizeExecutionText(decoded), sent) {
			return nil
		}
	}
	return fmt.Errorf("canary input %q is not in the captured request: the answer was never asked for", canarySent)
}

// requestTarget returns the target of the request line: the path and query a
// server saw, before any decoding.
func requestTarget(reqText string) (string, bool) {
	line := reqText
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", false
	}
	return fields[1], true
}
