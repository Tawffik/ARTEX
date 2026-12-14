package db

import (
	"strings"
	"testing"
)

func TestCanaryInRequestAcceptsEscapedQuery(t *testing.T) {
	req := "GET /exec?cmd=echo+%24%28%28838%2A206%29%29 HTTP/1.1\nHost: fixture.local"
	if err := ValidateCanaryInRequest(req, "echo $((838*206))"); err != nil {
		t.Fatalf("escaped query rejected: %v", err)
	}
}

func TestCanaryInRequestAcceptsBody(t *testing.T) {
	req := "POST /exec HTTP/1.1\nHost: fixture.local\nContent-Length: 19\n\necho $((838*206))"
	if err := ValidateCanaryInRequest(req, "echo $((838*206))"); err != nil {
		t.Fatalf("body rejected: %v", err)
	}
}

// The hole this rule exists for: a static page, a canary the run never sent.
func TestCanaryInRequestRejectsUnsentCanary(t *testing.T) {
	req := "GET /static HTTP/1.1\nHost: fixture.local"
	err := ValidateCanaryInRequest(req, "echo $((337*186))")
	if err == nil || !strings.Contains(err.Error(), "never asked for") {
		t.Fatalf("unsent canary accepted: %v", err)
	}
}

func TestCanaryInRequestRejectsEmptyCanary(t *testing.T) {
	if err := ValidateCanaryInRequest("GET /exec HTTP/1.1", ""); err == nil {
		t.Fatal("empty canary accepted")
	}
}
