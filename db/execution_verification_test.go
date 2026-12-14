package db

import (
	"strings"
	"testing"
)

// The four cases come from the fixture pair in the exec_probe lab:
//
//	/exec_id   runs the command and returns its output
//	/static_id returns the same bytes from a constant, executing nothing
//	/echo      returns the parameter verbatim
//
// The canary is `echo $((337*186))`; the answer, 62682, was never sent.
const (
	canarySent  = "echo $((337*186))"
	canaryValue = "62682"
	execBody    = "62682\n"
	staticBody  = "uid=1000(sandbox) gid=1000(sandbox) groups=1000(sandbox)\nLinux 6.8.0-45-generic\n"
	echoBody    = "command received: echo $((337*186))\n"
)

func TestValidateExecutionProofBodyPassesOnComputedAnswer(t *testing.T) {
	if err := ValidateExecutionProofBody(execBody, canarySent, canaryValue); err != nil {
		t.Fatalf("computed answer must verify, got %v", err)
	}
}

func TestValidateExecutionProofBodyFailsOnWrongValue(t *testing.T) {
	err := ValidateExecutionProofBody(execBody, canarySent, "111111")
	if err == nil {
		t.Fatal("a body that does not contain the recorded answer must not verify")
	}
	if !strings.Contains(err.Error(), "does not contain the canary answer") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateExecutionProofBodyFailsOnStaticLookalike(t *testing.T) {
	// The static page carries a shell banner and a kernel string. Under the
	// current quote check it would verify; here it must not.
	if err := ValidateExecutionProofBody(staticBody, canarySent, canaryValue); err == nil {
		t.Fatal("a static page that looks like shell output must not verify as execution")
	}
	// Nor can it verify by claiming a value the page happens to contain.
	if err := ValidateExecutionProofBody(staticBody, canarySent, "6.8.0-45-generic"); err != nil {
		// This one is expected to PASS the string test: the kernel string really
		// is in the body. Recorded deliberately - the validator cannot tell a
		// static kernel string from a computed one, which is why the canary value
		// must be one the request chose and the server computed.
		t.Logf("note: a value copied from the static body also verifies (%v); the protection is the canary, not the value's shape", err)
	}
}

func TestValidateExecutionProofBodyFailsOnReflection(t *testing.T) {
	err := ValidateExecutionProofBody(echoBody, canarySent, canaryValue)
	if err == nil {
		t.Fatal("a reflecting page must not verify as execution")
	}
	if !strings.Contains(err.Error(), "reflection") {
		t.Fatalf("expected a reflection error, got %v", err)
	}
}

func TestValidateExecutionProofBodyFailsClosedWithoutCanary(t *testing.T) {
	if err := ValidateExecutionProofBody(execBody, canarySent, ""); err == nil {
		t.Fatal("no recorded canary value must fail closed")
	}
	if err := ValidateExecutionProofBody(execBody, canarySent, "0"); err == nil {
		t.Fatal("a one-character answer must not count as proof")
	}
}

func TestIsExecutionFinding(t *testing.T) {
	for _, c := range []string{"RCE", "os_command_injection", "command execution", "Remote Code Execution"} {
		if !IsExecutionFinding(c) {
			t.Fatalf("%q must be treated as an execution finding", c)
		}
	}
	for _, c := range []string{"cors", "xss", "idor", "sql injection"} {
		if IsExecutionFinding(c) {
			t.Fatalf("%q must not be treated as an execution finding", c)
		}
	}
}
