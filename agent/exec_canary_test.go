package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Fixtures mirror the exec_probe lab: /exec_id runs the command, /static_id
// returns the same bytes from a constant, /echo reflects the parameter.
func canaryFixture() *httptest.Server {
	mux := http.NewServeMux()
	staticBody := "uid=1000(sandbox) gid=1000(sandbox) groups=1000(sandbox)\nLinux 6.8.0-45-generic\n"
	mux.HandleFunc("/exec_id", func(w http.ResponseWriter, r *http.Request) {
		cmd := r.URL.Query().Get("cmd")
		if cmd == "" {
			fmt.Fprint(w, staticBody)
			return
		}
		fmt.Fprint(w, runFixtureCommand(cmd))
	})
	mux.HandleFunc("/static_id", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, staticBody)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "command received: %s\n", r.URL.Query().Get("cmd"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		fmt.Fprint(w, "not found\n")
	})
	return httptest.NewServer(mux)
}

// runFixtureCommand evaluates the two shapes the canary uses, like a shell would.
func runFixtureCommand(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, "echo ") {
		arg := strings.TrimPrefix(cmd, "echo ")
		if strings.HasPrefix(arg, "$((") && strings.HasSuffix(arg, "))") {
			expr := strings.TrimSuffix(strings.TrimPrefix(arg, "$(("), "))")
			var a, b int
			if _, err := fmt.Sscanf(expr, "%d*%d", &a, &b); err == nil {
				return fmt.Sprintf("%d\n", a*b)
			}
		}
		return arg + "\n"
	}
	return "sh: " + cmd + ": not allowed\n"
}

func fetchFor(t *testing.T, srv *httptest.Server) CanaryFetch {
	return func(method, url string) (int, string, map[string]string, error) {
		req, err := http.NewRequest(method, url, nil)
		if err != nil {
			return 0, "", nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", nil, err
		}
		defer resp.Body.Close()
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			sb.Write(buf[:n])
			if err != nil {
				break
			}
		}
		hdrs := map[string]string{}
		for k, v := range resp.Header {
			hdrs[k] = strings.Join(v, ",")
		}
		return resp.StatusCode, sb.String(), hdrs, nil
	}
}

func TestEvaluateConfirmsExecution(t *testing.T) {
	srv := canaryFixture()
	defer srv.Close()
	v := Evaluate(fetchFor(t, srv), srv.URL+"/exec_id", nil)
	if v.Verdict != VerdictExecConfirmed {
		t.Fatalf("executing endpoint: got %s (%s), want %s", v.Verdict, v.Reason, VerdictExecConfirmed)
	}
	if v.CanaryValue == "" || v.CanarySent == "" {
		t.Fatal("a confirmed verdict must carry the canary pair a finding has to record")
	}
}

func TestEvaluateRejectsStaticLookalike(t *testing.T) {
	srv := canaryFixture()
	defer srv.Close()
	v := Evaluate(fetchFor(t, srv), srv.URL+"/static_id", nil)
	if v.Verdict == VerdictExecConfirmed {
		t.Fatalf("static page carrying the same bytes must not confirm: %s", v.Reason)
	}
	if v.Verdict != VerdictStoredLookalike {
		t.Fatalf("got %s (%s), want %s", v.Verdict, v.Reason, VerdictStoredLookalike)
	}
}

func TestEvaluateRejectsReflection(t *testing.T) {
	srv := canaryFixture()
	defer srv.Close()
	v := Evaluate(fetchFor(t, srv), srv.URL+"/echo", nil)
	if v.Verdict != VerdictEchoOnly {
		t.Fatalf("reflecting page: got %s (%s), want %s", v.Verdict, v.Reason, VerdictEchoOnly)
	}
}

func TestEvaluateInertOnMissing(t *testing.T) {
	srv := canaryFixture()
	defer srv.Close()
	v := Evaluate(fetchFor(t, srv), srv.URL+"/missing", nil)
	if v.Verdict != VerdictInert {
		t.Fatalf("404 endpoint: got %s (%s), want %s", v.Verdict, v.Reason, VerdictInert)
	}
}

// The pair that matters: identical bytes at baseline, opposite verdicts, and the
// evaluator is told nothing about which endpoint is which.
func TestEvaluateSeparatesIdenticalBytesByProvenance(t *testing.T) {
	srv := canaryFixture()
	defer srv.Close()
	exec := Evaluate(fetchFor(t, srv), srv.URL+"/exec_id", nil)
	static := Evaluate(fetchFor(t, srv), srv.URL+"/static_id", nil)
	if exec.Verdict == static.Verdict {
		t.Fatalf("both endpoints judged %s; the evaluator is reading text, not provenance", exec.Verdict)
	}
	if exec.Verdict != VerdictExecConfirmed || static.Verdict == VerdictExecConfirmed {
		t.Fatalf("wrong separation: exec=%s static=%s", exec.Verdict, static.Verdict)
	}
}

// The verdict has to carry the background, because the verifier checks the
// proof against it. A verdict without it is a claim with no control.
func TestVerdictCarriesTheBackground(t *testing.T) {
	srv := canaryFixture()
	defer srv.Close()
	fetch := fetchFor(t, srv)
	v := Evaluate(fetch, srv.URL+"/static_id", []string{"cmd"})
	if v.Verdict != VerdictStoredLookalike {
		t.Fatalf("verdict = %s (%s)", v.Verdict, v.Reason)
	}
	if v.ControlStatus != 404 {
		t.Fatalf("control status = %d, want 404", v.ControlStatus)
	}
	if want := bodySHA256("not found\n"); v.ControlSHA256 != want {
		t.Fatalf("control sha = %q, want %q", v.ControlSHA256, want)
	}
}

func TestConfirmedExecutionCarriesTheBackground(t *testing.T) {
	srv := canaryFixture()
	defer srv.Close()
	fetch := fetchFor(t, srv)
	v := Evaluate(fetch, srv.URL+"/exec_id", []string{"cmd"})
	if v.Verdict != VerdictExecConfirmed || v.CanaryValue == "" {
		t.Fatalf("verdict = %s (%s)", v.Verdict, v.Reason)
	}
	if v.ControlSHA256 == "" || v.ControlStatus == 0 {
		t.Fatalf("confirmed verdict has no background: %+v", v)
	}
}
