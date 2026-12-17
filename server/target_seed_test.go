package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestParseTargetRejectsFileCitation: a goal that cites a document is not naming a target. A path
// segment in front of a dotted token, or a file extension on it, means a file - not a host.
func TestParseTargetRejectsFileCitation(t *testing.T) {
	cases := []struct {
		text string
		ok   bool
		host string
	}{
		{"docs/BRIEF.md", false, ""},
		{"see docs/RULES.md for the rules", false, ""},
		{"brief.md", false, ""}, // no path separator, still a file extension
		{"notes.txt", false, ""},
		{"http://127.0.0.1:8065", true, "127.0.0.1"},
		{"http://127.0.0.1:8065/api/v4/system/ping", true, "127.0.0.1"},
		{"https://example.com/some/path", true, "example.com"},
		{"api.example.com", true, "api.example.com"},
	}
	for _, c := range cases {
		_, host, _, ok := parseTarget(c.text)
		if ok != c.ok || (c.ok && host != c.host) {
			t.Fatalf("parseTarget(%q) = (%q, ok=%v), want (%q, ok=%v)", c.text, host, ok, c.host, c.ok)
		}
	}
}

// TestNoUsableTargetMessageNamesWhatItSaw: "no target" is a message someone works around; naming the
// citation is a message that fixes itself.
func TestNoUsableTargetMessageNamesWhatItSaw(t *testing.T) {
	msg := noUsableTargetMessage("work the target; the brief is in docs/BRIEF.md", false)
	if !bytes.Contains([]byte(msg), []byte("docs/BRIEF.md")) {
		t.Fatalf("message does not name the token it saw: %q", msg)
	}
	if !bytes.Contains([]byte(msg), []byte("file citation")) {
		t.Fatalf("message does not say it is a file citation: %q", msg)
	}
}

// TestCreateTaskRefusesGoalWithOnlyAFileCitation: the refusal happens before the task exists, so
// nothing is planned and no asset is created from prose.
func TestCreateTaskRefusesGoalWithOnlyAFileCitation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()

	body, _ := json.Marshal(map[string]string{
		"description": "run 1",
		"goal":        "Follow docs/RUN-1.md. The brief is docs/BRIEF.md.",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("create with a file-citation-only goal: status %d, want 400 (body %s)", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("file citation")) {
		t.Fatalf("refusal does not explain itself: %s", w.Body.String())
	}

	// The same goal with an explicit target is accepted.
	body, _ = json.Marshal(map[string]string{
		"description": "run 1",
		"goal":        "Follow docs/RUN-1.md.",
		"target":      "http://127.0.0.1:8065",
	})
	req = httptest.NewRequest(http.MethodPost, "/api/tasks", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create with an explicit target: status %d, want 201 (body %s)", w.Code, w.Body.String())
	}
}
