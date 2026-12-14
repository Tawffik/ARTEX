package agent

import (
	"strings"
	"testing"
)

// The floor is relative to the list the run actually walked, never a constant that
// happens to suit one list.
func TestRequiredEntriesIsRelativeToTheList(t *testing.T) {
	cases := []struct {
		name      string
		available int
		tested    int
		wantNeed  int
		wantPass  bool
	}{
		{"126-entry list, 50 walked (the old floor)", 126, 50, 114, false},
		{"126-entry list, fully walked", 126, 126, 114, true},
		{"4-entry list, all 4 walked", 4, 4, 4, true},
		{"4-entry list, 2 walked", 4, 2, 4, false},
		{"unknown size falls back to the legacy floor", 0, 50, MinDiscoveryWordlistEntries, true},
		{"unknown size below the legacy floor", 0, 10, MinDiscoveryWordlistEntries, false},
	}
	for _, c := range cases {
		run := DiscoveryWordlistRun{Wordlist: "skills/api-recon/wordlists/api.txt",
			EntriesTested: c.tested, EntriesAvailable: c.available}
		if got := run.RequiredEntries(); got != c.wantNeed {
			t.Fatalf("%s: RequiredEntries = %d, want %d", c.name, got, c.wantNeed)
		}
		artifact := DiscoveryArtifact{WordlistRun: run, NestedPaths: []string{"/a"},
			ParametersTested: []string{"q"}, MethodMatrix: []string{"GET"},
			StaticDocsJSReviewed: []string{"index.js"}}
		missing := artifact.MissingChecks()
		passed := len(missing) == 0
		if passed != c.wantPass {
			t.Fatalf("%s: passed = %v (missing %v), want %v", c.name, passed, missing, c.wantPass)
		}
	}
}

// The claim has to carry its evidence: which list, how much of it, how much walked.
func TestRecordCarriesTheDenominator(t *testing.T) {
	run := DiscoveryWordlistRun{Wordlist: "skills/api-recon/wordlists/api.txt",
		EntriesTested: 50, EntriesAvailable: 126, Discovered: []string{"/api", "/docs"}}
	rec := run.Record()
	for _, want := range []string{"list=skills/api-recon/wordlists/api.txt", "available=126", "tested=50", "coverage=40%", "discovered=2"} {
		if !strings.Contains(rec, want) {
			t.Fatalf("record %q missing %q", rec, want)
		}
	}
	if strings.Contains(run.Record(), "exhausted") {
		t.Fatal("the record must not assert exhaustion; it states what was walked")
	}
}
