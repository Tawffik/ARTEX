package agent

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// MinDiscoveryWordlistEntries is the legacy floor, used only when the run does not
// say how large the list it walked actually was. A constant floor is right for
// exactly one list: on a tree whose only bundled list has 126 entries, 50 entries
// is 40% of it, and a run could declare the route space exhausted after walking
// less than half of the one list it had. The floor is therefore relative to the
// available list whenever the run reports it.
const MinDiscoveryWordlistEntries = 50

// MinDiscoveryWordlistCoverage is the fraction of the available list that must be
// walked before criterion (a) is satisfied. It never demands more entries than the
// list contains: a host whose list has four entries is satisfied by four, because
// asking for more than exists would block honest work on a small surface.
const MinDiscoveryWordlistCoverage = 0.9

// DiscoveryWordlistRun captures criterion (a): at least one curated/real
// wordlist run (such as skills/api-recon/wordlists/api.txt).
type DiscoveryWordlistRun struct {
	Wordlist      string `json:"wordlist"`
	EntriesTested int    `json:"entries_tested"`
	// EntriesAvailable is the size of the list that was walked. Zero means the run
	// did not say, in which case the legacy constant floor applies.
	EntriesAvailable int      `json:"entries_available,omitempty"`
	Discovered       []string `json:"discovered,omitempty"`
}

// RequiredEntries is how many entries criterion (a) demands for this run: the
// coverage fraction of the available list, never more than the list holds, and the
// legacy constant when the available size is unknown.
func (r DiscoveryWordlistRun) RequiredEntries() int {
	if r.EntriesAvailable <= 0 {
		return MinDiscoveryWordlistEntries
	}
	need := int(math.Ceil(float64(r.EntriesAvailable) * MinDiscoveryWordlistCoverage))
	if need > r.EntriesAvailable {
		need = r.EntriesAvailable
	}
	if need < 1 {
		need = 1
	}
	return need
}

// Record renders the evidence for the exhaustion claim: which list, how much of it,
// and how much was walked. "Exhausted: true" with no denominator is the thing this
// replaces.
func (r DiscoveryWordlistRun) Record() string {
	list := strings.TrimSpace(r.Wordlist)
	if list == "" {
		list = "(none named)"
	}
	avail := "unknown"
	coverage := "unknown"
	if r.EntriesAvailable > 0 {
		avail = fmt.Sprintf("%d", r.EntriesAvailable)
		coverage = fmt.Sprintf("%.0f%%", 100*float64(r.EntriesTested)/float64(r.EntriesAvailable))
	}
	return fmt.Sprintf("list=%s available=%s tested=%d required=%d coverage=%s discovered=%d",
		list, avail, r.EntriesTested, r.RequiredEntries(), coverage, len(r.Discovered))
}

// DiscoveryArtifact captures the 5 mandatory quality checks before a route space
// may be declared exhausted. A shallow 404 on N root nouns is never sufficient.
type DiscoveryArtifact struct {
	WordlistRun          DiscoveryWordlistRun `json:"wordlist_run"`            // (a) real wordlist run
	NestedPaths          []string             `json:"nested_paths"`            // (b) nested path discovery under discovered routes
	ParametersTested     []string             `json:"parameters_tested"`       // (c) parameter discovery
	MethodMatrix         []string             `json:"method_matrix"`           // (d) HTTP method matrix (GET/POST/PUT/PATCH/DELETE/OPTIONS)
	StaticDocsJSReviewed []string             `json:"static_docs_js_reviewed"` // (e) static docs/JS review
}

func (a DiscoveryArtifact) MissingChecks() []string {
	var missing []string
	if strings.TrimSpace(a.WordlistRun.Wordlist) == "" || a.WordlistRun.EntriesTested < a.WordlistRun.RequiredEntries() {
		missing = append(missing, fmt.Sprintf(
			"(a) wordlist_run with non-empty wordlist (e.g. /opt/wordlists/api.txt) and entries_tested >= %d (available=%d): %s",
			a.WordlistRun.RequiredEntries(), a.WordlistRun.EntriesAvailable, a.WordlistRun.Record()))
	}
	if len(nonEmptyTrimmed(a.NestedPaths)) == 0 {
		missing = append(missing, "(b) nested_paths under discovered routes")
	}
	if len(nonEmptyTrimmed(a.ParametersTested)) == 0 {
		missing = append(missing, "(c) parameters_tested (parameter discovery)")
	}
	if len(nonEmptyTrimmed(a.MethodMatrix)) == 0 {
		missing = append(missing, "(d) method_matrix (HTTP method matrix)")
	}
	if len(nonEmptyTrimmed(a.StaticDocsJSReviewed)) == 0 {
		missing = append(missing, "(e) static_docs_js_reviewed (static docs/JS review)")
	}
	return missing
}

func nonEmptyTrimmed(items []string) []string {
	out := make([]string, 0, len(items))
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (a DiscoveryArtifact) CompactSummary() string {
	return fmt.Sprintf("wordlist=%s(%d) nested=%d params=%d methods=%s docs_js=%d",
		strings.TrimSpace(a.WordlistRun.Wordlist),
		a.WordlistRun.EntriesTested,
		len(nonEmptyTrimmed(a.NestedPaths)),
		len(nonEmptyTrimmed(a.ParametersTested)),
		strings.Join(nonEmptyTrimmed(a.MethodMatrix), ","),
		len(nonEmptyTrimmed(a.StaticDocsJSReviewed)),
	)
}

var (
	routeExhaustionClaimRe = regexp.MustCompile(`(?i)\b(route(?:\s+space)?\s+exhaust(?:ed|ion)?|exhaust(?:ed|ion)\s+(?:all\s+)?routes|no\s+(?:more\s+)?(?:api\s+)?routes|endpoint(?:\s+space)?\s+exhaust(?:ed|ion)?|(?:all|404)\s+(?:on\s+)?\d+\s+root\s+nouns?|wordlist\s+exhaust(?:ed|ion)?|surface\s+exhaust(?:ed|ion)?)\b`)
	dottedHostTokenRe      = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
)

func isRouteExhaustionClaim(text string) bool {
	return routeExhaustionClaimRe.MatchString(text)
}

func isRouteDiscoveryRiskArea(riskArea string) bool {
	r := strings.ToLower(strings.TrimSpace(riskArea))
	switch r {
	case "route_discovery", "api_routes", "routes", "endpoints", "surface_discovery", "route_enumeration", "endpoint_enumeration":
		return true
	default:
		return strings.Contains(r, "route_discovery") || strings.Contains(r, "endpoint_discovery") || strings.Contains(r, "surface_discovery")
	}
}

func normalizeDiscoverySurfaceHost(surface string) string {
	s := strings.TrimSpace(strings.ToLower(surface))
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.IndexByte(s, ']'); end > 0 {
			return s[1:end]
		}
	}
	if strings.Count(s, ":") == 1 {
		s, _, _ = strings.Cut(s, ":")
	}
	return strings.TrimSuffix(s, ".")
}

func isLikelyNonHostFilename(tok string) bool {
	for _, ext := range []string{
		".txt", ".js", ".mjs", ".ts", ".json", ".yaml", ".yml", ".xml",
		".html", ".htm", ".css", ".png", ".jpg", ".svg", ".go", ".py",
		".sh", ".md", ".csv", ".log", ".pdf",
	} {
		if strings.HasSuffix(tok, ext) {
			return true
		}
	}
	return false
}

func extractDiscoveryClaimHosts(text string) []string {
	seen := map[string]bool{}
	var hosts []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, raw := range probeURLRe.FindAllString(text, 16) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:'")`)); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	for _, m := range dottedHostTokenRe.FindAllStringSubmatch(text, 16) {
		if len(m) == 2 {
			tok := strings.ToLower(m[1])
			if !isLikelyNonHostFilename(tok) {
				add(tok)
			}
		}
	}
	return hosts
}

type storedDiscoveryCoverage struct {
	surface string
	host    string
	art     DiscoveryArtifact
}

func decodeDiscoveryCoverageNode(n *db.Node) (storedDiscoveryCoverage, bool) {
	if n == nil || n.Kind != db.KindFact {
		return storedDiscoveryCoverage{}, false
	}
	var p struct {
		Subtype  string             `json:"subtype"`
		Surface  string             `json:"surface"`
		Host     string             `json:"host"`
		Artifact *DiscoveryArtifact `json:"artifact"`
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeDiscoveryCoverage || p.Artifact == nil {
		return storedDiscoveryCoverage{}, false
	}
	host := strings.ToLower(strings.TrimSpace(p.Host))
	if host == "" {
		host = normalizeDiscoverySurfaceHost(p.Surface)
	}
	return storedDiscoveryCoverage{
		surface: strings.ToLower(strings.TrimSpace(p.Surface)),
		host:    host,
		art:     *p.Artifact,
	}, true
}

func hasCompleteDiscoveryCoverageForClaim(ts *db.ExplorationStore, claimText string) bool {
	if ts == nil {
		return false
	}
	nodes, err := ts.ListByKind(db.KindFact, 500)
	if err != nil {
		return false
	}
	var complete []storedDiscoveryCoverage
	for _, n := range nodes {
		if sc, ok := decodeDiscoveryCoverageNode(n); ok && len(sc.art.MissingChecks()) == 0 {
			complete = append(complete, sc)
		}
	}
	if len(complete) == 0 {
		return false
	}

	claimHosts := extractDiscoveryClaimHosts(claimText)
	if len(claimHosts) == 0 {
		desc, goal, _ := ts.Root()
		claimHosts = extractDiscoveryClaimHosts(desc + " " + goal)
	}
	if len(claimHosts) == 0 {
		return true
	}

	claimLower := strings.ToLower(strings.TrimSpace(claimText))
	for _, targetHost := range claimHosts {
		var matched bool
		for _, sc := range complete {
			if sc.host != "" && sc.host == targetHost {
				matched = true
				break
			}
			if sc.surface != "" && (sc.surface == targetHost || strings.Contains(claimLower, sc.surface)) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func recordDiscoveryCoverageFact(ts *db.ExplorationStore, intentID int64, surface string, art DiscoveryArtifact) (int64, error) {
	if ts == nil {
		return 0, nil
	}
	host := normalizeDiscoverySurfaceHost(surface)
	payload := map[string]any{
		"subtype":    db.FactSubtypeDiscoveryCoverage,
		"surface":    surface,
		"host":       host,
		"artifact":   art,
		"summary":    fmt.Sprintf("Discovery quality coverage complete for %s (%s)", surface, art.CompactSummary()),
		"source":     "tool_output",
		"confidence": "observed",
		"evidence":   art.CompactSummary(),
	}
	id, err := ts.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil)
	if err != nil {
		return 0, err
	}
	if intentID > 0 {
		_ = ts.Link(intentID, db.RelYields, id)
	}
	return id, nil
}

func missingDiscoveryCoverageError(ts *db.ExplorationStore) error {
	return missingDiscoveryCoverageErrorForClaim(ts, "")
}

func missingDiscoveryCoverageErrorForClaim(ts *db.ExplorationStore, claimText string) error {
	if hasCompleteDiscoveryCoverageForClaim(ts, claimText) {
		return nil
	}
	hosts := extractDiscoveryClaimHosts(claimText)
	scopeNote := ""
	if len(hosts) > 0 {
		scopeNote = fmt.Sprintf(" matching target host/surface %s", strings.Join(hosts, ", "))
	}
	return fmt.Errorf("route space cannot be declared exhausted without a complete record_coverage discovery_artifact%s covering all 5 checks: (a) wordlist_run (e.g. skills/api-recon/wordlists/api.txt, entries_tested >= %d), (b) nested_paths under discovered routes, (c) parameters_tested, (d) method_matrix, (e) static_docs_js_reviewed; a shallow 404 on root nouns is not exhaustive", scopeNote, MinDiscoveryWordlistEntries)
}
