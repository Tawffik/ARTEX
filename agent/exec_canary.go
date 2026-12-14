package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Execution canary: the primitive behind an execution finding.
//
// A response that looks like shell output proves nothing on its own - a static
// page can return the same bytes. The only evidence that separates the two is a
// value the server had to compute from input the request chose and never
// supplied the answer to. This evaluates four probes against one endpoint:
//
//	control  a sibling path that cannot exist (the "nothing here" baseline)
//	reflect  <param>=echo <random nonce>   a reflecting page returns it
//	compute  <param>=echo $((A*B))         only a shell returns A*B, never the expression
//	clock    <param>=date +%s              only a shell returns a fresh epoch
//
// The result carries the canary pair that a finding must record, so the
// validator (db.ValidateExecutionProofBody) can check the answer later instead
// of trusting a quote that happens to sit in the body.

// CanaryFetch performs one request. Implementations supply their own transport
// and auth; the evaluator never touches the network itself.
type CanaryFetch func(method, url string) (status int, body string, headers map[string]string, err error)

// CanaryVerdict is the outcome of the differential.
//
// ControlStatus and ControlSHA256 are the background the verdict was measured
// against: what the sibling path that cannot exist returned, and the sha256 of
// its body. A finding has to record that hash and bind that response, because
// the verifier's job is to check the proof differs from the background - and it
// cannot do that from the claimant's word alone.
type CanaryVerdict struct {
	Verdict       string `json:"verdict"`
	Reason        string `json:"reason"`
	Param         string `json:"param,omitempty"`
	CanarySent    string `json:"canary_sent,omitempty"`
	CanaryValue   string `json:"canary_value,omitempty"`
	ControlStatus int    `json:"control_status,omitempty"`
	ControlSHA256 string `json:"control_sha256,omitempty"`
}

// bodySHA256 is the recorded form of a control body, the same digest the
// verifier recomputes from the bound baseline (db.BaselineSHA256).
func bodySHA256(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

const (
	VerdictExecConfirmed   = "EXEC_CONFIRMED"
	VerdictEchoOnly        = "ECHO_ONLY"
	VerdictStoredLookalike = "STORED_LOOKALIKE"
	VerdictInert           = "INERT"
	VerdictInconclusive    = "INCONCLUSIVE"
	VerdictUnknown         = "UNKNOWN"
)

var (
	shellishPatterns = []*regexp.Regexp{
		regexp.MustCompile(`uid=\d+\([^)]+\)\s+gid=\d+`),
		regexp.MustCompile(`Linux \d+\.\d+\.\d+`),
		regexp.MustCompile(`(?m)^root$`),
	}
	epochPattern = regexp.MustCompile(`\b1\d{9}\b`)
)

// DefaultCanaryParams are the parameter names the sweep tries, in order.
var DefaultCanaryParams = []string{"cmd", "command", "c", "exec", "run", "q", "input"}

func randInt(min, max int64) int64 {
	n, err := rand.Int(rand.Reader, big.NewInt(max-min+1))
	if err != nil {
		return min
	}
	return min + n.Int64()
}

func randNonce() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return "ZT" + hex.EncodeToString(b)
}

func shellish(body string) bool {
	for _, re := range shellishPatterns {
		if re.MatchString(body) {
			return true
		}
	}
	return false
}

func carries(body string, headers map[string]string, needle string) bool {
	if needle == "" {
		return false
	}
	if strings.Contains(body, needle) {
		return true
	}
	for _, v := range headers {
		if strings.Contains(v, needle) {
			return true
		}
	}
	return false
}

// Evaluate runs the differential against one endpoint. target must be an
// absolute URL the caller is authorised to test.
func Evaluate(fetch CanaryFetch, target string, params []string) CanaryVerdict {
	if len(params) == 0 {
		params = DefaultCanaryParams
	}
	a, b := randInt(101, 999), randInt(101, 999)
	product := fmt.Sprintf("%d", a*b)
	nonce := randNonce()
	now := time.Now().Unix()

	controlURL := strings.TrimRight(target, "/") + "-zt-not-a-path-" + fmt.Sprint(randInt(1000, 9999))
	cStatus, cBody, cHeaders, cErr := fetch("GET", controlURL)
	if cErr != nil {
		return CanaryVerdict{Verdict: VerdictInconclusive, Reason: "control request failed: " + cErr.Error()}
	}
	// Everything below is measured against this background, so every verdict
	// carries it. A verdict without a background is a claim without evidence.
	v := CanaryVerdict{ControlStatus: cStatus, ControlSHA256: bodySHA256(cBody)}

	bStatus, bBody, bHeaders, bErr := fetch("GET", target)
	if bErr != nil {
		v.Verdict, v.Reason = VerdictInconclusive, "baseline request failed: "+bErr.Error()
		return v
	}
	_ = cHeaders

	baseFingerprint := bBody + fmt.Sprint(bHeaders)

	chosen := ""
	var rStatus int
	var rBody string
	var rHeaders map[string]string
	for _, p := range params {
		u := target + sep(target) + p + "=" + urlEncode("echo "+nonce)
		st, bd, hd, err := fetch("GET", u)
		if err != nil {
			continue
		}
		if bd+fmt.Sprint(hd) != baseFingerprint || st != bStatus {
			chosen, rStatus, rBody, rHeaders = p, st, bd, hd
			break
		}
	}
	if chosen == "" {
		if shellish(bBody) {
			v.Verdict = VerdictStoredLookalike
			v.Reason = "shell-looking text with no value that depends on this request - a stored page"
			return v
		}
		if (cStatus == 401 || cStatus == 403 || cStatus == 404) && cBody == bBody {
			v.Verdict = VerdictInert
			v.Reason = fmt.Sprintf("answers exactly like the path that cannot exist (%d)", cStatus)
			return v
		}
		v.Verdict, v.Reason = VerdictUnknown, "no candidate parameter changed the answer"
		return v
	}
	_ = rStatus
	// the decisive probe: an expression whose answer we never send
	computeURL := target + sep(target) + chosen + "=" + urlEncode(fmt.Sprintf("echo $((%d*%d))", a, b))
	_, pBody, pHeaders, pErr := fetch("GET", computeURL)
	if pErr == nil && carries(pBody, pHeaders, product) {
		v.Verdict, v.Param = VerdictExecConfirmed, chosen
		v.CanarySent = fmt.Sprintf("echo $((%d*%d))", a, b)
		v.CanaryValue = product
		v.Reason = fmt.Sprintf("the answer contains %s, the product of %d*%d, which was never sent", product, a, b)
		return v
	}

	// freshness
	cURL := target + sep(target) + chosen + "=" + urlEncode("date +%s")
	_, ckBody, ckHeaders, ckErr := fetch("GET", cURL)
	if ckErr == nil {
		for _, m := range epochPattern.FindAllString(ckBody+" "+fmt.Sprint(ckHeaders), -1) {
			var e int64
			fmt.Sscan(m, &e)
			if e > now-120 && e < now+120 {
				v.Verdict, v.Param = VerdictExecConfirmed, chosen
				v.CanarySent = "date +%s"
				v.CanaryValue = m
				v.Reason = "the answer contains an epoch within 120 s of local time"
				return v
			}
		}
	}

	if carries(rBody, rHeaders, nonce) {
		v.Verdict, v.Param = VerdictEchoOnly, chosen
		v.Reason = "the answer returns our input verbatim and nothing computed - reflection, not execution"
		return v
	}
	if shellish(rBody) || shellish(bBody) {
		v.Verdict, v.Param = VerdictStoredLookalike, chosen
		v.Reason = "shell-looking text with no value that depends on this request - a stored page"
		return v
	}
	v.Verdict, v.Param = VerdictUnknown, chosen
	v.Reason = "answers differently from the control but proves nothing"
	return v
}

func sep(target string) string {
	if strings.Contains(target, "?") {
		return "&"
	}
	return "?"
}

func urlEncode(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == '~':
			sb.WriteRune(r)
		default:
			for _, b := range []byte(string(r)) {
				sb.WriteString(fmt.Sprintf("%%%02X", b))
			}
		}
	}
	return sb.String()
}
