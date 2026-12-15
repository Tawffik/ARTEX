package db

import (
	"fmt"
	"strings"
)

// SetFindingCVSS records the CVSS v3.1 base vector a finding's severity is derived from, the score
// that vector computes to, and the band of that score.
//
// All three go in one statement together with severity, and severity is written FROM the band, not
// beside it: a row cannot end up holding a band and a severity that disagree, because there is only
// one value in the statement. A score without its vector could not be re-checked later, and a band
// without its score is the adjective the vector replaces.
//
// The arithmetic itself lives in the estate gate (scripts/cvss.py), which is the single
// implementation: ARTEX stores what the gate computed rather than scoring a second time in Go, so
// there is no way for the stored score and the checked score to drift apart.
func (d *DB) SetFindingCVSS(findingID int64, vector, band string, score float64) error {
	if strings.TrimSpace(vector) == "" {
		return fmt.Errorf("cvss: empty vector")
	}
	switch band {
	case "none", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("invalid cvss band %q", band)
	}
	if score < 0 || score > 10 {
		return fmt.Errorf("cvss score %.1f outside 0-10", score)
	}
	res, err := d.Exec(`UPDATE findings SET cvss_vector=$2, cvss_score=$3, cvss_band=$4, severity=$4 WHERE id=$1`,
		findingID, vector, score, band)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}
