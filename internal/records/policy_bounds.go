package records

import (
	"errors"
	"fmt"
	"time"
)

// Retention and grace bounds (PP02, #25). They mirror migration 0011 and are
// enforced at the request, store and persisted-constraint boundaries.
//
// 100 years of retention and 10 years of grace comfortably cover legal
// preservation periods while staying far below the ~292 years a
// time.Duration (int64 nanoseconds) can hold, so seconds*time.Second can
// never overflow.
const (
	MaxRetentionSeconds int64 = 100 * 365 * 24 * 3600
	MaxGraceSeconds     int64 = 10 * 365 * 24 * 3600
)

var (
	// ErrPolicyBounds: a requested policy or computed expiry is outside the
	// supported range. A caller error (HTTP 400); nothing was written.
	ErrPolicyBounds = errors.New("records: retention/grace value outside supported bounds")
	// ErrInvalidObligation: persisted policy or materialized expiry data is
	// invalid. Disposition is blocked (fail closed) until reconciled
	// explicitly; the value is never clamped, truncated or rewritten.
	ErrInvalidObligation = errors.New("records: persisted retention obligation is invalid; reconcile before disposition")
)

// maxExpiry is the latest representable materialized expiry (matches the
// migration's `< 10000-01-01` check).
var maxExpiry = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// expirySaneSQL is the persisted-data validity test for retention_items,
// identical to the retention_items_expiry_sane constraint. Evaluating it in
// SQL also covers 'infinity', which cannot be scanned into a time.Time.
const expirySaneSQL = `(retention_expires_at > recorded_at AND retention_expires_at < '10000-01-01 00:00:00+00'::timestamptz)`

// itemExpiryCol selects the expiry for listings that must keep working (hold
// establishment, recovery) over invalid historical rows: an invalid value
// (including 'infinity', which cannot be scanned into a time.Time) reads as
// NULL, which scanItems surfaces as Item.ExpiryInvalid. The stored value is
// never substituted; every disposal path re-checks expirySaneSQL and blocks.
const itemExpiryCol = `CASE WHEN ` + expirySaneSQL + ` THEN retention_expires_at END AS retention_expires_at`

func validPolicy(retentionSeconds, graceSeconds int64) bool {
	return retentionSeconds >= 1 && retentionSeconds <= MaxRetentionSeconds &&
		graceSeconds >= 0 && graceSeconds <= MaxGraceSeconds
}

// checkedExpiry computes recorded+retention with bounds checks.
func checkedExpiry(recorded time.Time, retentionSeconds int64) (time.Time, error) {
	if retentionSeconds < 1 || retentionSeconds > MaxRetentionSeconds {
		return time.Time{}, fmt.Errorf("%w: retention_seconds %d", ErrPolicyBounds, retentionSeconds)
	}
	exp := recorded.Add(time.Duration(retentionSeconds) * time.Second)
	if !exp.After(recorded) || exp.After(maxExpiry) {
		return time.Time{}, fmt.Errorf("%w: expiry not representable", ErrPolicyBounds)
	}
	return exp, nil
}

// graceDuration converts validated grace seconds to a Duration.
func graceDuration(graceSeconds int64) (time.Duration, error) {
	if graceSeconds < 0 || graceSeconds > MaxGraceSeconds {
		return 0, fmt.Errorf("%w: grace_seconds %d", ErrPolicyBounds, graceSeconds)
	}
	return time.Duration(graceSeconds) * time.Second, nil
}
