//go:build pp09feas

package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// newLoopbackTransport returns the REAL production s3transport.Client talking
// to a disposable loopback HTTP fixture. Keys beginning "slow" never answer
// until the client gives up; "fail" answers 500 immediately; "ok" answers with
// an exact version and COMPLIANCE retention. Nothing here touches production
// error semantics.
func newLoopbackTransport(t *testing.T) *s3transport.Client {
	t.Helper()
	var slowSeen atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("versionId") != "v1" || !strings.HasPrefix(r.URL.Path, "/pp09bucket/") {
			t.Errorf("expected exact-version GET for v1: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/pp09bucket/")
		switch {
		case strings.HasPrefix(key, "slow"):
			slowSeen.Store(true)
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		case strings.HasPrefix(key, "fail"):
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`<Error><Code>InternalError</Code></Error>`))
		default:
			if _, ok := r.URL.Query()["retention"]; ok {
				w.Header().Set("Content-Type", "application/xml")
				_, _ = w.Write([]byte(`<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>2100-01-01T00:00:00Z</RetainUntilDate></Retention>`))
				return
			}
			w.Header().Set("x-amz-version-id", "v1")
			_, _ = w.Write([]byte("payload"))
		}
	}))
	t.Cleanup(func() {
		srv.Close()
		if !slowSeen.Load() {
			t.Error("deadline fixture never received the delayed exact-version GET")
		}
	})
	c, err := s3transport.New(s3transport.Config{Endpoint: srv.URL, Region: "us-east-1", Bucket: "pp09bucket", AccessKeyID: "AKIAFIXTURE", SecretAccessKey: "fixture", UseBucketDefault: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The defect: production clean() turns an SDK deadline error into a generic
// transport error, so errors.Is(err, context.DeadlineExceeded) is false even
// though the operation context's deadline is what ended the call.
func TestPP09TransportDropsDeadlineIdentity(t *testing.T) {
	c := newLoopbackTransport(t)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := c.Read(ctx, "slow-object", "v1")
	if err == nil || ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("fixture did not exercise the deadline: err=%v ctx=%v", err, ctx.Err())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Skip("transport now preserves deadline identity; the conservative classifier is still required for Versions/other paths")
	}
	var te *s3transport.Error
	if !errors.As(err, &te) {
		t.Fatalf("expected the generic transport error, got %T %v", err, err)
	}
	t.Logf("documented defect: deadline ended the call, transport returned %q (errors.Is(DeadlineExceeded)=false)", err)
}

// Through the real transport, through the harness: a deadline-exhausted exact
// read must be recorded as a timeout; a 500 is an unrelated failure; a normal
// read is a success. RED at bd4192d (everything below the deadline arm was
// classified "error"); GREEN once the harness captures context state.
func TestPP09HarnessClassifiesRealTransportOutcomes(t *testing.T) {
	c := newLoopbackTransport(t)
	op := func(ctx context.Context, sub int) error {
		key := []string{"slow-object", "fail-object", "ok-object"}[sub]
		_, err := c.Read(ctx, key, "v1")
		return err
	}
	res := runContention(3, 1, func(i int) string { return string(rune('a' + i)) }, op, 200*time.Millisecond)
	counts := map[string]int{}
	for _, o := range res.Ops {
		counts[o.Outcome]++
	}
	if len(res.Ops) != 3 || counts["timeout_in_service"] != 1 || counts["error"] != 1 || counts["ok"] != 1 {
		t.Fatalf("outcomes %v (want one each of timeout_in_service, error, ok)", counts)
	}
	rec := res.record()
	if rec["attempts"].(int) != 3 {
		t.Fatal("attempts not all recorded")
	}
	okOnly := rec["arrival_to_response_ok_only"].(map[string]any)
	if okOnly["n"].(int) != 1 {
		t.Fatalf("timeout/error attempts leaked into ok-only statistics: %v", okOnly["n"])
	}
	all := rec["arrival_to_end_all_attempts"].(map[string]any)
	if all["n"] != len(res.Ops) {
		t.Fatalf("all-attempt sample count: %v", all["n"])
	}
	for i, a := range decodeAttemptLog(t, rec, len(res.Ops)) {
		if a.Outcome != res.Ops[i].Outcome || a.ElapsedMS != ms(res.Ops[i].Total) {
			t.Fatalf("contention attempt %d: %+v, want %+v", i, a, res.Ops[i])
		}
	}
}

type loggedAttempt struct {
	Outcome   string  `json:"outcome"`
	ElapsedMS float64 `json:"elapsed_ms"`
}

func decodeAttemptLog(t *testing.T, rec map[string]any, count int) []loggedAttempt {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var row struct {
		Log []loggedAttempt `json:"attempt_log"`
	}
	if err := json.Unmarshal(raw, &row); err != nil {
		t.Fatal(err)
	}
	if len(row.Log) != count {
		t.Fatalf("emitted attempt log has %d observations, want %d", len(row.Log), count)
	}
	return row.Log
}

func TestPP09ClassifyOpTable(t *testing.T) {
	dl, generic := context.DeadlineExceeded, errors.New("generic")
	for _, c := range []struct {
		ctxErr, err error
		want        string
	}{
		{nil, nil, "ok"},
		{nil, generic, "error"},
		{nil, dl, "timeout"},
		{dl, generic, "timeout"}, // transport hid the deadline
		{dl, nil, "timeout"},     // late success never counts as within-deadline success
		{context.Canceled, generic, "error"},
		{context.Canceled, nil, "ok"},
	} {
		if got := classifyOp(c.ctxErr, c.err); got != c.want {
			t.Errorf("classifyOp(%v,%v)=%s want %s", c.ctxErr, c.err, got, c.want)
		}
	}
}

// Cell accounting through the real transport: every attempt is recorded with
// its elapsed time; timeouts continue the cell and never appear as successes; an
// unrelated failure is recorded, ends the cell and is returned afterwards.
func TestPP09MeasureAttemptsRecordsEveryAttemptThroughRealTransport(t *testing.T) {
	m := &meter{in: newLoopbackTransport(t)}
	t.Setenv("PP09_DEADLINE", "120ms")
	keys := []string{"ok-object", "slow-object", "ok-object", "slow-object", "fail-object", "ok-object"}
	i := 0
	atts, fatal := measureAttempts(context.Background(), len(keys), func(ctx context.Context) error {
		k := keys[i]
		i++
		_, err := m.Read(ctx, k, "v1")
		return err
	})
	got := []string{}
	for _, a := range atts {
		got = append(got, a.Outcome)
		if a.Dur <= 0 {
			t.Fatal("elapsed duration not recorded")
		}
	}
	want := []string{"ok", "timeout", "ok", "timeout", "error"}
	if strings.Join(got, ",") != strings.Join(want, ",") || fatal == nil {
		t.Fatalf("outcomes %v fatal=%v want %v then fatal", got, fatal, want)
	}
	if atts[1].Dur < 100*time.Millisecond || atts[1].Dur > 2*time.Second {
		t.Fatalf("timeout attempt elapsed %v not in the recorded bound", atts[1].Dur)
	}
	if o := outcomesOf(atts); o["ok"] != 2 || o["timeout"] != 2 || o["error"] != 1 {
		t.Fatalf("accounting %v", o)
	}
	// Five reads were attempted, not six. The cell-level transport counters
	// must include the failed/timed-out reads and divide by actual attempts.
	rec := ladderAttemptRecord(atts, len(keys), fatal, m.snap())
	if rec["attempts"] != 5 || rec["attempts_requested"] != 6 || rec["aborted_on_unrelated_error"] != true || rec["timeouts"] != 2 {
		t.Fatalf("ladder attempt counts: %v", rec)
	}
	if rec["exact_reads_per_op"] != 1.0 {
		t.Errorf("exact_reads_per_op = %v, want 1 (five reads / five attempts)", rec["exact_reads_per_op"])
	}
	if n := rec["all_attempts_elapsed"].(map[string]any)["n"]; n != 5 {
		t.Fatalf("all-attempt stats n=%v", n)
	}
	for i, a := range decodeAttemptLog(t, rec, len(want)) {
		if a.Outcome != want[i] || a.ElapsedMS != ms(atts[i].Dur) {
			t.Fatalf("ladder attempt %d: %+v, want %+v", i, a, atts[i])
		}
	}
}

// A late success (operation returns nil after its deadline expired) is a timeout.
func TestPP09LateSuccessIsNotASuccess(t *testing.T) {
	t.Setenv("PP09_DEADLINE", "30ms")
	atts, fatal := measureAttempts(context.Background(), 2, func(ctx context.Context) error {
		<-ctx.Done() // returns nil only after the deadline has fired
		return nil
	})
	if fatal != nil || len(atts) != 2 || atts[0].Outcome != "timeout" || atts[1].Outcome != "timeout" {
		t.Fatalf("%v %v", atts, fatal)
	}
	t.Setenv("PP09_DEADLINE", "")
	atts, _ = measureAttempts(context.Background(), 1, func(ctx context.Context) error { return nil })
	if atts[0].Outcome != "ok" {
		t.Fatalf("uncapped arm: %v", atts)
	}
}
