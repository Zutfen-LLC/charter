//go:build pp10continuity && pp10drill

// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/authority"
	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type pp10DrainedBackend struct {
	PID     int32     `json:"pid"`
	Started time.Time `json:"started"`
	State   string    `json:"state"`
	Outcome string    `json:"outcome"`
}

type pp10BarrierReceipt struct {
	ControlID         string               `json:"control_id"`
	ControlKind       string               `json:"control_kind"`
	Generation        uint64               `json:"generation"`
	Lineage           authority.Digest     `json:"lineage"`
	Database          string               `json:"database"`
	Schema            string               `json:"schema"`
	SystemID          string               `json:"system_identifier"`
	EngineStarted     time.Time            `json:"engine_started"`
	ServingRole       string               `json:"serving_role"`
	Backends          []pp10DrainedBackend `json:"backends"`
	PreparedRemaining int                  `json:"prepared_remaining"`
	RemainingBackends int                  `json:"remaining_backends"`
	ReconnectSQLState string               `json:"reconnect_sqlstate"`
	DurationMS        float64              `json:"positive_drain_latency_ms"`
}

// pp10PositiveBarrier implements D-15 option(a) on the disposable deployment.
// It does not claim engine termination. AC admission fences every copy; the
// specific serving DB login is disabled, all its exact old sessions terminated,
// prepared transactions must already have explicit terminal outcomes, and a
// real fresh authentication attempt proves reconnect/resubmission exclusion.
// The login stays disabled on failure, and until explicit guarded requalification.
func pp10PositiveBarrier(t *testing.T, fx *pp10ContinuityFixture, id string, generation uint64) pp10BarrierReceipt {
	t.Helper()
	ctx, cancel := context.WithTimeout(fx.http.ctx, 15*time.Second)
	defer cancel()
	start := time.Now()
	head, err := fx.operator.Head(ctx, fx.http.e.tenant)
	if err != nil || (head.ControlSlot.Kind != "recovery" && head.ControlSlot.Kind != "handoff") || head.ControlSlot.ID != id || head.ControlSlot.Generation != generation {
		t.Fatal("positive barrier requires exact active recovery admission")
	}
	owner := fx.http.e.st.DB
	receipt := pp10BarrierReceipt{ControlID: id, ControlKind: head.ControlSlot.Kind, Generation: generation, Lineage: fx.lineage.Digest(), ServingRole: fx.http.records.Config().ConnConfig.User, Schema: fx.http.records.Config().ConnConfig.RuntimeParams["search_path"], Backends: []pp10DrainedBackend{}}
	if err := owner.QueryRow(ctx, `SELECT current_database(),system_identifier::text,pg_postmaster_start_time() FROM pg_control_system()`).Scan(&receipt.Database, &receipt.SystemID, &receipt.EngineStarted); err != nil {
		t.Fatal(err)
	}
	rows, err := owner.Query(ctx, `SELECT pid,backend_start,coalesce(state,'unknown') FROM pg_stat_activity WHERE datname=current_database() AND usename=$1 ORDER BY pid`, receipt.ServingRole)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var b pp10DrainedBackend
		if err := rows.Scan(&b.PID, &b.Started, &b.State); err != nil {
			t.Fatal(err)
		}
		receipt.Backends = append(receipt.Backends, b)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if _, err := owner.Exec(ctx, "ALTER ROLE "+pgx.Identifier{receipt.ServingRole}.Sanitize()+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	for i, b := range receipt.Backends {
		var terminated bool
		if err := owner.QueryRow(ctx, `SELECT pg_terminate_backend(pid,5000) FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2 AND usename=$3`, b.PID, b.Started, receipt.ServingRole).Scan(&terminated); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		if !terminated {
			var still bool
			if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND backend_start=$2)`, b.PID, b.Started).Scan(&still); err != nil || still {
				t.Fatal("old backend termination unproven")
			}
		}
		receipt.Backends[i].Outcome = "session terminated; any still-open unprepared transaction aborted by PostgreSQL"
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND usename=$1`, receipt.ServingRole).Scan(&receipt.RemainingBackends); err != nil {
		t.Fatal(err)
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_xacts WHERE database=current_database()`).Scan(&receipt.PreparedRemaining); err != nil {
		t.Fatal(err)
	}
	if receipt.PreparedRemaining != 0 || receipt.RemainingBackends != 0 {
		t.Fatal("positive barrier cannot account terminal DB/prepared outcomes")
	}
	cfg := fx.http.records.Config().ConnConfig.Copy()
	cfg.ConnectTimeout = 2 * time.Second
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if conn != nil {
		_ = conn.Close(context.Background())
	}
	var auth *pgconn.PgError
	if !errors.As(err, &auth) || auth.Code != "28000" {
		t.Fatal("old serving credential reconnect was not refused by NOLOGIN")
	}
	receipt.ReconnectSQLState = auth.Code
	var noLogin bool
	if err := owner.QueryRow(ctx, `SELECT NOT rolcanlogin FROM pg_roles WHERE rolname=$1`, receipt.ServingRole).Scan(&noLogin); err != nil || !noLogin {
		t.Fatal("durable old login exclusion absent")
	}
	receipt.DurationMS = float64(time.Since(start).Nanoseconds()) / 1e6
	t.Logf("PP10_POSITIVE_DRAIN %s", mustPP10JSON(t, receipt))
	return receipt
}

func mustPP10JSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pp10ReopenAfterQualification(t *testing.T, fx *pp10ContinuityFixture, receipt pp10BarrierReceipt) {
	t.Helper()
	if receipt.ServingRole != fx.http.records.Config().ConnConfig.User {
		t.Fatal("cannot readmit a different serving credential than the observed barrier")
	}
	head, err := fx.operator.Head(fx.http.ctx, fx.http.e.tenant)
	if err != nil || head.ControlSlot.Kind != "" || head.RecoveryActive {
		t.Fatal("cannot remove reconnect exclusion before exact terminal completion")
	}
	// Use the distinct guarded pool because the old serving login is still
	// disabled. C1-C8 must prove the current image before allowing reconnect.
	gate := records.NewAuthorityGate(fx.serving)
	if state := gate.GateStateFor(fx.http.ctx, fx.guarded, fx.http.e.tenant); state != records.GateOpenCurrent {
		t.Fatalf("guarded requalification failed: %s", state)
	}
	if _, err := fx.http.e.st.DB.Exec(fx.http.ctx, "ALTER ROLE "+pgx.Identifier{receipt.ServingRole}.Sanitize()+" LOGIN"); err != nil {
		t.Fatal(err)
	}
	// Backend termination leaves dead idle sockets in the old client pool.
	// Rebuild that pool only after guarded requalification, rather than
	// hiding its first stale-socket failure behind a request retry.
	fx.http.records.Reset()
	if err := fx.http.records.Ping(fx.http.ctx); err != nil {
		t.Fatalf("fresh serving credential after guarded readmission: %v", err)
	}
}
