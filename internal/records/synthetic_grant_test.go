package records_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Zutfen-LLC/charter/internal/records"
	"github.com/Zutfen-LLC/charter/internal/store"
)

const syntheticEvents = `[{"seq":0,"fixture":"retained-event"}]`

type inspectionFixture struct {
	*rfx
	api         *records.SyntheticInspection
	in          records.SyntheticRequest
	policy      records.SyntheticPolicy
	body        string
	pause       func(context.Context) error
	omitVersion bool
}

func newInspection(t *testing.T) *inspectionFixture {
	t.Helper()
	f := &inspectionFixture{rfx: newRfx(t), body: syntheticEvents}
	f.policy = records.SyntheticPolicy{Editor: f.u["dave"], Approvers: []string{f.u["erin"], f.u["alice"], f.u["carol"]}, Reviewers: []string{f.u["alice"]}, LifetimeSeconds: 100, Escalation: "records_desk"}
	f.seedPolicy(f.tenant, f.m1, f.p1, "carol", f.policy)
	turn := f.seedTurn("synthetic-selection", f.p1, f.m1, f.u["alice"])
	hold, err := f.svc.PlaceSynthetic(context.Background(), f.principal("carol"), records.Scope{MatterID: f.m1}, "preserve", "synthetic-grant-hold")
	if err != nil || hold.State != records.HoldEffective {
		t.Fatalf("placement: %v", err)
	}
	f.in = records.SyntheticRequest{SyntheticSelection: records.SyntheticSelection{Project: f.p1, Matter: f.m1, Turn: turn, Hold: hold.ID}, Reviewer: f.u["alice"], Purpose: "review fixture admission"}
	f.api, err = records.NewSyntheticInspectionStore(f.svc, func(ctx context.Context, tenant string, sel records.SyntheticSelection) (records.SyntheticEventSet, error) {
		if f.pause != nil {
			if err := f.pause(ctx); err != nil {
				return records.SyntheticEventSet{}, err
			}
		}
		if tenant != f.tenant || sel != f.in.SyntheticSelection {
			return records.SyntheticEventSet{}, errors.New("unknown fixture selection")
		}
		refs, err := f.fb.TurnDisposalRefs(ctx, tenant, sel.Turn)
		if err != nil {
			return records.SyntheticEventSet{}, err
		}
		set := records.SyntheticEventSet{Events: []byte(f.body), ValidUntil: time.Now().Add(5 * time.Minute)}
		for _, ref := range refs {
			set.Refs = append(set.Refs, records.VersionRef(ref))
		}
		if f.omitVersion {
			set.Refs = set.Refs[1:]
		}
		return set, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *inspectionFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *inspectionFixture) seedPolicy(tenant, matter, project, officer string, p records.SyntheticPolicy) {
	f.t.Helper()
	f.exec(`INSERT INTO synthetic_preserve_duties (tenant_id,matter_id,actor_id) VALUES($1,$2,$3)`, tenant, matter, f.u[officer])
	f.exec(`INSERT INTO synthetic_inspection_policy_revisions
		(tenant_id,matter_id,project_id,revision,prior_revision,editor_id,approvers,reviewers,max_lifetime_seconds,escalation)
		VALUES ($1,$2,$3,1,0,$4,$5::text[]::uuid[],$6::text[]::uuid[],$7,$8)`, tenant, matter, project, p.Editor, p.Approvers, p.Reviewers, p.LifetimeSeconds, p.Escalation)
}

func (f *inspectionFixture) request() records.SyntheticRequestResult {
	f.t.Helper()
	r, err := f.api.Request(context.Background(), f.principal("carol"), f.in)
	if err != nil || r.ID == "" || r.Digest == "" {
		f.t.Fatalf("request did not freeze a selection: %v", err)
	}
	return r
}

func (f *inspectionFixture) approve(r records.SyntheticRequestResult) records.SyntheticGrant {
	f.t.Helper()
	g, err := f.api.Approve(context.Background(), f.principal("erin"), r.ID, r.Digest)
	if err != nil || g.ID == "" {
		f.t.Fatalf("valid approval: %v", err)
	}
	return g
}

func (f *inspectionFixture) inspect(p store.Principal, g string, allow bool) {
	f.t.Helper()
	got, err := f.api.Inspect(context.Background(), p, g)
	if allow && (err != nil || string(got) != syntheticEvents) {
		f.t.Fatalf("exact buffer not released: %v (%d bytes)", err, len(got))
	}
	if !allow && (err == nil || len(got) != 0) {
		f.t.Fatalf("refusal released a result: %v (%d bytes)", err, len(got))
	}
}

func TestSyntheticInspectionExactGrantAndAudit(t *testing.T) {
	f := newInspection(t)
	ctx := context.Background()
	r := f.request()
	f.inspect(f.principal("alice"), r.ID, false)
	for _, actor := range []string{"carol", "alice", "dave", "zed"} {
		if g, err := f.api.Approve(ctx, f.principal(actor), r.ID, r.Digest); !errors.Is(err, records.ErrNotFound) || g.ID != "" {
			t.Fatalf("invalid approver %s: %v", actor, err)
		}
	}
	if _, err := f.api.Approve(ctx, f.principal("erin"), r.ID, strings.Repeat("0", 64)); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("substituted digest: %v", err)
	}
	f.exec(`UPDATE synthetic_inspection_requests SET purpose='different purpose' WHERE id=$1`, r.ID)
	if _, err := f.api.Approve(ctx, f.principal("erin"), r.ID, r.Digest); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("approval of changed purpose: %v", err)
	}
	f.exec(`UPDATE synthetic_inspection_requests SET purpose=$2 WHERE id=$1`, r.ID, f.in.Purpose)
	g := f.approve(r)
	for _, actor := range []string{"carol", "dave", "zed", "bob"} {
		f.inspect(f.principal(actor), g.ID, false)
	}
	f.inspect(f.principal("alice"), g.ID, true)
	var matched int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM synthetic_inspection_audit WHERE tenant_id=$1 AND matter_id=$2 AND request_id=$3
		AND grant_id=$4 AND actor_id=$5 AND action='use' AND outcome='allow' AND selection_digest=decode($6,'hex')`, f.tenant, f.m1, r.ID, g.ID, f.u["alice"], r.Digest).Scan(&matched); err != nil || matched != 1 {
		t.Fatalf("use audit count=%d, error=%v", matched, err)
	}
	f.body = `[{"seq":0,"fixture":"altered-bytes"}]`
	f.inspect(f.principal("alice"), g.ID, false)
	f.body = syntheticEvents
	f.omitVersion = true
	f.inspect(f.principal("alice"), g.ID, false)
	f.omitVersion = false
	f.exec(`CREATE FUNCTION deny_use_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit failure'; END $$;
		CREATE TRIGGER deny_use_audit BEFORE INSERT ON synthetic_inspection_audit FOR EACH ROW WHEN (NEW.action='use') EXECUTE FUNCTION deny_use_audit()`)
	f.inspect(f.principal("alice"), g.ID, false)
}

func TestSyntheticInspectionPolicyReductionsDoNotResurrect(t *testing.T) {
	f := newInspection(t)
	ctx := context.Background()
	g := f.approve(f.request())
	ap := f.policy
	ap.Approvers = []string{f.u["bob"]}
	ap.Editor = f.u["alice"]
	if rev, err := f.api.EditPolicy(ctx, f.principal("alice"), f.m1, 1, ap); !errors.Is(err, records.ErrNotFound) || rev != 0 {
		t.Fatalf("self-authorizing edit: %v", err)
	}
	ap.Editor = f.policy.Editor
	if _, err := f.api.EditPolicy(ctx, f.principal("dave"), f.m2, 1, ap); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("unseeded scope edit: %v", err)
	}
	if _, err := f.api.EditPolicy(ctx, f.principal("zed"), f.m1, 1, ap); !errors.Is(err, records.ErrNotFound) {
		t.Fatalf("foreign edit: %v", err)
	}
	edit := func(rev int64, p records.SyntheticPolicy) {
		t.Helper()
		if got, err := f.api.EditPolicy(ctx, f.principal("dave"), f.m1, rev, p); err != nil || got != rev+1 {
			t.Fatalf("edit %d -> %d: %v", rev, got, err)
		}
	}
	edit(1, ap)
	edit(2, f.policy)
	f.inspect(f.principal("alice"), g.ID, false)
	fresh := f.approve(f.request())
	if fresh.ID == g.ID {
		t.Fatal("fresh approval reused grant identity")
	}
	f.inspect(f.principal("alice"), fresh.ID, true)
	ap = f.policy
	ap.LifetimeSeconds = 1
	edit(3, ap)
	edit(4, f.policy)
	var shortened time.Duration
	if err := f.pool.QueryRow(ctx, `SELECT extract(epoch FROM expires_at-approved_at)::int FROM synthetic_inspection_requests WHERE grant_id=$1`, fresh.ID).Scan(&shortened); err != nil || shortened != 1 {
		t.Fatalf("shortened lifetime restored: %v (%v)", err, shortened)
	}
	f.exec(`SELECT pg_sleep(1.05)`)
	f.inspect(f.principal("alice"), fresh.ID, false)
}

func TestSyntheticInspectionRevocationWinningOrder(t *testing.T) {
	f := newInspection(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	g := f.approve(f.request())
	reviewer, owner := f.principal("alice"), f.principal("erin")
	entered, release := make(chan struct{}), make(chan struct{})
	f.pause = func(c context.Context) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-c.Done():
			return c.Err()
		}
	}
	type read struct {
		bytes []byte
		err   error
	}
	readDone := make(chan read, 1)
	go func() { b, err := f.api.Inspect(ctx, reviewer, g.ID); readDone <- read{b, err} }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("inspection did not begin staging")
	}
	revokeDone := make(chan error, 1)
	go func() { revokeDone <- f.api.Revoke(ctx, owner, g.ID) }()
	// Require real overlap: the revoker must be waiting at the same tenant
	// row held through staged readback, not simply execute afterward.
	awaitSyntheticTenantLock(t, ctx, f, func() {
		close(release)
		<-readDone
		<-revokeDone
	})
	close(release)
	got := <-readDone
	if got.err != nil || string(got.bytes) != syntheticEvents {
		t.Fatalf("ordered inspection: %v", got.err)
	}
	if err := <-revokeDone; err != nil {
		t.Fatal(err)
	}
	f.pause = nil
	f.inspect(reviewer, g.ID, false)
	var order string
	if err := f.pool.QueryRow(ctx, `SELECT string_agg(action || ':' || outcome || coalesce(':' || reason_class,''),',' ORDER BY audit_id)
		FROM synthetic_inspection_audit WHERE grant_id=$1`, g.ID).Scan(&order); err != nil || order != "approve:allow,use:allow,revoke:allow,use:deny:grant_revoked" {
		t.Fatalf("decision audit order: %q %v", order, err)
	}
}
