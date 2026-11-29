package evidence

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Zutfen-LLC/charter/internal/evidence/s3transport"
)

// RecoveryRecord is the records lifecycle's read-only authority for a known
// identity. Plan is nil unless the exact-version deletion plan was committed.
// Recovery never interprets this snapshot as permission to delete or deliver.
type RecoveryRecord struct {
	Disposed       bool
	CatalogMissing bool
	PlanUnreadable bool
	Plan           map[VersionRef]RecoveryVersion
}

// RecoveryVersion projects only disposition facts needed by discovery.
type RecoveryVersion struct{ Gone, Shared bool }

var errRecoveryObservation = errors.New("inconsistent retained storage observations")

type recoveryState string

const (
	recoveryOpen        recoveryState = "open"
	recoveryAfterCutoff recoveryState = "after_cutoff"
	recoveryTerminal    recoveryState = "terminal"
	recoveryExpired     recoveryState = "expired_terminal"
	recoveryExpiredOpen recoveryState = "expired_open"
	recoveryPlanned     recoveryState = "disposition_pending"
	recoveryPartial     recoveryState = "disposition_partial"
	recoveryDisposed    recoveryState = "disposition_complete"
	recoveryDamaged     recoveryState = "integrity_damage"
	recoveryMissing     recoveryState = "missing_material"
	recoveryUnknown     recoveryState = "storage_unknown"
	recoveryBudget      recoveryState = "budget_unresolved"
)

// Diagnostics intentionally carry no storage errors, keys, bytes or credentials.
// Location is at most a verified identity or a validated namespace coordinate.
type recoveryIssue struct {
	state    recoveryState
	location string
}

func (e recoveryIssue) Error() string {
	return fmt.Sprintf("retained recovery: %s (%s)", e.state, e.location)
}

func recoveryID(t TurnRef) string { return t.TenantID + "/" + t.TurnID }

func recoveryOpenTurns(states map[TurnRef]recoveryState) []TurnRef {
	var out []TurnRef
	for id, state := range states {
		if state == recoveryOpen {
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return recoveryID(out[i]) < recoveryID(out[j]) })
	return out
}

func (b *RetentionBackend) OpenTurns(ctx context.Context, before time.Time) ([]TurnRef, error) {
	states, err := b.discoverRecovery(ctx, before, nil)
	if err != nil {
		return nil, err
	}
	return recoveryOpenTurns(states), nil
}

func recoveryReadState(err error) recoveryState {
	switch {
	case errors.Is(err, s3transport.ErrObjectAbsent), errors.Is(err, ErrNotFound):
		return recoveryMissing
	case errors.Is(err, ErrConflict), errors.Is(err, ErrNotDurable), errors.Is(err, s3transport.ErrReadIntegrity):
		return recoveryDamaged
	default:
		return recoveryUnknown
	}
}

// Check all authenticated bytes before calling a turn expired. Unlike the
// serving read, this read may inspect an expired exact version but never uses
// it to append, serve a response, or reduce an accounting obligation.
func (b *RetentionBackend) recoveryBytes(ctx context.Context, r retainedObjectReceipt, floor time.Time, read func(context.Context, VersionRef) (s3transport.Version, error), observe func(time.Time)) ([]byte, error) {
	if r.Bucket != b.bucket || r.Deployment != b.deployment {
		return nil, ErrConflict
	}
	v, err := read(ctx, VersionRef{Key: r.Key, Version: r.Version})
	if err != nil {
		return nil, err
	}
	if v.ID != r.Version || v.Mode != "COMPLIANCE" || v.Until.IsZero() || v.Until.Before(floor) || v.Until.UTC().Format(time.RFC3339) < r.RetainUntil || SHA256(v.Data) != r.SHA256 || uint64(len(v.Data)) != r.Length {
		return nil, ErrConflict
	}
	observe(v.Until)
	return v.Data, nil
}

func (b *RetentionBackend) recoveryMarker(key string, v s3transport.Version, ref VersionRef) (retainedEntry, error) {
	c, err := decodeSignedCandidate(v.Data, b.trustedKey)
	if err != nil || v.ID != ref.Version || v.ID == "" || v.ID == "null" || v.Mode != "COMPLIANCE" || v.Until.IsZero() || c.Deployment != b.deployment || c.Slot != key || !idRe.MatchString(c.Tenant) || !idRe.MatchString(c.Project) || !idRe.MatchString(c.Turn) {
		return retainedEntry{}, ErrConflict
	}
	want := b.eventSlot(c.Tenant, c.Turn, c.Seq)
	if c.Seq == 0 {
		want = b.prefix + c.Tenant + "/admissions/" + c.Admission.IdempotencyDigest
	}
	if key != want {
		return retainedEntry{}, ErrConflict
	}
	return retainedEntry{commit: c, marker: retainedMarkerReceipt{Bucket: b.bucket, Key: key, Version: v.ID, SHA256: SHA256(v.Data), Length: uint64(len(v.Data)), Mode: v.Mode, RetainUntil: v.Until.UTC().Format(time.RFC3339)}}, nil
}

func (b *RetentionBackend) recoveryRead(ctx context.Context, ref VersionRef) (s3transport.Version, error) {
	return b.store.Read(ctx, ref.Key, ref.Version)
}

// discoverRecovery accounts for the union of signed-marker locations and
// durable records identities. Data uploads without a commit are not turns.
// The storage list is a bounded discovery snapshot, not proof of disposal.
func (b *RetentionBackend) discoverRecovery(ctx context.Context, before time.Time, records map[TurnRef]RecoveryRecord) (map[TurnRef]recoveryState, error) {
	refs, err := b.store.Versions(ctx, b.prefix)
	if err != nil {
		return nil, recoveryIssue{recoveryUnknown, "deployment inventory"}
	}
	listed := make(map[VersionRef]bool, len(refs)) // excludes delete markers
	owners := map[string]TurnRef{}                 // planned admission key -> durable identity
	states := map[TurnRef]recoveryState{}
	var issues []error
	bad := func(state recoveryState, location string) { issues = append(issues, recoveryIssue{state, location}) }
	for id, record := range records {
		root := b.prefix + id.TenantID + "/admissions/"
		for ref := range record.Plan {
			if strings.HasPrefix(ref.Key, root) {
				if old, ok := owners[ref.Key]; ok && old != id {
					bad(recoveryDamaged, recoveryID(id))
				}
				owners[ref.Key] = id
			}
		}
	}
	admissions := map[string][]VersionRef{}
	slots := map[TurnRef]map[string][]VersionRef{}
	for _, r := range refs {
		if !strings.HasPrefix(r.Key, b.prefix) {
			bad(recoveryUnknown, "deployment inventory")
			continue
		}
		ref := VersionRef{Key: r.Key, Version: r.VersionID}
		if !r.DeleteMarker {
			listed[ref] = true
		}
		p := strings.Split(strings.TrimPrefix(r.Key, b.prefix), "/")
		if len(p) < 2 || (p[1] != "admissions" && p[1] != "events") {
			continue
		}
		if !idRe.MatchString(p[0]) {
			bad(recoveryDamaged, "deployment inventory")
			continue
		}
		if p[1] == "admissions" {
			if len(p) != 3 || !validRetainedDigest(p[2]) {
				bad(recoveryDamaged, p[0]+" admission inventory")
				continue
			}
			if _, ok := admissions[r.Key]; !ok {
				admissions[r.Key] = nil
			}
			if !r.DeleteMarker {
				admissions[r.Key] = append(admissions[r.Key], ref)
			}
			continue
		}
		if len(p) != 4 || !idRe.MatchString(p[2]) {
			bad(recoveryDamaged, p[0]+" event inventory")
			continue
		}
		id := TurnRef{TenantID: p[0], TurnID: p[2]}
		if slots[id] == nil {
			slots[id] = map[string][]VersionRef{}
		}
		if _, ok := slots[id][r.Key]; !ok {
			slots[id][r.Key] = nil
		}
		if !r.DeleteMarker {
			slots[id][r.Key] = append(slots[id][r.Key], ref)
		}
	}
	roots := map[TurnRef]retainedEntry{}
	for key, versions := range admissions {
		if id, ok := owners[key]; ok {
			for _, ref := range versions {
				if _, ok := records[id].Plan[ref]; !ok {
					bad(recoveryDamaged, recoveryID(id))
				}
			}
			continue
		}
		p := strings.Split(strings.TrimPrefix(key, b.prefix), "/")
		location := p[0] + " admission " + p[2] // digest, not the request/idempotency key
		a, err := b.recoverySlot(ctx, versions, b.recoveryRead)
		if err != nil {
			bad(recoveryReadState(err), location)
			continue
		}
		id := TurnRef{TenantID: a.commit.Tenant, TurnID: a.commit.Turn}
		if _, exists := roots[id]; exists || len(records[id].Plan) > 0 {
			bad(recoveryDamaged, recoveryID(id))
			continue
		}
		roots[id] = a
	}
	ids := map[TurnRef]bool{}
	for id := range roots {
		ids[id] = true
	}
	for id := range slots {
		ids[id] = true
	}
	for id := range records {
		ids[id] = true
	}
	now := time.Now()
	for id := range ids {
		r := records[id]
		a, hasRoot := roots[id]
		var state recoveryState
		var err error
		switch {
		case r.PlanUnreadable:
			err = errRecoveryObservation
		case r.CatalogMissing:
			err = ErrConflict
		case len(r.Plan) > 0:
			state, err = b.recoveryDisposition(ctx, id, r, slots[id], listed, now)
		case r.Disposed:
			err = ErrConflict // a catalog label alone cannot prove disposition
		case !hasRoot:
			err = ErrNotFound
		default:
			state, err = b.recoveryChain(ctx, a, slots[id], before, now, b.minimumRetention, b.recoveryRead)
		}
		if err != nil {
			state = recoveryReadState(err)
		}
		states[id] = state
		if err != nil || state == recoveryExpiredOpen {
			bad(state, recoveryID(id))
		}
	}
	sort.Slice(issues, func(i, j int) bool { return issues[i].Error() < issues[j].Error() })
	return states, errors.Join(issues...)
}

func (b *RetentionBackend) recoverySlot(ctx context.Context, refs []VersionRef, read func(context.Context, VersionRef) (s3transport.Version, error)) (retainedEntry, error) {
	if len(refs) == 0 {
		return retainedEntry{}, ErrNotFound
	}
	if len(refs) != 1 {
		return retainedEntry{}, ErrConflict
	}
	v, err := read(ctx, refs[0])
	if err != nil {
		return retainedEntry{}, err
	}
	return b.recoveryMarker(refs[0].Key, v, refs[0])
}

func (b *RetentionBackend) recoveryChain(ctx context.Context, a retainedEntry, slots map[string][]VersionRef, before, now, floor time.Time, read func(context.Context, VersionRef) (s3transport.Version, error)) (recoveryState, error) {
	c := a.commit
	var expired bool
	observe := func(until time.Time) { expired = expired || !until.After(now) }
	readBytes := func(ctx context.Context, r retainedObjectReceipt) ([]byte, error) {
		return b.recoveryBytes(ctx, r, floor, read, observe)
	}
	entries := []retainedEntry{a}
	for i := 1; i <= len(slots); i++ {
		key := b.eventSlot(c.Tenant, c.Turn, uint64(i))
		ent, err := b.recoverySlot(ctx, slots[key], read)
		if err != nil {
			return "", err
		}
		prev := entries[i-1]
		if ent.commit.Project != c.Project || !compatibleMarker(*ent.commit.Predecessor, prev.marker) {
			return "", ErrConflict
		}
		entries = append(entries, ent)
	}
	objects := map[string][]byte{}
	events := make([]Event, 0, len(entries))
	for _, ent := range entries {
		until, err := time.Parse(time.RFC3339, ent.marker.RetainUntil)
		if err != nil || until.Before(floor) {
			return "", ErrConflict
		}
		observe(until)
		if err := b.eventDataWithReader(ctx, &ent, readBytes); err != nil {
			return "", err
		}
		if len(events) > 0 && str(ent.event, "matter_id") != str(events[0], "matter_id") {
			return "", ErrConflict
		}
		if str(ent.event, "type") == "evidence_ack" {
			if len(events) == 0 {
				return "", ErrConflict
			}
			r, ok := ackRetainedReceipt(payload(ent.event), events[len(events)-1])
			if !ok || r != entries[len(events)-1].commit.Event {
				return "", ErrConflict
			}
		}
		events = append(events, ent.event)
		for k, v := range ent.objects {
			objects[k] = v
		}
	}
	if len(verifyChain(events, objects, true, true)) != 0 {
		return "", ErrConflict
	}
	if isTerminal(str(events[len(events)-1], "type")) {
		if expired {
			return recoveryExpired, nil
		}
		return recoveryTerminal, nil
	}
	if expired {
		return recoveryExpiredOpen, nil
	}
	stamp, err := time.Parse(time.RFC3339Nano, str(events[0], "recorded_at"))
	if err != nil {
		return "", ErrConflict
	}
	if !before.IsZero() && !stamp.Before(before) {
		return recoveryAfterCutoff, nil
	}
	return recoveryOpen, nil
}

// recoveryDisposition checks the actual exact versions in the committed plan.
// The plan can explain missing material, never a read outage, corrupt surviving
// bytes, or a surviving signed marker outside its exact-version inventory.
func (b *RetentionBackend) recoveryDisposition(ctx context.Context, id TurnRef, record RecoveryRecord, slots map[string][]VersionRef, listed map[VersionRef]bool, now time.Time) (recoveryState, error) {
	root := b.prefix + id.TenantID + "/"
	markers := map[VersionRef]retainedEntry{}
	present := map[VersionRef]bool{}
	var admissionKey string
	missing, eventCount := 0, 0
	plannedSlots := map[string]bool{}
	var a retainedEntry
	liveSlots := map[string][]VersionRef{}
	for _, refs := range slots {
		for _, ref := range refs {
			if _, ok := record.Plan[ref]; !ok {
				return "", ErrConflict
			}
		}
	}
	for ref, version := range record.Plan {
		if ref.Version == "" || ref.Version == "null" || strings.TrimSpace(ref.Version) != ref.Version || strings.ContainsAny(ref.Version, "\x00\r\n") {
			return "", ErrConflict
		}
		key := strings.TrimPrefix(ref.Key, root)
		p := strings.Split(key, "/")
		isAdmission := len(p) == 2 && p[0] == "admissions" && validRetainedDigest(p[1])
		isSlot := len(p) == 3 && p[0] == "events" && p[1] == id.TurnID
		isEvent := len(p) == 4 && p[0] == "data" && p[1] == "events" && p[2] == id.TurnID && validRetainedDigest(p[3])
		isObject := len(p) == 3 && p[0] == "data" && p[1] == "objects" && validRetainedDigest(p[2])
		if !strings.HasPrefix(ref.Key, root) || !(isAdmission || isSlot || isEvent || isObject) {
			return "", ErrConflict
		}
		if isAdmission {
			if admissionKey != "" {
				return "", ErrConflict
			}
			admissionKey = ref.Key
		}
		if isEvent {
			eventCount++
		}
		if isSlot {
			n, err := strconv.ParseUint(p[2], 10, 53)
			if err != nil || n == 0 || strconv.FormatUint(n, 10) != p[2] || plannedSlots[ref.Key] {
				return "", ErrConflict
			}
			plannedSlots[ref.Key] = true
		}
		if version.Shared && !isObject {
			return "", ErrConflict
		}
		if version.Gone && listed[ref] {
			return "", ErrConflict
		}
		if version.Gone {
			missing++
			continue
		}
		v, err := b.recoveryRead(ctx, ref)
		if errors.Is(err, s3transport.ErrObjectAbsent) {
			if listed[ref] {
				return "", errRecoveryObservation
			}
			missing++
			continue
		}
		if err != nil {
			return "", err
		}
		if !listed[ref] {
			return "", errRecoveryObservation
		}
		if v.ID != ref.Version || v.Mode != "COMPLIANCE" || v.Until.IsZero() || (record.Disposed && !version.Shared) {
			return "", ErrConflict
		}
		present[ref] = true
		switch {
		case isAdmission || isSlot:
			ent, err := b.recoveryMarker(ref.Key, v, ref)
			if err != nil || ent.commit.Turn != id.TurnID || ent.commit.Tenant != id.TenantID {
				return "", ErrConflict
			}
			markers[ref] = ent
			if isAdmission {
				a = ent
			} else {
				liveSlots[ref.Key] = append(liveSlots[ref.Key], ref)
			}
		case isEvent:
			e, err := ParseEvent(v.Data)
			if err != nil {
				return "", ErrConflict
			}
			h, err := EventHash(e)
			if err != nil || h != p[3] || h != str(e, "event_hash") || str(e, "turn_id") != id.TurnID || str(e, "tenant_id") != id.TenantID {
				return "", ErrConflict
			}
		case isObject:
			if SHA256(v.Data) != p[2] {
				return "", ErrConflict
			}
		}
	}
	// Historical plans can describe an already truncated chain containing
	// only the admission and event zero. A plan can explain a verified loss,
	// but the final full-chain check still rejects an intact open turn.
	if admissionKey == "" || eventCount != len(plannedSlots)+1 {
		return "", ErrConflict
	}
	for i := 1; i <= len(plannedSlots); i++ {
		if !plannedSlots[b.eventSlot(id.TenantID, id.TurnID, uint64(i))] {
			return "", ErrConflict
		}
	}
	for key := range slots {
		if !plannedSlots[key] {
			return "", ErrConflict
		}
	}
	read := func(ctx context.Context, ref VersionRef) (s3transport.Version, error) {
		if _, ok := record.Plan[ref]; !ok {
			return s3transport.Version{}, ErrConflict
		}
		if !present[ref] {
			return s3transport.Version{}, ErrNotFound
		}
		v, err := b.recoveryRead(ctx, ref)
		if errors.Is(err, s3transport.ErrObjectAbsent) {
			return s3transport.Version{}, errRecoveryObservation
		}
		return v, err
	}
	for _, ent := range markers {
		p := ent.commit.Predecessor
		if p != nil {
			ref := VersionRef{Key: p.Key, Version: p.Version}
			want := b.eventSlot(id.TenantID, id.TurnID, ent.commit.Seq-1)
			if ent.commit.Seq == 1 {
				want = admissionKey
			}
			if _, ok := record.Plan[ref]; !ok || p.Key != want || p.Bucket != b.bucket {
				return "", ErrConflict
			}
			if live, ok := markers[ref]; ok && !compatibleMarker(*p, live.marker) {
				return "", ErrConflict
			}
		}
		reader := func(ctx context.Context, r retainedObjectReceipt) ([]byte, error) {
			return b.recoveryBytes(ctx, r, time.Time{}, read, func(time.Time) {})
		}
		for _, r := range ent.commit.Objects {
			if _, err := reader(ctx, r); err != nil && !errors.Is(err, ErrNotFound) {
				return "", err
			}
		}
		if err := b.eventDataWithReader(ctx, &ent, reader); err != nil && !errors.Is(err, ErrNotFound) {
			return "", err
		}
	}
	if record.Disposed || len(present) == 0 {
		return recoveryDisposed, nil
	}
	if missing > 0 {
		return recoveryPartial, nil
	}
	state, err := b.recoveryChain(ctx, a, liveSlots, time.Time{}, now, time.Time{}, read)
	if err != nil {
		return "", err
	}
	if state != recoveryTerminal && state != recoveryExpired {
		return "", ErrConflict
	}
	return recoveryPlanned, nil
}
