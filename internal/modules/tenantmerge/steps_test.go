package tenantmerge

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge/mergestate"
)

// waitingMerge records a merge of the-nook into urban-loft whose account move is done and whose
// service steps are pending since at.
func waitingMerge(t *testing.T, f *nookFixture, at time.Time, services ...string) *ent.TenantMerge {
	t.Helper()
	steps := map[string]mergestate.StepState{accountStep: {Status: mergestate.StepDone, Attempts: 1, UpdatedAt: at}}
	for _, name := range services {
		steps[name] = mergestate.StepState{Status: mergestate.StepPending, Attempts: 1, UpdatedAt: at}
	}
	return f.c.TenantMerge.Create().SetSourceTenantID(f.nook.ID).SetTargetTenantID(f.loft.ID).
		SetStatus(string(mergestate.StatusWaitingServices)).SetSteps(steps).SetServices([]string{"treasury"}).
		SetOutletMap(map[string]string{f.nookMain.ID.String(): f.nookMain.ID.String()}).
		SetRequestedBy("owner-1").SaveX(context.Background())
}

func (f *nookFixture) svc() *Service { return New(f.c, f.subs, fakeRanks{}) }

func TestRecordResultCompletes(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	m := waitingMerge(t, f, time.Now(), "subscriptions", "treasury")
	if err := f.svc().RecordResult(ctx, m.ID, "subscriptions", true, 1, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.c.TenantMerge.GetX(ctx, m.ID); got.Status != string(mergestate.StatusWaitingServices) {
		t.Fatalf("one step left: status = %s", got.Status)
	}
	if err := f.svc().RecordResult(ctx, m.ID, "treasury", true, 12, ""); err != nil {
		t.Fatal(err)
	}
	got := f.c.TenantMerge.GetX(ctx, m.ID)
	if got.Status != string(mergestate.StatusCompleted) || got.CompletedAt == nil {
		t.Fatalf("status = %s, completed_at = %v", got.Status, got.CompletedAt)
	}
	if st := got.Steps["treasury"]; st.Status != mergestate.StepDone || st.Rows != 12 {
		t.Fatalf("treasury step = %+v", st)
	}
}

func TestRecordResultFailedThenRetry(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	svc := f.svc()
	m := waitingMerge(t, f, time.Now(), "subscriptions", "treasury")
	if err := svc.RecordResult(ctx, m.ID, "subscriptions", true, 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.RecordResult(ctx, m.ID, "treasury", false, 0, "ledger locked"); err != nil {
		t.Fatal(err)
	}
	got := f.c.TenantMerge.GetX(ctx, m.ID)
	if got.Status != string(mergestate.StatusNeedsAttention) || got.LastError != "treasury: ledger locked" {
		t.Fatalf("status = %s, last_error = %q", got.Status, got.LastError)
	}
	if err := svc.Retry(ctx, m.ID, "subscriptions"); !errors.Is(err, ErrStepNotFailed) {
		t.Fatalf("retrying a done step: err = %v", err)
	}

	if err := svc.Retry(ctx, m.ID, "treasury"); err != nil {
		t.Fatal(err)
	}
	got = f.c.TenantMerge.GetX(ctx, m.ID)
	if st := got.Steps["treasury"]; got.Status != string(mergestate.StatusWaitingServices) ||
		st.Status != mergestate.StepPending || st.Attempts != 2 || st.LastError != "" {
		t.Fatalf("after retry: %s %+v", got.Status, st)
	}
	evs := f.c.OutboxEvent.Query().Where(outboxevent.AggregateID(m.ID), outboxevent.EventType(EventMergeRequested)).AllX(ctx)
	if len(evs) != 1 {
		t.Fatalf("retry events = %d, want 1", len(evs))
	}
	var event struct {
		Payload struct {
			Steps   []map[string]any `json:"steps"`
			Outlets []map[string]any `json:"outlets"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(evs[0].Payload, &event); err != nil {
		t.Fatal(err)
	}
	if s := event.Payload.Steps; len(s) != 1 || s[0]["service"] != "treasury" || s[0]["history"] != true {
		t.Fatalf("retry asks only the failed service: %v", s)
	}
	if o := event.Payload.Outlets; len(o) != 1 || o[0]["id"] != f.nookMain.ID.String() {
		t.Fatalf("outlets = %v", o)
	}
	if err := svc.Retry(ctx, m.ID, "treasury"); !errors.Is(err, ErrStepNotFailed) {
		t.Fatalf("a pending step cannot be retried: err = %v", err)
	}

	// A late duplicate for a step already done changes nothing.
	before := f.c.TenantMerge.GetX(ctx, m.ID)
	if err := svc.RecordResult(ctx, m.ID, "subscriptions", false, 0, "late"); err != nil {
		t.Fatal(err)
	}
	if after := f.c.TenantMerge.GetX(ctx, m.ID); after.Steps["subscriptions"] != before.Steps["subscriptions"] || after.Status != before.Status {
		t.Fatalf("a late duplicate changed the merge: %+v", after.Steps["subscriptions"])
	}
	if err := svc.RecordResult(ctx, m.ID, "treasury", true, 3, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.c.TenantMerge.GetX(ctx, m.ID); got.Status != string(mergestate.StatusCompleted) || got.LastError != "" {
		t.Fatalf("after the retried step: %s %q", got.Status, got.LastError)
	}
}

func TestStatusTimesOut(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	m := waitingMerge(t, f, time.Now().Add(-31*time.Minute), "treasury")
	got, err := f.svc().Status(ctx, f.nook.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != m.ID || got.Status != string(mergestate.StatusNeedsAttention) {
		t.Fatalf("status = %s", got.Status)
	}
	if st := got.Steps["treasury"]; st.Status != mergestate.StepFailed || st.LastError != "no answer from treasury" {
		t.Fatalf("treasury = %+v", st)
	}
	if st := got.Steps[accountStep]; st.Status != mergestate.StepDone {
		t.Fatalf("a done step never times out: %+v", st)
	}

	fresh := waitingMerge(t, f, time.Now().Add(-31*time.Minute), "treasury")
	got, err = f.svc().WithStepTimeout(time.Hour).Status(ctx, f.nook.ID)
	if err != nil || got.ID != fresh.ID || got.Status != string(mergestate.StatusWaitingServices) {
		t.Fatalf("with a 1h timeout the step is still waiting: %v %v", got, err)
	}
	if _, err := f.svc().Status(ctx, f.loft.ID); !errors.Is(err, ErrMergeNotFound) {
		t.Fatalf("no merge: err = %v", err)
	}
}

func TestRecordResultIgnoresUnknown(t *testing.T) {
	ctx := context.Background()
	f := seedNook(t)
	svc := f.svc()
	if err := svc.RecordResult(ctx, uuid.New(), "treasury", true, 0, ""); err != nil {
		t.Fatalf("an unknown merge is ignored: %v", err)
	}
	m := waitingMerge(t, f, time.Now(), "treasury")
	if err := svc.RecordResult(ctx, m.ID, "erp", true, 0, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.c.TenantMerge.GetX(ctx, m.ID); len(got.Steps) != 2 || got.Status != m.Status {
		t.Fatalf("a service that is not a step changed the merge: %v", got.Steps)
	}
	f.c.TenantMerge.UpdateOne(m).SetStatus(string(mergestate.StatusCancelled)).ExecX(ctx)
	if err := svc.RecordResult(ctx, m.ID, "treasury", true, 0, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.c.TenantMerge.GetX(ctx, m.ID); got.Steps["treasury"].Status != mergestate.StepPending {
		t.Fatal("a cancelled merge takes no more answers")
	}
}
