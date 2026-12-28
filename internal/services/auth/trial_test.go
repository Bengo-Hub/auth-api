package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/clients/subscription"
	"github.com/bengobox/auth-api/internal/ent"
)

// The trial a tenant still waits for is the plan its sign-up chose; without one, its use case's.
func TestTrialPlanFor(t *testing.T) {
	uc := "fbo"
	if p := TrialPlanFor(&ent.Tenant{Metadata: map[string]any{MetaTrialPending: "MARKETFLOW_STARTER"}}); p != "MARKETFLOW_STARTER" {
		t.Fatal(p)
	}
	if p := TrialPlanFor(&ent.Tenant{UseCase: &uc}); p == "" {
		t.Fatal("no plan for a use case")
	}
}

// A new organisation gets its use case's plan when nobody chose one, a failed call is kept for the
// sweep, and a use case without a trial plan asks subscriptions-api for nothing.
func TestStartTrial(t *testing.T) {
	_, db, _ := newPhoneSignupTestService(t)
	ctx := context.Background()
	var asked []string
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			PlanCode string `json:"plan_code"`
			Code     string `json:"referred_by_code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		asked = append(asked, body.PlanCode+"/"+body.Code)
		w.Header().Set("Content-Type", "application/json")
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"plan not found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": uuid.NewString(), "plan_code": body.PlanCode, "status": "TRIAL"})
	}))
	t.Cleanup(srv.Close)
	sc := subscription.NewClient(subscription.Config{BaseURL: srv.URL}, zap.NewNop())
	start := func(slug, useCase, plan, code string) *ent.Tenant {
		create := db.Tenant.Create().SetName(slug).SetSlug(slug).SetUseCase(useCase).SetStatus("active")
		if code != "" {
			create.SetMetadata(map[string]any{MetaReferredByCode: code})
		}
		return StartTrial(ctx, db, sc, zap.NewNop(), create.SaveX(ctx), plan)
	}
	plan := func(t *ent.Tenant) string {
		if t.SubscriptionPlan == nil {
			return ""
		}
		return *t.SubscriptionPlan
	}

	if got := plan(start("trial-default", "fbo", "", "")); got != "MARKETFLOW_STARTER" {
		t.Fatalf("use case plan: got %q", got)
	}
	if got := plan(start("trial-chosen", "fbo", "MARKETFLOW_LITE", "FRIEND")); got != "MARKETFLOW_LITE" {
		t.Fatalf("chosen plan: got %q", got)
	}
	if got := start("trial-none", "logistics", "", ""); plan(got) != "" || got.Metadata[MetaTrialPending] != nil {
		t.Fatalf("no trial plan: got %q %v", plan(got), got.Metadata)
	}
	if want := "MARKETFLOW_STARTER/ MARKETFLOW_LITE/FRIEND"; strings.Join(asked, " ") != want {
		t.Fatalf("asked %v, want %q", asked, want)
	}

	fail = true
	waiting := start("trial-failed", "fbo", "MARKETFLOW_LITE", "FRIEND")
	if plan(waiting) != "" || waiting.Metadata[MetaTrialPending] != "MARKETFLOW_LITE" || waiting.Metadata[metaTrialNext] == nil {
		t.Fatalf("a failed trial must wait for the sweep: %v", waiting.Metadata)
	}
	fail = false
	if !EnsureTrial(ctx, db, sc, zap.NewNop(), waiting) {
		t.Fatal("the retry must give the trial")
	}
	if last := asked[len(asked)-1]; last != "MARKETFLOW_LITE/FRIEND" {
		t.Fatalf("the retry must keep the chosen plan and the inviter's code, asked %q", last)
	}
	if done := db.Tenant.GetX(ctx, waiting.ID); plan(done) != "MARKETFLOW_LITE" || done.Metadata[MetaTrialPending] != nil {
		t.Fatalf("after the retry: %q %v", plan(done), done.Metadata)
	}
}

// The sweep backs off and stops: it never retries a tenant forever.
func TestTrialSweepBacksOff(t *testing.T) {
	if trialBackoff(1) != trialBase || trialBackoff(2) != 2*trialBase || trialBackoff(30) != trialMax {
		t.Fatal(trialBackoff(1), trialBackoff(2), trialBackoff(30))
	}
	now := time.Now()
	if !trialDue(&ent.Tenant{Metadata: map[string]any{}}, now) {
		t.Fatal("first try")
	}
	if trialDue(&ent.Tenant{Metadata: map[string]any{metaTrialNext: now.Add(time.Hour).Format(time.RFC3339)}}, now) {
		t.Fatal("waited")
	}
	if trialDue(&ent.Tenant{Metadata: map[string]any{metaTrialAttempts: float64(trialAttempts)}}, now) {
		t.Fatal("stopped")
	}
}
