package auth

import (
	"context"
	"math/rand/v2"
	"strings"
	"time"

	"entgo.io/ent/dialect/sql"
	"entgo.io/ent/dialect/sql/sqljson"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/clients/subscription"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenant"
	"github.com/bengobox/auth-api/internal/services/usecase"
)

// MetaTrialPending in tenant metadata is the trial plan a new organisation still has to get: the
// sign-up call to subscriptions-api failed, so it is tried again when the organisation is
// approved and by the sweep (a tenant without a plan is refused by every service; 2026-11-25).
const MetaTrialPending = "trial_plan_pending"

// The sweep backs off: attempt n waits trialBase * 2^n (at most trialMax) and stops after
// trialAttempts; a tenant that still has no plan then needs the platform owner.
const (
	metaTrialAttempts = "trial_attempts"
	metaTrialNext     = "trial_next_at"
	trialBase         = 15 * time.Minute
	trialMax          = 24 * time.Hour
	trialAttempts     = 8
)

// trialDue reports whether the sweep may try this tenant now.
func trialDue(t *ent.Tenant, now time.Time) bool {
	if n, _ := t.Metadata[metaTrialAttempts].(float64); int(n) >= trialAttempts {
		return false
	}
	if s, _ := t.Metadata[metaTrialNext].(string); s != "" {
		if at, err := time.Parse(time.RFC3339, s); err == nil && now.Before(at) {
			return false
		}
	}
	return true
}

// trialBackoff is the wait after the nth failed attempt.
func trialBackoff(n int) time.Duration {
	d := trialBase
	for i := 1; i < n && d < trialMax; i++ {
		d *= 2
	}
	return min(d, trialMax)
}

// jitter adds up to a tenth of d at random, so tenants that failed together do not retry together.
func jitter(d time.Duration) time.Duration {
	return d + time.Duration(rand.Int64N(int64(d)/10+1))
}

// TrialPlanFor is the plan a tenant's trial starts on: the one sign-up chose, else its use case's.
// Empty means the use case has no trial plan, so the platform owner picks one.
func TrialPlanFor(t *ent.Tenant) string {
	if p, _ := t.Metadata[MetaTrialPending].(string); strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	uc := ""
	if t.UseCase != nil {
		uc = *t.UseCase
	}
	return usecase.TrialPlan(uc)
}

// StartTrial gives a new organisation its trial, on the chosen plan or else its use case's, and
// returns the tenant as stored afterwards. Sign-up and both admin create paths use it, so a failed
// call is always kept for the sweep.
func StartTrial(ctx context.Context, db *ent.Client, sc *subscription.Client, logger *zap.Logger, t *ent.Tenant, plan string) *ent.Tenant {
	if plan = strings.TrimSpace(plan); plan == "" {
		plan = TrialPlanFor(t)
	}
	ensureTrial(ctx, db, sc, logger, t, plan)
	if fresh, err := db.Tenant.Get(ctx, t.ID); err == nil {
		return fresh
	}
	return t
}

// EnsureTrial gives a tenant with no subscription its trial. It does nothing for a tenant that has
// one, and reports whether the tenant has a plan afterwards. A failure is logged and kept for the
// sweep.
func EnsureTrial(ctx context.Context, db *ent.Client, sc *subscription.Client, logger *zap.Logger, t *ent.Tenant) bool {
	if t == nil {
		return false
	}
	return ensureTrial(ctx, db, sc, logger, t, TrialPlanFor(t))
}

func ensureTrial(ctx context.Context, db *ent.Client, sc *subscription.Client, logger *zap.Logger, t *ent.Tenant, plan string) bool {
	if sc == nil {
		return false
	}
	if t.SubscriptionID != nil && *t.SubscriptionID != "" {
		return true
	}
	if plan == "" {
		logger.Warn("no trial plan for this use case, the platform owner has to assign one",
			zap.String("tenant_id", t.ID.String()), zap.Stringp("use_case", t.UseCase))
		return false
	}
	// The inviting tenant's code, kept on the tenant at sign-up, so a retry still credits them.
	referredByCode, _ := t.Metadata[MetaReferredByCode].(string)
	sub, err := sc.CreateTrialSubscription(ctx, t.ID, plan, t.Slug, t.Name, referredByCode)
	if err != nil {
		// One made earlier, whose id never reached this row, counts as a plan.
		if strings.Contains(err.Error(), "already has a subscription") {
			clearTrialPending(ctx, db, t)
			return true
		}
		logger.Warn("trial subscription still missing", zap.String("tenant_id", t.ID.String()), zap.String("plan", plan), zap.Error(err))
		meta := map[string]any{}
		for k, v := range t.Metadata {
			meta[k] = v
		}
		n, _ := meta[metaTrialAttempts].(float64)
		meta[MetaTrialPending] = plan
		meta[metaTrialAttempts] = int(n) + 1
		meta[metaTrialNext] = time.Now().UTC().Add(jitter(trialBackoff(int(n) + 1))).Format(time.RFC3339)
		_ = db.Tenant.UpdateOneID(t.ID).SetMetadata(meta).Exec(ctx)
		return false
	}
	meta := map[string]any{}
	for k, v := range t.Metadata {
		meta[k] = v
	}
	delete(meta, MetaTrialPending)
	delete(meta, metaTrialAttempts)
	delete(meta, metaTrialNext)
	if err := db.Tenant.UpdateOneID(t.ID).SetMetadata(meta).
		SetSubscriptionID(sub.ID.String()).SetSubscriptionPlan(sub.PlanCode).SetSubscriptionStatus(sub.Status).
		SetNillableSubscriptionExpiresAt(sub.TrialEndsAt).Exec(ctx); err != nil {
		logger.Warn("trial made, tenant row not updated", zap.String("tenant_id", t.ID.String()), zap.Error(err))
	}
	logger.Info("trial subscription provisioned", zap.String("tenant_id", t.ID.String()), zap.String("plan", sub.PlanCode))
	return true
}

func clearTrialPending(ctx context.Context, db *ent.Client, t *ent.Tenant) {
	if _, ok := t.Metadata[MetaTrialPending]; !ok {
		return
	}
	meta := map[string]any{}
	for k, v := range t.Metadata {
		meta[k] = v
	}
	delete(meta, MetaTrialPending)
	_ = db.Tenant.UpdateOneID(t.ID).SetMetadata(meta).Exec(ctx)
}

// SweepTrials tries again for every active tenant still waiting for its trial.
func SweepTrials(ctx context.Context, db *ent.Client, sc *subscription.Client, logger *zap.Logger) error {
	rows, err := db.Tenant.Query().Where(tenant.StatusEQ("active"), func(s *sql.Selector) {
		s.Where(sqljson.HasKey(tenant.FieldMetadata, sqljson.Path(MetaTrialPending)))
	}).Limit(100).All(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, t := range rows {
		if trialDue(t, now) {
			EnsureTrial(ctx, db, sc, logger, t)
		}
	}
	return nil
}
