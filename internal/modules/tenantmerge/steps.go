package tenantmerge

// This file follows a merge after the account move: each service answers on
// <service>.tenant.merge.completed or .failed, a step that stays unanswered fails after the step
// timeout, and a platform owner may retry a failed step.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outlet"
	entmerge "github.com/bengobox/auth-api/internal/ent/tenantmerge"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge/mergestate"
)

var (
	ErrMergeNotFound = errors.New("merge not found")
	// ErrStepNotFailed: only a failed step of a merge that needs attention can be retried.
	ErrStepNotFailed = errors.New("the step has not failed")
)

// DefaultStepTimeout is how long a service has to answer when MERGE_STEP_TIMEOUT is not set.
const DefaultStepTimeout = 30 * time.Minute

// WithStepTimeout sets how long a service step may go unanswered. Zero keeps the default.
func (s *Service) WithStepTimeout(d time.Duration) *Service {
	s.stepTimeout = d
	return s
}

func (s *Service) timeout() time.Duration {
	if s.stepTimeout > 0 {
		return s.stepTimeout
	}
	return DefaultStepTimeout
}

// RecordResult applies one service's answer. An unknown merge, a service that is not one of its
// steps, a step already done, or a merge no longer open is ignored, so a redelivered or late
// answer changes nothing. A success that arrives after the step timed out still counts.
func (s *Service) RecordResult(ctx context.Context, mergeID uuid.UUID, service string, ok bool, rows int, reason string) error {
	err := s.updateMerge(ctx, mergeID, func(m *ent.TenantMerge, steps map[string]mergestate.StepState) (bool, error) {
		st, has := steps[service]
		if !has || st.Status == mergestate.StepDone || !mergestate.Status(m.Status).Open() {
			return false, nil
		}
		st.Status, st.Rows, st.LastError, st.UpdatedAt = mergestate.StepDone, rows, "", time.Now().UTC()
		if !ok {
			if reason == "" {
				reason = service + " could not finish its part of the merge"
			}
			st.Status, st.LastError = mergestate.StepFailed, reason
		}
		steps[service] = st
		return true, nil
	})
	if errors.Is(err, ErrMergeNotFound) {
		return nil
	}
	return err
}

// Status returns the newest merge of the source business. A step pending or running for longer
// than the step timeout is failed first, so a service that never answered shows as one to retry.
func (s *Service) Status(ctx context.Context, sourceID uuid.UUID) (*ent.TenantMerge, error) {
	m, err := s.ent.TenantMerge.Query().Where(entmerge.SourceTenantID(sourceID)).
		Order(ent.Desc(entmerge.FieldCreatedAt)).First(ctx)
	if ent.IsNotFound(err) {
		return nil, ErrMergeNotFound
	}
	if err != nil || !s.anyExpired(m, time.Now()) {
		return m, err
	}
	if err := s.updateMerge(ctx, m.ID, func(m *ent.TenantMerge, steps map[string]mergestate.StepState) (bool, error) {
		now := time.Now()
		changed := false
		for name, st := range steps {
			if s.expired(st, now) && mergestate.Status(m.Status).Open() {
				st.Status, st.LastError, st.UpdatedAt = mergestate.StepFailed, "no answer from "+name, now.UTC()
				steps[name] = st
				changed = true
			}
		}
		return changed, nil
	}); err != nil {
		return nil, err
	}
	return s.ent.TenantMerge.Get(ctx, m.ID)
}

func (s *Service) expired(st mergestate.StepState, now time.Time) bool {
	return (st.Status == mergestate.StepPending || st.Status == mergestate.StepRunning) && now.Sub(st.UpdatedAt) > s.timeout()
}

func (s *Service) anyExpired(m *ent.TenantMerge, now time.Time) bool {
	for _, st := range m.Steps {
		if s.expired(st, now) {
			return true
		}
	}
	return false
}

// Retry asks the service again for a failed step of a merge that needs attention. It writes
// auth.tenant.merge.requested holding only that step.
func (s *Service) Retry(ctx context.Context, mergeID uuid.UUID, service string) error {
	return s.updateMerge(ctx, mergeID, func(m *ent.TenantMerge, steps map[string]mergestate.StepState) (bool, error) {
		st, has := steps[service]
		if !has || st.Status != mergestate.StepFailed || m.Status != string(mergestate.StatusNeedsAttention) {
			return false, ErrStepNotFailed
		}
		st.Status, st.Attempts, st.LastError, st.UpdatedAt = mergestate.StepPending, st.Attempts+1, "", time.Now().UTC()
		steps[service] = st
		return true, nil
	}, func(ctx context.Context, tx *ent.Tx, m *ent.TenantMerge) error {
		return s.requestAgain(ctx, tx, m, service)
	})
}

func (s *Service) requestAgain(ctx context.Context, tx *ent.Tx, m *ent.TenantMerge, service string) error {
	src, err := tx.Tenant.Get(ctx, m.SourceTenantID)
	if err != nil {
		return err
	}
	tgt, err := tx.Tenant.Get(ctx, m.TargetTenantID)
	if err != nil {
		return err
	}
	ids := make([]uuid.UUID, 0, len(m.OutletMap))
	for id := range m.OutletMap {
		if u, err := uuid.Parse(id); err == nil {
			ids = append(ids, u)
		}
	}
	outlets, err := tx.Outlet.Query().Where(outlet.IDIn(ids...)).Order(ent.Asc(outlet.FieldCode)).All(ctx)
	if err != nil {
		return err
	}
	var hq *uuid.UUID
	if id, err := uuid.Parse(stringMeta(src.Metadata, MetaMergedIntoOutlet)); err == nil {
		hq = &id
	}
	return writeRequested(ctx, tx, m, ref(src), ref(tgt), outlets, hq, []string{service})
}

func stringMeta(md map[string]any, key string) string {
	s, _ := md[key].(string)
	return s
}

// updateMerge changes a merge's steps under a row lock, then moves its status to what the steps
// add up to and saves both. change reports whether it changed anything; after, when given, runs
// in the same transaction once the row is saved.
func (s *Service) updateMerge(ctx context.Context, id uuid.UUID,
	change func(*ent.TenantMerge, map[string]mergestate.StepState) (bool, error),
	after ...func(context.Context, *ent.Tx, *ent.TenantMerge) error) error {
	tx, err := s.ent.Tx(ctx)
	if err != nil {
		return err
	}
	if err := s.updateMergeTx(ctx, tx, id, change, after); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func (s *Service) updateMergeTx(ctx context.Context, tx *ent.Tx, id uuid.UUID,
	change func(*ent.TenantMerge, map[string]mergestate.StepState) (bool, error),
	after []func(context.Context, *ent.Tx, *ent.TenantMerge) error) error {
	// The lock, as in lockTenants: an UPDATE holds the row to the end of the transaction.
	n, err := tx.TenantMerge.Update().Where(entmerge.ID(id)).SetUpdatedAt(time.Now()).Save(ctx)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrMergeNotFound
	}
	m, err := tx.TenantMerge.Get(ctx, id)
	if err != nil {
		return err
	}
	steps := maps.Clone(m.Steps)
	if steps == nil {
		steps = map[string]mergestate.StepState{}
	}
	changed, err := change(m, steps)
	if err != nil || !changed {
		return err
	}
	from := mergestate.Status(m.Status)
	to := mergestate.Overall(steps)
	up := tx.TenantMerge.UpdateOne(m).SetSteps(steps)
	if to != from {
		if !reachable(from, to) {
			return fmt.Errorf("tenant merge %s: cannot go from %s to %s", id, from, to)
		}
		up.SetStatus(string(to))
	}
	switch to {
	case mergestate.StatusCompleted:
		up.SetCompletedAt(time.Now().UTC()).SetLastError("")
	case mergestate.StatusNeedsAttention:
		up.SetLastError(firstFailure(steps))
	default:
		up.SetLastError("")
	}
	if m, err = up.Save(ctx); err != nil {
		return err
	}
	for _, fn := range after {
		if err := fn(ctx, tx, m); err != nil {
			return err
		}
	}
	return nil
}

// reachable allows a direct move, or one through waiting_services: a late success for the last
// failed step completes a merge that needs attention.
func reachable(from, to mergestate.Status) bool {
	if mergestate.CanMove(from, to) {
		return true
	}
	via := mergestate.StatusWaitingServices
	return mergestate.CanMove(from, via) && mergestate.CanMove(via, to)
}

// firstFailure is the merge's last_error: the first failed step by name, with its reason.
func firstFailure(steps map[string]mergestate.StepState) string {
	for _, name := range slices.Sorted(maps.Keys(steps)) {
		if st := steps[name]; st.Status == mergestate.StepFailed {
			return name + ": " + st.LastError
		}
	}
	return ""
}
