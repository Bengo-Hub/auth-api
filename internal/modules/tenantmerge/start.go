package tenantmerge

// This file is the start of a merge: auth's own move, done in one transaction. The outlets keep
// their ids and join the target, the people follow them, the sign-in records are re-pointed, the
// source is retired, and the events that start each service's step are written to the outbox.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/app"
	"github.com/bengobox/auth-api/internal/ent/integrationconfig"
	"github.com/bengobox/auth-api/internal/ent/oauthclient"
	"github.com/bengobox/auth-api/internal/ent/tenant"
	"github.com/bengobox/auth-api/internal/ent/tenantdomain"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge/mergestate"
	"github.com/bengobox/auth-api/internal/platform/outbox"
	"github.com/bengobox/auth-api/internal/platform/outletevent"
	"github.com/bengobox/auth-api/internal/services/appoutlet"
	"github.com/bengobox/auth-api/internal/services/outletbrand"
)

var (
	// ErrBlocked: the dry run has blockers. The error is a *BlockedError carrying the report.
	ErrBlocked = errors.New("merge blocked")
	// ErrConfirmMismatch: the slug typed to confirm is not the source business's.
	ErrConfirmMismatch = errors.New("the confirmation does not match the business being merged")
)

// BlockedError is a merge that cannot start, with the report that says why.
type BlockedError struct{ Report *Report }

func (e *BlockedError) Error() string {
	return "merge blocked: " + strings.Join(e.Report.BlockerCodes(), ", ")
}

func (e *BlockedError) Is(target error) bool { return target == ErrBlocked }

// accountStep is auth's own step, done inside the start transaction.
const accountStep = "account"

// StatusMerged is the tenant status of a business merged into another. Its metadata names the
// target (MetaMergedInto) and the outlet it became there (MetaMergedIntoOutlet).
const (
	StatusMerged         = statusMerged
	MetaMergedInto       = "merged_into"
	MetaMergedIntoOutlet = "merged_into_outlet_id"
)

// Merge event types, on aggregate auth.tenant.merge (subject auth.tenant.merge.<type>).
const (
	MergeAggregate      = "auth.tenant.merge"
	EventMergeRequested = "requested"
)

// StartInput is a platform owner's request to merge SourceID into TargetID.
type StartInput struct {
	SourceID, TargetID uuid.UUID
	// Services are the history services the owner ticked to move (HistoryServices).
	Services []string
	// ConfirmSlug is the source's slug, typed by the owner to confirm.
	ConfirmSlug string
	RequestedBy string
}

// Start runs the dry run and, when nothing blocks it and the slug matches, does the account move
// in one transaction. It returns the merge, now waiting for the services, and the report it ran.
func (s *Service) Start(ctx context.Context, in StartInput) (*ent.TenantMerge, *Report, error) {
	r, err := s.DryRun(ctx, in.SourceID, in.TargetID, in.Services)
	if err != nil {
		return nil, nil, err
	}
	if !r.CanMerge {
		return nil, r, &BlockedError{Report: r}
	}
	if !strings.EqualFold(strings.TrimSpace(in.ConfirmSlug), r.Source.Slug) {
		return nil, r, ErrConfirmMismatch
	}
	tx, err := s.ent.Tx(ctx)
	if err != nil {
		return nil, r, err
	}
	m, err := s.moveAccount(ctx, tx, in, r)
	if err != nil {
		_ = tx.Rollback()
		return nil, r, err
	}
	if err := tx.Commit(); err != nil {
		return nil, r, err
	}
	return m, r, nil
}

func (s *Service) moveAccount(ctx context.Context, tx *ent.Tx, in StartInput, r *Report) (*ent.TenantMerge, error) {
	if err := lockTenants(ctx, tx, in.SourceID, in.TargetID); err != nil {
		return nil, err
	}
	// Read again under the lock: a merge that started meanwhile, an outlet or a member added since
	// the dry run, all show now.
	txs := &Service{ent: tx.Client(), subs: s.subs, roles: s.roles}
	src, err := txs.tenant(ctx, in.SourceID)
	if err != nil {
		return nil, err
	}
	tgt, err := txs.tenant(ctx, in.TargetID)
	if err != nil {
		return nil, err
	}
	fresh := &Report{Outlets: []OutletMove{}, People: []PersonMove{}, Blockers: []Blocker{}}
	if err := txs.checkTenants(ctx, fresh, src, tgt); err != nil {
		return nil, err
	}
	if err := txs.planOutlets(ctx, fresh, src, tgt); err != nil {
		return nil, err
	}
	if err := txs.planPeople(ctx, fresh, src, tgt); err != nil {
		return nil, err
	}
	r.Blockers, r.Outlets, r.People = fresh.Blockers, fresh.Outlets, fresh.People
	r.Plan.Adding, r.Plan.TargetOutlets = fresh.Plan.Adding, fresh.Plan.TargetOutlets
	r.checkRoom(tgt.Name)
	if r.Account.IntegrationsKept, err = txs.integrationsKept(ctx, src.ID, tgt.ID); err != nil {
		return nil, err
	}
	if r.CanMerge = len(r.Blockers) == 0; !r.CanMerge {
		return nil, &BlockedError{Report: r}
	}

	moved, err := moveOutlets(ctx, tx, tgt, r.Outlets)
	if err != nil {
		return nil, err
	}
	movedIDs := make([]string, 0, len(moved))
	outletMap := make(map[string]string, len(moved))
	var hq *uuid.UUID
	for i, o := range moved {
		movedIDs = append(movedIDs, o.ID.String())
		outletMap[o.ID.String()] = o.ID.String() // the outlets keep their ids
		if r.Outlets[i].SourceHQ {
			id := o.ID
			hq = &id
		}
	}
	if hq == nil && len(moved) > 0 {
		hq = &moved[0].ID // no HQ flagged: the oldest outlet stands in for it
	}
	if err := s.movePeople(ctx, tx, src, tgt, movedIDs, hq); err != nil {
		return nil, err
	}
	if err := moveSignIn(ctx, tx, src, tgt, r.Account.IntegrationsKept, hq); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	steps := map[string]mergestate.StepState{accountStep: {Status: mergestate.StepDone, Attempts: 1, UpdatedAt: now}}
	for _, name := range r.Steps {
		// The requested event below is the first request each service gets.
		steps[name] = mergestate.StepState{Status: mergestate.StepPending, Attempts: 1, UpdatedAt: now}
	}
	status := mergestate.Overall(steps)
	if !mergestate.CanMove(mergestate.StatusRequested, mergestate.StatusMovingAccount) ||
		!mergestate.CanMove(mergestate.StatusMovingAccount, status) {
		return nil, fmt.Errorf("tenant merge: the account move cannot end in %s", status)
	}
	report, err := reportMap(r)
	if err != nil {
		return nil, err
	}
	m, err := tx.TenantMerge.Create().SetSourceTenantID(src.ID).SetTargetTenantID(tgt.ID).
		SetStatus(string(status)).SetServices(tickedServices(r)).SetOutletMap(outletMap).
		SetReport(report).SetSteps(steps).SetRequestedBy(in.RequestedBy).Save(ctx)
	if err != nil {
		return nil, err
	}
	if err := retireSource(ctx, tx, src, tgt, m.ID, hq, now); err != nil {
		return nil, err
	}

	for _, o := range moved {
		if err := outbox.Write(ctx, tx.Client(), tgt.ID, "auth.outlet", o.ID, "updated", "", outletevent.Data(tgt, o)); err != nil {
			return nil, err
		}
	}
	if err := writeRequested(ctx, tx, m, r.Source, r.Target, moved, hq, r.Steps); err != nil {
		return nil, err
	}
	return m, nil
}

// writeRequested writes auth.tenant.merge.requested for the given steps, the event each service's
// merge handler acts on.
func writeRequested(ctx context.Context, tx *ent.Tx, m *ent.TenantMerge, src, tgt TenantRef, outlets []*ent.Outlet, hq *uuid.UUID, steps []string) error {
	return outbox.Write(ctx, tx.Client(), tgt.ID, MergeAggregate, m.ID, EventMergeRequested, tgt.Slug,
		requestedPayload(m, src, tgt, outlets, hq, steps))
}

// lockTenants holds both tenant rows to the end of the transaction, in id order so two merges of
// the same pair in opposite directions cannot deadlock. This repo's ent is generated without
// sql/lock, so the lock is an UPDATE, which Postgres holds like SELECT ... FOR UPDATE.
func lockTenants(ctx context.Context, tx *ent.Tx, ids ...uuid.UUID) error {
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	now := time.Now()
	for _, id := range ids {
		n, err := tx.Tenant.Update().Where(tenant.ID(id)).SetUpdatedAt(now).Save(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrTenantNotFound
		}
	}
	return nil
}

// moveOutlets moves each source outlet into the target under its new code and name. The row is
// the same, so every id other services store stays valid. Its metadata keeps every key and gains
// the brand it had in the source, sending as its own business.
func moveOutlets(ctx context.Context, tx *ent.Tx, tgt *ent.Tenant, plan []OutletMove) ([]*ent.Outlet, error) {
	out := make([]*ent.Outlet, 0, len(plan))
	for _, mv := range plan {
		o, err := tx.Outlet.Get(ctx, mv.SourceOutletID)
		if err != nil {
			return nil, err
		}
		md := maps.Clone(o.Metadata)
		if md == nil {
			md = map[string]any{}
		}
		md[outletbrand.MetadataKey] = mv.Brand.Map()
		o, err = tx.Outlet.UpdateOne(o).SetTenantID(tgt.ID).SetCode(mv.Code).SetName(mv.Name).
			SetIsHq(false).SetMetadata(md).Save(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

// movePeople brings the source's active members into the target. Someone already in the target
// keeps their roles there; if those limit them to some outlets, they gain the moved ones. Someone
// new joins with their source roles (JoinRoles): a single-outlet role keeps its home outlet (or
// the source's HQ), a multi-outlet role keeps its outlets (or all the moved ones), and an admin of
// the source becomes a manager of the moved outlets.
func (s *Service) movePeople(ctx context.Context, tx *ent.Tx, src, tgt *ent.Tenant, moved []string, hq *uuid.UUID) error {
	members, err := tx.TenantMembership.Query().
		Where(tenantmembership.TenantID(src.ID), tenantmembership.Status("active")).All(ctx)
	if err != nil || len(members) == 0 {
		return err
	}
	ids := make([]uuid.UUID, 0, len(members))
	for _, m := range members {
		ids = append(ids, m.UserID)
	}
	existing, err := tx.TenantMembership.Query().
		Where(tenantmembership.TenantID(tgt.ID), tenantmembership.UserIDIn(ids...)).All(ctx)
	if err != nil {
		return err
	}
	inTarget := map[uuid.UUID]bool{}
	for _, m := range existing {
		inTarget[m.UserID] = true
		if s.roles.IsAdmin(m.Roles) || !s.roles.MultiOutlet(m.Roles) || len(m.OutletIds) == 0 {
			continue // tenant-wide in the target, or a floor role with a home outlet there
		}
		limit := slices.Clone(m.OutletIds)
		for _, id := range moved {
			if !slices.Contains(limit, id) {
				limit = append(limit, id)
			}
		}
		if err := tx.TenantMembership.UpdateOne(m).SetOutletIds(limit).Exec(ctx); err != nil {
			return err
		}
	}
	for _, m := range members {
		if inTarget[m.UserID] {
			continue
		}
		roles := s.roles.JoinRoles(m.Roles)
		c := tx.TenantMembership.Create().SetUserID(m.UserID).SetTenantID(tgt.ID).SetRoles(roles).SetStatus("active")
		if m.Services != nil {
			c.SetServices(m.Services)
		}
		switch {
		case s.roles.IsAdmin(roles):
		case s.roles.MultiOutlet(roles):
			limit := m.OutletIds // the outlets kept their ids
			if len(limit) == 0 || s.roles.IsAdmin(m.Roles) {
				limit = moved // an admin's outlets in the source are all of them
			}
			home := m.OutletID
			if home == nil {
				home = hq
			}
			c.SetOutletIds(limit).SetNillableOutletID(home)
		case m.OutletID != nil:
			c.SetOutletID(*m.OutletID)
		default:
			c.SetNillableOutletID(hq)
		}
		if err := c.Exec(ctx); err != nil {
			return err
		}
	}
	if err := tx.TenantMembership.Update().
		Where(tenantmembership.TenantID(src.ID), tenantmembership.Status("active")).
		SetStatus(statusMerged).Exec(ctx); err != nil {
		return err
	}
	return tx.User.Update().Where(user.PrimaryTenantID(src.ID.String())).
		SetPrimaryTenantID(tgt.ID.String()).Exec(ctx)
}

// moveSignIn re-points the source's apps, integrations, OAuth clients and domains to the target.
// An integration the target has its own of stays with the source. A domain that served the whole
// source now serves its HQ outlet, so it keeps showing the source's brand. An app that acted for the
// whole source now acts for its HQ outlet only, so its key never reads or books the target's other
// outlets.
func moveSignIn(ctx context.Context, tx *ent.Tx, src, tgt *ent.Tenant, keptIntegrations []string, hq *uuid.UUID) error {
	apps, err := tx.App.Query().Where(app.TenantID(src.ID)).All(ctx)
	if err != nil {
		return err
	}
	for _, a := range apps {
		u := tx.App.UpdateOne(a).SetTenantID(tgt.ID)
		if hq != nil && appoutlet.Of(a.Metadata) == nil {
			u.SetMetadata(appoutlet.With(a.Metadata, *hq))
		}
		if err := u.Exec(ctx); err != nil {
			return err
		}
	}
	ic := tx.IntegrationConfig.Update().Where(integrationconfig.TenantID(src.ID))
	if len(keptIntegrations) > 0 {
		ic.Where(integrationconfig.NameNotIn(keptIntegrations...))
	}
	if err := ic.SetTenantID(tgt.ID).Exec(ctx); err != nil {
		return err
	}
	if err := tx.OAuthClient.Update().Where(oauthclient.TenantID(src.ID.String())).
		SetTenantID(tgt.ID.String()).Exec(ctx); err != nil {
		return err
	}
	if hq != nil {
		if err := tx.TenantDomain.Update().Where(tenantdomain.TenantID(src.ID), tenantdomain.OutletIDIsNil()).
			SetOutletID(*hq).Exec(ctx); err != nil {
			return err
		}
	}
	return tx.TenantDomain.Update().Where(tenantdomain.TenantID(src.ID)).SetTenantID(tgt.ID).Exec(ctx)
}

// retireSource marks the source merged and records where it went. Sign-in already refuses a
// tenant that is not active, and public lookups read merged_into to send visitors on, to the
// outlet in merged_into_outlet_id (the source's HQ).
func retireSource(ctx context.Context, tx *ent.Tx, src, tgt *ent.Tenant, mergeID uuid.UUID, hq *uuid.UUID, at time.Time) error {
	md := maps.Clone(src.Metadata)
	if md == nil {
		md = map[string]any{}
	}
	md[MetaMergedInto] = tgt.ID.String()
	md["merged_into_slug"] = tgt.Slug
	md["merged_at"] = at.Format(time.RFC3339)
	md["merge_id"] = mergeID.String()
	if hq != nil {
		md[MetaMergedIntoOutlet] = hq.String()
	}
	return tx.Tenant.UpdateOne(src).SetStatus(statusMerged).SetMetadata(md).Exec(ctx)
}

func tickedServices(r *Report) []string {
	out := []string{}
	for _, sc := range r.Services {
		if sc.Ticked {
			out = append(out, sc.Name)
		}
	}
	return out
}

// reportMap stores the report the merge ran on, as the owner saw it.
func reportMap(r *Report) (map[string]any, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

// requestedPayload is what each service's merge handler reads. It never carries the tax PIN.
// hq_outlet_id is the outlet the source as a whole became (its HQ), for records that belonged to
// the whole business rather than one outlet, such as an email domain.
func requestedPayload(m *ent.TenantMerge, src, tgt TenantRef, moved []*ent.Outlet, hq *uuid.UUID, names []string) map[string]any {
	outlets := make([]map[string]any, 0, len(moved))
	for _, o := range moved {
		outlets = append(outlets, map[string]any{"id": o.ID.String(), "code": o.Code, "name": o.Name})
	}
	steps := make([]map[string]any, 0, len(names))
	for _, name := range names {
		steps = append(steps, map[string]any{"service": name, "history": slices.Contains(m.Services, name)})
	}
	data := map[string]any{
		"merge_id":         m.ID.String(),
		"source_tenant_id": src.ID.String(),
		"source_slug":      src.Slug,
		"target_tenant_id": tgt.ID.String(),
		"target_slug":      tgt.Slug,
		"outlets":          outlets,
		"outlet_map":       m.OutletMap,
		"steps":            steps,
	}
	if hq != nil {
		data["hq_outlet_id"] = hq.String()
	}
	return data
}
