// Package tenantmerge merges a business (source tenant S) into another (target T) as one more
// outlet of T. This file is the dry run: it reads auth's own tables and T's plan, and writes
// nothing. Design: docs/superpowers/specs/2026-12-19-tenant-merge-design.md.
package tenantmerge

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/clients/subscription"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/app"
	"github.com/bengobox/auth-api/internal/ent/integrationconfig"
	"github.com/bengobox/auth-api/internal/ent/oauthclient"
	"github.com/bengobox/auth-api/internal/ent/outlet"
	"github.com/bengobox/auth-api/internal/ent/tenantdomain"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	entmerge "github.com/bengobox/auth-api/internal/ent/tenantmerge"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge/mergestate"
	"github.com/bengobox/auth-api/internal/services/outletbrand"
)

var (
	ErrTenantNotFound = errors.New("tenant not found")
	ErrUnknownService = errors.New("unknown service")
)

// HistoryServices are the services whose history the owner may tick to move (spec, goal 4).
var HistoryServices = []string{"pos", "inventory", "treasury", "ordering", "logistics", "marketflow", "notifications", "erp", "projects"}

// statusMerged is the tenant status of a business that was merged into another.
const statusMerged = "merged"

// defaultHQCode is the code every tenant's first outlet gets. In the target it would read as the
// target's own main branch, so a moved MAIN outlet is renamed after its business.
const defaultHQCode = "MAIN"

// SubscriptionLookup reads a tenant's subscription (implemented by the subscriptions client).
type SubscriptionLookup interface {
	GetTenantSubscription(ctx context.Context, tenantID uuid.UUID) (*subscription.TenantSubscription, error)
}

// RoleRanker ranks a membership's roles the way billing and broadcasts pick a business's owner,
// so the merge never keeps a second ranking.
type RoleRanker interface {
	Rank(roles []string, platformStaff bool) int
	PlatformStaff(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error)
	// IsAdmin: the roles work across the whole tenant. MultiOutlet: they may work several outlets.
	IsAdmin(roles []string) bool
	MultiOutlet(roles []string) bool
	// JoinRoles are the roles a newcomer from the source gets in the target. Running the source
	// never makes them an admin of all of the target: an admin role becomes the outlet manager
	// role, which the merge limits to the moved outlets (owner, 2026-12-24).
	JoinRoles(roles []string) []string
}

// subscriptionsStep is the step every merge has: the target takes over the source's billing.
const subscriptionsStep = "subscriptions"

// Service runs tenant merges.
type Service struct {
	ent   *ent.Client
	subs  SubscriptionLookup
	roles RoleRanker
	// stepTimeout is how long a service step may go unanswered before it counts as failed.
	stepTimeout time.Duration
}

// New builds the service. A nil subs means T's plan cannot be checked, which blocks the merge.
func New(client *ent.Client, subs SubscriptionLookup, roles RoleRanker) *Service {
	return &Service{ent: client, subs: subs, roles: roles}
}

// DryRun reports what merging source into target would do. It writes nothing.
func (s *Service) DryRun(ctx context.Context, sourceID, targetID uuid.UUID, ticked []string) (*Report, error) {
	tick := map[string]bool{}
	for _, name := range ticked {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		if !slices.Contains(HistoryServices, name) {
			return nil, fmt.Errorf("%w: %s", ErrUnknownService, name)
		}
		tick[name] = true
	}
	src, err := s.tenant(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	tgt, err := s.tenant(ctx, targetID)
	if err != nil {
		return nil, err
	}
	r := &Report{Source: ref(src), Target: ref(tgt), Outlets: []OutletMove{}, People: []PersonMove{}, Blockers: []Blocker{}}
	if src.ID == tgt.ID {
		r.block(BlockSameTenant, "A business cannot be merged into itself.")
		return r, nil
	}

	if err := s.checkTenants(ctx, r, src, tgt); err != nil {
		return nil, err
	}
	s.checkTaxPIN(r, src, tgt)
	if err := s.planOutlets(ctx, r, src, tgt); err != nil {
		return nil, err
	}
	if err := s.planPeople(ctx, r, src, tgt); err != nil {
		return nil, err
	}
	if err := s.countAccount(ctx, r, src, tgt); err != nil {
		return nil, err
	}
	s.checkPlan(ctx, r, src, tgt, tick)
	r.CanMerge = len(r.Blockers) == 0
	return r, nil
}

func (s *Service) tenant(ctx context.Context, id uuid.UUID) (*ent.Tenant, error) {
	t, err := s.ent.Tenant.Get(ctx, id)
	if ent.IsNotFound(err) {
		return nil, ErrTenantNotFound
	}
	return t, err
}

func ref(t *ent.Tenant) TenantRef { return TenantRef{ID: t.ID, Slug: t.Slug, Name: t.Name} }

// checkTenants blocks demo tenants, a business already merged on either side, and a merge of
// either business that is still under way.
func (s *Service) checkTenants(ctx context.Context, r *Report, src, tgt *ent.Tenant) error {
	if src.IsDemo || tgt.IsDemo {
		r.block(BlockDemoTenant, "Demo businesses cannot be merged.")
	}
	for _, side := range []struct {
		t    *ent.Tenant
		code string
		msg  string
	}{
		{src, BlockSourceMerged, "%s was already merged into another business."},
		{tgt, BlockTargetMerged, "%s was itself merged into another business; merge into that one instead."},
	} {
		merged := side.t.Status == statusMerged
		if !merged {
			done, err := s.ent.TenantMerge.Query().Where(entmerge.SourceTenantID(side.t.ID),
				entmerge.Status(string(mergestate.StatusCompleted))).Exist(ctx)
			if err != nil {
				return err
			}
			merged = done
		}
		if merged {
			r.block(side.code, fmt.Sprintf(side.msg, side.t.Name))
		}
	}
	ids := []uuid.UUID{src.ID, tgt.ID}
	open, err := s.ent.TenantMerge.Query().Where(
		entmerge.Or(entmerge.SourceTenantIDIn(ids...), entmerge.TargetTenantIDIn(ids...)),
		entmerge.StatusNotIn(string(mergestate.StatusCompleted), string(mergestate.StatusCancelled)),
	).Exist(ctx)
	if err != nil {
		return err
	}
	if open {
		r.block(BlockMergeOpen, "A merge of one of these businesses is still under way. Finish or cancel it first.")
	}
	return nil
}

// checkTaxPIN applies the owner's rule: both tenants need a PIN and the two must match.
func (s *Service) checkTaxPIN(r *Report, src, tgt *ent.Tenant) {
	sp, tp := TaxPIN(src), TaxPIN(tgt)
	r.TaxPIN = TaxPINCheck{Source: presence(sp), Target: presence(tp), Match: sp != "" && sp == tp}
	for _, t := range []struct {
		pin  string
		name string
	}{{sp, src.Name}, {tp, tgt.Name}} {
		if t.pin == "" {
			r.block(BlockTaxPINMissing, t.name+" has no tax PIN on file. Set it in the business settings before merging.")
		}
	}
	if sp != "" && tp != "" && sp != tp {
		r.block(BlockTaxPINDiffers, "The two businesses have different tax PINs, so they are different taxpayers and cannot be merged.")
	}
}

func presence(pin string) string {
	if pin == "" {
		return PINMissing
	}
	return PINOnFile
}

// planOutlets maps each source outlet to the outlet it becomes in the target. A code the target
// already uses, or the default MAIN, becomes the source's slug in capitals (THE-NOOK), then
// THE-NOOK-2 and on until it is free. The source's HQ is named after the business. Every moved
// outlet carries the source's brand with sender "own", so it never sends as the target.
func (s *Service) planOutlets(ctx context.Context, r *Report, src, tgt *ent.Tenant) error {
	srcOutlets, err := s.ent.Outlet.Query().Where(outlet.TenantID(src.ID)).
		Order(ent.Desc(outlet.FieldIsHq), ent.Asc(outlet.FieldCreatedAt)).All(ctx)
	if err != nil {
		return err
	}
	tgtCodes, err := s.ent.Outlet.Query().Where(outlet.TenantID(tgt.ID)).Select(outlet.FieldCode).Strings(ctx)
	if err != nil {
		return err
	}
	taken := map[string]bool{}
	for _, c := range tgtCodes {
		taken[strings.ToUpper(c)] = true
	}
	base := strings.ToUpper(src.Slug)
	for _, o := range srcOutlets {
		code := o.Code
		if strings.EqualFold(code, defaultHQCode) || taken[strings.ToUpper(code)] {
			code = base
			for n := 2; taken[code]; n++ {
				code = fmt.Sprintf("%s-%d", base, n)
			}
		}
		taken[strings.ToUpper(code)] = true
		name := o.Name
		if o.IsHq {
			name = src.Name
		}
		// The look the outlet had in the source: its own brand fields over the source's.
		brand := outletbrand.Effective(src, o.Metadata)
		brand.Sender = outletbrand.SenderOwn
		r.Outlets = append(r.Outlets, OutletMove{SourceOutletID: o.ID, SourceCode: o.Code, SourceHQ: o.IsHq, Code: code,
			CodeChanged: code != o.Code, Name: name, Sender: outletbrand.SenderOwn, Brand: brand})
	}
	r.Plan.Adding = len(srcOutlets)
	r.Plan.TargetOutlets = len(tgtCodes)
	return nil
}

// planPeople lists the source's active members: who joins the target and who already belongs and
// only gains the outlet, flagging anyone whose role in the target ranks below their role in S.
func (s *Service) planPeople(ctx context.Context, r *Report, src, tgt *ent.Tenant) error {
	members, err := s.ent.TenantMembership.Query().
		Where(tenantmembership.TenantID(src.ID), tenantmembership.Status("active")).
		WithUser().Order(ent.Asc(tenantmembership.FieldCreatedAt)).All(ctx)
	if err != nil {
		return err
	}
	ids := make([]uuid.UUID, 0, len(members))
	for _, m := range members {
		ids = append(ids, m.UserID)
	}
	inTarget := map[uuid.UUID][]string{}
	if len(ids) > 0 {
		existing, err := s.ent.TenantMembership.Query().
			Where(tenantmembership.TenantID(tgt.ID), tenantmembership.UserIDIn(ids...)).All(ctx)
		if err != nil {
			return err
		}
		for _, m := range existing {
			inTarget[m.UserID] = m.Roles
		}
	}
	staff, err := s.roles.PlatformStaff(ctx, ids)
	if err != nil {
		return err
	}
	for _, m := range members {
		p := PersonMove{UserID: m.UserID, Action: ActionJoin, SourceRoles: m.Roles}
		if m.Edges.User != nil {
			p.Email = m.Edges.User.Email
		}
		if roles, ok := inTarget[m.UserID]; ok {
			p.Action, p.TargetRoles = ActionGainOutlet, roles
			p.RoleLower = s.roles.Rank(roles, staff[m.UserID]) < s.roles.Rank(m.Roles, staff[m.UserID])
		} else {
			p.TargetRoles = s.roles.JoinRoles(m.Roles)
			p.AdminLimited = s.roles.IsAdmin(m.Roles)
		}
		r.People = append(r.People, p)
	}
	return nil
}

// countAccount counts the source's sign-in records the account move re-points to the target.
func (s *Service) countAccount(ctx context.Context, r *Report, src, tgt *ent.Tenant) error {
	var err error
	if r.Account.Apps, err = s.ent.App.Query().Where(app.TenantID(src.ID)).Count(ctx); err != nil {
		return err
	}
	if r.Account.OAuthClients, err = s.ent.OAuthClient.Query().Where(oauthclient.TenantID(src.ID.String())).Count(ctx); err != nil {
		return err
	}
	if r.Account.IntegrationConfigs, err = s.ent.IntegrationConfig.Query().Where(integrationconfig.TenantID(src.ID)).Count(ctx); err != nil {
		return err
	}
	if r.Account.IntegrationsKept, err = s.integrationsKept(ctx, src.ID, tgt.ID); err != nil {
		return err
	}
	r.Account.Domains, err = s.ent.TenantDomain.Query().Where(tenantdomain.TenantID(src.ID)).Count(ctx)
	return err
}

// integrationsKept lists the source's integration names the target already has. An integration
// is unique per tenant and name, so those stay with the source.
func (s *Service) integrationsKept(ctx context.Context, srcID, tgtID uuid.UUID) ([]string, error) {
	names, err := s.ent.IntegrationConfig.Query().Where(integrationconfig.TenantID(srcID)).
		Select(integrationconfig.FieldName).Strings(ctx)
	if err != nil || len(names) == 0 {
		return []string{}, err
	}
	kept, err := s.ent.IntegrationConfig.Query().
		Where(integrationconfig.TenantID(tgtID), integrationconfig.NameIn(names...)).
		Order(ent.Asc(integrationconfig.FieldName)).Select(integrationconfig.FieldName).Strings(ctx)
	if kept == nil {
		kept = []string{}
	}
	return kept, err
}

// checkPlan checks the target's plan has room for the source's outlets, and which services the
// source subscribes to. Unlike creating one outlet, which lets a subscriptions hiccup through, a
// merge is blocked when the plan cannot be read: it is rare, deliberate and hard to reverse.
func (s *Service) checkPlan(ctx context.Context, r *Report, src, tgt *ent.Tenant, tick map[string]bool) {
	var srcSub *subscription.TenantSubscription
	if s.subs != nil {
		srcSub, _ = s.subs.GetTenantSubscription(ctx, src.ID) // only marks services; no blocker
	}
	r.Steps = []string{subscriptionsStep}
	for _, name := range HistoryServices {
		sc := ServiceScope{Name: name, Subscribed: subscribes(srcSub, name), Ticked: tick[name]}
		r.Services = append(r.Services, sc)
		if sc.Subscribed {
			r.Steps = append(r.Steps, name)
		}
	}
	r.Plan.Exempt = tgt.SubscriptionExempt
	if tgt.SubscriptionExempt {
		r.Plan.Room = true
		return
	}
	var sub *subscription.TenantSubscription
	var err error
	if s.subs != nil {
		sub, err = s.subs.GetTenantSubscription(ctx, tgt.ID)
	}
	if s.subs == nil || err != nil || sub == nil {
		r.block(BlockPlanUnverified, "Could not read "+tgt.Name+"'s plan to check it has room for more outlets. Try again shortly.")
		return
	}
	r.Plan.PlanCode = sub.PlanCode
	r.Plan.Limit = sub.Limits["max_outlets"]
	r.checkRoom(tgt.Name)
}

// checkRoom blocks a merge that would take the target past its plan's outlet limit. An exempt
// target, or a plan with no limit, always has room.
func (r *Report) checkRoom(target string) {
	r.Plan.Room = r.Plan.Exempt || r.Plan.Limit <= 0 || r.Plan.TargetOutlets+r.Plan.Adding <= r.Plan.Limit
	if !r.Plan.Room {
		r.block(BlockPlanNoRoom, fmt.Sprintf("%s's plan allows %d outlets; it has %d and the merge adds %d. Upgrade its plan first.",
			target, r.Plan.Limit, r.Plan.TargetOutlets, r.Plan.Adding))
	}
}

func subscribes(sub *subscription.TenantSubscription, service string) bool {
	return sub != nil && (slices.Contains(sub.ActiveProducts, service) || slices.Contains(sub.ActiveServiceTags, service))
}
