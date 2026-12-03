// Package access decides which services a tenant member gets: the services each downstream
// service keeps a local copy of the user for, carried as `services` on auth.user events and as the
// `user_services` token claim.
//
// Rules (user decision, 2026-11-03):
//   - A platform admin gets every service ("*").
//   - A tenant admin (superuser, admin) gets every service the tenant's plan entitles it to; in a
//     tenant no plan gates (platform owner, demo, subscription exempt, pay-per-transaction) that is
//     every service. Other members of such a tenant still follow the rules below.
//   - Any other member gets the services assigned to them (TenantMembership.services), within the
//     plan. A tenant admin's assignment is checked for a role per service when made
//     (UnbackedServices); a service adding a member for itself grants itself.
//   - A member nobody assigned yet follows their roles: a role scoped to a service, and the
//     services its permissions cover in auth. A member holding a cross-service job role
//     (manager, staff, viewer, accountant, ...) or a role auth does not know keeps every entitled
//     service until an admin assigns, so nobody loses access by default.
//   - A customer (every role a customer role, config CUSTOMER_ROLES; owner request 2026-12-02)
//     keeps only the services recorded on their membership, normally the service they signed up
//     from, else the customer-facing services their roles back. Never every service.
//
// Every lookup failure answers "unknown" (ok=false), never an empty list: callers then omit the
// services, and downstream services keep their previous behaviour instead of removing users.
package access

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/permission"
	"github.com/bengobox/auth-api/internal/ent/role"
	"github.com/bengobox/auth-api/internal/ent/rolepermission"
	"github.com/bengobox/auth-api/internal/ent/tenant"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/bengobox/auth-api/internal/platformowner"
)

// All is the service list meaning every service.
const All = "*"

const platformTenantSlug = platformowner.TenantSlug

// adminRoles are the tenant admin roles: every entitled service, and no role needed per service.
var adminRoles = map[string]bool{"superuser": true, "admin": true, "superusers": true}

// Customer roles (people the tenant serves, not staff) come from memberkind (config
// CUSTOMER_ROLES): they never count as a cross-service job role, never suggest a staff role for a
// service, and a membership holding only them is a customer (customerServices).

// Entitlement is a tenant's plan as far as services go.
type Entitlement struct {
	// Tags are the plan's service tags (pos, inventory, ...).
	Tags []string
	// All means the tenant is not gated by a plan (no subscription needed).
	All bool
}

// EntitlementFunc reads the tenant's entitled service tags from subscription-service.
// tags=nil with err=nil means the tenant has no subscription.
type EntitlementFunc func(ctx context.Context, tenantID uuid.UUID) (tags []string, billingMode string, err error)

// Resolver computes members' services. Safe for concurrent use.
type Resolver struct {
	client      *ent.Client
	entitlement EntitlementFunc

	mu        sync.Mutex
	plans     map[uuid.UUID]cachedPlan
	roles     map[string]roleInfo
	rolesExp  time.Time
	admins    map[uuid.UUID]bool
	adminsExp time.Time
	cacheTTL  time.Duration
	nowFunc   func() time.Time
}

type cachedPlan struct {
	plan Entitlement
	exp  time.Time
}

// roleInfo is what auth knows about a role: its scope and the services its permissions cover,
// plus the catalogue details the role grant rules need (name, description, every permission code).
type roleInfo struct {
	scope    string
	services map[string]bool
	// inCatalogue is false for a role that only has RolePermission rows and no Role row.
	inCatalogue bool
	name        string
	description string
	// perms are the role's permission codes, auth.* included, sorted.
	perms []string
}

// RoleDef is one role of auth's catalogue: what an admin may grant and what it carries.
type RoleDef struct {
	Code        string
	Name        string
	Description string
	Scope       string
	// Permissions are the role's permission codes, sorted. Shared with the cache: read only.
	Permissions []string
}

// Roles returns every role in auth's catalogue (a Role row), keyed by code, from the catalogue
// cached for a minute, so a whole list of roles costs no query per role.
func (r *Resolver) Roles(ctx context.Context) (map[string]RoleDef, error) {
	if r == nil {
		return nil, fmt.Errorf("access resolver not configured")
	}
	infos, err := r.roleInfos(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]RoleDef, len(infos))
	for code, info := range infos {
		if !info.inCatalogue {
			continue
		}
		out[code] = RoleDef{Code: code, Name: info.name, Description: info.description, Scope: info.scope, Permissions: info.perms}
	}
	return out, nil
}

// New returns a resolver. entitlement may be nil (subscriptions disabled): every tenant is then
// treated as not gated by a plan.
func New(client *ent.Client, entitlement EntitlementFunc) *Resolver {
	return &Resolver{
		client:      client,
		entitlement: entitlement,
		plans:       map[uuid.UUID]cachedPlan{},
		cacheTTL:    time.Minute,
		nowFunc:     time.Now,
	}
}

// MemberServices returns the services of the member userID in tenantID, sorted, or [All].
// ok=false means it could not be decided (no membership, or a lookup failed).
func (r *Resolver) MemberServices(ctx context.Context, tenantID, userID uuid.UUID) (services []string, ok bool) {
	if r == nil || tenantID == uuid.Nil || userID == uuid.Nil {
		return nil, false
	}
	m, err := r.client.TenantMembership.Query().
		Where(tenantmembership.TenantID(tenantID), tenantmembership.UserID(userID)).
		Only(ctx)
	if err != nil {
		return nil, false
	}
	return r.ForMembership(ctx, m)
}

// ForMembership is MemberServices for an already loaded membership. The plan, the role catalogue
// and the platform admins are cached, so a list of members costs no query per member.
func (r *Resolver) ForMembership(ctx context.Context, m *ent.TenantMembership) (services []string, ok bool) {
	if r == nil || m == nil {
		return nil, false
	}
	admins, err := r.platformAdmins(ctx)
	if err != nil {
		return nil, false
	}
	if admins[m.UserID] {
		return []string{All}, true
	}
	plan, err := r.Plan(ctx, m.TenantID)
	if err != nil || (!plan.All && plan.Tags == nil) {
		// No subscription at all: the tenant-level plan gates already refuse it, so answer
		// unknown rather than an empty list that would remove the member everywhere.
		return nil, false
	}
	roles, err := r.roleInfos(ctx)
	if err != nil {
		return nil, false
	}
	return effective(m.Roles, m.Services, plan, roles), true
}

// Allows reports whether a service list (MemberServices) includes service.
func Allows(services []string, service string) bool {
	for _, s := range services {
		if s == All || s == service {
			return true
		}
	}
	return false
}

// effective applies the rules to one membership.
func effective(memberRoles, assigned []string, plan Entitlement, roles map[string]roleInfo) []string {
	if hasAdminRole(memberRoles) {
		if plan.All {
			return []string{All}
		}
		return normalize(plan.Tags)
	}
	if memberkind.AllCustomerRoles(memberRoles) {
		return customerServices(memberRoles, assigned, plan, roles)
	}
	var want []string
	if assigned != nil {
		want = assigned
	}
	backed, everything := roleServices(memberRoles, roles, assigned == nil)
	switch {
	case assigned != nil:
	case everything:
		if plan.All {
			return []string{All}
		}
		return normalize(plan.Tags)
	default:
		for s := range backed {
			want = append(want, s)
		}
	}
	if plan.All {
		return normalize(want)
	}
	inPlan := make(map[string]bool, len(plan.Tags))
	for _, t := range plan.Tags {
		inPlan[t] = true
	}
	var out []string
	for _, s := range want {
		if inPlan[s] {
			out = append(out, s)
		}
	}
	return normalize(out)
}

// customerServices applies the customer rule (owner request 2026-12-02): a customer keeps the
// services recorded on their membership (the service they signed up from), else only the
// customer-facing services their roles back by scope or permission. It never resolves to every
// service, and a role auth does not know gives nothing, so a student or parent no longer shows
// "Every service". Always within the plan.
func customerServices(memberRoles, assigned []string, plan Entitlement, roles map[string]roleInfo) []string {
	var want []string
	if assigned != nil {
		want = assigned
	} else {
		backed, _ := roleServices(memberRoles, roles, false)
		for s := range backed {
			want = append(want, s)
		}
	}
	var out []string
	for _, s := range want {
		if s == All {
			continue
		}
		if plan.All || Allows(plan.Tags, s) || IsTenantApp(s) {
			out = append(out, s)
		}
	}
	return normalize(out)
}

// tenantApps are services that are one tenant's own app (Hadia's gift registry) rather than a
// platform service sold in plans: a customer's signup service among them is never filtered by the
// plan (Hadia runs on a treasury plan whose tags never include "hadia"). Config TENANT_APP_SERVICES.
var (
	tenantAppsMu sync.RWMutex
	tenantApps   = map[string]bool{"hadia": true}
)

// SetTenantAppServices replaces the tenant-app service list (config TENANT_APP_SERVICES). An empty
// list keeps the default.
func SetTenantAppServices(list []string) {
	m := map[string]bool{}
	for _, s := range list {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			m[s] = true
		}
	}
	if len(m) == 0 {
		return
	}
	tenantAppsMu.Lock()
	tenantApps = m
	tenantAppsMu.Unlock()
}

// IsTenantApp reports whether service is a tenant's own app, never gated by a plan.
func IsTenantApp(service string) bool {
	tenantAppsMu.RLock()
	defer tenantAppsMu.RUnlock()
	return tenantApps[strings.ToLower(strings.TrimSpace(service))]
}

// roleServices returns the services the member's roles cover by scope or permission. With
// derived=true (nothing assigned yet), a cross-service job role or a role auth does not know
// answers everything=true: the member keeps every entitled service.
func roleServices(memberRoles []string, roles map[string]roleInfo, derived bool) (map[string]bool, bool) {
	out := map[string]bool{}
	everything := false
	for _, code := range memberRoles {
		info, known := roles[code]
		if !known {
			if derived {
				everything = true
			}
			continue
		}
		if isJobRole(code, info) && derived {
			everything = true
		}
		if info.scope != "" && info.scope != "platform" {
			out[info.scope] = true
		}
		for s := range info.services {
			out[s] = true
		}
	}
	return out, everything
}

// roleBacks reports whether one of the member's roles belongs to service: scoped to it, granting
// its permissions, or a cross-service job role (a manager can work in any service).
func roleBacks(memberRoles []string, roles map[string]roleInfo, service string) bool {
	for _, code := range memberRoles {
		if adminRoles[code] {
			return true
		}
		info, known := roles[code]
		if !known {
			continue
		}
		if info.scope == service || info.services[service] || isJobRole(code, info) {
			return true
		}
	}
	return false
}

// isJobRole reports a platform-scoped staff role that spans services (manager, staff, viewer,
// accountant, ...), as opposed to a customer role or a role scoped to one service.
func isJobRole(code string, info roleInfo) bool {
	return (info.scope == "platform" || info.scope == "") && !memberkind.IsCustomerRole(code)
}

func hasAdminRole(memberRoles []string) bool {
	for _, r := range memberRoles {
		if adminRoles[r] {
			return true
		}
	}
	return false
}

// RolesForService lists the staff roles auth knows that belong to service (scoped to it or granting
// its permissions), for prompting an admin who assigns a service the member has no role for. An
// empty list means the service has not synced any staff role into auth's catalogue yet.
func (r *Resolver) RolesForService(ctx context.Context, service string) ([]string, error) {
	roles, err := r.roleInfos(ctx)
	if err != nil {
		return nil, err
	}
	return rolesBacking(roles, service), nil
}

// rolesBacking lists the staff roles to suggest for service, sorted. Admin roles are left out:
// picking one to reach a single service would make the member an admin of everything. Customer
// roles are left out too: they are given by the services' own signup flows, never by the Team
// screen (a projects client is not a projects staff role).
func rolesBacking(roles map[string]roleInfo, service string) []string {
	var out []string
	for code, info := range roles {
		if adminRoles[code] || memberkind.IsCustomerRole(code) {
			continue
		}
		if info.scope == service || info.services[service] {
			out = append(out, code)
		}
	}
	sort.Strings(out)
	return out
}

// UnbackedServices returns the requested services none of memberRoles belongs to. A tenant admin
// needs no role per service.
func (r *Resolver) UnbackedServices(ctx context.Context, memberRoles, services []string) ([]string, error) {
	if hasAdminRole(memberRoles) {
		return nil, nil
	}
	roles, err := r.roleInfos(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range services {
		if !roleBacks(memberRoles, roles, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// Plan returns the tenant's service entitlement, cached for a minute.
func (r *Resolver) Plan(ctx context.Context, tenantID uuid.UUID) (Entitlement, error) {
	now := r.nowFunc()
	r.mu.Lock()
	if c, ok := r.plans[tenantID]; ok && now.Before(c.exp) {
		r.mu.Unlock()
		return c.plan, nil
	}
	r.mu.Unlock()

	t, err := r.client.Tenant.Query().Where(tenant.ID(tenantID)).Only(ctx)
	if err != nil {
		return Entitlement{}, fmt.Errorf("load tenant: %w", err)
	}
	plan := Entitlement{All: exemptTenant(t)}
	if !plan.All && r.entitlement != nil {
		tags, billingMode, err := r.entitlement(ctx, tenantID)
		if err != nil {
			return Entitlement{}, err
		}
		if billingMode == "service_charge" {
			plan.All = true
		}
		plan.Tags = tags
	} else if r.entitlement == nil {
		plan.All = true
	}
	r.mu.Lock()
	r.plans[tenantID] = cachedPlan{plan: plan, exp: now.Add(r.cacheTTL)}
	r.mu.Unlock()
	return plan, nil
}

// exemptTenant mirrors the token minting rules: the platform tenant, demo tenants and tenants the
// platform marked exempt are never gated by a plan.
func exemptTenant(t *ent.Tenant) bool {
	if t.Slug == platformTenantSlug || t.Slug == "codevertex-demo" || t.SubscriptionExempt {
		return true
	}
	for _, key := range []string{"is_platform_owner", "is_demo"} {
		if v, ok := t.Metadata[key].(bool); ok && v {
			return true
		}
	}
	if v, ok := t.Metadata["billing_mode"].(string); ok && v == "service_charge" {
		return true
	}
	return false
}

// platformAdmins lists the platform owners: active members of the platform tenant holding a
// platform owner role (platformowner.HasRole), the rule Service.IsPlatformOwner uses, cached for a
// minute.
func (r *Resolver) platformAdmins(ctx context.Context) (map[uuid.UUID]bool, error) {
	now := r.nowFunc()
	r.mu.Lock()
	if r.admins != nil && now.Before(r.adminsExp) {
		defer r.mu.Unlock()
		return r.admins, nil
	}
	r.mu.Unlock()
	ms, err := r.client.TenantMembership.Query().
		Where(
			tenantmembership.HasTenantWith(tenant.SlugEQ(platformTenantSlug)),
			tenantmembership.StatusEQ("active"),
		).
		Select(tenantmembership.FieldUserID, tenantmembership.FieldRoles).
		All(ctx)
	if err != nil {
		return nil, fmt.Errorf("load platform admins: %w", err)
	}
	out := make(map[uuid.UUID]bool, len(ms))
	for _, m := range ms {
		if platformowner.HasRole(m.Roles) {
			out[m.UserID] = true
		}
	}
	r.mu.Lock()
	r.admins, r.adminsExp = out, now.Add(r.cacheTTL)
	r.mu.Unlock()
	return out, nil
}

// roleInfos loads every role's scope and permission services, cached for a minute.
func (r *Resolver) roleInfos(ctx context.Context) (map[string]roleInfo, error) {
	now := r.nowFunc()
	r.mu.Lock()
	if r.roles != nil && now.Before(r.rolesExp) {
		defer r.mu.Unlock()
		return r.roles, nil
	}
	r.mu.Unlock()

	rs, err := r.client.Role.Query().
		Select(role.FieldRoleCode, role.FieldScope, role.FieldName, role.FieldDescription).All(ctx)
	if err != nil {
		return nil, fmt.Errorf("load roles: %w", err)
	}
	out := make(map[string]roleInfo, len(rs))
	for _, ro := range rs {
		out[ro.RoleCode] = roleInfo{scope: strings.TrimSpace(ro.Scope), services: map[string]bool{},
			inCatalogue: true, name: ro.Name, description: ro.Description}
	}
	rps, err := r.client.RolePermission.Query().WithPermission(func(q *ent.PermissionQuery) {
		q.Select(permission.FieldCode)
	}).Select(rolepermission.FieldRoleName, rolepermission.FieldPermissionID).All(ctx)
	if err != nil {
		return nil, fmt.Errorf("load role permissions: %w", err)
	}
	for _, rp := range rps {
		if rp.Edges.Permission == nil {
			continue
		}
		code := rp.Edges.Permission.Code
		svc, _, _ := strings.Cut(code, ".")
		// every role signs in (auth.*); that says nothing about other services
		otherService := svc != "" && svc != "auth"
		info, ok := out[rp.RoleName]
		if !ok {
			if !otherService {
				continue
			}
			info = roleInfo{services: map[string]bool{}}
		}
		if info.inCatalogue {
			info.perms = append(info.perms, code)
		}
		if otherService {
			info.services[svc] = true
		}
		out[rp.RoleName] = info
	}
	for code, info := range out {
		sort.Strings(info.perms)
		out[code] = info
	}
	r.mu.Lock()
	r.roles, r.rolesExp = out, now.Add(r.cacheTTL)
	r.mu.Unlock()
	return out, nil
}

// normalize de-duplicates and sorts a service list; the result is never nil.
func normalize(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
