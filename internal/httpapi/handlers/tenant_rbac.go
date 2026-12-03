package handlers

// Tenant RBAC (SSO RBAC hardening, owner approval 2026-12-02):
//
//   - Permission-based tenant gates: requireTenantPermission lets a member of the tenant act when
//     they hold a tenant admin role or the permission code the action needs (auth.users.add, ...).
//   - Anti-escalation: nobody grants a role they could not hold themselves. A wildcard role needs
//     the same role or a platform owner role; any other role's permissions must all be held by the
//     granter; and outside the platform team the role must belong to a service in the tenant's plan
//     or be a cross-service job role. The same rule decides which members a caller may manage, and
//     which roles the Team screen offers (assignable-roles).
//   - Service-to-service calls (no signed-in person) are exempt: the calling service is the
//     authority on its own roles and is already bounded by serviceAdminGrantRefused.

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/ent/userphone"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/bengobox/auth-api/internal/platformowner"
	"github.com/bengobox/auth-api/internal/services/access"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/services/usecase"
	"github.com/bengobox/auth-api/internal/token"
)

// Permission codes the tenant gates check (seeded in cmd/seed servicePerms["auth"]).
const (
	permUsersView     = "auth.users.view"
	permUsersAdd      = "auth.users.add"
	permUsersChange   = "auth.users.change"
	permUsersDelete   = "auth.users.delete"
	permTenantsChange = "auth.tenants.change"
)

// hasAdminScope reports an admin-scoped token (a service, or the S2S routes' injected claims).
func hasAdminScope(claims *token.Claims) bool {
	if claims == nil {
		return false
	}
	for _, s := range claims.Scope {
		if s == "admin" || s == "auth.admin" {
			return true
		}
	}
	return false
}

// holdsWildcardRole reports a caller holding an all-permission role (auth.IsWildcardRole): they
// count as holding every permission.
func holdsWildcardRole(roles []string) bool {
	for _, r := range roles {
		if auth.IsWildcardRole(r) {
			return true
		}
	}
	return false
}

// hasPermission reports whether the caller's token carries the permission code, or a wildcard role
// that stands for every permission.
func hasPermission(claims *token.Claims, code string) bool {
	if claims == nil || code == "" {
		return false
	}
	if holdsWildcardRole(claims.Roles) {
		return true
	}
	for _, p := range claims.Permissions {
		if p == code {
			return true
		}
	}
	return false
}

// requireTenantPermission authorises an action on tenantID: a platform owner, an admin-scoped
// service token, or a signed-in member of THAT tenant (token tenant matches) holding a tenant admin
// role or the permission code. A tenant A member never acts on tenant B.
func requireTenantPermission(r *http.Request, tenantID uuid.UUID, code string) bool {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		return false
	}
	if claims.IsPlatformOwner || hasAdminScope(claims) {
		return true
	}
	if tenantID == uuid.Nil || claims.TenantID == "" || claims.TenantID != tenantID.String() {
		return false
	}
	return hasTenantAdminRole(claims.Roles) || hasPermission(claims, code)
}

// isServiceActor reports a service-to-service call: platform claims with no signed-in person (the
// S2S routes inject IsPlatformOwner with no subject). The anti-escalation rules skip it.
func isServiceActor(r *http.Request) bool {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	return ok && claims != nil && strings.TrimSpace(claims.Subject) == "" && (claims.IsPlatformOwner || hasAdminScope(claims))
}

// grantActor is the signed-in person granting roles, as the anti-escalation rules see them.
type grantActor struct {
	// roles are the caller's roles in their token's tenant.
	roles []string
	perms map[string]bool
	// allPerms: the caller holds a wildcard role and so every permission.
	allPerms bool
	// platformOwner: the caller is a platform owner (claims) or holds a platform owner role.
	platformOwner bool
}

func newGrantActor(claims *token.Claims) grantActor {
	a := grantActor{perms: map[string]bool{}}
	if claims == nil {
		return a
	}
	a.roles = claims.Roles
	a.allPerms = holdsWildcardRole(claims.Roles)
	a.platformOwner = claims.IsPlatformOwner || platformowner.HasRole(claims.Roles)
	for _, p := range claims.Permissions {
		a.perms[p] = true
	}
	return a
}

func (a grantActor) holdsRole(code string) bool {
	for _, r := range a.roles {
		if r == code {
			return true
		}
	}
	return false
}

// maxListedPermissions bounds the permission codes named in one refusal reason.
const maxListedPermissions = 5

// outranks returns why the caller may not hold-grant the role ("" when they may): a wildcard role
// needs the same role or a platform owner role; any other role's permissions must all be the
// caller's. A role auth does not know carries no permission auth could check.
func (a grantActor) outranks(code string, def access.RoleDef, known bool) string {
	if auth.IsWildcardRole(code) {
		if a.holdsRole(code) || a.platformOwner {
			return ""
		}
		return "it grants every permission; only someone holding " + code + " can give it"
	}
	if !known || a.allPerms {
		return ""
	}
	var missing []string
	for _, p := range def.Permissions {
		if !a.perms[p] {
			missing = append(missing, p)
		}
	}
	if len(missing) == 0 {
		return ""
	}
	reason := "it carries permissions you do not have: " + strings.Join(missing[:min(len(missing), maxListedPermissions)], ", ")
	if len(missing) > maxListedPermissions {
		reason += " and others"
	}
	return reason
}

// scopeEntitled reports whether a role fits the tenant's plan: a role scoped to a service the plan
// includes (a plan not gated by subscription includes every service), or a cross-service job role
// (scope platform or empty). The super and platform-only roles never fit: only the platform team
// gives them.
func scopeEntitled(code, scope string, plan access.Entitlement) bool {
	if superRoles[code] || platformOnlyRoles[code] {
		return false
	}
	if scope == "" || scope == "platform" || plan.All {
		return true
	}
	for _, t := range plan.Tags {
		if t == scope {
			return true
		}
	}
	return false
}

// grantRefusal returns why the caller may not grant code in a tenant with plan ("" when they may).
// checkScope applies the plan rule (callers other than platform owners).
func (a grantActor) grantRefusal(code string, def access.RoleDef, known bool, plan access.Entitlement, checkScope bool) string {
	if checkScope && known && !scopeEntitled(code, def.Scope, plan) {
		if superRoles[code] || platformOnlyRoles[code] {
			return "only the platform team gives it"
		}
		return "it belongs to " + def.Scope + ", which your organisation's plan does not include"
	}
	return a.outranks(code, def, known)
}

// permissionsNotHeld lists the codes the signed-in caller does not hold, sorted; nil for a service
// call or a caller holding a wildcard role.
func permissionsNotHeld(r *http.Request, codes []string) []string {
	if len(codes) == 0 || isServiceActor(r) {
		return nil
	}
	claims, _ := authmiddleware.ClaimsFromContext(r.Context())
	actor := newGrantActor(claims)
	if actor.allPerms {
		return nil
	}
	seen := map[string]bool{}
	var missing []string
	for _, c := range codes {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] || actor.perms[c] {
			continue
		}
		seen[c] = true
		missing = append(missing, c)
	}
	sort.Strings(missing)
	return missing
}

// newlyGranted lists the requested roles the member does not hold yet, de-duplicated.
func newlyGranted(requested, existing []string) []string {
	held := make(map[string]bool, len(existing))
	for _, r := range existing {
		held[r] = true
	}
	var out []string
	for _, r := range requested {
		if r == "" || held[r] {
			continue
		}
		held[r] = true
		out = append(out, r)
	}
	return out
}

// roleCatalogue reads the cached role catalogue. It answers false after writing a 503.
func roleCatalogue(w http.ResponseWriter, r *http.Request, res *access.Resolver) (map[string]access.RoleDef, bool) {
	if res == nil {
		writeError(w, http.StatusServiceUnavailable, "roles_unavailable", "Roles could not be read; try again shortly.", nil)
		return nil, false
	}
	catalogue, err := res.Roles(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "roles_unavailable", "Roles could not be read; try again shortly.", nil)
		return nil, false
	}
	return catalogue, true
}

// writeRoleNotGrantable answers 403 role_not_grantable naming each role and why.
func writeRoleNotGrantable(w http.ResponseWriter, reasons map[string]string) {
	codes := make([]string, 0, len(reasons))
	for c := range reasons {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	parts := make([]string, 0, len(codes))
	for _, c := range codes {
		parts = append(parts, c+" ("+reasons[c]+")")
	}
	writeError(w, http.StatusForbidden, "role_not_grantable",
		"You cannot give these roles: "+strings.Join(parts, "; ")+".",
		map[string]any{"roles": codes, "reasons": reasons})
}

// checkGrantableRoles refuses roles the caller may not grant in tenantID. It answers true after
// writing the refusal. For a signed-in caller other than a platform owner, a super or platform-only
// role or a code auth does not know is refused first (422 role_not_allowed); then every role the
// member does not already hold passes the anti-escalation rules (403 role_not_grantable). Roles
// the member already holds always pass: services keep roles of their own and an edit must not
// strip them. Service-to-service calls are exempt.
func (h *AdminHandler) checkGrantableRoles(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, requested, existing []string) bool {
	if len(requested) == 0 || isServiceActor(r) {
		return false
	}
	fresh := newlyGranted(requested, existing)
	if len(fresh) == 0 {
		return false
	}
	catalogue, ok := roleCatalogue(w, r, h.access)
	if !ok {
		return true
	}
	platform := isPlatformActor(r)
	plan := access.Entitlement{All: true}
	if !platform {
		known := make(map[string]bool, len(catalogue))
		for code := range catalogue {
			known[code] = true
		}
		if refused := refusedRoles(requested, existing, known); len(refused) > 0 {
			writeError(w, http.StatusUnprocessableEntity, "role_not_allowed",
				"These roles cannot be assigned: "+strings.Join(refused, ", ")+".", map[string]any{"roles": refused})
			return true
		}
		var err error
		if plan, err = h.access.Plan(r.Context(), tenantID); err != nil {
			writeError(w, http.StatusServiceUnavailable, "plan_unavailable", "The organisation's plan could not be read; try again shortly.", nil)
			return true
		}
	}
	claims, _ := authmiddleware.ClaimsFromContext(r.Context())
	actor := newGrantActor(claims)
	reasons := map[string]string{}
	for _, code := range fresh {
		def, known := catalogue[code]
		if why := actor.grantRefusal(code, def, known, plan, !platform); why != "" {
			reasons[code] = why
		}
	}
	if len(reasons) > 0 {
		writeRoleNotGrantable(w, reasons)
		return true
	}
	return false
}

// checkCanManageMember refuses changing, removing or resetting the credentials of a member who
// holds a role the caller could not have granted (a manager may not reset the admin's password or
// demote them). It answers true after writing the refusal. Service-to-service calls are exempt.
func checkCanManageMember(w http.ResponseWriter, r *http.Request, res *access.Resolver, memberRoles []string) bool {
	if len(memberRoles) == 0 || isServiceActor(r) {
		return false
	}
	claims, _ := authmiddleware.ClaimsFromContext(r.Context())
	actor := newGrantActor(claims)
	if actor.platformOwner && actor.allPerms {
		return false
	}
	catalogue, ok := roleCatalogue(w, r, res)
	if !ok {
		return true
	}
	reasons := map[string]string{}
	for _, code := range memberRoles {
		def, known := catalogue[code]
		if why := actor.outranks(code, def, known); why != "" {
			reasons[code] = why
		}
	}
	if len(reasons) == 0 {
		return false
	}
	codes := make([]string, 0, len(reasons))
	for c := range reasons {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	writeError(w, http.StatusForbidden, "member_not_manageable",
		"This person holds roles you do not have ("+strings.Join(codes, ", ")+"). Ask someone who holds them.",
		map[string]any{"roles": codes, "reasons": reasons})
	return true
}

// memberRolesIn returns the roles userID holds in tenantID; nil when not a member.
func memberRolesIn(ctx context.Context, client *ent.Client, tenantID, userID uuid.UUID) ([]string, error) {
	m, err := client.TenantMembership.Query().
		Where(tenantmembership.TenantID(tenantID), tenantmembership.UserID(userID)).
		Only(ctx)
	if ent.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if m.Roles == nil {
		return []string{}, nil
	}
	return m.Roles, nil
}

// existingAddTarget finds the person an add request names and their membership roles in tenantID,
// without creating anything: the grant and admin-limit checks run before an account is made. A
// person who is not found, or not a member, answers uuid.Nil or nil roles.
func (h *AdminHandler) existingAddTarget(ctx context.Context, tenantID uuid.UUID, req addTenantMemberRequest) (uuid.UUID, []string, error) {
	var userID uuid.UUID
	switch {
	case req.UserID != "":
		id, err := uuid.Parse(req.UserID)
		if err != nil {
			return uuid.Nil, nil, nil // the add itself answers invalid user_id
		}
		userID = id
	case req.Email != "":
		u, err := h.ent.User.Query().Where(user.EmailEQ(strings.ToLower(strings.TrimSpace(req.Email)))).Only(ctx)
		if ent.IsNotFound(err) {
			return uuid.Nil, nil, nil
		}
		if err != nil {
			return uuid.Nil, nil, err
		}
		userID = u.ID
	case strings.TrimSpace(req.Phone) != "":
		phone, err := validateAndNormalizePhone(strings.TrimSpace(req.Phone))
		if err != nil {
			return uuid.Nil, nil, nil
		}
		up, err := h.ent.UserPhone.Query().Where(userphone.PhoneEQ(phone)).Only(ctx)
		if ent.IsNotFound(err) {
			return uuid.Nil, nil, nil
		}
		if err != nil {
			return uuid.Nil, nil, err
		}
		userID = up.UserID
	default:
		return uuid.Nil, nil, nil
	}
	roles, err := memberRolesIn(ctx, h.ent, tenantID, userID)
	return userID, roles, err
}

// assignableRole is one role the caller may give in a tenant.
type assignableRole struct {
	RoleCode    string `json:"role_code"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Scope       string `json:"scope"`
	IsWildcard  bool   `json:"is_wildcard"`
	// IsCustomer marks a customer role (config CUSTOMER_ROLES): not offered by the staff pickers.
	IsCustomer      bool     `json:"is_customer"`
	PermissionCodes []string `json:"permission_codes"`
}

// tenantTeamManager parses {tenant_id} and checks the caller may manage the tenant's team (add or
// change members). It answers false after writing the error.
func tenantTeamManager(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	tenantID, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return uuid.Nil, false
	}
	if !requireTenantPermission(r, tenantID, permUsersAdd) && !requireTenantPermission(r, tenantID, permUsersChange) {
		writeError(w, http.StatusForbidden, "forbidden", "You need permission to add or change team members.", nil)
		return uuid.Nil, false
	}
	return tenantID, true
}

// roleGrantRule is the rule deciding which catalogue roles a caller is offered in a tenant: the
// tenant's kinds of business, the plan and the anti-escalation rules. AssignableRoles and the
// per-service role prompt (checkMemberServices) both use it, so a caller never sees a role they
// cannot grant.
type roleGrantRule struct {
	catalogue      map[string]access.RoleDef
	service        bool
	platform       bool
	plan           access.Entitlement
	tenantUseCases []string
	roleUseCases   map[string][]string
	actor          grantActor
}

// newRoleGrantRule reads what the rule needs. It answers the error code to send ("roles_unavailable"
// or "plan_unavailable") when the catalogue or the plan cannot be read.
func (h *AdminHandler) newRoleGrantRule(r *http.Request, tenantID uuid.UUID) (roleGrantRule, string) {
	g := roleGrantRule{service: isServiceActor(r), platform: isPlatformActor(r), plan: access.Entitlement{All: true}}
	if h.access == nil {
		return g, "roles_unavailable"
	}
	catalogue, err := h.access.Roles(r.Context())
	if err != nil {
		return g, "roles_unavailable"
	}
	g.catalogue = catalogue
	if !g.platform {
		if g.plan, err = h.access.Plan(r.Context(), tenantID); err != nil {
			return g, "plan_unavailable"
		}
	}
	// The tenant's kinds of business: floor roles another kind of business does not run (a waiter
	// for a retail shop) are not offered. A failed lookup leaves the filter off rather than
	// emptying the list.
	if t, terr := h.ent.Tenant.Get(r.Context(), tenantID); terr == nil {
		g.tenantUseCases = auth.TenantUseCases(t)
	} else if !ent.IsNotFound(terr) {
		h.logger.Warn("assignable roles: tenant use cases unavailable", zap.Error(terr))
	}
	g.roleUseCases = h.roleUseCases
	if g.roleUseCases == nil {
		g.roleUseCases = usecase.DefaultRoleUseCases
	}
	claims, _ := authmiddleware.ClaimsFromContext(r.Context())
	g.actor = newGrantActor(claims)
	return g, ""
}

// offers reports whether the caller is offered code: a catalogue role fitting the tenant's kinds of
// business that the caller may grant (a service call may use any of them).
func (g roleGrantRule) offers(code string) bool {
	def, known := g.catalogue[code]
	if !known || !usecase.RoleFitsUseCases(code, g.tenantUseCases, g.roleUseCases) {
		return false
	}
	if g.service {
		return true
	}
	if !g.platform && (superRoles[code] || platformOnlyRoles[code]) {
		return false
	}
	return g.actor.grantRefusal(code, def, true, g.plan, !g.platform) == ""
}

func writeRoleGrantRuleError(w http.ResponseWriter, code string) {
	if code == "plan_unavailable" {
		writeError(w, http.StatusServiceUnavailable, code, "The organisation's plan could not be read; try again shortly.", nil)
		return
	}
	writeError(w, http.StatusServiceUnavailable, "roles_unavailable", "Roles could not be read; try again shortly.", nil)
}

// AssignableRoles lists the roles the caller may give in the tenant (the anti-escalation rule):
// roles of the tenant's plan or cross-service job roles, that the caller outranks. The Team screen
// offers exactly these. Each role says whether it is a customer role (config CUSTOMER_ROLES);
// ?kind=staff leaves the customer roles out (the Team screen's pickers: customer roles come from
// the services' own signup flows), ?kind=customer keeps only them, and the default is all.
// GET /api/v1/admin/tenants/{tenant_id}/assignable-roles
func (h *AdminHandler) AssignableRoles(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantTeamManager(w, r)
	if !ok {
		return
	}
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	switch kind {
	case "", memberkind.KindAll, memberkind.KindStaff, memberkind.KindCustomer:
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", "kind must be staff, customer or all", nil)
		return
	}
	rule, errCode := h.newRoleGrantRule(r, tenantID)
	if errCode != "" {
		writeRoleGrantRuleError(w, errCode)
		return
	}
	out := make([]assignableRole, 0, len(rule.catalogue))
	for code, def := range rule.catalogue {
		customer := memberkind.IsCustomerRole(code)
		if (kind == memberkind.KindStaff && customer) || (kind == memberkind.KindCustomer && !customer) {
			continue
		}
		if !rule.offers(code) {
			continue
		}
		perms := def.Permissions
		if perms == nil {
			perms = []string{}
		}
		out = append(out, assignableRole{RoleCode: code, Name: def.Name, Description: def.Description,
			Scope: def.Scope, IsWildcard: auth.IsWildcardRole(code), IsCustomer: customer, PermissionCodes: perms})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RoleCode < out[j].RoleCode })
	writeJSON(w, http.StatusOK, map[string]any{"roles": out})
}

// defaultTenantAuthPermissions are the auth.* codes an organisation sees in its permission view
// when config TENANT_AUTH_PERMISSIONS is empty: the self-service codes plus team and profile
// management. An entry ending in "." matches every code under it.
var defaultTenantAuthPermissions = []string{
	"auth.profile.", "auth.preferences.", "auth.notifications.", "auth.users.",
	"auth.tenants.view", "auth.tenants.change",
}

// SetRoleUseCases sets which kinds of business each floor role suits (config ROLE_USE_CASES).
func (h *AdminHandler) SetRoleUseCases(m map[string][]string) { h.roleUseCases = m }

// SetTenantAuthPermissions sets which auth.* codes the tenant permission view shows (config
// TENANT_AUTH_PERMISSIONS). Empty keeps the default.
func (h *AdminHandler) SetTenantAuthPermissions(list []string) {
	var clean []string
	for _, p := range list {
		if p = strings.TrimSpace(p); p != "" {
			clean = append(clean, p)
		}
	}
	h.tenantAuthPerms = clean
}

func (h *AdminHandler) tenantAuthPermissionAllowed(code string) bool {
	list := h.tenantAuthPerms
	if len(list) == 0 {
		list = defaultTenantAuthPermissions
	}
	for _, p := range list {
		if code == p || (strings.HasSuffix(p, ".") && strings.HasPrefix(code, p)) {
			return true
		}
	}
	return false
}

// TenantPermissions returns the permission catalogue an organisation sees: the codes of the
// services its plan includes (the part before the first dot) plus the tenant auth.* codes.
// GET /api/v1/admin/tenants/{tenant_id}/permissions
func (h *AdminHandler) TenantPermissions(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := tenantTeamManager(w, r)
	if !ok {
		return
	}
	if h.access == nil {
		writeError(w, http.StatusServiceUnavailable, "plan_unavailable", "The organisation's plan could not be read; try again shortly.", nil)
		return
	}
	plan, err := h.access.Plan(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "plan_unavailable", "The organisation's plan could not be read; try again shortly.", nil)
		return
	}
	inPlan := make(map[string]bool, len(plan.Tags))
	for _, t := range plan.Tags {
		inPlan[t] = true
	}
	groups, err := auth.PermissionCatalogue(r.Context(), h.ent, func(code string) bool {
		svc, _, _ := strings.Cut(code, ".")
		if svc == "auth" {
			return h.tenantAuthPermissionAllowed(code)
		}
		return plan.All || inPlan[svc]
	})
	if err != nil {
		h.logger.Error("tenant permission catalogue", zap.String("tenant_id", tenantID.String()), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list permissions", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}
