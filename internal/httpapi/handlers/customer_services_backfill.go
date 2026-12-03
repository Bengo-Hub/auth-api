package handlers

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/session"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/memberkind"
)

// tenantSelfSignupServicesKey is the tenant metadata key of a phone sign-up's services
// (auth.PhoneSignupPolicy).
const tenantSelfSignupServicesKey = "self_signup_services"

// customerBackfillRow is one customer membership the backfill looked at.
type customerBackfillRow struct {
	TenantID   string   `json:"tenant_id"`
	TenantSlug string   `json:"tenant_slug,omitempty"`
	UserID     string   `json:"user_id"`
	Email      string   `json:"email,omitempty"`
	Roles      []string `json:"roles"`
	// Services are what the backfill records (resolved rows only).
	Services []string `json:"services,omitempty"`
	// Source says how the service was found: "session:<client_id>" (the first sign-in through a
	// customer-facing app) or "phone_signup" (the tenant's phone sign-up services).
	Source string `json:"source,omitempty"`
	// EffectiveServices are what the member gets today without a recorded service (unresolved rows).
	EffectiveServices []string `json:"effective_services,omitempty"`
}

// BackfillCustomerServices records the signup service on existing customer memberships (owner
// request 2026-12-02): a customer keeps access only to the service they signed up from. It looks
// at active customer memberships (memberkind) with no services recorded, and finds the service
// from, in order:
//   - the person's first session in that tenant through a customer-facing app (the client's
//     signup_service metadata, else config CLIENT_SIGNUP_SERVICES);
//   - for a phone-only account, the tenant's phone sign-up services (self_signup_services).
//
// The rest are listed for review, with what they get today. Dry run by default: ?apply=true
// writes. Idempotent: a membership with services already recorded is never looked at again.
// ?tenant_id= limits it to one tenant. Platform owners only.
// POST /api/v1/admin/customer-services/backfill
func (h *AdminHandler) BackfillCustomerServices(w http.ResponseWriter, r *http.Request) {
	if !requirePlatformOwner(r) || isServiceActor(r) {
		writeError(w, http.StatusForbidden, "forbidden", "platform owner required", nil)
		return
	}
	q := r.URL.Query()
	apply := strings.EqualFold(strings.TrimSpace(q.Get("apply")), "true")
	memberQ := h.ent.TenantMembership.Query().
		Where(tenantmembership.StatusEQ("active"), tenantmembership.ServicesIsNil())
	if tid := strings.TrimSpace(q.Get("tenant_id")); tid != "" {
		id, err := uuid.Parse(tid)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
			return
		}
		memberQ = memberQ.Where(tenantmembership.TenantID(id))
	}
	members, err := memberQ.Order(ent.Asc(tenantmembership.FieldCreatedAt)).All(r.Context())
	if err != nil {
		h.logger.Error("customer services backfill: memberships", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not list memberships", nil)
		return
	}
	var customers []*ent.TenantMembership
	for _, m := range members {
		if memberkind.AllCustomerRoles(m.Roles) {
			customers = append(customers, m)
		}
	}
	clientServices, err := h.clientSignupServices(r.Context())
	if err != nil {
		h.logger.Error("customer services backfill: clients", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not read the OAuth clients", nil)
		return
	}

	users := map[uuid.UUID]*ent.User{}
	tenants := map[uuid.UUID]*ent.Tenant{}
	resolved := []customerBackfillRow{}
	unresolved := []customerBackfillRow{}
	applied := 0
	for _, m := range customers {
		u, ok := users[m.UserID]
		if !ok {
			u, _ = h.ent.User.Query().Where(user.ID(m.UserID)).Only(r.Context())
			users[m.UserID] = u
		}
		t, ok := tenants[m.TenantID]
		if !ok {
			t, _ = h.ent.Tenant.Get(r.Context(), m.TenantID)
			tenants[m.TenantID] = t
		}
		// A system account is never a tenant's customer or staff: leave it alone.
		if u != nil && memberkind.IsSystem(u.Profile) {
			continue
		}
		row := customerBackfillRow{TenantID: m.TenantID.String(), UserID: m.UserID.String(), Roles: m.Roles}
		if row.Roles == nil {
			row.Roles = []string{}
		}
		if u != nil {
			row.Email = u.Email
		}
		if t != nil {
			row.TenantSlug = t.Slug
		}
		services, source := h.customerSignupSource(r.Context(), m, u, t, clientServices)
		if len(services) == 0 {
			row.EffectiveServices = h.effectiveMemberServices(r.Context(), m)
			unresolved = append(unresolved, row)
			continue
		}
		row.Services, row.Source = services, source
		resolved = append(resolved, row)
		if !apply {
			continue
		}
		// Only a membership still unassigned is written, so a change made since the read wins.
		n, uErr := h.ent.TenantMembership.Update().
			Where(tenantmembership.ID(m.ID), tenantmembership.ServicesIsNil()).
			SetServices(services).Save(r.Context())
		if uErr != nil {
			h.logger.Error("customer services backfill: update", zap.String("membership_id", m.ID.String()), zap.Error(uErr))
			continue
		}
		if n == 0 {
			continue
		}
		applied++
		payload := map[string]any{"user_id": m.UserID.String(), "tenant_id": m.TenantID.String(), "roles": m.Roles}
		if u != nil {
			payload["email"] = u.Email
			payload["full_name"] = profileStr(u.Profile, "name")
		}
		if t != nil {
			payload["tenant_slug"] = t.Slug
		}
		h.publishEvent(r.Context(), m.TenantID, "auth.user", m.UserID, "updated", payload)
	}
	if apply && applied > 0 {
		auditTenant := uuid.Nil
		if _, _, actorTenant := requestActor(r); actorTenant != nil {
			auditTenant = *actorTenant
		}
		h.writeAudit(r, auditTenant, "auth.customer_services.backfilled", "tenant_membership", "",
			map[string]any{"applied": applied, "unresolved": len(unresolved)})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"dry_run":    !apply,
		"scanned":    len(customers),
		"applied":    applied,
		"resolved":   resolved,
		"unresolved": unresolved,
	})
}

// clientSignupServices maps every OAuth client that names a signup service (its metadata
// signup_service, else config CLIENT_SIGNUP_SERVICES) to that service.
func (h *AdminHandler) clientSignupServices(ctx context.Context) (map[string]string, error) {
	out := memberkind.SignupServices()
	clients, err := h.ent.OAuthClient.Query().All(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range clients {
		if v, _ := c.Metadata["signup_service"].(string); strings.TrimSpace(v) != "" {
			out[c.ClientID] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return out, nil
}

// customerSignupSource finds the service a customer membership signed up from, or nil.
func (h *AdminHandler) customerSignupSource(ctx context.Context, m *ent.TenantMembership, u *ent.User, t *ent.Tenant, clientServices map[string]string) ([]string, string) {
	sessions, err := h.ent.Session.Query().
		Where(session.UserID(m.UserID), session.TenantID(m.TenantID)).
		Order(ent.Asc(session.FieldCreatedAt)).
		Select(session.FieldClientID).
		All(ctx)
	if err == nil {
		for _, s := range sessions {
			if svc := clientServices[s.ClientID]; svc != "" {
				return []string{svc}, "session:" + s.ClientID
			}
		}
	}
	if u != nil && t != nil && isPhoneSignupEmail(u.Email) {
		if services := metadataStringList(t.Metadata[tenantSelfSignupServicesKey]); len(services) > 0 {
			return services, "phone_signup"
		}
	}
	return nil, ""
}

// isPhoneSignupEmail reports the synthetic address of a phone-only account
// (auth.PhonePlaceholderEmail): "p" and the number's digits at placeholder.local.
func isPhoneSignupEmail(email string) bool {
	local, domain, ok := strings.Cut(strings.ToLower(email), "@")
	if !ok || domain != "placeholder.local" || len(local) < 2 || local[0] != 'p' {
		return false
	}
	return local[1] >= '0' && local[1] <= '9'
}

// metadataStringList reads a JSON string list from metadata, lower-cased, de-duplicated, sorted.
func metadataStringList(v any) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	switch list := v.(type) {
	case []any:
		for _, x := range list {
			if s, ok := x.(string); ok {
				add(s)
			}
		}
	case []string:
		for _, s := range list {
			add(s)
		}
	}
	sort.Strings(out)
	return out
}
