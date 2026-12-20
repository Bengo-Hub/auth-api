package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/services/auth"
)

// MembershipServices answers which services a tenant can use, for the organisation switcher.
// all is true when the tenant is never gated (platform, exempt, demo, or subscriptions off).
// An error means unknown: the caller keeps the tenant rather than hide it, because the app's
// own sign-in still checks the plan.
type MembershipServices func(ctx context.Context, t *ent.Tenant) (tags []string, all bool, err error)

// SetMembershipServices turns on the services field of GET /auth/me/memberships.
func (h *AuthHandler) SetMembershipServices(f MembershipServices) { h.membershipServices = f }

// membershipServicesTTL keeps a plan change visible in the switcher within minutes while a
// page that opens the account panel often never reaches subscriptions-api twice.
const membershipServicesTTL = 5 * time.Minute

// NewMembershipServices builds the lookup from the tenant's active service tags, the same tags
// minted into the token's active_service_tags claim. tagsOf nil means subscriptions are off.
// rdb is optional; with it each tenant's answer is cached for membershipServicesTTL.
func NewMembershipServices(tagsOf func(ctx context.Context, tenantID uuid.UUID) ([]string, error), rdb redis.Cmdable, namespace string) MembershipServices {
	return func(ctx context.Context, t *ent.Tenant) ([]string, bool, error) {
		if t == nil {
			return nil, false, fmt.Errorf("nil tenant")
		}
		if tagsOf == nil || t.IsDemo || auth.TenantSubscriptionExempt(t) {
			return nil, true, nil
		}
		key := fmt.Sprintf("%s:member_services:%s", namespace, t.ID)
		if rdb != nil {
			if raw, err := rdb.Get(ctx, key).Bytes(); err == nil {
				var tags []string
				if json.Unmarshal(raw, &tags) == nil {
					return tags, false, nil
				}
			}
		}
		tags, err := tagsOf(ctx, t.ID)
		if err != nil {
			return nil, false, err
		}
		if tags == nil {
			tags = []string{}
		}
		if rdb != nil {
			if raw, err := json.Marshal(tags); err == nil {
				rdb.Set(ctx, key, raw, membershipServicesTTL)
			}
		}
		return tags, false, nil
	}
}

// membershipEntry is one organisation in GET /auth/me/memberships.
type membershipEntry struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
	// Services lists the tenant's active service tags: [] when it has none, null when they could
	// not be read (and for an all_services tenant).
	Services []string `json:"services"`
	// AllServices marks a tenant that is never plan-gated, so every app serves it.
	AllServices bool `json:"all_services,omitempty"`
}

// AnyService is the ?service= value of a platform-wide app that every organisation uses.
const AnyService = "*"

// hasService reports whether the entry can use service. Unknown services count as yes.
func (e membershipEntry) hasService(service string, known bool) bool {
	if e.AllServices || !known {
		return true
	}
	for _, s := range e.Services {
		if strings.EqualFold(s, service) {
			return true
		}
	}
	return false
}

// switcherScope says who is asking for the in-app switcher list (a ?service= call).
type switcherScope struct {
	// current is the tenant the caller's token is for; it is always listed.
	current uuid.UUID
	// platform marks a platform owner, who may switch to any organisation they belong to.
	platform bool
	// user is the caller, checked against each tenant's cross-business grants.
	user uuid.UUID
}

// switchable reports whether m may appear in the switcher: the organisation the person is signed
// in to, the ones they own or administer, those whose admins granted them cross-business access
// (org_switcher_grants.go), and every one for a platform owner (owner decision 2026-12-19). A
// staff member of one business must not see another business (the-nook, hadia, ...) otherwise.
func (s switcherScope) switchable(m *ent.TenantMembership) bool {
	if m.Status != "" && m.Status != "active" {
		return false
	}
	if s.platform || m.TenantID == s.current || hasTenantAdminRole(m.Roles) {
		return true
	}
	return s.user != uuid.Nil && orgSwitcherGrants(m.Edges.Tenant)[s.user]
}

// buildMemberships fills services for each active tenant (in parallel, one lookup per tenant).
// With service set (the switcher), it keeps only organisations the scope allows that have it.
func (h *AuthHandler) buildMemberships(ctx context.Context, memberships []*ent.TenantMembership, service string, scope switcherScope) []membershipEntry {
	tenants := make([]*ent.Tenant, 0, len(memberships))
	seen := map[uuid.UUID]bool{}
	for _, m := range memberships {
		t := m.Edges.Tenant
		if t == nil || t.Status != "active" || seen[t.ID] {
			continue
		}
		if service != "" && !scope.switchable(m) {
			continue
		}
		seen[t.ID] = true
		tenants = append(tenants, t)
	}
	entries := make([]membershipEntry, len(tenants))
	known := make([]bool, len(tenants))
	var wg sync.WaitGroup
	for i, t := range tenants {
		entries[i] = membershipEntry{ID: t.ID.String(), Name: t.Name, Slug: t.Slug}
		if h.membershipServices == nil {
			continue
		}
		wg.Add(1)
		go func(i int, t *ent.Tenant) {
			defer wg.Done()
			tags, all, err := h.membershipServices(ctx, t)
			if err != nil {
				h.logger.Warn("membership services unknown", zap.String("tenant_id", t.ID.String()), zap.Error(err))
				return
			}
			known[i] = true
			entries[i].AllServices = all
			if !all {
				entries[i].Services = tags
			}
		}(i, t)
	}
	wg.Wait()
	// "*" is a platform-wide app every organisation uses (notifications, subscriptions, mail,
	// ticketing): the switcher's scope applies, the service filter does not.
	if service == "" || service == AnyService {
		return entries
	}
	out := make([]membershipEntry, 0, len(entries))
	for i, e := range entries {
		if e.hasService(service, known[i]) {
			out = append(out, e)
		}
	}
	return out
}
