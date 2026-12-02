package handlers

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/services/access"
	"github.com/bengobox/auth-api/internal/token"
)

func humanClaims(tenantID string, roles []string, perms ...string) *token.Claims {
	c := &token.Claims{TenantID: tenantID, Roles: roles, Permissions: perms}
	c.Subject = uuid.NewString()
	return c
}

// Permission-based tenant gate: platform owner or S2S admin anywhere; otherwise only a member of
// the target tenant with a tenant admin role or the permission code.
func TestRequireTenantPermission(t *testing.T) {
	tenant := uuid.New()
	other := uuid.New().String()
	cases := []struct {
		name   string
		claims *token.Claims
		code   string
		want   bool
	}{
		{"platform owner", &token.Claims{IsPlatformOwner: true}, permUsersAdd, true},
		{"S2S admin scope", &token.Claims{Scope: []string{"admin"}}, permUsersAdd, true},
		{"tenant admin of the tenant", humanClaims(tenant.String(), []string{"admin"}), permUsersDelete, true},
		{"tenant superuser of the tenant", humanClaims(tenant.String(), []string{"superuser"}), permUsersDelete, true},
		{"manager holding the code", humanClaims(tenant.String(), []string{"manager"}, permUsersChange), permUsersChange, true},
		{"manager without the code", humanClaims(tenant.String(), []string{"manager"}, permUsersChange), permUsersDelete, false},
		{"admin of another tenant", humanClaims(other, []string{"admin"}), permUsersAdd, false},
		{"code holder of another tenant", humanClaims(other, []string{"manager"}, permUsersAdd), permUsersAdd, false},
		{"no tenant claim", humanClaims("", []string{"admin"}), permUsersAdd, false},
		{"cashier", humanClaims(tenant.String(), []string{"cashier"}, "auth.profile.view"), permUsersAdd, false},
		{"no claims", nil, permUsersAdd, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := requireTenantPermission(reqWithClaims(c.claims), tenant, c.code); got != c.want {
				t.Errorf("requireTenantPermission(%s) = %v, want %v", c.code, got, c.want)
			}
		})
	}
}

func TestHasPermissionWildcard(t *testing.T) {
	if !hasPermission(&token.Claims{Roles: []string{"admin"}}, "anything.at.all") {
		t.Error("a wildcard role holds every permission")
	}
	if hasPermission(&token.Claims{Roles: []string{"manager"}}, permUsersAdd) {
		t.Error("manager without the code")
	}
	if hasPermission(nil, permUsersAdd) {
		t.Error("nil claims")
	}
}

// S2S calls (platform claims, no subject) are exempt; a signed-in platform owner is not.
func TestIsServiceActor(t *testing.T) {
	owner := &token.Claims{IsPlatformOwner: true}
	owner.Subject = uuid.NewString()
	cases := []struct {
		name   string
		claims *token.Claims
		want   bool
	}{
		{"injected S2S claims", &token.Claims{IsPlatformOwner: true, Scope: []string{"admin"}}, true},
		{"admin-scoped token with no person", &token.Claims{Scope: []string{"auth.admin"}}, true},
		{"signed-in platform owner", owner, false},
		{"signed-in tenant admin", humanClaims(uuid.NewString(), []string{"admin"}), false},
		{"no claims", nil, false},
	}
	for _, c := range cases {
		if got := isServiceActor(reqWithClaims(c.claims)); got != c.want {
			t.Errorf("%s: isServiceActor = %v, want %v", c.name, got, c.want)
		}
	}
}

// The anti-escalation rule for one role: wildcard, permission subset and plan scope.
func TestGrantRefusal(t *testing.T) {
	cashier := access.RoleDef{Code: "cashier", Scope: "pos", Permissions: []string{"auth.profile.view"}}
	supervisor := access.RoleDef{Code: "supervisor", Scope: "platform", Permissions: []string{"auth.profile.view", "inventory.items.change"}}
	erpHR := access.RoleDef{Code: "hr_manager", Scope: "erp", Permissions: []string{"auth.profile.view"}}
	admin := access.RoleDef{Code: "admin", Scope: "platform"}
	superuser := access.RoleDef{Code: "superuser", Scope: "platform"}
	developer := access.RoleDef{Code: "developer", Scope: "platform"}
	posPlan := access.Entitlement{Tags: []string{"pos"}}
	everything := access.Entitlement{All: true}

	tenant := uuid.NewString()
	tenantAdmin := newGrantActor(humanClaims(tenant, []string{"admin"}))
	manager := newGrantActor(humanClaims(tenant, []string{"manager"}, "auth.profile.view", permUsersAdd))
	owner := newGrantActor(&token.Claims{IsPlatformOwner: true, Roles: []string{"superuser"}})
	platformNoWildcard := newGrantActor(&token.Claims{IsPlatformOwner: true, Roles: []string{"ceo"}, Permissions: []string{"auth.profile.view"}})

	cases := []struct {
		name       string
		actor      grantActor
		def        access.RoleDef
		known      bool
		plan       access.Entitlement
		checkScope bool
		refused    bool
		reason     string
	}{
		{"admin grants a plan role", tenantAdmin, cashier, true, posPlan, true, false, ""},
		{"admin grants another admin (same wildcard role)", tenantAdmin, admin, true, posPlan, true, false, ""},
		{"admin cannot grant superuser", tenantAdmin, superuser, true, everything, false, true, "every permission"},
		{"admin cannot grant a role outside the plan", tenantAdmin, erpHR, true, posPlan, true, true, "plan does not include"},
		{"plan.All allows every service scope", tenantAdmin, erpHR, true, everything, true, false, ""},
		{"platform-only role never fits a tenant plan", tenantAdmin, developer, true, everything, true, true, "platform team"},
		{"manager grants a role within their permissions", manager, cashier, true, posPlan, true, false, ""},
		{"manager cannot grant permissions they lack", manager, supervisor, true, posPlan, true, true, "inventory.items.change"},
		{"manager cannot grant admin", manager, admin, true, posPlan, true, true, "every permission"},
		{"platform owner grants superuser", owner, superuser, true, everything, false, false, ""},
		{"platform owner skips the plan rule", owner, erpHR, true, posPlan, false, false, ""},
		{"platform owner without a wildcard role still needs the permissions", platformNoWildcard, supervisor, true, everything, false, true, "inventory.items.change"},
		{"platform owner role grants wildcard roles", platformNoWildcard, admin, true, everything, false, false, ""},
		{"unknown role carries nothing to check", manager, access.RoleDef{}, false, posPlan, true, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.actor.grantRefusal(c.def.Code, c.def, c.known, c.plan, c.checkScope)
			if (got != "") != c.refused {
				t.Fatalf("refusal %q, want refused=%v", got, c.refused)
			}
			if c.reason != "" && !strings.Contains(got, c.reason) {
				t.Fatalf("reason %q should mention %q", got, c.reason)
			}
		})
	}
}

// A tenant superuser (not a platform owner) may still give admin in their tenant: superuser is a
// platform owner role, and outranks admin.
func TestTenantSuperuserGrantsAdmin(t *testing.T) {
	a := newGrantActor(humanClaims(uuid.NewString(), []string{"superuser"}))
	if why := a.outranks("admin", access.RoleDef{Code: "admin"}, true); why != "" {
		t.Fatalf("superuser grants admin: %s", why)
	}
	if why := a.outranks("superusers", access.RoleDef{Code: "superusers"}, true); why != "" {
		t.Fatalf("superuser holds a platform owner role: %s", why)
	}
}

func TestNewlyGranted(t *testing.T) {
	got := newlyGranted([]string{"cashier", "admin", "cashier", "", "waiter"}, []string{"admin"})
	if !reflect.DeepEqual(got, []string{"cashier", "waiter"}) {
		t.Fatalf("got %v", got)
	}
}

// SetRolePermissions subset rule: codes the caller does not hold.
func TestPermissionsNotHeld(t *testing.T) {
	manager := humanClaims(uuid.NewString(), []string{"manager"}, "auth.users.view", "auth.users.change")
	if got := permissionsNotHeld(reqWithClaims(manager), []string{"auth.users.view", "auth.roles.manage", "auth.audit.view", "auth.roles.manage"}); !reflect.DeepEqual(got, []string{"auth.audit.view", "auth.roles.manage"}) {
		t.Fatalf("got %v", got)
	}
	if got := permissionsNotHeld(reqWithClaims(humanClaims("", []string{"superuser"})), []string{"auth.roles.manage"}); got != nil {
		t.Fatalf("wildcard holder: %v", got)
	}
	if got := permissionsNotHeld(reqWithClaims(&token.Claims{IsPlatformOwner: true, Scope: []string{"admin"}}), []string{"x.y.z"}); got != nil {
		t.Fatalf("service call is exempt: %v", got)
	}
}

// S2S calls skip the grant rules entirely, before any catalogue lookup (h.access is nil here).
func TestCheckGrantableRolesExemptsServiceCalls(t *testing.T) {
	h := &AdminHandler{}
	rec := httptest.NewRecorder()
	r := reqWithClaims(&token.Claims{IsPlatformOwner: true, Scope: []string{"admin"}})
	if h.checkGrantableRoles(rec, r, uuid.New(), []string{"superuser", "anything"}, nil) {
		t.Fatalf("service call refused: %d %s", rec.Code, rec.Body.String())
	}
	if checkCanManageMember(rec, r, nil, []string{"superuser"}) {
		t.Fatal("service call refused on member manage")
	}
	// A signed-in person with no catalogue available is refused rather than let through.
	rec = httptest.NewRecorder()
	if !h.checkGrantableRoles(rec, reqWithClaims(humanClaims(uuid.NewString(), []string{"admin"})), uuid.New(), []string{"cashier"}, nil) || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no catalogue: got %d", rec.Code)
	}
}

func TestTenantAuthPermissionAllowed(t *testing.T) {
	h := &AdminHandler{}
	for code, want := range map[string]bool{
		"auth.profile.view": true, "auth.users.add": true, "auth.tenants.change": true,
		"auth.tenants.delete": false, "auth.roles.manage": false, "auth.clients.manage": false,
	} {
		if got := h.tenantAuthPermissionAllowed(code); got != want {
			t.Errorf("default %s = %v, want %v", code, got, want)
		}
	}
	h.SetTenantAuthPermissions([]string{" auth.profile. ", ""})
	if h.tenantAuthPermissionAllowed("auth.users.add") || !h.tenantAuthPermissionAllowed("auth.profile.change") {
		t.Error("configured list replaces the default")
	}
}
