package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/enttest"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/services/access"
	"github.com/bengobox/auth-api/internal/token"
)

// rbacWorld is a tenant on a POS-only plan with a small role catalogue, in an isolated Postgres
// schema. Skips when local Postgres is unavailable, like the other DB-backed handler tests.
type rbacWorld struct {
	client  *ent.Client
	h       *AdminHandler
	router  http.Handler
	tenant  *ent.Tenant
	admin   *ent.User
	manager *ent.User
}

func newRBACWorld(t *testing.T) *rbacWorld {
	t.Helper()
	base := resellerTestPostgresDSN()
	setup, err := sql.Open("postgres", base)
	if err != nil || setup.Ping() != nil {
		t.Skip("local postgres unavailable")
	}
	schema := "ent_test_tenant_rbac_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	if _, err := setup.Exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = setup.Exec("DROP SCHEMA " + schema + " CASCADE"); _ = setup.Close() })
	dsn := base + "&search_path=" + schema
	if !strings.Contains(base, "?") {
		dsn = base + "?search_path=" + schema
	}
	client := enttest.Open(t, "postgres", dsn)
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()

	perms := map[string]int{}
	for _, code := range []string{"auth.profile.view", "auth.users.add", "auth.users.change", "auth.users.view", "auth.users.delete", "inventory.items.change", "pos.sales.add"} {
		parts := strings.SplitN(code, ".", 3)
		p := client.Permission.Create().SetCode(code).SetResource(parts[1]).SetAction(parts[2]).SaveX(ctx)
		perms[code] = p.ID
	}
	role := func(code, scope string, codes ...string) {
		client.Role.Create().SetRoleCode(code).SetName(strings.ToUpper(code)).SetDescription(code + " role").
			SetIsSystem(true).SetScope(scope).SaveX(ctx)
		for _, c := range codes {
			client.RolePermission.Create().SetRoleName(code).SetPermissionID(perms[c]).SaveX(ctx)
		}
	}
	all := make([]string, 0, len(perms))
	for c := range perms {
		all = append(all, c)
	}
	role("superuser", "platform", all...)
	role("admin", "platform", all...)
	role("manager", "platform", "auth.profile.view", "auth.users.add", "auth.users.change", "auth.users.view")
	role("cashier", "pos", "auth.profile.view", "pos.sales.add")
	role("supervisor", "platform", "auth.profile.view", "inventory.items.change")
	role("hr_manager", "erp", "auth.profile.view")
	role("developer", "platform", "auth.profile.view")

	tn := client.Tenant.Create().SetName("Shop").SetSlug("shop-" + uuid.NewString()[:8]).SetStatus("active").SaveX(ctx)
	mkUser := func(email string, roles []string) *ent.User {
		u := client.User.Create().SetEmail(email).SetStatus("active").SaveX(ctx)
		client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(tn.ID).SetRoles(roles).SetStatus("active").SaveX(ctx)
		return u
	}
	adminUser := mkUser("owner-"+uuid.NewString()[:6]+"@shop.test", []string{"admin"})
	managerUser := mkUser("manager-"+uuid.NewString()[:6]+"@shop.test", []string{"manager"})

	resolver := access.New(client, func(context.Context, uuid.UUID) ([]string, string, error) {
		return []string{"pos"}, "", nil
	})
	h := &AdminHandler{ent: client, logger: zap.NewNop(), auditor: audit.New(client, zap.NewNop()), access: resolver}
	r := chi.NewRouter()
	r.Route("/tenants/{tenant_id}", func(r chi.Router) {
		r.Post("/members", h.AddTenantMember)
		r.Put("/members/{user_id}", h.UpdateTenantMember)
		r.Delete("/members/{user_id}", h.RemoveTenantMember)
		r.Get("/assignable-roles", h.AssignableRoles)
		r.Get("/permissions", h.TenantPermissions)
	})
	return &rbacWorld{client: client, h: h, router: r, tenant: tn, admin: adminUser, manager: managerUser}
}

// claims are the signed-in claims of u in the world's tenant, as token minting stamps them.
func (w *rbacWorld) claims(u *ent.User, roles []string, perms ...string) *token.Claims {
	c := &token.Claims{TenantID: w.tenant.ID.String(), Roles: roles, Permissions: perms}
	c.Subject = u.ID.String()
	return c
}

func (w *rbacWorld) adminClaims() *token.Claims { return w.claims(w.admin, []string{"admin"}) }

func (w *rbacWorld) managerClaims() *token.Claims {
	return w.claims(w.manager, []string{"manager"}, "auth.profile.view", "auth.users.add", "auth.users.change", "auth.users.view")
}

func (w *rbacWorld) do(t *testing.T, claims *token.Claims, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var payload *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		payload = strings.NewReader(string(b))
	} else {
		payload = strings.NewReader("")
	}
	req := httptest.NewRequest(method, "/tenants/"+w.tenant.ID.String()+path, payload)
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, req)
	return rec
}

// A tenant admin cannot grant superuser, another service's role outside the plan, or (as a
// manager) a role carrying permissions they lack.
func TestTenantAdminCannotEscalate(t *testing.T) {
	w := newRBACWorld(t)
	cases := []struct {
		name   string
		claims *token.Claims
		roles  []string
		status int
		code   string
	}{
		{"admin cannot grant superuser", w.adminClaims(), []string{"superuser"}, http.StatusUnprocessableEntity, "role_not_allowed"},
		{"admin cannot grant a platform-only role", w.adminClaims(), []string{"developer"}, http.StatusUnprocessableEntity, "role_not_allowed"},
		{"admin cannot grant an ERP role on a POS plan", w.adminClaims(), []string{"hr_manager"}, http.StatusForbidden, "role_not_grantable"},
		{"manager cannot grant a role with permissions they lack", w.managerClaims(), []string{"supervisor"}, http.StatusForbidden, "role_not_grantable"},
		{"manager cannot grant admin", w.managerClaims(), []string{"admin"}, http.StatusForbidden, "role_not_grantable"},
		{"manager cannot grant cashier (pos.sales.add not held)", w.managerClaims(), []string{"cashier"}, http.StatusForbidden, "role_not_grantable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := w.do(t, c.claims, http.MethodPost, "/members", map[string]any{
				"email": "new-" + uuid.NewString()[:8] + "@shop.test", "roles": c.roles,
			})
			if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.code) {
				t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body.String(), c.status, c.code)
			}
		})
	}
	// The refusal is checked before any account is made.
	if n := w.client.User.Query().CountX(context.Background()); n != 2 {
		t.Fatalf("a refused add created accounts: %d users", n)
	}
}

// Updating a member applies the same rule, and a manager cannot touch a member who outranks them.
func TestUpdateMemberGrantRules(t *testing.T) {
	w := newRBACWorld(t)
	ctx := context.Background()
	staff := w.client.User.Create().SetEmail("staff@shop.test").SetStatus("active").SaveX(ctx)
	w.client.TenantMembership.Create().SetUserID(staff.ID).SetTenantID(w.tenant.ID).SetRoles([]string{"manager"}).SetStatus("active").SaveX(ctx)

	rec := w.do(t, w.adminClaims(), http.MethodPut, "/members/"+staff.ID.String(), map[string]any{"roles": []string{"manager", "hr_manager"}})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "role_not_grantable") {
		t.Fatalf("ERP role on a POS plan: %d %s", rec.Code, rec.Body.String())
	}
	rec = w.do(t, w.managerClaims(), http.MethodPut, "/members/"+w.admin.ID.String(), map[string]any{"roles": []string{"manager"}})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "member_not_manageable") {
		t.Fatalf("manager demoting the admin: %d %s", rec.Code, rec.Body.String())
	}
	rec = w.do(t, w.managerClaims(), http.MethodDelete, "/members/"+w.admin.ID.String(), nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("manager without auth.users.delete removing the admin: %d %s", rec.Code, rec.Body.String())
	}
	// Roles the member already holds pass even when the caller could not grant them now.
	rec = w.do(t, w.adminClaims(), http.MethodPut, "/members/"+staff.ID.String(), map[string]any{"roles": []string{"manager"}, "status": "active"})
	if rec.Code != http.StatusOK {
		t.Fatalf("admin keeping a member's roles: %d %s", rec.Code, rec.Body.String())
	}
}

// AddTenantMember enforces the plan's admin limit (it used to be checked on update only).
func TestAddTenantMemberEnforcesAdminLimit(t *testing.T) {
	w := newRBACWorld(t)
	claims := w.adminClaims()
	claims.SubscriptionLimits = map[string]int{maxAdminsLimit: 1}
	rec := w.do(t, claims, http.MethodPost, "/members", map[string]any{
		"email": "second-admin@shop.test", "roles": []string{"admin"},
	})
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "admin_limit_reached") {
		t.Fatalf("got %d %s, want 422 admin_limit_reached", rec.Code, rec.Body.String())
	}
}

// The Team screen's role list follows the same rule: an admin sees the plan's roles and job roles,
// a manager only roles within their own permissions.
func TestAssignableRoles(t *testing.T) {
	w := newRBACWorld(t)
	codes := func(claims *token.Claims) []string {
		rec := w.do(t, claims, http.MethodGet, "/assignable-roles", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("assignable-roles: %d %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Roles []assignableRole `json:"roles"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := make([]string, 0, len(body.Roles))
		for _, r := range body.Roles {
			out = append(out, r.RoleCode)
		}
		return out
	}
	if got := strings.Join(codes(w.adminClaims()), ","); got != "admin,cashier,manager,supervisor" {
		t.Fatalf("admin assignable: %s", got)
	}
	if got := strings.Join(codes(w.managerClaims()), ","); got != "manager" {
		t.Fatalf("manager assignable: %s", got)
	}
	owner := &token.Claims{IsPlatformOwner: true, Roles: []string{"superuser"}, TenantID: uuid.NewString()}
	owner.Subject = uuid.NewString()
	if got := strings.Join(codes(owner), ","); got != "admin,cashier,developer,hr_manager,manager,superuser,supervisor" {
		t.Fatalf("platform owner assignable: %s", got)
	}
	cashier := w.claims(w.manager, []string{"cashier"}, "auth.profile.view")
	if rec := w.do(t, cashier, http.MethodGet, "/assignable-roles", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("a cashier without team permissions: %d", rec.Code)
	}
}

// The organisation's permission view: its plan's services plus the tenant auth.* codes.
func TestTenantPermissions(t *testing.T) {
	w := newRBACWorld(t)
	rec := w.do(t, w.adminClaims(), http.MethodGet, "/permissions", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("permissions: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"pos.sales.add", "auth.users.add", "auth.profile.view"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s: %s", want, body)
		}
	}
	if strings.Contains(body, "inventory.items.change") {
		t.Errorf("inventory is not in the POS plan: %s", body)
	}
}
