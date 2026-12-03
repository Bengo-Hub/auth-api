package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent/auditlog"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/bengobox/auth-api/internal/services/access"
	"github.com/bengobox/auth-api/internal/token"
)

// kindWorld is the RBAC world plus a customer, a student and a system account in the tenant, and
// a catalogue holding customer roles, so the member kind rules can be checked over HTTP.
type kindWorld struct {
	*rbacWorld
	customerID, studentID, systemID uuid.UUID
}

func newKindWorld(t *testing.T) *kindWorld {
	t.Helper()
	w := newRBACWorld(t)
	ctx := context.Background()
	for _, code := range []string{"customer", "student"} {
		w.client.Role.Create().SetRoleCode(code).SetName(strings.ToUpper(code)).SetDescription(code + " role").
			SetIsSystem(true).SetScope("platform").SaveX(ctx)
	}
	mk := func(email string, roles []string, profile map[string]any) uuid.UUID {
		u := w.client.User.Create().SetEmail(email).SetStatus("active").SetProfile(profile).SaveX(ctx)
		w.client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(w.tenant.ID).SetRoles(roles).SetStatus("active").SaveX(ctx)
		return u.ID
	}
	sfx := uuid.NewString()[:6]
	return &kindWorld{
		rbacWorld:  w,
		customerID: mk("buyer-"+sfx+"@shop.test", []string{"customer"}, map[string]any{"name": "Buyer"}),
		studentID:  mk("learner-"+sfx+"@shop.test", []string{"student", "parent"}, map[string]any{}),
		systemID:   mk("ops-"+sfx+"@platform.test", []string{"admin"}, map[string]any{memberkind.ProfileKey: "system"}),
	}
}

func (w *kindWorld) listMembers(t *testing.T, claims *token.Claims, query string) (int, []map[string]any) {
	t.Helper()
	r := chi.NewRouter()
	r.Get("/tenants/{tenant_id}/members", w.h.ListTenantMembers)
	req := httptest.NewRequest(http.MethodGet, "/tenants/"+w.tenant.ID.String()+"/members"+query, nil)
	req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, nil
	}
	var body struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return rec.Code, body.Data
}

func kindsByEmailPrefix(members []map[string]any) map[string]string {
	out := map[string]string{}
	for _, m := range members {
		email, _ := m["email"].(string)
		prefix, _, _ := strings.Cut(email, "-")
		kind, _ := m["kind"].(string)
		out[prefix] = kind
	}
	return out
}

// ?kind= filters the team list: staff are the admin and the manager, customers the buyer and the
// learner, and the system account is its own kind. The default stays every member.
func TestListTenantMembersKindFilter(t *testing.T) {
	w := newKindWorld(t)
	cases := []struct {
		query string
		want  map[string]string
	}{
		{"", map[string]string{"owner": "staff", "manager": "staff", "buyer": "customer", "learner": "customer", "ops": "system"}},
		{"?kind=all", map[string]string{"owner": "staff", "manager": "staff", "buyer": "customer", "learner": "customer", "ops": "system"}},
		{"?kind=staff", map[string]string{"owner": "staff", "manager": "staff"}},
		{"?kind=customer", map[string]string{"buyer": "customer", "learner": "customer"}},
		{"?kind=system", map[string]string{"ops": "system"}},
	}
	for _, c := range cases {
		t.Run("query "+c.query, func(t *testing.T) {
			code, members := w.listMembers(t, w.adminClaims(), c.query)
			if code != http.StatusOK {
				t.Fatalf("status %d", code)
			}
			got := kindsByEmailPrefix(members)
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for k, v := range c.want {
				if got[k] != v {
					t.Fatalf("got %v, want %v", got, c.want)
				}
			}
			for _, m := range members {
				at, _ := m["account_type"].(string)
				if (m["kind"] == "system") != (at == "system") || at == "" {
					t.Fatalf("account_type %q for kind %v", at, m["kind"])
				}
			}
		})
	}
	if code, _ := w.listMembers(t, w.adminClaims(), "?kind=employees"); code != http.StatusBadRequest {
		t.Fatalf("unknown kind: status %d, want 400", code)
	}
	// The filter never widens the permission gate.
	outsider := w.claims(w.manager, []string{"viewer"})
	if code, _ := w.listMembers(t, outsider, "?kind=customer"); code != http.StatusForbidden {
		t.Fatalf("no auth.users.view: status %d, want 403", code)
	}
}

// The S2S users list (erp's employee backfill) takes the same filter: ?kind=staff never returns a
// customer or a system account.
func TestS2SListTenantUsersKindStaff(t *testing.T) {
	w := newKindWorld(t)
	r := httptest.NewRequest(http.MethodGet, "/?kind=staff", nil)
	rc := chi.NewRouteContext()
	rc.URLParams.Add("tenant", w.tenant.ID.String())
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
	rec := httptest.NewRecorder()
	w.h.S2SListTenantUsers(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var users []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &users); err != nil {
		t.Fatal(err)
	}
	if len(users) != 2 {
		t.Fatalf("got %d users, want the admin and the manager: %v", len(users), users)
	}
	for _, u := range users {
		if u["kind"] != "staff" || u["account_type"] != "person" {
			t.Fatalf("non-staff in kind=staff: %v", u)
		}
	}
}

// assignable-roles marks customer roles and leaves them out with ?kind=staff, the Team screen's
// staff pickers.
func TestAssignableRolesKindStaff(t *testing.T) {
	w := newKindWorld(t)
	// A platform owner holding superuser (a wildcard role) may grant every role.
	owner := &token.Claims{IsPlatformOwner: true, Roles: []string{"superuser"}}
	owner.Subject = uuid.NewString()
	codes := func(query string) map[string]bool {
		rec := w.do(t, owner, http.MethodGet, "/assignable-roles"+query, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Roles []assignableRole `json:"roles"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, ro := range body.Roles {
			out[ro.RoleCode] = ro.IsCustomer
		}
		return out
	}
	all := codes("")
	if customer, ok := all["customer"]; !ok || !customer {
		t.Fatalf("default list must hold customer marked is_customer: %v", all)
	}
	if all["cashier"] {
		t.Fatalf("cashier marked as a customer role: %v", all)
	}
	staff := codes("?kind=staff")
	for code := range staff {
		if memberkind.IsCustomerRole(code) {
			t.Fatalf("kind=staff offered customer role %q", code)
		}
	}
	if _, ok := staff["cashier"]; !ok {
		t.Fatalf("kind=staff lost a staff role: %v", staff)
	}
	if rec := w.do(t, owner, http.MethodGet, "/assignable-roles?kind=robots", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown kind: status %d, want 400", rec.Code)
	}
}

// The per-service role prompt suggests staff roles only, and names a service with no staff role in
// the catalogue as not synced (the projects client role is a customer role, not a projects role).
func TestServiceRolePromptStaffOnlyAndUnsynced(t *testing.T) {
	w := newRBACWorld(t)
	ctx := context.Background()
	w.client.Role.Create().SetRoleCode("client").SetName("Projects client").SetDescription("client role").
		SetIsSystem(true).SetScope("projects").SaveX(ctx)
	w.h.access = access.New(w.client, func(context.Context, uuid.UUID) ([]string, string, error) {
		return []string{"pos", "projects"}, "", nil
	})
	hr := w.client.User.Create().SetEmail("hr-" + uuid.NewString()[:6] + "@shop.test").SetStatus("active").SaveX(ctx)
	w.client.TenantMembership.Create().SetUserID(hr.ID).SetTenantID(w.tenant.ID).SetRoles([]string{"hr_manager"}).SetStatus("active").SaveX(ctx)

	rec := w.do(t, w.adminClaims(), http.MethodPut, "/members/"+hr.ID.String(), map[string]any{"services": []string{"pos", "projects"}})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Code    string `json:"code"`
		Details struct {
			Services       []string            `json:"services"`
			RolesByService map[string][]string `json:"roles_by_service"`
			Unsynced       []string            `json:"unsynced_services"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "role_required_for_service" {
		t.Fatalf("code %q: %s", body.Code, rec.Body.String())
	}
	sort.Strings(body.Details.Services)
	if strings.Join(body.Details.Services, ",") != "pos,projects" {
		t.Fatalf("services %v", body.Details.Services)
	}
	if got := body.Details.RolesByService["pos"]; len(got) != 1 || got[0] != "cashier" {
		t.Fatalf("pos suggestions %v, want [cashier]", got)
	}
	if got := body.Details.RolesByService["projects"]; len(got) != 0 {
		t.Fatalf("projects suggestions %v, want none (client is a customer role)", got)
	}
	if strings.Join(body.Details.Unsynced, ",") != "projects" {
		t.Fatalf("unsynced %v, want [projects]", body.Details.Unsynced)
	}
}

// PATCH /admin/users/{id}/account-type: a tenant admin, a manager or a caller with no claims is
// refused before anything is read (no database needed).
func TestAccountTypeEndpointRefusesNonPlatformOwners(t *testing.T) {
	h := &UserHandler{logger: zap.NewNop()}
	tenant := uuid.NewString()
	cases := []struct {
		name   string
		claims *token.Claims
	}{
		{"no claims", nil},
		{"tenant admin", &token.Claims{TenantID: tenant, Roles: []string{"admin"}}},
		{"tenant superuser outside the platform tenant", &token.Claims{TenantID: tenant, Roles: []string{"superuser"}}},
		{"manager with user permissions", &token.Claims{TenantID: tenant, Roles: []string{"manager"}, Permissions: []string{"auth.users.change"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := patchAccountType(h, c.claims, uuid.NewString(), `{"account_type":"system"}`)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status %d, want 403", rec.Code)
			}
		})
	}
}

func patchAccountType(h *UserHandler, claims *token.Claims, userID, body string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Patch("/users/{user_id}/account-type", h.AdminSetAccountType)
	req := httptest.NewRequest(http.MethodPatch, "/users/"+userID+"/account-type", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if claims != nil {
		req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

// A platform owner marks an account as a system account and back; each change is audited, the
// profile keeps its other keys, and a bad value is refused.
func TestAccountTypeEndpointPlatformOwner(t *testing.T) {
	w := newRBACWorld(t)
	ctx := context.Background()
	h := &UserHandler{ent: w.client, logger: zap.NewNop()}
	u := w.client.User.Create().SetEmail("ops-" + uuid.NewString()[:6] + "@platform.test").SetStatus("active").
		SetProfile(map[string]any{"name": "Ops"}).SaveX(ctx)
	owner := &token.Claims{IsPlatformOwner: true, Email: "owner@platform.test"}
	owner.Subject = uuid.NewString()

	if rec := patchAccountType(h, owner, u.ID.String(), `{"account_type":"robot"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad value: status %d, want 400", rec.Code)
	}
	if rec := patchAccountType(h, owner, uuid.NewString(), `{"account_type":"system"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown user: status %d, want 404", rec.Code)
	}
	rec := patchAccountType(h, owner, u.ID.String(), `{"account_type":"system"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		AccountType string `json:"account_type"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.AccountType != "system" {
		t.Fatalf("response account_type %q", resp.AccountType)
	}
	stored := w.client.User.GetX(ctx, u.ID)
	if !memberkind.IsSystem(stored.Profile) || stored.Profile["name"] != "Ops" {
		t.Fatalf("profile %v", stored.Profile)
	}
	if rec := patchAccountType(h, owner, u.ID.String(), `{"account_type":"person"}`); rec.Code != http.StatusOK {
		t.Fatalf("back to person: status %d", rec.Code)
	}
	stored = w.client.User.GetX(ctx, u.ID)
	if _, has := stored.Profile[memberkind.ProfileKey]; has || stored.Profile["name"] != "Ops" {
		t.Fatalf("profile after clearing %v", stored.Profile)
	}
	n := w.client.AuditLog.Query().Where(auditlog.ActionEQ("auth.user.account_type_changed"), auditlog.ResourceIDEQ(u.ID.String())).CountX(ctx)
	if n != 2 {
		t.Fatalf("audit rows %d, want 2", n)
	}
	// Setting the value it already has changes nothing and writes no audit row.
	if rec := patchAccountType(h, owner, u.ID.String(), `{"account_type":"person"}`); rec.Code != http.StatusOK {
		t.Fatalf("no-op: status %d", rec.Code)
	}
	if n := w.client.AuditLog.Query().Where(auditlog.ResourceIDEQ(u.ID.String())).CountX(ctx); n != 2 {
		t.Fatalf("no-op wrote an audit row: %d", n)
	}
}

// The platform user edit never changes account_type, whatever its body says.
func TestAdminUpdateUserKeepsAccountType(t *testing.T) {
	w := newRBACWorld(t)
	ctx := context.Background()
	h := &UserHandler{ent: w.client, logger: zap.NewNop()}
	u := w.client.User.Create().SetEmail("sys-" + uuid.NewString()[:6] + "@platform.test").SetStatus("active").
		SetProfile(map[string]any{memberkind.ProfileKey: "system"}).SaveX(ctx)
	owner := &token.Claims{IsPlatformOwner: true}
	owner.Subject = uuid.NewString()
	r := chi.NewRouter()
	r.Patch("/users/{user_id}", h.AdminUpdateUser)
	req := httptest.NewRequest(http.MethodPatch, "/users/"+u.ID.String(), strings.NewReader(`{"profile":{"name":"Renamed","account_type":"person"}}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), owner))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	stored := w.client.User.GetX(ctx, u.ID)
	if !memberkind.IsSystem(stored.Profile) || stored.Profile["name"] != "Renamed" {
		t.Fatalf("profile %v", stored.Profile)
	}
}
