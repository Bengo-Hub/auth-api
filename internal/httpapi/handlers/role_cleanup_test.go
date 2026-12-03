package handlers

import (
	"context"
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
	"github.com/bengobox/auth-api/internal/ent/auditlog"
	"github.com/bengobox/auth-api/internal/ent/role"
	"github.com/bengobox/auth-api/internal/ent/rolepermission"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/rolesync"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/token"
)

// roleCleanupWorld is a role catalogue in an isolated Postgres schema (skips without local Postgres).
type roleCleanupWorld struct {
	client *ent.Client
	router http.Handler
}

func newRoleCleanupWorld(t *testing.T) *roleCleanupWorld {
	t.Helper()
	client := newResellerTestClient(t)
	ctx := context.Background()
	perm := client.Permission.Create().SetCode("projects.tasks.view").SetResource("tasks").SetAction("view").SaveX(ctx)
	mk := func(code, scope string) {
		client.Role.Create().SetRoleCode(code).SetName(code).SetScope(scope).SetIsSystem(true).SaveX(ctx)
	}
	mk("staff", "platform")      // core
	mk("cashier", "pos")         // held below
	mk("old_custom", "platform") // nobody holds or declares it
	mk("doctor", "hospital")     // hospital never syncs
	client.RolePermission.Create().SetRoleName("old_custom").SetPermissionID(perm.ID).SaveX(ctx)
	client.RolePermission.Create().SetRoleName("ghost").SetPermissionID(perm.ID).SaveX(ctx) // orphan link

	tn := client.Tenant.Create().SetName("Shop").SetSlug("shop-" + uuid.NewString()[:8]).SetStatus("active").SaveX(ctx)
	u := client.User.Create().SetEmail("c-" + uuid.NewString()[:6] + "@shop.test").SetStatus("active").SaveX(ctx)
	client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(tn.ID).SetRoles([]string{"cashier"}).SetStatus("suspended").SaveX(ctx)

	svc := auth.New(auth.Dependencies{EntClient: client, Logger: zap.NewNop(), Auditor: audit.New(client, zap.NewNop())})
	h := NewRBACHandler(svc, zap.NewNop())
	r := chi.NewRouter()
	r.Post("/s2s/roles/sync", h.SyncServiceRoles)
	r.Get("/admin/roles/unused", h.UnusedRoles)
	r.Post("/admin/roles/unused/delete", h.DeleteUnusedRoles)
	return &roleCleanupWorld{client: client, router: r}
}

func (w *roleCleanupWorld) do(t *testing.T, claims *token.Claims, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if claims != nil {
		req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
	}
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, req)
	return rec
}

func cleanupOwner() *token.Claims {
	c := &token.Claims{IsPlatformOwner: true, Email: "owner@test"}
	c.Subject = uuid.NewString()
	return c
}

// The push the services send (complete catalogue, permissions, customer flag) is upserted, recorded,
// and a core role is left as it was.
func TestSyncServiceRolesRecordsAndProtectsCoreRoles(t *testing.T) {
	w := newRoleCleanupWorld(t)
	ctx := context.Background()
	body := `{"service":"projects","complete":true,"roles":[
		{"role_code":"project_manager","name":"Project manager","description":"Runs projects","scope":"projects","permissions":["projects.tasks.manage"]},
		{"role_code":"client","name":"Projects client","scope":"projects","customer":true},
		{"role_code":"staff","name":"Projects staff","scope":"projects"}]}`
	rec := w.do(t, nil, http.MethodPost, "/s2s/roles/sync", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("sync = %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Count     int                        `json:"count"`
		Conflicts []auth.ServiceRoleConflict `json:"conflicts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Count != 3 || len(resp.Conflicts) != 1 || resp.Conflicts[0].RoleCode != "staff" || resp.Conflicts[0].Reason != "core_role" {
		t.Fatalf("response = %+v", resp)
	}
	staff := w.client.Role.Query().Where(role.RoleCodeEQ("staff")).OnlyX(ctx)
	if staff.Scope != "platform" || staff.Name != "staff" {
		t.Fatalf("core role changed: %+v", staff)
	}
	pm := w.client.Role.Query().Where(role.RoleCodeEQ("project_manager")).OnlyX(ctx)
	if pm.Scope != "projects" || pm.Description != "Runs projects" {
		t.Fatalf("project_manager = %+v", pm)
	}
	if n := w.client.RolePermission.Query().Where(rolepermission.RoleNameEQ("project_manager")).CountX(ctx); n != 0 {
		t.Fatalf("a push must not create permission links, got %d", n)
	}
	logs := w.client.AuditLog.Query().Where(auditlog.ActionEQ(rolesync.ActionServiceSynced), auditlog.ResourceIDEQ("projects")).AllX(ctx)
	if len(logs) != 1 {
		t.Fatalf("records = %d", len(logs))
	}
	d := rolesync.FromContext("projects", logs[0].OccurredAt, logs[0].Context)
	if !d.Complete || len(d.Roles) != 3 || d.Roles[0].Permissions[0] != "projects.tasks.manage" || !d.Roles[1].Customer {
		t.Fatalf("recorded = %+v", d)
	}
	// Idempotent: the same push again creates no role.
	before := w.client.Role.Query().CountX(ctx)
	if rec := w.do(t, nil, http.MethodPost, "/s2s/roles/sync", body); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	if after := w.client.Role.Query().CountX(ctx); after != before {
		t.Fatalf("roles %d -> %d", before, after)
	}
	// Another service may not take the projects role over.
	rec = w.do(t, nil, http.MethodPost, "/s2s/roles/sync", `{"service":"erp","roles":[{"role_code":"project_manager","name":"ERP PM","scope":"erp"}]}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "owned_by_other_scope") {
		t.Fatalf("takeover = %d %s", rec.Code, rec.Body.String())
	}
	if pm := w.client.Role.Query().Where(role.RoleCodeEQ("project_manager")).OnlyX(ctx); pm.Scope != "projects" {
		t.Fatalf("scope taken over: %s", pm.Scope)
	}
	if rec := w.do(t, nil, http.MethodPost, "/s2s/roles/sync", `{"service":"auth-seed","roles":[]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("reserved service name accepted: %d", rec.Code)
	}
}

func TestUnusedRolesReportAndDeleteGuard(t *testing.T) {
	w := newRoleCleanupWorld(t)
	ctx := context.Background()
	if rec := w.do(t, nil, http.MethodPost, "/s2s/roles/sync", `{"service":"pos","complete":true,"roles":[{"role_code":"cashier","scope":"pos"}]}`); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}

	// Platform owners only.
	nonOwner := &token.Claims{Roles: []string{"admin"}, Scope: []string{"admin"}}
	if rec := w.do(t, nonOwner, http.MethodGet, "/admin/roles/unused", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("non-owner report = %d", rec.Code)
	}
	if rec := w.do(t, nonOwner, http.MethodPost, "/admin/roles/unused/delete", `{"role_codes":["old_custom"]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("non-owner delete = %d", rec.Code)
	}

	rec := w.do(t, cleanupOwner(), http.MethodGet, "/admin/roles/unused", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("report = %d %s", rec.Code, rec.Body.String())
	}
	var rep auth.UnusedRolesReport
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if got := cleanupCodes(rep.Unused); strings.Join(got, ",") != "ghost,old_custom" {
		t.Fatalf("unused = %v", got)
	}
	if got := cleanupCodes(rep.PendingServiceSync); strings.Join(got, ",") != "doctor" {
		t.Fatalf("pending = %v", got)
	}
	for _, r := range rep.Unused {
		if r.Code == "old_custom" && (len(r.Permissions) != 1 || r.Permissions[0] != "projects.tasks.view") {
			t.Fatalf("permission links = %v", r.Permissions)
		}
	}

	// A held, protected or pending role in the list refuses the whole call.
	rec = w.do(t, cleanupOwner(), http.MethodPost, "/admin/roles/unused/delete", `{"role_codes":["old_custom","cashier","staff","doctor"]}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("guard = %d %s", rec.Code, rec.Body.String())
	}
	for _, want := range []string{`"cashier"`, rolesync.ReasonHeld, rolesync.ReasonProtected, rolesync.ReasonPendingSync} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("refusal body lacks %s: %s", want, rec.Body.String())
		}
	}
	if !w.client.Role.Query().Where(role.RoleCodeEQ("old_custom")).ExistX(ctx) {
		t.Fatal("a refused call deleted a role")
	}

	// The unused ones go, with their permission links, and each is audited.
	rec = w.do(t, cleanupOwner(), http.MethodPost, "/admin/roles/unused/delete", `{"role_codes":["old_custom","ghost"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	if w.client.Role.Query().Where(role.RoleCodeEQ("old_custom")).ExistX(ctx) {
		t.Fatal("old_custom still there")
	}
	if n := w.client.RolePermission.Query().Where(rolepermission.RoleNameIn("old_custom", "ghost")).CountX(ctx); n != 0 {
		t.Fatalf("%d permission links left", n)
	}
	if n := w.client.AuditLog.Query().Where(auditlog.ActionEQ("auth.role.deleted_unused")).CountX(ctx); n != 2 {
		t.Fatalf("audit rows = %d", n)
	}
	if !w.client.Role.Query().Where(role.RoleCodeEQ("cashier")).ExistX(ctx) {
		t.Fatal("held role deleted")
	}
}

func cleanupCodes(rows []rolesync.RoleRow) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Code)
	}
	return out
}
