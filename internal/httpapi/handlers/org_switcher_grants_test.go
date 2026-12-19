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
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/enttest"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/token"
)

// A plain staff member sees another organisation in the switcher only after its admins grant it.
func TestSwitcherHonoursCrossBusinessGrant(t *testing.T) {
	staff := uuid.New()
	loft := &ent.Tenant{ID: uuid.New(), Slug: "urban-loft", Name: "Urban Loft", Status: "active"}
	nook := &ent.Tenant{ID: uuid.New(), Slug: "the-nook", Name: "The Nook", Status: "active"}
	fake := &membershipsFake{memberships: []*ent.TenantMembership{member(loft, "cashier"), member(nook, "staff")}}
	h := NewAuthHandler(fake, nil, nil, zap.NewNop(), nil, "test", "", nil)
	h.SetMembershipServices(NewMembershipServices(nil, nil, "test"))
	claims := &token.Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: staff.String()}, TenantID: loft.ID.String()}

	if got := slugs(callMembershipsAs(t, h, "?service=treasury", claims)); len(got) != 1 {
		t.Fatalf("before the grant = %v, want only urban-loft", got)
	}
	nook.Metadata = map[string]any{MetadataKeyOrgSwitcherMembers: []any{uuid.NewString(), staff.String()}}
	if got := slugs(callMembershipsAs(t, h, "?service=treasury", claims)); len(got) != 2 {
		t.Fatalf("after the grant = %v, want both", got)
	}
}

func TestOrgSwitcherMembersEndpoints(t *testing.T) {
	base := resellerTestPostgresDSN()
	setup, err := sql.Open("postgres", base)
	if err != nil || setup.Ping() != nil {
		t.Skip("local postgres unavailable")
	}
	schema := "ent_test_org_switcher_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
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
	h := &AdminHandler{ent: client, logger: zap.NewNop()}

	nook := client.Tenant.Create().SetName("The Nook").SetSlug("the-nook").SetMetadata(map[string]any{"contact_email": "hi@nook.test"}).SaveX(ctx)
	owner := client.User.Create().SetEmail("owner@nook.test").SaveX(ctx)
	waiter := client.User.Create().SetEmail("waiter@nook.test").SaveX(ctx)
	outsider := client.User.Create().SetEmail("outsider@else.test").SaveX(ctx)
	client.TenantMembership.Create().SetTenantID(nook.ID).SetUserID(owner.ID).SetRoles([]string{"superuser"}).SaveX(ctx)
	client.TenantMembership.Create().SetTenantID(nook.ID).SetUserID(waiter.ID).SetRoles([]string{"staff"}).SaveX(ctx)

	call := func(claims *token.Claims, method, body string) (int, map[string]any) {
		r := chi.NewRouter()
		r.Get("/tenants/{tenant_id}/org-switcher-members", h.GetOrgSwitcherMembers)
		r.Put("/tenants/{tenant_id}/org-switcher-members", h.PutOrgSwitcherMembers)
		req := httptest.NewRequest(method, "/tenants/"+nook.ID.String()+"/org-switcher-members", strings.NewReader(body))
		req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	admin := &token.Claims{TenantID: nook.ID.String(), Roles: []string{"superuser"}}
	staff := &token.Claims{TenantID: nook.ID.String(), Roles: []string{"staff"}}
	otherAdmin := &token.Claims{TenantID: uuid.NewString(), Roles: []string{"admin"}}

	if code, _ := call(staff, http.MethodPut, `{"user_ids":[]}`); code != http.StatusForbidden {
		t.Fatalf("staff PUT = %d, want 403", code)
	}
	if code, _ := call(otherAdmin, http.MethodGet, ""); code != http.StatusForbidden {
		t.Fatalf("another tenant's admin GET = %d, want 403", code)
	}
	if code, _ := call(admin, http.MethodPut, `{"user_ids":["`+outsider.ID.String()+`"]}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("granting a non-member = %d, want 422", code)
	}
	// The owner needs no grant, so only the waiter is stored; other metadata is kept.
	code, out := call(admin, http.MethodPut, `{"user_ids":["`+waiter.ID.String()+`","`+owner.ID.String()+`"]}`)
	if code != http.StatusOK {
		t.Fatalf("grant = %d %v", code, out)
	}
	saved := client.Tenant.GetX(ctx, nook.ID)
	grants := orgSwitcherGrants(saved)
	if len(grants) != 1 || !grants[waiter.ID] {
		t.Fatalf("stored grants = %v", grants)
	}
	if saved.Metadata["contact_email"] != "hi@nook.test" {
		t.Fatal("other metadata was dropped")
	}
	if code, out := call(admin, http.MethodGet, ""); code != http.StatusOK || len(out["user_ids"].([]any)) != 1 {
		t.Fatalf("GET = %d %v", code, out)
	}
	// Clearing removes the key.
	if code, _ := call(admin, http.MethodPut, `{"user_ids":[]}`); code != http.StatusOK {
		t.Fatalf("clear = %d", code)
	}
	if _, ok := client.Tenant.GetX(ctx, nook.ID).Metadata[MetadataKeyOrgSwitcherMembers]; ok {
		t.Fatal("cleared key still stored")
	}
}
