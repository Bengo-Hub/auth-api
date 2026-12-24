package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent/auditlog"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge"
	"github.com/bengobox/auth-api/internal/token"
)

func previewRequest(t *testing.T, sourceID, query string, claims *token.Claims) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/tenants/"+sourceID+"/merge/preview?"+query, nil)
	r = withChiParams(r, map[string]string{"tenant_id": sourceID})
	return r.WithContext(authmiddleware.ContextWithClaims(r.Context(), claims))
}

func TestPreviewTenantMergeNeedsPlatformOwner(t *testing.T) {
	h := &AdminHandler{logger: zap.NewNop()}
	w := httptest.NewRecorder()
	h.PreviewTenantMerge(w, previewRequest(t, "00000000-0000-0000-0000-000000000001", "into=urban-loft",
		&token.Claims{Roles: []string{"superuser"}}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

func TestPreviewTenantMergeReturnsReport(t *testing.T) {
	client := newResellerTestClient(t)
	ctx := context.Background()
	pin := "P051234567X"
	nook := client.Tenant.Create().SetName("The Nook").SetSlug("the-nook").SaveX(ctx)
	client.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").SetTaxPin(pin).SetSubscriptionExempt(true).ExecX(ctx)
	client.Outlet.Create().SetTenantID(nook.ID).SetCode("MAIN").SetName("Main / HQ").SetIsHq(true).ExecX(ctx)

	h := &AdminHandler{ent: client, logger: zap.NewNop(), auditor: audit.New(client, zap.NewNop())}
	h.SetTenantMerges(tenantmerge.New(client, nil, h.MergeRoleRanker()))
	owner := &token.Claims{IsPlatformOwner: true, Roles: []string{"superuser"}}

	w := httptest.NewRecorder()
	h.PreviewTenantMerge(w, previewRequest(t, nook.ID.String(), "into=urban-loft&services=treasury", owner))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", w.Code, w.Body.String())
	}
	var rep tenantmerge.Report
	if err := json.Unmarshal(w.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.CanMerge || len(rep.Blockers) != 1 || rep.Blockers[0].Code != tenantmerge.BlockTaxPINMissing {
		t.Fatalf("report = %+v", rep)
	}
	if len(rep.Outlets) != 1 || rep.Outlets[0].Code != "THE-NOOK" {
		t.Fatalf("outlets = %+v", rep.Outlets)
	}

	row, err := client.AuditLog.Query().Where(auditlog.Action("auth.tenant_merge.previewed")).Only(ctx)
	if err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if _, has := row.Context["tax_pin"]; has {
		t.Fatal("the audit row must not hold a tax PIN")
	}
	if raw, _ := json.Marshal(row.Context); strings.Contains(string(raw), pin) {
		t.Fatal("the audit row must not hold a tax PIN")
	}
	if row.Context["can_merge"] != false {
		t.Fatalf("audit context = %v", row.Context)
	}
}

func TestPreviewTenantMergeBadInput(t *testing.T) {
	client := newResellerTestClient(t)
	ctx := context.Background()
	nook := client.Tenant.Create().SetName("The Nook").SetSlug("the-nook").SaveX(ctx)
	loft := client.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").SaveX(ctx)
	h := &AdminHandler{ent: client, logger: zap.NewNop()}
	h.SetTenantMerges(tenantmerge.New(client, nil, h.MergeRoleRanker()))
	owner := &token.Claims{IsPlatformOwner: true}

	for _, c := range []struct {
		source, query string
		want          int
	}{
		{nook.ID.String(), "", http.StatusBadRequest},
		{"not-a-uuid", "into=urban-loft", http.StatusBadRequest},
		{nook.ID.String(), "into=nowhere", http.StatusNotFound},
		{nook.ID.String(), "into=" + loft.ID.String() + "&services=bogus", http.StatusBadRequest},
		{nook.ID.String(), "into=" + loft.ID.String(), http.StatusOK},
	} {
		w := httptest.NewRecorder()
		h.PreviewTenantMerge(w, previewRequest(t, c.source, c.query, owner))
		if w.Code != c.want {
			t.Errorf("%s %q: status = %d, want %d (%s)", c.source, c.query, w.Code, c.want, w.Body.String())
		}
	}
}
