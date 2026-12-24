package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/token"
)

func brandOutletRequest(t *testing.T, method string, tn *ent.Tenant, outletID string, body any) *http.Request {
	t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/api/v1/tenants/"+tn.Slug+"/outlets/"+outletID, bytes.NewReader(raw))
	r = withChiParams(r, map[string]string{"slug": tn.Slug, "outlet_id": outletID})
	claims := &token.Claims{TenantID: tn.ID.String(), Roles: []string{"admin"}}
	return r.WithContext(authmiddleware.ContextWithClaims(r.Context(), claims))
}

func TestUpdateOutletKeepsBrandOnMetadataReplace(t *testing.T) {
	client := newResellerTestClient(t)
	ctx := context.Background()
	loft := client.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").
		SetBrandColors(map[string]any{"primary": "#6b2a1b", "secondary": "#f36a0c"}).SaveX(ctx)
	nook := client.Outlet.Create().SetTenantID(loft.ID).SetCode("THE-NOOK").SetName("The Nook").
		SetMetadata(map[string]any{"brand": map[string]any{"name": "The Nook", "sender": "own"}}).SaveX(ctx)
	h := &OutletHandler{ent: client, logger: zap.NewNop()}

	w := httptest.NewRecorder()
	h.UpdateOutlet(w, brandOutletRequest(t, http.MethodPut, loft, nook.ID.String(),
		map[string]any{"metadata": map[string]any{"contact_phones": []any{map[string]any{"label": "Front desk", "value": "+254700000156"}}}}))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", w.Code, w.Body.String())
	}
	stored := client.Outlet.GetX(ctx, nook.ID)
	if b, _ := stored.Metadata["brand"].(map[string]any); b["name"] != "The Nook" || b["sender"] != "own" {
		t.Fatalf("a metadata replace without brand must keep it, got %v", stored.Metadata)
	}
	if _, has := stored.Metadata["contact_phones"]; !has {
		t.Fatalf("the new metadata must be saved, got %v", stored.Metadata)
	}

	var resp outletResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.EffectiveBrand.Name != "The Nook" || resp.EffectiveBrand.Sender != "own" || resp.EffectiveBrand.Colors["secondary"] != "#f36a0c" {
		t.Fatalf("effective brand = %+v", resp.EffectiveBrand)
	}

	ev := client.OutboxEvent.Query().Where(outboxevent.AggregateID(nook.ID), outboxevent.EventType("updated")).OnlyX(ctx)
	var event struct {
		Payload map[string]any `json:"payload"`
	}
	if err := json.Unmarshal(ev.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if b, _ := event.Payload["brand"].(map[string]any); b["name"] != "The Nook" || b["sender"] != "own" {
		t.Fatalf("auth.outlet.updated must carry the effective brand, got %v", event.Payload["brand"])
	}

	// "brand": null clears it; the outlet then shows the tenant's brand.
	w = httptest.NewRecorder()
	h.UpdateOutlet(w, brandOutletRequest(t, http.MethodPut, loft, nook.ID.String(), map[string]any{"metadata": map[string]any{"brand": nil}}))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body %s", w.Code, w.Body.String())
	}
	if _, has := client.Outlet.GetX(ctx, nook.ID).Metadata["brand"]; has {
		t.Fatal("brand: null must clear the outlet brand")
	}
}

func TestCreateOutletRejectsBadBrand(t *testing.T) {
	client := newResellerTestClient(t)
	ctx := context.Background()
	loft := client.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").SaveX(ctx)
	h := &OutletHandler{ent: client, logger: zap.NewNop()}

	w := httptest.NewRecorder()
	h.CreateOutlet(w, brandOutletRequest(t, http.MethodPost, loft, "", map[string]any{
		"code": "THE-NOOK", "name": "The Nook", "metadata": map[string]any{"brand": map[string]any{"sender": "parent"}},
	}))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (%s)", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	h.CreateOutlet(w, brandOutletRequest(t, http.MethodPost, loft, "", map[string]any{
		"code": "THE-NOOK", "name": "The Nook", "metadata": map[string]any{"brand": map[string]any{"name": " The Nook ", "sender": "own"}},
	}))
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d body %s", w.Code, w.Body.String())
	}
	var resp outletResponse
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if resp.EffectiveBrand.Name != "The Nook" || resp.Metadata["brand"].(map[string]any)["name"] != "The Nook" {
		t.Fatalf("the brand must be stored cleaned, got %+v / %v", resp.EffectiveBrand, resp.Metadata)
	}
}
