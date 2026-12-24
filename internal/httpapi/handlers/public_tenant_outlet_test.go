package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

// An app run for one outlet asks for the tenant with ?outlet=<code> and shows that outlet's brand.
func TestPublicTenantOutletBrand(t *testing.T) {
	client := newResellerTestClient(t)
	ctx := context.Background()
	loft := client.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").SaveX(ctx)
	client.Outlet.Create().SetTenantID(loft.ID).SetCode("THE-NOOK").SetName("The Nook").
		SetMetadata(map[string]any{"brand": map[string]any{"name": "The Nook", "sender": "own"}}).ExecX(ctx)
	h := &AdminHandler{ent: client, logger: zap.NewNop()}

	get := func(query string) map[string]any {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/by-slug/urban-loft"+query, nil)
		r = withChiParams(r, map[string]string{"slug": "urban-loft"})
		w := httptest.NewRecorder()
		h.GetTenantBySlugPublic(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status = %d", query, w.Code)
		}
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body
	}

	body := get("?outlet=the-nook")
	o, _ := body["outlet"].(map[string]any)
	brand, _ := o["brand"].(map[string]any)
	if o["code"] != "THE-NOOK" || brand["name"] != "The Nook" || brand["sender"] != "own" {
		t.Fatalf("outlet = %v", body["outlet"])
	}
	if _, has := get("")["outlet"]; has {
		t.Fatal("without ?outlet the response has no outlet")
	}
	if _, has := get("?outlet=NOPE")["outlet"]; has {
		t.Fatal("an unknown outlet code is left out")
	}
}
