package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

func TestS2STenantTaxIdentity(t *testing.T) {
	client := newResellerTestClient(t)
	ctx := context.Background()
	acme := client.Tenant.Create().SetName("Acme Limited").SetSlug("acme").SetTaxPin("p000000001x").SetVatRegistered(true).SaveX(ctx)
	client.Tenant.Create().SetName("Older").SetSlug("older").SetMetadata(map[string]any{"kra_pin": "P000 000 002Y"}).ExecX(ctx)
	client.Tenant.Create().SetName("Blank").SetSlug("blank").ExecX(ctx)
	h := &AdminHandler{ent: client, logger: zap.NewNop()}

	ask := func(ref string) (int, TenantTaxIdentity) {
		t.Helper()
		w := httptest.NewRecorder()
		h.S2STenantTaxIdentity(w, withChiParams(httptest.NewRequest(http.MethodGet, "/api/v1/s2s/"+ref+"/tax-identity", nil), map[string]string{"tenant": ref}))
		var got TenantTaxIdentity
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("%s: %v in %s", ref, err, w.Body.String())
		}
		return w.Code, got
	}
	want := TenantTaxIdentity{TenantID: acme.ID.String(), Slug: "acme", Name: "Acme Limited", TaxPin: "P000000001X", VatRegistered: true}
	for _, ref := range []string{"acme", acme.ID.String()} {
		if code, got := ask(ref); code != http.StatusOK || got != want {
			t.Errorf("%s = %d %+v, want %+v", ref, code, got, want)
		}
	}
	if code, got := ask("older"); code != http.StatusOK || got.TaxPin != "P000000002Y" {
		t.Errorf("a PIN kept in the metadata: %d %+v", code, got)
	}
	if code, got := ask("blank"); code != http.StatusOK || got.Name != "Blank" || got.TaxPin != "" {
		t.Errorf("a business without a PIN: %d %+v", code, got)
	}
	if code, _ := ask("nobody"); code != http.StatusNotFound {
		t.Errorf("an unknown business: %d", code)
	}
}
