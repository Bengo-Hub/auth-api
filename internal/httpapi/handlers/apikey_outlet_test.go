package handlers

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	entapp "github.com/bengobox/auth-api/internal/ent/app"
	"github.com/bengobox/auth-api/internal/services/appoutlet"
)

// An App bound to one outlet (a merged business's panel) reports that outlet when its key is
// validated, so services scope it; an App for the whole business reports none.
func TestResolveAppTokenOutlet(t *testing.T) {
	client := newLegalTestClient(t)
	ctx := context.Background()
	keys := NewAPIKeyHandler(client, zap.NewNop())
	sfx := uuid.NewString()[:8]
	tn := client.Tenant.Create().SetName("Urban Loft").SetSlug("loft-key-" + sfx).SetStatus("active").SaveX(ctx)
	outlet := uuid.New()

	mk := func(name string, md map[string]any) string {
		key, prefix, hash, _ := generateAppToken(false)
		client.App.Create().SetName(name).SetAppType(entapp.AppTypeTenant).SetTenantID(tn.ID).
			SetClientID(name + "_" + sfx).SetKeyHash(hash).SetKeyPrefix(prefix).SetScopes([]string{"treasury:*"}).
			SetMetadata(md).SaveX(ctx)
		return key
	}
	panel := mk("nook_panel", appoutlet.With(nil, outlet))
	whole := mk("loft_site", nil)

	resp, _, _, _, err := keys.ResolveAppToken(ctx, nil, panel)
	if err != nil || resp.OutletID != outlet.String() || resp.TenantID != tn.ID.String() {
		t.Fatalf("outlet app: %+v %v", resp, err)
	}
	resp, _, _, _, err = keys.ResolveAppToken(ctx, nil, whole)
	if err != nil || resp.OutletID != "" {
		t.Fatalf("whole-business app: %+v %v", resp, err)
	}
	a := appToResponse(client.App.Query().Where(entapp.ClientID("nook_panel_" + sfx)).OnlyX(ctx))
	if a.OutletID == nil || *a.OutletID != outlet.String() {
		t.Fatalf("app response outlet = %v", a.OutletID)
	}
}
