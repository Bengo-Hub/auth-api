package domains

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/services/outletbrand"
)

// A domain can serve one outlet of its own tenant, never another tenant's (Review Focus 5).
func TestCheckOutletRefusesOtherTenantsOutlet(t *testing.T) {
	c := openDomainsDB(t)
	ctx := context.Background()
	a := c.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").SaveX(ctx)
	b := c.Tenant.Create().SetName("Other").SetSlug("other").SaveX(ctx)
	ofA := c.Outlet.Create().SetTenantID(a.ID).SetCode("THE-NOOK").SetName("The Nook").SaveX(ctx)
	ofB := c.Outlet.Create().SetTenantID(b.ID).SetCode("MAIN").SetName("Main").SaveX(ctx)
	s := &Service{ent: c, log: zap.NewNop(), cache: map[string]cachedResolution{}}

	if err := s.checkOutlet(ctx, a.ID, &ofB.ID); !errors.Is(err, ErrOutletNotFound) {
		t.Fatalf("another tenant's outlet: err = %v, want ErrOutletNotFound", err)
	}
	if err := s.checkOutlet(ctx, a.ID, &ofA.ID); err != nil {
		t.Fatalf("own outlet: %v", err)
	}
	if err := s.checkOutlet(ctx, a.ID, nil); err != nil {
		t.Fatalf("whole tenant: %v", err)
	}
}

func TestResolveCarriesOutletBrand(t *testing.T) {
	c := openDomainsDB(t)
	ctx := context.Background()
	loft := c.Tenant.Create().SetName("Urban Loft").SetSlug("urban-loft").
		SetBrandColors(map[string]any{"primary": "#6b2a1b"}).SaveX(ctx)
	nook := c.Outlet.Create().SetTenantID(loft.ID).SetCode("THE-NOOK").SetName("The Nook").
		SetMetadata(map[string]any{"brand": map[string]any{"name": "The Nook", "sender": "own"}}).SaveX(ctx)
	c.TenantDomain.Create().SetTenantID(loft.ID).SetOutletID(nook.ID).SetService("ordering").
		SetHostname("thenook.example").SetStatus(StatusActive).ExecX(ctx)
	c.TenantDomain.Create().SetTenantID(loft.ID).SetService("ordering").
		SetHostname("urbanloft.example").SetStatus(StatusActive).ExecX(ctx)
	s := &Service{ent: c, log: zap.NewNop(), cache: map[string]cachedResolution{}}

	res, err := s.Resolve(ctx, "thenook.example")
	if err != nil || res == nil {
		t.Fatalf("resolve: %v %v", res, err)
	}
	if res.OutletID == nil || *res.OutletID != nook.ID || res.OutletCode != "THE-NOOK" {
		t.Fatalf("outlet = %v %q", res.OutletID, res.OutletCode)
	}
	if res.Brand.Name != "The Nook" || res.Brand.Sender != outletbrand.SenderOwn || res.Brand.Colors["primary"] != "#6b2a1b" {
		t.Fatalf("brand = %+v", res.Brand)
	}

	res, err = s.Resolve(ctx, "urbanloft.example")
	if err != nil || res == nil {
		t.Fatalf("resolve: %v %v", res, err)
	}
	if res.OutletID != nil || res.Brand.Name != "Urban Loft" || res.Brand.Sender != outletbrand.SenderInherit {
		t.Fatalf("whole-tenant domain = %+v", res)
	}
}
