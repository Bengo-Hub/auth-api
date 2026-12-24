// Package outletevent builds the payload of the auth.outlet.* events, so the outlet handler and
// the tenant merge send the same shape. Downstream mirrors (pos receipts, inventory, ordering,
// treasury) read the outlet, its address and map pin, its free-form metadata (metadata.contact_phones
// is printed on receipts) and its effective brand from it.
package outletevent

import (
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/services/outletbrand"
	"github.com/bengobox/auth-api/internal/services/usecase"
)

// Data is the event payload for outlet o of tenant t.
func Data(t *ent.Tenant, o *ent.Outlet) map[string]any {
	data := map[string]any{
		"outlet_id":           o.ID.String(),
		"tenant_id":           o.TenantID.String(),
		"code":                o.Code,
		"name":                o.Name,
		"use_case":            o.UseCase,
		"is_hq":               o.IsHq,
		"status":              o.Status,
		"applicable_services": usecase.ApplicableServices(o.UseCase),
		"brand":               outletbrand.Effective(t, o.Metadata).Map(),
	}
	if t != nil {
		data["tenant_slug"] = t.Slug
	}
	if o.Address != nil && *o.Address != "" {
		data["address"] = *o.Address
	}
	if lat, lng := Pin(o.Metadata); lat != nil && lng != nil {
		data["latitude"], data["longitude"] = *lat, *lng
	}
	if len(o.Metadata) > 0 {
		data["metadata"] = o.Metadata
	}
	return data
}

// Pin reads the outlet's map pin from metadata.
func Pin(md map[string]any) (*float64, *float64) {
	lat, ok1 := md["latitude"].(float64)
	lng, ok2 := md["longitude"].(float64)
	if !ok1 || !ok2 {
		return nil, nil
	}
	return &lat, &lng
}
