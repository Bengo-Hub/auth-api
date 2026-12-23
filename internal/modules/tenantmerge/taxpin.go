package tenantmerge

import (
	"strings"

	"github.com/bengobox/auth-api/internal/ent"
)

// TaxPIN is a tenant's KRA PIN for the merge check: the tax_pin column, else the PIN older tenants
// keep in metadata (kra_pin, then tax_pin). Upper case with every space removed, so a PIN typed as
// "p051 234 567x" matches "P051234567X". Empty when the tenant has none.
//
// The owner's rule (2026-12-19) blocks a merge when either PIN is missing or they differ. Neither
// tenant of the first merge has an eTIMS device in treasury (checked 23 Dec 2026), so auth's copy,
// which treasury reads for invoices, is the one compared.
func TaxPIN(t *ent.Tenant) string {
	if t == nil {
		return ""
	}
	if t.TaxPin != nil {
		if p := normalisePIN(*t.TaxPin); p != "" {
			return p
		}
	}
	for _, k := range []string{"kra_pin", "tax_pin"} {
		if s, ok := t.Metadata[k].(string); ok {
			if p := normalisePIN(s); p != "" {
				return p
			}
		}
	}
	return ""
}

func normalisePIN(s string) string {
	return strings.ToUpper(strings.Join(strings.Fields(s), ""))
}
