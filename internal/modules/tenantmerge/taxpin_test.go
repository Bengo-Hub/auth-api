package tenantmerge

import (
	"testing"

	"github.com/bengobox/auth-api/internal/ent"
)

func TestTaxPINNormalisesAndFallsBack(t *testing.T) {
	pin := func(col *string, md map[string]any) string { return TaxPIN(&ent.Tenant{TaxPin: col, Metadata: md}) }
	s := func(v string) *string { return &v }
	if got := pin(s(" p051 234 567x "), nil); got != "P051234567X" {
		t.Fatalf("got %q", got)
	}
	if got := pin(nil, map[string]any{"kra_pin": "P051234567X"}); got != "P051234567X" {
		t.Fatalf("got %q", got)
	}
	if got := pin(s(""), map[string]any{"tax_pin": "a1"}); got != "A1" {
		t.Fatalf("got %q", got)
	}
	if got := pin(nil, nil); got != "" {
		t.Fatalf("got %q", got)
	}
	if got := TaxPIN(nil); got != "" {
		t.Fatalf("got %q", got)
	}
}
