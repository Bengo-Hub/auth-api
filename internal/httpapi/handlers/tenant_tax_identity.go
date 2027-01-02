package handlers

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge"
)

// TenantTaxIdentity is who a business is to the tax authority.
type TenantTaxIdentity struct {
	TenantID string `json:"tenant_id"`
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	// TaxPin is empty while nobody has entered it.
	TaxPin        string `json:"tax_pin"`
	VatRegistered bool   `json:"vat_registered"`
}

// S2STenantTaxIdentity gives a service the tax PIN it has to print on the papers of a business: the
// public lookups leave it out, because the PIN of a sole trader identifies a person. erp-api puts it on
// tax deduction cards, payslips and letters. Gated by INTERNAL_SERVICE_KEY.
// GET /api/v1/s2s/{tenant}/tax-identity ({tenant} is the slug or the id)
func (h *AdminHandler) S2STenantTaxIdentity(w http.ResponseWriter, r *http.Request) {
	t, err := h.tenantByRef(r.Context(), strings.TrimSpace(chi.URLParam(r, "tenant")))
	if ent.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
		return
	}
	if err != nil {
		h.logger.Error("S2S tax identity: resolve tenant", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not resolve tenant", nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, TenantTaxIdentity{TenantID: t.ID.String(), Slug: t.Slug, Name: t.Name,
		TaxPin: tenantmerge.TaxPIN(t), VatRegistered: t.VatRegistered})
}
