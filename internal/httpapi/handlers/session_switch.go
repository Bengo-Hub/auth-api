package handlers

import (
	"context"
	"net/http"
	"strings"

	"github.com/google/uuid"

	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/services/auth"
)

// sessionTenantSwitcher is the part of the auth service SwitchMySessionTenant needs. It is asked
// for by assertion so the many test fakes of AuthService need not grow a method.
type sessionTenantSwitcher interface {
	SwitchSessionTenant(ctx context.Context, sessionID uuid.UUID, slug, ip, ua string) (*auth.AuthResult, error)
}

// SwitchMySessionTenant is the accounts dashboard's organisation switcher:
// POST /api/v1/auth/me/session/tenant {"slug": "..."}. It moves the signed-in session to another
// organisation the person belongs to and reissues the cached access token behind bb_session, so the
// next page load shows that organisation. The membership and MFA rules are the service's.
//
// Only the accounts UI may call it (the cookie-only origins), with X-Requested-With: codevertex,
// because it acts on the shared SSO session: a request from any other page is refused before the
// session is looked at. Other apps switch through SSO with ?tenant=, which already checks both.
func (h *AuthHandler) SwitchMySessionTenant(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(SessionCSRFHeader) != SessionCSRFValue || !cookieOnlyOrigin(r, h.cookieOnlyOrigins) {
		writeError(w, http.StatusForbidden, "csrf_rejected", "only the accounts dashboard can switch its session", nil)
		return
	}
	sw, ok := h.service.(sessionTenantSwitcher)
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "organisation switching is not available", nil)
		return
	}
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	sessionID, err := uuid.Parse(claims.SessionID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "this token has no session to switch", nil)
		return
	}
	var req struct {
		Slug string `json:"slug"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Slug) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "slug is required", nil)
		return
	}
	result, err := sw.SwitchSessionTenant(r.Context(), sessionID, req.Slug, clientIP(r), userAgent(r))
	if err != nil {
		h.handleError(w, r, err)
		return
	}
	h.setSessionCookie(w, r, result)
	writeJSON(w, http.StatusOK, h.toSessionResponse(result))
}
