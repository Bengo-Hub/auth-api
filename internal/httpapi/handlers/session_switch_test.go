package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/token"
)

type switchFake struct {
	AuthService
	calls *int
}

func (f switchFake) SwitchSessionTenant(_ context.Context, sid uuid.UUID, slug, _, _ string) (*auth.AuthResult, error) {
	*f.calls++
	if slug == "stranger" {
		return nil, auth.ErrNotTenantMember
	}
	return &auth.AuthResult{
		User:                 &ent.User{ID: uuid.New(), Email: "owner@example.com"},
		AccessToken:          "access-2", // secret-scan:allow fake fixture
		AccessTokenExpiresAt: time.Now().Add(15 * time.Minute),
		SessionID:            sid,
	}, nil
}

// Only the accounts dashboard, with the CSRF header, may move the shared SSO session; any other
// page is refused before the service is asked.
func TestSwitchMySessionTenantGuards(t *testing.T) {
	sid := uuid.New()
	cases := []struct {
		name, origin, csrf, slug string
		withSID                  bool
		wantStatus, wantCalls    int
	}{
		{"accounts dashboard", testAccountsOrigin, SessionCSRFValue, "urban-loft", true, http.StatusOK, 1},
		{"no csrf header", testAccountsOrigin, "", "urban-loft", true, http.StatusForbidden, 0},
		{"another app", "https://books.codevertexafrica.com", SessionCSRFValue, "urban-loft", true, http.StatusForbidden, 0},
		{"no origin", "", SessionCSRFValue, "urban-loft", true, http.StatusForbidden, 0},
		{"token without a session", testAccountsOrigin, SessionCSRFValue, "urban-loft", false, http.StatusUnauthorized, 0},
		{"no slug", testAccountsOrigin, SessionCSRFValue, " ", true, http.StatusBadRequest, 0},
		{"not a member", testAccountsOrigin, SessionCSRFValue, "stranger", true, http.StatusForbidden, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			h := &AuthHandler{service: switchFake{calls: &calls}, logger: zap.NewNop()}
			h.SetCookieOnlyOrigins([]string{testAccountsOrigin})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/me/session/tenant", strings.NewReader(`{"slug":"`+tc.slug+`"}`))
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.csrf != "" {
				req.Header.Set(SessionCSRFHeader, tc.csrf)
			}
			claims := &token.Claims{}
			if tc.withSID {
				claims.SessionID = sid.String()
			}
			req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
			rec := httptest.NewRecorder()
			h.SwitchMySessionTenant(rec, req)
			if rec.Code != tc.wantStatus || calls != tc.wantCalls {
				t.Fatalf("status %d calls %d, want %d and %d: %s", rec.Code, calls, tc.wantStatus, tc.wantCalls, rec.Body.String())
			}
			if rec.Code == http.StatusOK {
				body := rec.Body.String()
				if strings.Contains(body, "refresh_token") || strings.Contains(body, "session_id") {
					t.Fatalf("reply leaks session material: %s", body)
				}
				if c := rec.Result().Cookies(); len(c) == 0 || c[0].Name != "bb_session" || c[0].Value != sid.String() {
					t.Fatalf("bb_session not reissued: %v", c)
				}
			}
		})
	}
}
