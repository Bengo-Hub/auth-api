package handlers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bengobox/auth-api/internal/ent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/services/integrations"
	"github.com/bengobox/auth-api/internal/services/usecase"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// AuthService describes the auth layer capabilities used by HTTP handlers.
type AuthService interface {
	Register(ctx context.Context, in auth.RegisterInput) (*auth.AuthResult, error)
	Login(ctx context.Context, in auth.LoginInput) (*auth.AuthResult, error)
	Refresh(ctx context.Context, in auth.RefreshInput) (*auth.AuthResult, error)
	Logout(ctx context.Context, sessionID uuid.UUID, jti string, ttl time.Duration) error
	RequestPasswordReset(ctx context.Context, in auth.PasswordResetRequestInput) (string, error)
	ConfirmPasswordReset(ctx context.Context, in auth.PasswordResetConfirmInput) error
	GetUser(ctx context.Context, id uuid.UUID) (*ent.User, error)
	GetTenant(ctx context.Context, id uuid.UUID) (*ent.Tenant, error)
	GetTenantBySlug(ctx context.Context, slug string) (*ent.Tenant, error)
	GetUserRolesAndPermissions(ctx context.Context, userID uuid.UUID) (roles []string, permissions []string, err error)
	GetUserRolesAndPermissionsForTenant(ctx context.Context, userID, tenantID uuid.UUID) (roles []string, permissions []string, err error)
	StartGoogleOAuth(ctx context.Context, in auth.OAuthStartInput) (string, error)
	CompleteGoogleOAuth(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error)
	StartGitHubOAuth(ctx context.Context, in auth.OAuthStartInput) (string, error)
	CompleteGitHubOAuth(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error)
	StartMicrosoftOAuth(ctx context.Context, in auth.OAuthStartInput) (string, error)
	CompleteMicrosoftOAuth(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error)
	StartTikTokOAuth(ctx context.Context, in auth.OAuthStartInput) (string, error)
	CompleteTikTokOAuth(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error)
	CompleteSocialMFA(ctx context.Context, in auth.SocialMFAInput) (*auth.AuthResult, error)
	SocialMFAChallengeNonce(challenge string) (nonce string, ttl time.Duration, err error)
	SecondFactorChallengeInfo(ctx context.Context, challenge string) (*auth.SecondFactorChallenge, error)
	SendSecondFactorCode(ctx context.Context, ch *auth.SecondFactorChallenge, method, otp string, ttl time.Duration) error
	LoginWithPhoneTOTP(ctx context.Context, target *auth.PhoneLoginTarget, code, clientID, ip, ua string) (*auth.AuthResult, error)
	FindRecoveryTarget(ctx context.Context, identifier string) (*auth.RecoveryTarget, error)
	SendRecoveryCode(ctx context.Context, target *auth.RecoveryTarget, channel, otp string, ttl time.Duration) string
	IssueRecoveryResetToken(ctx context.Context, userID uuid.UUID, ip, ua string) (string, error)
	SecuritySettings(ctx context.Context, userID uuid.UUID) (*auth.SecuritySettingsView, error)
	SendSecurityProofCode(ctx context.Context, userID, tenantID uuid.UUID, method, otp string, ttl time.Duration) error
	SendSecurityContactCode(ctx context.Context, userID, tenantID uuid.UUID, kind, dest, otp string, ttl time.Duration) error
	VerifySecurityProof(ctx context.Context, userID uuid.UUID, method, secret string, codeChecked bool) error
	SetRecoveryContact(ctx context.Context, userID uuid.UUID, kind, value string) error
	SetDefaultMFAMethod(ctx context.Context, userID uuid.UUID, method string) error
	ListSessions(ctx context.Context, userID uuid.UUID) ([]*ent.Session, error)
	RevokeSession(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID) error
	SessionIDForRefreshToken(ctx context.Context, refreshToken string) (uuid.UUID, error)
	RevokeAllSessions(ctx context.Context, userID uuid.UUID, exceptSessionID uuid.UUID) error
	IsMFAEnabled(ctx context.Context, userID uuid.UUID) (bool, error)
	FindPhoneLoginTarget(ctx context.Context, tenantSlug, phone string) (*auth.PhoneLoginTarget, error)
	SendPhoneOTP(ctx context.Context, target *auth.PhoneLoginTarget, otp string, ttl time.Duration, channel string)
	LoginWithPhoneOTP(ctx context.Context, target *auth.PhoneLoginTarget, clientID, ip, ua string) (*auth.AuthResult, error)
	LookupVerifiedPhone(ctx context.Context, e164 string) (*auth.PhoneUser, error)
	VerifiedPhoneOf(ctx context.Context, userID uuid.UUID) (string, error)
	// One person, two accounts (account_merge.go).
	MergeUsers(ctx context.Context, intoID, fromID uuid.UUID, reason string) error
	MergedFrom(ctx context.Context, userID uuid.UUID) ([]string, error)
	ListUserTenantMemberships(ctx context.Context, userID uuid.UUID) ([]*ent.TenantMembership, error)
	IsPlatformOwner(ctx context.Context, userID uuid.UUID) bool
	AcceptTerms(ctx context.Context, userID uuid.UUID) error
	ChangePassword(ctx context.Context, in auth.ChangePasswordInput) error
	SendOTPEmail(ctx context.Context, tenantID, userID uuid.UUID, email, otp string)
	EmailExists(ctx context.Context, email string) (bool, error)
	EmailAccountStatus(ctx context.Context, email string) (exists, verified bool)
	MarkEmailVerifiedByEmail(ctx context.Context, email string) (uuid.UUID, bool, error)
	EmailTakenByOther(ctx context.Context, email string, userID uuid.UUID) bool
	VerifyAndSetUserEmail(ctx context.Context, userID uuid.UUID, email string) error
	StartVerificationClock(ctx context.Context, u *ent.User) *ent.User
	ListUserEmails(ctx context.Context, userID uuid.UUID) ([]*ent.UserEmail, error)
	AddVerifiedUserEmail(ctx context.Context, userID uuid.UUID, email string) (*ent.UserEmail, error)
	SetPrimaryUserEmail(ctx context.Context, userID, emailID uuid.UUID) error
	DeleteUserEmail(ctx context.Context, userID, emailID uuid.UUID) error
	ListUserPhones(ctx context.Context, userID uuid.UUID) ([]*ent.UserPhone, error)
	AddUserPhone(ctx context.Context, userID uuid.UUID, phone string) (*ent.UserPhone, error)
	PhoneHeldByAnother(ctx context.Context, userID uuid.UUID, phone string) (bool, error)
	SendAccountPhoneOTP(ctx context.Context, user *ent.User, tenant *ent.Tenant, phone, otp string, ttl time.Duration)
	VerifyAndSetUserPhone(ctx context.Context, userID uuid.UUID, phone string) error
	SetPrimaryUserPhone(ctx context.Context, userID, phoneID uuid.UUID) error
	DeleteUserPhone(ctx context.Context, userID, phoneID uuid.UUID) error
	StartSocialLink(ctx context.Context, provider string, userID uuid.UUID, in auth.OAuthStartInput) (string, error)
	SocialIdentities(ctx context.Context, userID uuid.UUID) ([]*ent.UserIdentity, bool, error)
	UnlinkSocialIdentity(ctx context.Context, userID, identityID uuid.UUID, ip, ua string) error
}

// UseCaseService describes the use case logic capabilities.
type UseCaseService interface {
	ResolveConfig(ctx context.Context, useCase string) *usecase.Config
	MergeConfigs(ctx context.Context, useCases []string) *usecase.Config
}

// Logout revokes the current session and token.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return
	}
	jti := claims.ID
	if jti == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "missing jti", nil)
		return
	}
	sessionID := parseUUID(claims.SessionID)
	var ttl time.Duration
	if claims.ExpiresAt != nil {
		ttl = time.Until(claims.ExpiresAt.Time)
		if ttl < 0 {
			ttl = 0
		}
	}
	userID := parseUUID(claims.Subject)

	// Revoke all sessions in DB (not just the current one) to clear the security tab
	if err := h.service.RevokeAllSessions(r.Context(), userID, uuid.Nil); err != nil {
		h.logger.Warn("revoke all sessions failed", zap.Error(err))
		// Continue — still revoke current session below
	}

	// Revoke current session token in blocklist
	if err := h.service.Logout(r.Context(), sessionID, jti, ttl); err != nil {
		reqID := middleware.GetReqID(r.Context())
		h.logger.Error("logout failed", zap.String("request_id", reqID), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "logout failed", map[string]any{"request_id": reqID})
		return
	}

	// Delete all Redis session_token keys for this user so /me stops returning stale sessions
	if h.redis != nil && h.redisNamespace != "" && userID != uuid.Nil {
		sessions, err := h.service.ListSessions(r.Context(), userID)
		if err == nil {
			for _, s := range sessions {
				key := h.redisNamespace + ":session_token:" + s.ID.String()
				_ = h.redis.Del(r.Context(), key).Err()
			}
		}
		// Also delete the current session's key directly (in case it was already revoked above)
		if sessionID != uuid.Nil {
			_ = h.redis.Del(r.Context(), h.redisNamespace+":session_token:"+sessionID.String()).Err()
		}
	}

	// Clear session cookie (Domain must match how it was set so browser clears it on .codevertexafrica.com)
	http.SetCookie(w, &http.Cookie{
		Name:     "bb_session",
		Value:    "",
		Path:     "/",
		Domain:   h.cookieDomain,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// allowedLogoutRedirectHosts returns hosts allowed for post_logout_redirect_uri.
// Configured via AUTH_SECURITY_LOGOUT_REDIRECT_HOSTS env var; falls back to handler's config.
func (h *AuthHandler) allowedLogoutRedirectHosts() []string {
	if h.extraLogoutHosts != nil {
		return append(append([]string{}, h.logoutRedirectHosts...), h.extraLogoutHosts(context.Background())...)
	}
	if len(h.logoutRedirectHosts) > 0 {
		return h.logoutRedirectHosts
	}
	return []string{"localhost"}
}

// LogoutGet handles GET /auth/logout?post_logout_redirect_uri=... for browser redirect-based logout (e.g. from cafe-website).
// Does not require auth. Clears session cookie and redirects to post_logout_redirect_uri if allowlisted, else to auth-ui landing.
func (h *AuthHandler) LogoutGet(w http.ResponseWriter, r *http.Request) {
	redirectURI := r.URL.Query().Get("post_logout_redirect_uri")

	// Clear session cookie (Domain must match how it was set so browser clears it on .codevertexafrica.com)
	http.SetCookie(w, &http.Cookie{
		Name:     "bb_session",
		Value:    "",
		Path:     "/",
		Domain:   h.cookieDomain,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	// If we have a valid redirect URI (same-origin or allowlisted), redirect there
	if redirectURI != "" {
		u, err := url.Parse(redirectURI)
		if err == nil && u.Scheme != "" && (u.Scheme == "https" || u.Scheme == "http" && strings.HasPrefix(u.Host, "localhost")) {
			host := strings.ToLower(strings.TrimPrefix(u.Host, "www."))
			for _, allowed := range h.allowedLogoutRedirectHosts() {
				if host == allowed || strings.HasSuffix(host, "."+allowed) {
					http.Redirect(w, r, redirectURI, http.StatusFound)
					return
				}
			}
		}
	}

	// Default: redirect to auth-ui login page
	http.Redirect(w, r, "https://accounts.codevertexafrica.com/login", http.StatusFound)
}

// integrationMeta maps an integration name to its category and presentation hints.
// Keep this aligned with auth-ui/src/lib/oauth/catalog.ts so that the frontend
// can render consistent logos and filter by category without extra round-trips.
var integrationMeta = map[string]struct {
	Category string
	LogoSlug string
	BrandHex string
}{
	"google":    {Category: "oauth", LogoSlug: "google", BrandHex: "#4285F4"},
	"microsoft": {Category: "oauth", LogoSlug: "microsoft", BrandHex: "#2F2F2F"},
	"github":    {Category: "oauth", LogoSlug: "github", BrandHex: "#181717"},
	"tiktok":    {Category: "oauth", LogoSlug: "tiktok", BrandHex: "#000000"},
}

func (h *AuthHandler) ListActiveIntegrations(w http.ResponseWriter, r *http.Request) {
	tenantSlug := r.URL.Query().Get("tenant_slug")
	category := r.URL.Query().Get("category") // optional filter: "oauth", "messaging", etc.
	var tenantID *uuid.UUID

	// OAuth identity providers are platform-level by policy: every tenant
	// authenticates through the same Google/Microsoft/GitHub app, with tenant
	// context carried in the signed state payload. Ignore any tenant_slug
	// hint when the caller is asking for the oauth category so the response
	// can't accidentally include a misconfigured tenant-scoped row.
	if tenantSlug != "" && category != "oauth" {
		tenant, err := h.service.GetTenantBySlug(r.Context(), tenantSlug)
		if err == nil && tenant != nil {
			tenantID = &tenant.ID
		}
	}

	configs, err := h.integrations.ListActiveIntegrations(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list integrations", nil)
		return
	}

	type integrationInfo struct {
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
		Category    string `json:"category,omitempty"`
		LogoSlug    string `json:"logo_slug,omitempty"`
		BrandColor  string `json:"brand_color,omitempty"`
	}

	response := make([]integrationInfo, 0, len(configs))
	for _, c := range configs {
		meta := integrationMeta[c.Name]
		if category != "" && meta.Category != category {
			continue
		}
		response = append(response, integrationInfo{
			Name:        c.Name,
			DisplayName: c.DisplayName,
			Category:    meta.Category,
			LogoSlug:    meta.LogoSlug,
			BrandColor:  meta.BrandHex,
		})
	}

	writeJSON(w, http.StatusOK, response)
}

// AuthHandler exposes HTTP endpoints for authentication flows.
type AuthHandler struct {
	service             AuthService
	integrations        *integrations.Service
	usecase             UseCaseService
	logger              *zap.Logger
	redis               *redis.Client
	redisNamespace      string
	cookieDomain        string
	logoutRedirectHosts []string
	// extraLogoutHosts adds active tenant domains to the logout redirect allowlist.
	extraLogoutHosts func(context.Context) []string
	// cookieOnlyOrigins get sign-in replies without refresh_token and session_id (see cookieOnlyOrigin).
	cookieOnlyOrigins []string
	// membershipServices fills services in GET /auth/me/memberships (membership_services.go).
	membershipServices MembershipServices
}

// NewAuthHandler constructs a handler. redis and redisNamespace are optional; when set, GET /auth/me responses are cached with TTL = token expiry.
func NewAuthHandler(service AuthService, integrationSvc *integrations.Service, usecaseSvc UseCaseService, logger *zap.Logger, redis *redis.Client, redisNamespace string, cookieDomain string, logoutRedirectHosts []string) *AuthHandler {
	if cookieDomain == "" {
		cookieDomain = ".codevertexafrica.com"
	}
	return &AuthHandler{
		service:             service,
		integrations:        integrationSvc,
		usecase:             usecaseSvc,
		logger:              logger,
		redis:               redis,
		redisNamespace:      redisNamespace,
		cookieDomain:        cookieDomain,
		logoutRedirectHosts: logoutRedirectHosts,
	}
}

// Register handles user registration requests.
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}

	newOrg := toNewOrgInput(req.NewOrg)

	// Email/password signups must verify their email via OTP first (the auth-ui
	// signup wizard gates on /auth/email/verify-code). OAuth signups carry a
	// provider-verified email and skip this. Enforced only when Redis is wired —
	// the send/verify endpoints depend on it, so without Redis nobody could verify.
	if req.Password != "" && h.redis != nil && h.redisNamespace != "" {
		verified, _ := h.redis.Get(r.Context(), h.signupVerifiedKey(req.Email)).Result()
		if verified != "1" {
			writeError(w, http.StatusForbidden, "email_not_verified",
				"Please verify your email address before creating an account.", nil)
			return
		}
	}

	result, err := h.service.Register(r.Context(), auth.RegisterInput{
		Email:         req.Email,
		Password:      req.Password,
		TenantSlug:    req.TenantSlug,
		Profile:       req.Profile,
		IPAddress:     clientIP(r),
		UserAgent:     userAgent(r),
		ClientID:      req.ClientID,
		Origin:        r.Header.Get("Origin"),
		ServiceID:     req.ServiceID,
		SelectedPlan:  req.SelectedPlan,
		OrgAction:     req.OrgAction,
		NewOrg:        newOrg,
		InviteToken:   req.InviteToken,
		ReferralCode:  req.ReferralCode,
		Role:          req.Role,
		TermsAccepted: req.TermsAccepted,
		// The email/password path only reaches here after the OTP verify-code gate
		// above (or when Redis is unwired in dev); either way the address is proven.
		EmailVerified: true,
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}
	// Consume the one-time email-verification marker so it cannot be reused.
	if h.redis != nil && h.redisNamespace != "" {
		_ = h.redis.Del(r.Context(), h.signupVerifiedKey(req.Email)).Err()
	}
	writeJSON(w, http.StatusCreated, browserAuthBody(r, h.cookieOnlyOrigins, h.toAuthResponse(result)))
}

// RegisterOAuth completes registration for a new user arriving via OAuth2 flow.
// The signup wizard submits an oauth_token (issued during the OAuth callback)
// together with org-selection details to finalise account creation without a password.
func (h *AuthHandler) RegisterOAuth(w http.ResponseWriter, r *http.Request) {
	var req oauthRegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}

	if req.OAuthToken == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "oauth_token is required", nil)
		return
	}

	newOrg := toNewOrgInput(req.NewOrg)

	result, err := h.service.Register(r.Context(), auth.RegisterInput{
		Email:         req.Email,
		Password:      "", // OAuth users have no password; hash is not set
		TenantSlug:    req.TenantSlug,
		Profile:       req.Profile,
		IPAddress:     clientIP(r),
		UserAgent:     userAgent(r),
		ClientID:      req.ClientID,
		Origin:        r.Header.Get("Origin"),
		SelectedPlan:  req.SelectedPlan,
		OrgAction:     req.OrgAction,
		NewOrg:        newOrg,
		InviteToken:   req.InviteToken,
		ReferralCode:  req.ReferralCode,
		TermsAccepted: req.TermsAccepted,
		// Nothing issues or checks oauth_token, so the email here is only what the caller typed:
		// the account starts unverified and the verify-email flow proves it, as for any sign-up.
		// (Social sign-up itself goes through the provider callback, which verifies the email.)
		EmailVerified: false,
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, browserAuthBody(r, h.cookieOnlyOrigins, h.toAuthResponse(result)))
}

// Login authenticates a user and issues tokens.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}

	// Wrong authenticator codes are counted per account, not only per address, so a password holder
	// cannot spread guesses over many addresses. The phone and social challenges already cap their
	// attempts per challenge.
	totpCode := strings.TrimSpace(req.TOTPCode)
	failKey := h.totpFailKey(req.Email)
	if totpCode != "" && failKey != "" {
		if n, _ := h.redis.Get(r.Context(), failKey).Int(); n >= maxTOTPFailures {
			writeError(w, http.StatusTooManyRequests, "too_many_attempts", "Too many wrong codes. Wait a few minutes and try again.", nil)
			return
		}
	}

	// The service checks the authenticator code before it creates any session, so the session can
	// record the second factor (amr). Without a code it answers MFARequiredError and no session
	// exists; a lookup error fails closed the same way, as the phone and social paths do.
	result, err := h.service.Login(r.Context(), auth.LoginInput{
		Email:      req.Email,
		Password:   req.Password,
		TenantSlug: req.TenantSlug,
		ClientID:   req.ClientID,
		Origin:     r.Header.Get("Origin"),
		IPAddress:  clientIP(r),
		UserAgent:  userAgent(r),
		TOTPCode:   totpCode,
	})
	if failKey != "" && totpCode != "" {
		switch {
		case errors.Is(err, auth.ErrMFACodeInvalid):
			pipe := h.redis.TxPipeline()
			pipe.Incr(r.Context(), failKey)
			pipe.Expire(r.Context(), failKey, totpFailureWindow)
			_, _ = pipe.Exec(r.Context())
		case err == nil:
			_ = h.redis.Del(r.Context(), failKey).Err()
		}
	}
	if err != nil {
		var mfaErr *auth.MFARequiredError
		if errors.As(err, &mfaErr) {
			// mfa_method is the default method; mfa_challenge opens the shared second step
			// (/auth/mfa in the accounts app), where any of mfa_methods may complete it.
			body := map[string]any{
				"mfa_required": true,
				"mfa_method":   auth.MFAMethodTOTP,
				"user_id":      mfaErr.UserID.String(),
			}
			if len(mfaErr.Methods) > 0 {
				body["mfa_method"] = mfaErr.Methods[0].Method
				body["mfa_methods"] = mfaErr.Methods
			}
			if mfaErr.Challenge != "" {
				body["mfa_challenge"] = mfaErr.Challenge
			}
			writeJSON(w, http.StatusOK, body)
			return
		}
		h.handleError(w, r, err)
		return
	}

	// Cache the login result for /me optimization (TTL = token expiry or 24h). An enrolment-only
	// session has no roles to cache.
	if h.redis != nil && h.redisNamespace != "" && !result.MFAEnrollmentRequired {
		cacheKey := h.redisNamespace + ":auth:me:" + result.User.ID.String()
		ttl := 24 * time.Hour
		if !result.AccessTokenExpiresAt.IsZero() {
			if d := time.Until(result.AccessTokenExpiresAt); d > 0 {
				ttl = d
			}
		}

		// Build the "me" view for the cache
		out := userViewFromEnt(result.User)
		if out == nil {
			out = make(map[string]any)
		}
		out["roles"] = result.Roles
		out["permissions"] = result.Permissions
		if mfaOn, _ := h.service.IsMFAEnabled(r.Context(), result.User.ID); mfaOn {
			out["mfa_enabled"] = true
		} else {
			out["mfa_enabled"] = false
		}
		if result.Tenant != nil {
			out["tenant"] = tenantViewFromEnt(result.Tenant)
			out["tenant_id"] = result.Tenant.ID.String()
			out["tenant_slug"] = result.Tenant.Slug
		}
		// is_platform_owner requires a platform owner role (PLATFORM_OWNER_ROLES,
		// superuser by default) within the platform tenant, not mere presence there:
		// admin or a job role (e.g. "COO") must not be granted platform-wide access.
		if h.service.IsPlatformOwner(r.Context(), result.User.ID) {
			out["is_platform_owner"] = true
		}

		if b, err := json.Marshal(out); err == nil && ttl > 0 {
			_ = h.redis.Set(r.Context(), cacheKey, b, ttl).Err()
		}
	}

	// Set session cookie for OIDC flows. Store only the session ID (36 bytes)
	// in the cookie — the full JWT (can be >4KB for admin users with many
	// permissions) is kept in Redis. The auth middleware resolves session ID → JWT.
	sessionRef := result.SessionID.String()
	if h.redis != nil && h.redisNamespace != "" {
		sessionKey := h.redisNamespace + ":session_token:" + sessionRef
		ttl := 24 * time.Hour
		if !result.AccessTokenExpiresAt.IsZero() {
			if d := time.Until(result.AccessTokenExpiresAt); d > 0 {
				ttl = d
			}
		}
		_ = h.redis.Set(r.Context(), sessionKey, result.AccessToken, ttl).Err()
	}
	cookie := &http.Cookie{
		Name:     "bb_session",
		Value:    sessionRef,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(24 * time.Hour),
	}
	if host := r.Host; host != "" && (strings.Contains(host, "codevertexafrica.com") || strings.HasSuffix(host, ".codevertexafrica.com")) {
		cookie.Domain = ".codevertexafrica.com"
	}
	http.SetCookie(w, cookie)

	writeJSON(w, http.StatusOK, browserAuthBody(r, h.cookieOnlyOrigins, h.toAuthResponse(result)))
}

// Refresh exchanges refresh tokens for a new pair.
func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}

	result, err := h.service.Refresh(r.Context(), auth.RefreshInput{
		RefreshToken: req.RefreshToken,
		ClientID:     req.ClientID,
		IPAddress:    clientIP(r),
		UserAgent:    userAgent(r),
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, h.toAuthResponse(result))
}

// GoogleOAuthStart initiates Google OAuth flow.
func (h *AuthHandler) GoogleOAuthStart(w http.ResponseWriter, r *http.Request) {
	var req googleOAuthStartRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	authURL, err := h.service.StartGoogleOAuth(r.Context(), auth.OAuthStartInput{
		TenantSlug:  req.TenantSlug,
		ClientID:    req.ClientID,
		Origin:      r.Header.Get("Origin"),
		Flow:        req.Flow,
		RedirectURI: req.RedirectURI,
		ReturnTo:    req.ReturnTo,
		IPAddress:   clientIP(r),
		UserAgent:   userAgent(r),
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"authorization_url": authURL,
	})
}

// oauthFrontendBaseURL returns the base URL of the auth-ui frontend used for
// post-OAuth redirects. Derived from the cookie domain — if we're on
// codevertexafrica.com, the frontend is accounts.codevertexafrica.com.
func (h *AuthHandler) oauthFrontendBaseURL(r *http.Request) string {
	host := r.Host
	if strings.Contains(host, "codevertexafrica.com") {
		return "https://accounts.codevertexafrica.com"
	}
	return "http://localhost:3000"
}

// handleOAuthCallback is the shared logic for all provider callbacks. It:
//  1. Checks for ?error= from the provider (user cancelled) → redirect to login
//  2. Exchanges code, creates/links user, issues session
//  3. Sets the bb_session cookie (same as Login handler)
//  4. Redirects (302) to the frontend /auth/callback which finalises the login
func (h *AuthHandler) handleOAuthCallback(
	w http.ResponseWriter,
	r *http.Request,
	provider string,
	complete func(context.Context, auth.OAuthCallbackInput) (*auth.AuthResult, error),
) {
	frontendBase := h.oauthFrontendBaseURL(r)

	// Provider-side errors (user cancelled, admin denied, etc.)
	if errCode := r.URL.Query().Get("error"); errCode != "" {
		desc := r.URL.Query().Get("error_description")
		if desc == "" {
			desc = errCode
		}
		target := frontendBase + "/login?oauth_error=" + url.QueryEscape(desc)
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	code := r.URL.Query().Get("code")
	stateParam := r.URL.Query().Get("state")
	if code == "" || stateParam == "" {
		http.Redirect(w, r, frontendBase+"/login?oauth_error=missing+code+or+state", http.StatusFound)
		return
	}

	// The link flow needs the person signed in on this browser (the bb_session cookie, read by the
	// TryAuth middleware on the callback routes). A sign-in ignores it.
	sessionUserID, _ := h.myUserID(r)
	result, err := complete(r.Context(), auth.OAuthCallbackInput{
		Code:          code,
		State:         stateParam,
		IPAddress:     clientIP(r),
		UserAgent:     userAgent(r),
		SessionUserID: sessionUserID,
	})
	var linkErr *auth.SocialLinkError
	if errors.As(err, &linkErr) {
		h.logger.Warn("oauth link failed", zap.String("provider", provider), zap.Error(err))
		http.Redirect(w, r, frontendBase+signInMethodsPath+"&link_error="+url.QueryEscape(err.Error())+"&provider="+url.QueryEscape(provider), http.StatusFound)
		return
	}
	if err != nil {
		h.logger.Error("oauth callback failed", zap.String("provider", provider), zap.Error(err))
		http.Redirect(w, r, frontendBase+"/login?oauth_error="+url.QueryEscape(err.Error())+"&oauth_provider="+url.QueryEscape(provider), http.StatusFound)
		return
	}

	// The link flow added the provider to the signed-in account: no new session, back to settings.
	if result.LinkedProvider != "" {
		target := frontendBase + signInMethodsPath + "&linked=" + url.QueryEscape(result.LinkedProvider)
		if result.ReturnTo != "" {
			// The link was started on the way into an app: settings confirms it, then goes on there.
			target += "&return_to=" + url.QueryEscape(result.ReturnTo)
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	// The account has an authenticator app: no session until the code is confirmed. The browser
	// goes to the code page carrying only a short-lived signed challenge.
	if result.MFAChallenge != "" {
		target := frontendBase + "/auth/mfa?challenge=" + url.QueryEscape(result.MFAChallenge)
		if result.ReturnTo != "" {
			target += "&return_to=" + url.QueryEscape(result.ReturnTo)
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	h.setSessionCookie(w, r, result)

	// Redirect to frontend callback page. It reads the session cookie via
	// /api/v1/auth/me and stores the user in the auth store.
	target := frontendBase + "/auth/callback"
	if result.ReturnTo != "" {
		target += "?return_to=" + url.QueryEscape(result.ReturnTo)
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// setSessionCookie caches the access token under the session reference and sets the bb_session
// cookie (mirrors the Login handler). Shared by the provider callback and the MFA code step.
func (h *AuthHandler) setSessionCookie(w http.ResponseWriter, r *http.Request, result *auth.AuthResult) {
	sessionRef := result.SessionID.String()
	if h.redis != nil && h.redisNamespace != "" {
		sessionKey := h.redisNamespace + ":session_token:" + sessionRef
		ttl := 24 * time.Hour
		if !result.AccessTokenExpiresAt.IsZero() {
			if d := time.Until(result.AccessTokenExpiresAt); d > 0 {
				ttl = d
			}
		}
		_ = h.redis.Set(r.Context(), sessionKey, result.AccessToken, ttl).Err()
	}
	cookie := &http.Cookie{
		Name:     "bb_session",
		Value:    sessionRef,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Now().Add(24 * time.Hour),
	}
	if host := r.Host; host != "" && (strings.Contains(host, "codevertexafrica.com") || strings.HasSuffix(host, ".codevertexafrica.com")) {
		cookie.Domain = ".codevertexafrica.com"
	}
	http.SetCookie(w, cookie)
}

// socialMFAMaxAttempts is how many wrong codes one challenge accepts before it is dead.
const socialMFAMaxAttempts = 5

// SocialMFAVerify is the second step of any sign-in that owes a second factor (password, social or
// passkey first). POST /api/v1/auth/oauth/mfa/verify {challenge, method, code}; method is totp
// (the default), email or phone, and older clients may still send totp_code. The session cookie is
// set only here, after the code checks out. A challenge allows a few attempts across all methods
// and works once, so the first method that passes ends the step.
func (h *AuthHandler) SocialMFAVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Method    string `json:"method"`
		Code      string `json:"code"`
		TOTPCode  string `json:"totp_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge and code are required", nil)
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		code = strings.TrimSpace(req.TOTPCode)
	}
	h.verifySecondFactor(w, r, req.Challenge, req.Method, code)
}

// verifySecondFactor is the shared second step behind /auth/oauth/mfa/verify and
// /auth/recovery/verify with a challenge.
func (h *AuthHandler) verifySecondFactor(w http.ResponseWriter, r *http.Request, challenge, method, code string) {
	method = strings.ToLower(strings.TrimSpace(method))
	if method == "" {
		method = auth.MFAMethodTOTP
	}
	if challenge == "" || code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge and code are required", nil)
		return
	}
	nonce, ttl, err := h.service.SocialMFAChallengeNonce(challenge)
	if err != nil {
		writeError(w, http.StatusBadRequest, "challenge_invalid", "this sign-in has expired, start again", nil)
		return
	}
	// Attempt limit and one-time use live in Redis so every pod agrees. Without Redis the 5 minute
	// challenge lifetime is the only bound (and the code methods are unavailable).
	var usedKey string
	if h.redis != nil && h.redisNamespace != "" {
		attemptsKey := h.redisNamespace + ":social_mfa_attempts:" + nonce
		usedKey = h.socialMFAUsedKey(nonce)
		if n, _ := h.redis.Exists(r.Context(), usedKey).Result(); n > 0 {
			writeError(w, http.StatusBadRequest, "challenge_invalid", "this sign-in has already been used, start again", nil)
			return
		}
		attempts, rErr := h.redis.Incr(r.Context(), attemptsKey).Result()
		if rErr == nil {
			if attempts == 1 {
				h.redis.Expire(r.Context(), attemptsKey, ttl)
			}
			if attempts > socialMFAMaxAttempts {
				writeError(w, http.StatusTooManyRequests, "too_many_attempts", "too many wrong codes, start again", nil)
				return
			}
		}
	}

	in := auth.SocialMFAInput{
		Challenge: challenge,
		Method:    method,
		Code:      code,
		IPAddress: clientIP(r),
		UserAgent: userAgent(r),
	}
	switch method {
	case auth.MFAMethodTOTP:
	case auth.MFAMethodEmail, auth.MFAMethodPhone:
		if h.redis == nil || h.redisNamespace == "" {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "codes are not available, use your authenticator app", nil)
			return
		}
		if res := h.checkCode(r.Context(), h.mfaChallengeCodeKey(nonce, method), code); res != codeOK {
			writeCodeError(w, res, "code")
			return
		}
		in.CodeChecked = true
	case auth.MFAMethodBackupCode:
		// Checked and used up by the service; the challenge attempt limit above bounds guessing.
	default:
		writeError(w, http.StatusBadRequest, "invalid_method", "method must be totp, email, phone or backup_code", nil)
		return
	}

	result, err := h.service.CompleteSocialMFA(r.Context(), in)
	if err != nil {
		if errors.Is(err, auth.ErrMFACodeInvalid) {
			if method == auth.MFAMethodTOTP {
				writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid authenticator code", nil)
			} else {
				writeError(w, http.StatusUnauthorized, "code_invalid", "The code is incorrect.", nil)
			}
			return
		}
		h.handleError(w, r, err)
		return
	}
	if usedKey != "" {
		h.redis.Set(r.Context(), usedKey, "1", ttl)
		// The other methods' codes die with the challenge.
		h.redis.Del(r.Context(), h.mfaChallengeCodeKey(nonce, auth.MFAMethodEmail), h.mfaChallengeCodeKey(nonce, auth.MFAMethodPhone))
	}
	h.setSessionCookie(w, r, result)
	writeJSON(w, http.StatusOK, map[string]any{"return_to": result.ReturnTo})
}

func (h *AuthHandler) GoogleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	h.handleOAuthCallback(w, r, "google", func(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error) {
		return h.service.CompleteGoogleOAuth(ctx, in)
	})
}

// GitHub OAuth
func (h *AuthHandler) GitHubOAuthStart(w http.ResponseWriter, r *http.Request) {
	var req googleOAuthStartRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	authURL, err := h.service.StartGitHubOAuth(r.Context(), auth.OAuthStartInput{
		TenantSlug:  req.TenantSlug,
		ClientID:    req.ClientID,
		Origin:      r.Header.Get("Origin"),
		Flow:        req.Flow,
		RedirectURI: req.RedirectURI,
		ReturnTo:    req.ReturnTo,
		IPAddress:   clientIP(r),
		UserAgent:   userAgent(r),
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authorization_url": authURL})
}

func (h *AuthHandler) GitHubOAuthCallback(w http.ResponseWriter, r *http.Request) {
	h.handleOAuthCallback(w, r, "github", func(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error) {
		return h.service.CompleteGitHubOAuth(ctx, in)
	})
}

// Microsoft OAuth
func (h *AuthHandler) MicrosoftOAuthStart(w http.ResponseWriter, r *http.Request) {
	var req googleOAuthStartRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	authURL, err := h.service.StartMicrosoftOAuth(r.Context(), auth.OAuthStartInput{
		TenantSlug:  req.TenantSlug,
		ClientID:    req.ClientID,
		Origin:      r.Header.Get("Origin"),
		Flow:        req.Flow,
		RedirectURI: req.RedirectURI,
		ReturnTo:    req.ReturnTo,
		IPAddress:   clientIP(r),
		UserAgent:   userAgent(r),
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authorization_url": authURL})
}

func (h *AuthHandler) MicrosoftOAuthCallback(w http.ResponseWriter, r *http.Request) {
	h.handleOAuthCallback(w, r, "microsoft", func(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error) {
		return h.service.CompleteMicrosoftOAuth(ctx, in)
	})
}

// TikTokOAuthStart initiates "Login with TikTok".
func (h *AuthHandler) TikTokOAuthStart(w http.ResponseWriter, r *http.Request) {
	var req googleOAuthStartRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	authURL, err := h.service.StartTikTokOAuth(r.Context(), auth.OAuthStartInput{
		TenantSlug:  req.TenantSlug,
		ClientID:    req.ClientID,
		Origin:      r.Header.Get("Origin"),
		Flow:        req.Flow,
		RedirectURI: req.RedirectURI,
		ReturnTo:    req.ReturnTo,
		IPAddress:   clientIP(r),
		UserAgent:   userAgent(r),
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authorization_url": authURL})
}

// TikTokOAuthCallback is the redirect URI registered in the TikTok developer portal.
func (h *AuthHandler) TikTokOAuthCallback(w http.ResponseWriter, r *http.Request) {
	h.handleOAuthCallback(w, r, "tiktok", func(ctx context.Context, in auth.OAuthCallbackInput) (*auth.AuthResult, error) {
		return h.service.CompleteTikTokOAuth(ctx, in)
	})
}

// RequestPasswordReset issues a reset token.
func (h *AuthHandler) RequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req passwordResetRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}

	token, err := h.service.RequestPasswordReset(r.Context(), auth.PasswordResetRequestInput{
		Email:      req.Email,
		IPAddress:  clientIP(r),
		UserAgent:  userAgent(r),
		TenantSlug: req.TenantSlug,
		ServiceID:  req.ServiceID,
	})
	if err != nil {
		h.handleError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"reset_token": token,
		"note":        "In production this token is delivered via notifications service.",
	})
}

// ConfirmPasswordReset consumes a reset token and updates the password.
func (h *AuthHandler) ConfirmPasswordReset(w http.ResponseWriter, r *http.Request) {
	var req passwordResetConfirmRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}

	if err := h.service.ConfirmPasswordReset(r.Context(), auth.PasswordResetConfirmInput{
		Token:       req.Token,
		NewPassword: req.NewPassword,
	}); err != nil {
		h.handleError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "password_reset"})
}

// Me returns the authenticated user profile including the primary tenant object.
// When Redis is configured, the response is cached by user ID with TTL = token expiry (or 24h) to reduce DB load.
func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id in token", nil)
		return
	}

	// Cache key includes the token's issued-at so new tokens (issued after a subscription
	// change or renewal) always get a fresh response rather than hitting stale cached data.
	cacheKey := ""
	if h.redis != nil && h.redisNamespace != "" {
		iat := int64(0)
		if claims.IssuedAt != nil {
			iat = claims.IssuedAt.Unix()
		}
		cacheKey = fmt.Sprintf("%s:auth:me:%s:%d", h.redisNamespace, userID.String(), iat)
		if claims.MFAEnrollmentRequired {
			cacheKey += ":enrollment"
		}
		if cached, err := h.redis.Get(r.Context(), cacheKey).Bytes(); err == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cached)
			return
		}
	}

	userEntity, err := h.service.GetUser(r.Context(), userID)
	if err != nil {
		h.logger.Error("failed to load user in /me", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to load user", nil)
		return
	}

	// Resolve the active tenant EARLY so roles/permissions are scoped to it
	// (matching what the token was minted for) rather than unioned across
	// every tenant the user belongs to — that union previously let a role
	// held in a completely unrelated tenant leak into nav guards for the
	// current session (a user who is "admin" in tenant B would appear to
	// have admin permissions while acting in tenant A). Prefer the tenant the
	// token was minted for (claims.TenantID): for a platform owner signing
	// into another tenant this differs from their primary tenant, and the
	// token's tenant is the correct active context. Fall back to primary
	// tenant, and only fall back further to the cross-tenant union when
	// there is no active-tenant membership at all.
	// Captured once, before the goroutines below start: StartVerificationClock
	// reassigns the userEntity variable itself (possibly concurrently), so
	// anything reading userEntity's fields from another goroutine must use a
	// snapshot taken before that point, not userEntity directly.
	userPrimaryTenantID := userEntity.PrimaryTenantID
	activeTenantIDStr := userPrimaryTenantID
	if claims.TenantID != "" {
		activeTenantIDStr = claims.TenantID
	}

	// The lookups below are independent of each other (each touches its own
	// table, none reads another's result), so they run concurrently instead
	// of as 6 sequential round trips -- this was the main contributor to
	// slow/timing-out dashboard loads reported 2026-09-04. StartVerificationClock
	// can write, but to a different row (this user's own) than anything the
	// other 5 goroutines read, so there's no ordering hazard between them.
	var wg sync.WaitGroup
	var roles, permissions []string
	var rolesErr error
	var isPlatformOwner bool
	var mfaEnabled bool
	var mfaErr error
	var memberships []*ent.TenantMembership
	var membershipsErr error
	var activeTenant *ent.Tenant

	wg.Add(1)
	go func() {
		defer wg.Done()
		if activeTenantUUID, parseErr := uuid.Parse(activeTenantIDStr); parseErr == nil {
			roles, permissions, rolesErr = h.service.GetUserRolesAndPermissionsForTenant(r.Context(), userID, activeTenantUUID)
		}
		if len(roles) == 0 && len(permissions) == 0 {
			allRoles, allPermissions, fallbackErr := h.service.GetUserRolesAndPermissions(r.Context(), userID)
			if len(roles) == 0 {
				roles = allRoles
			}
			if len(permissions) == 0 {
				permissions = allPermissions
			}
			// Matches the original sequential code's plain reuse of one `err`
			// variable across both calls: the fallback's result (nil on
			// success) always wins over whatever the first call set.
			rolesErr = fallbackErr
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		isPlatformOwner = h.service.IsPlatformOwner(r.Context(), userID)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		mfaEnabled, mfaErr = h.service.IsMFAEnabled(r.Context(), userID)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		memberships, membershipsErr = h.service.ListUserTenantMemberships(r.Context(), userID)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		// Falls back to the user's primary tenant when the token-minted tenant
		// can't be loaded (deleted, or a stale claim from before a membership
		// change) -- previously a bad/stale claims.TenantID left the dashboard
		// permanently showing "not part of any organization" even though the
		// user's own primary tenant was perfectly valid, until their token
		// happened to be reissued.
		tryTenant := func(idStr string) *ent.Tenant {
			id, parseErr := uuid.Parse(idStr)
			if parseErr != nil {
				return nil
			}
			t, tErr := h.service.GetTenant(r.Context(), id)
			if tErr != nil {
				h.logger.Warn("failed to load tenant in /me", zap.String("tenant_id", idStr), zap.Error(tErr))
				return nil
			}
			return t
		}
		if activeTenantIDStr != "" {
			activeTenant = tryTenant(activeTenantIDStr)
		}
		if activeTenant == nil && userPrimaryTenantID != "" && userPrimaryTenantID != activeTenantIDStr {
			activeTenant = tryTenant(userPrimaryTenantID)
		}
	}()

	// StartVerificationClock on first exposure so an existing (unverified) account
	// gets its full notice window from now, not from when it was created.
	wg.Add(1)
	go func() {
		defer wg.Done()
		userEntity = h.service.StartVerificationClock(r.Context(), userEntity)
	}()

	wg.Wait()

	if rolesErr != nil {
		h.logger.Warn("failed to load roles/permissions in /me", zap.Error(rolesErr))
		roles = claims.Roles
		permissions = nil
	}

	out := userViewFromEnt(userEntity)
	if out == nil {
		out = make(map[string]any)
	}
	// Same rule as the sign-in response (auth.withoutDemoPasswordChange): a demo session never
	// sees a password-change request it is not allowed to complete.
	if demoSelfServiceBlocked(claims) {
		if profile, ok := out["profile"].(map[string]any); ok {
			if _, pending := profile["must_change_password"]; pending {
				clean := make(map[string]any, len(profile))
				for k, v := range profile {
					if k != "must_change_password" {
						clean[k] = v
					}
				}
				out["profile"] = clean
			}
		}
	}
	out["roles"] = roles
	out["permissions"] = permissions
	// Server-computed enforcement stage so every frontend renders the same banner/dialog
	// state (notice → final_warning → enforced) without doing its own date math.
	out["email_verification"] = auth.EmailVerificationStateFor(userEntity, roles, time.Now())

	// Lets the frontend hide self-service password/2FA controls for the shared
	// public demo tenant (see demoSelfServiceBlocked, which enforces this server-side too).
	out["is_demo"] = claims.IsDemo

	// Platform-owner status is re-derived fresh from the DB (not just the JWT
	// claim) so a role change/downgrade takes effect immediately on the next
	// /me call rather than waiting for token refresh. Requires a platform owner
	// role (PLATFORM_OWNER_ROLES, superuser by default) held specifically within
	// the platform tenant ("codevertex"); admin or a job role there (e.g. "COO")
	// is not enough, and it is independent of which tenant is currently active.
	if isPlatformOwner {
		out["is_platform_owner"] = true
	}

	// MFA status
	if mfaErr == nil {
		out["mfa_enabled"] = mfaEnabled
	}

	// Surface the force-password-change flag so the UI can gate the dashboard
	// until an admin-provisioned/reset account picks a new password. Never on the shared demo
	// tenant: password changes are refused there (demoSelfServiceBlocked), so asking for one
	// would lock every visitor out of the account for good.
	if v, ok := userEntity.Profile["must_change_password"].(bool); ok && v && !demoSelfServiceBlocked(claims) {
		out["must_change_password"] = true
	}

	// An enrolment-only session (the MFA policy covers this member and no authenticator is set up)
	// sees no roles, permissions or platform-owner status, so the UI shows only the setup screen.
	out["amr"] = claims.AMR
	if claims.MFAEnrollmentRequired {
		out["mfa_enrollment_required"] = true
		out["roles"] = []string{}
		out["permissions"] = []string{}
		delete(out, "is_platform_owner")
		memberships = nil
	}

	// Resolve and embed the ACTIVE tenant as a nested object so frontend
	// useAuth and test_sso_me_endpoint can read tenant.id / tenant.slug directly.
	// activeTenant was resolved concurrently above, already falling back to the
	// user's primary tenant if the token-minted one couldn't be loaded.
	if activeTenant != nil {
		tenantView := tenantViewFromEnt(activeTenant)
		// Inject subscription_features from JWT claims (not stored in DB).
		// JWT is the freshest source; decoding avoids a round-trip to subscription-api.
		if len(claims.SubscriptionFeatures) > 0 {
			tenantView["subscription_features"] = claims.SubscriptionFeatures
		}
		// Compute grace_period_ends_at so the frontend doesn't need to hard-code the 7-day rule.
		if activeTenant.SubscriptionExpiresAt != nil {
			graceEnd := activeTenant.SubscriptionExpiresAt.Add(7 * 24 * time.Hour)
			tenantView["subscription_grace_ends_at"] = graceEnd
		}
		out["tenant"] = tenantView
		out["tenant_id"] = activeTenant.ID.String()
		out["tenant_slug"] = activeTenant.Slug
	}

	// Include every tenant the user is a member of (with roles per tenant).
	// The frontend uses this to: (a) populate the tenant switcher so
	// activeTenant matches the user's ACTUAL org, not necessarily the
	// platform-owner primary, (b) show an accurate org count on the overview.
	if membershipsErr != nil {
		h.logger.Warn("failed to load memberships in /me", zap.Error(membershipsErr))
	}
	if memberships != nil {
		tenants := make([]map[string]any, 0, len(memberships))
		for _, m := range memberships {
			t := m.Edges.Tenant
			if t == nil || t.Status != "active" {
				continue
			}
			tenants = append(tenants, map[string]any{
				"id":           t.ID.String(),
				"name":         t.Name,
				"slug":         t.Slug,
				"brand_colors": t.BrandColors,
				"logo_url":     logoRef(t),
				"roles":        m.Roles,
			})
		}
		out["tenants"] = tenants
	}

	if cacheKey != "" {
		ttl := 24 * time.Hour
		if claims.ExpiresAt != nil {
			if d := time.Until(claims.ExpiresAt.Time); d > 0 {
				ttl = d
			}
		}
		if b, err := json.Marshal(out); err == nil && ttl > 0 {
			_ = h.redis.Set(r.Context(), cacheKey, b, ttl).Err()
		}
	}

	writeJSON(w, http.StatusOK, out)
}

// AcceptTerms marks the authenticated user as having accepted the platform terms of service.
func (h *AuthHandler) AcceptTerms(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id in token", nil)
		return
	}

	if err := h.service.AcceptTerms(r.Context(), userID); err != nil {
		h.logger.Error("failed to accept terms", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to accept terms", nil)
		return
	}

	// Invalidate /me cache so the next request reflects updated terms_accepted.
	invalidateMeCacheKeys(r.Context(), h.redis, h.redisNamespace, userID)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GetUseCaseConfig returns the configuration for a given use case or the current tenant's use case.
func (h *AuthHandler) GetUseCaseConfig(w http.ResponseWriter, r *http.Request) {
	useCase := r.URL.Query().Get("use_case")

	// If no use_case provided, resolve from the current tenant in context. A tenant
	// with multiple selected use_cases (e.g. retail + logistics) gets the UNION of
	// every use case's applicable_services/features, not just its first one —
	// otherwise a legitimately multi-vertical tenant would see only a slice of what
	// it actually has access to.
	if useCase == "" {
		claims, ok := authmiddleware.ClaimsFromContext(r.Context())
		if ok && claims.TenantSlug != "" {
			tenant, err := h.service.GetTenantBySlug(r.Context(), claims.TenantSlug)
			if err == nil && tenant != nil {
				if len(tenant.UseCases) > 0 {
					writeJSON(w, http.StatusOK, h.usecase.MergeConfigs(r.Context(), tenant.UseCases))
					return
				}
				if tenant.UseCase != nil {
					useCase = *tenant.UseCase
				}
			}
		}
	}

	if useCase == "" {
		useCase = "other"
	}

	config := h.usecase.ResolveConfig(r.Context(), useCase)
	writeJSON(w, http.StatusOK, config)
}

// MyMemberships returns the active tenants the session user belongs to, each with the
// services it can use. Consumed by the auth-ui organisation picker (wrong-organisation
// recovery, via the bb_session cookie mid-SSO-flow) and by every app's organisation switcher
// (bearer token, ?service=<tag>).
func (h *AuthHandler) MyMemberships(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id in token", nil)
		return
	}
	memberships, err := h.service.ListUserTenantMemberships(r.Context(), userID)
	if err != nil {
		reqID := middleware.GetReqID(r.Context())
		h.logger.Error("failed to list user tenants", zap.String("request_id", reqID), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list organisations", map[string]any{"request_id": reqID})
		return
	}
	// ?service=pos keeps only organisations that can use that app (the in-app switcher).
	service := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	scope := switcherScope{platform: claims.IsPlatformOwner, user: userID}
	if id, err := uuid.Parse(claims.TenantID); err == nil {
		scope.current = id
	}
	tenants := h.buildMemberships(r.Context(), memberships, service, scope)
	writeJSON(w, http.StatusOK, map[string]any{
		"tenants":           tenants,
		"is_platform_owner": claims.IsPlatformOwner,
		"email":             claims.Email,
	})
}

func (h *AuthHandler) handleError(w http.ResponseWriter, r *http.Request, err error) {
	// Check for TenantMismatchError first (it's a struct error, not a sentinel).
	var mismatchErr *auth.TenantMismatchError
	if errors.As(err, &mismatchErr) {
		writeError(w, http.StatusForbidden, "tenant_mismatch",
			"you do not have access to the requested organisation",
			map[string]any{
				"requested_tenant": mismatchErr.RequestedSlug,
				"user_tenants":     mismatchErr.UserTenants,
			})
		return
	}

	switch {
	case errors.Is(err, auth.ErrPhoneOnMemberProfile):
		// The caller has just proven the phone, so saying where it is listed tells them nothing new.
		writeError(w, http.StatusConflict, "phone_on_existing_account",
			"This number is listed on an account here that signs in with email or Google. If it is yours, sign in that way, then add the number under Security to sign in with it next time. If it is not yours, contact support.", nil)
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid email or password", nil)
	case errors.Is(err, auth.ErrAccountDisabled):
		writeError(w, http.StatusForbidden, "account_disabled",
			"This account has been disabled. Contact your organisation's administrator or support@codevertexafrica.com.", nil)
	case errors.Is(err, auth.ErrNotTenantMember):
		writeError(w, http.StatusForbidden, "not_tenant_member", err.Error(), nil)
	case errors.Is(err, auth.ErrTenantNotFound):
		writeError(w, http.StatusNotFound, "tenant_not_found", "tenant not found", nil)
	case errors.Is(err, auth.ErrTenantInactive):
		writeError(w, http.StatusForbidden, "tenant_inactive", "tenant is not active", nil)
	case errors.Is(err, auth.ErrRoleNotAllowed):
		writeError(w, http.StatusForbidden, "role_not_allowed",
			"That role is given by an organisation admin, not at sign-up.", nil)
	case errors.Is(err, auth.ErrOrgSlugTaken):
		writeError(w, http.StatusConflict, "org_slug_taken",
			"That organisation address is already taken. Choose another, or ask the organisation's admin to invite you.", nil)
	case errors.Is(err, auth.ErrInvalidOrgSlug):
		writeError(w, http.StatusBadRequest, "invalid_org_slug", auth.ErrInvalidOrgSlug.Error(), nil)
	case errors.Is(err, auth.ErrInvalidBusinessInvite):
		writeError(w, http.StatusBadRequest, "invalid_invite",
			"This invitation link is invalid, already used or expired, or it was sent to another email. Ask for a new one, or sign up without it.", nil)
	case errors.Is(err, auth.ErrTenantPendingApproval):
		writeError(w, http.StatusForbidden, "tenant_pending_approval",
			"Your organization registration is awaiting review by our platform team. We'll notify you by email once it's approved.", nil)
	case errors.Is(err, auth.ErrPasswordTooWeak):
		writeError(w, http.StatusUnprocessableEntity, "weak_password", "password does not meet requirements", nil)
	case errors.Is(err, auth.ErrPasswordResetTokenInvalid):
		writeError(w, http.StatusBadRequest, "invalid_token", "password reset token invalid or expired", nil)
	case errors.Is(err, auth.ErrEmailAlreadyExists):
		writeError(w, http.StatusConflict, "email_exists", "user with email already exists", nil)
	case errors.Is(err, auth.ErrTenantMembershipRequired):
		writeError(w, http.StatusForbidden, "tenant_membership_required", "You need an invite from this organisation's admin to join it.", nil)
	case errors.Is(err, auth.ErrProviderNotEnabled):
		writeError(w, http.StatusBadRequest, "provider_disabled", "oauth provider not enabled", nil)
	case errors.Is(err, auth.ErrOAuthStateInvalid):
		writeError(w, http.StatusBadRequest, "invalid_state", "oauth state invalid or expired", nil)
	case errors.Is(err, auth.ErrEmailNotVerified):
		writeError(w, http.StatusForbidden, "email_not_verified", "provider email must be verified", nil)
	case errors.Is(err, auth.ErrEmailDomainNotAllowed):
		writeError(w, http.StatusForbidden, "email_domain_blocked", "email domain not allowed", nil)
	case errors.Is(err, auth.ErrMFACodeInvalid):
		writeError(w, http.StatusUnauthorized, "invalid_totp", "invalid TOTP code", nil)
	case errors.Is(err, auth.ErrMFARequired):
		// A covered account with an authenticator reached a session without its code (or a
		// session from before the policy is refreshed): sign in again and enter the code.
		writeError(w, http.StatusUnauthorized, "mfa_required",
			"This organisation asks for your authenticator code. Sign in again and enter it.", nil)
	default:
		reqID := middleware.GetReqID(r.Context())
		h.logger.Error("auth handler error", zap.String("request_id", reqID), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "internal server error", map[string]any{"request_id": reqID})
	}
}

// toAuthResponse builds the login/register/refresh response. Roles and permissions are only at top level
// to avoid duplicate keys (do not set them on user object).
func (h *AuthHandler) toAuthResponse(result *auth.AuthResult) map[string]any {
	userMap := userViewFromEnt(result.User)
	out := map[string]any{
		"access_token":       result.AccessToken,
		"token_type":         "Bearer",
		"expires_in":         int(time.Until(result.AccessTokenExpiresAt).Seconds()),
		"refresh_token":      result.RefreshToken,
		"refresh_expires_in": int(time.Until(result.RefreshTokenExpiresAt).Seconds()),
		"session_id":         result.SessionID,
		"user":               userMap,
		"tenant":             tenantViewFromEnt(result.Tenant),
		"roles":              result.Roles,
		"permissions":        result.Permissions,
		"amr":                result.AMR,
	}
	if result.MFAEnrollmentRequired {
		// The tokens only open the authenticator setup: the client sends the person there, then
		// back to sign-in.
		out["mfa_enrollment_required"] = true
	}
	return out
}

func userViewFromEnt(user *ent.User) map[string]any {
	if user == nil {
		return nil
	}
	return map[string]any{
		"id":                user.ID,
		"email":             user.Email,
		"status":            user.Status,
		"profile":           user.Profile,
		"last_login_at":     user.LastLoginAt,
		"primary_tenant":    user.PrimaryTenantID,
		"created_at":        user.CreatedAt,
		"updated_at":        user.UpdatedAt,
		"terms_accepted":    user.TermsAccepted,
		"terms_accepted_at": user.TermsAcceptedAt,
		"email_verified":    user.EmailVerified,
		"email_verified_at": user.EmailVerifiedAt,
		// "system" for a platform-management account (never a tenant's staff), else "person".
		"account_type": memberkind.AccountType(user.Profile),
	}
}

func tenantViewFromEnt(tenant *ent.Tenant) map[string]any {
	if tenant == nil {
		return nil
	}

	brandColors := tenant.BrandColors
	if brandColors == nil || len(brandColors) == 0 {
		brandColors = map[string]any{
			"primary":   "#5B1C4D",
			"secondary": "#ea8022",
			"accent":    "#f36a0c",
		}
	}

	logoURL := logoRef(tenant)
	if logoURL == nil || *logoURL == "" {
		logoURL = strPtr("https://accounts.codevertexafrica.com/images/logo/codevertex.png")
	}

	return map[string]any{
		"id":                      tenant.ID,
		"name":                    tenant.Name,
		"slug":                    tenant.Slug,
		"status":                  tenant.Status,
		"is_demo":                 tenant.IsDemo,
		"logo_url":                logoURL,
		"brand_colors":            brandColors,
		"contact_email":           tenant.ContactEmail,
		"website":                 tenant.Website,
		"country":                 tenant.Country,
		"timezone":                tenant.Timezone,
		"subscription_plan":       tenant.SubscriptionPlan,
		"subscription_status":     tenant.SubscriptionStatus,
		"subscription_expires_at": tenant.SubscriptionExpiresAt,
		"tier_limits":             tenant.TierLimits,
		// Business vertical(s), e.g. "retail", "hospitality". Consumed by auth-ui's
		// My Organization > Billing tab and any other frontend that needs to scope
		// what it shows (e.g. subscription plans) to what this tenant actually is.
		"use_case":   tenant.UseCase,
		"use_cases":  tenant.UseCases,
		"created_at": tenant.CreatedAt,
		"updated_at": tenant.UpdatedAt,
	}
}

func strPtr(s string) *string {
	return &s
}

type newOrgRequest struct {
	Name         string         `json:"name"`
	Slug         string         `json:"slug"`
	UseCase      string         `json:"use_case"`       // Legacy single value
	UseCases     []string       `json:"use_cases"`      // Multi-select use cases
	HQBranchName string         `json:"hq_branch_name"` // e.g. "Main/HQ"
	Metadata     map[string]any `json:"metadata,omitempty"`
	// Tax / KRA compliance (Zoho Books-style onboarding). All optional.
	TaxPin          string `json:"tax_pin,omitempty"`           // KRA PIN
	VatRegistered   bool   `json:"vat_registered,omitempty"`    // registered for VAT?
	VatRegisteredOn string `json:"vat_registered_on,omitempty"` // ISO date (YYYY-MM-DD)
	// Timezone is the organisation's IANA time zone as the sign-up browser detected it (the person
	// can change it on the form); Country is its ISO country code. Both optional: the server falls
	// back to the country's zone, then Africa/Nairobi.
	Timezone string `json:"timezone,omitempty"`
	Country  string `json:"country,omitempty"`
}

// toNewOrgInput maps the wire newOrgRequest to the service NewOrgInput, parsing
// optional tax fields. Returns nil when no new-org payload was supplied.
func toNewOrgInput(req *newOrgRequest) *auth.NewOrgInput {
	if req == nil {
		return nil
	}
	in := &auth.NewOrgInput{
		Name:          req.Name,
		Slug:          req.Slug,
		UseCase:       req.UseCase,
		UseCases:      req.UseCases,
		HQBranchName:  req.HQBranchName,
		Metadata:      req.Metadata,
		TaxPin:        strings.TrimSpace(req.TaxPin),
		VatRegistered: req.VatRegistered,
		Timezone:      strings.TrimSpace(req.Timezone),
		Country:       strings.ToUpper(strings.TrimSpace(req.Country)),
	}
	if s := strings.TrimSpace(req.VatRegisteredOn); s != "" {
		// Accept either a plain date (YYYY-MM-DD) or a full RFC3339 timestamp.
		if t, err := time.Parse("2006-01-02", s); err == nil {
			in.VatRegisteredOn = &t
		} else if t, err := time.Parse(time.RFC3339, s); err == nil {
			in.VatRegisteredOn = &t
		}
	}
	return in
}

type registerRequest struct {
	Email      string         `json:"email"`
	Password   string         `json:"password"`
	TenantSlug string         `json:"tenant_slug"`
	Profile    map[string]any `json:"profile"`
	ClientID   string         `json:"client_id"`
	// ServiceID identifies the originating service (e.g. "truload", "logistics") so
	// notifications-api can resolve the correct per-service app URL in the welcome email.
	ServiceID string `json:"service_id,omitempty"`
	// SelectedPlan is REQUIRED at registration time. The plan code (e.g. "STARTER", "GROWTH",
	// "PROFESSIONAL") is recorded on the new tenant so subscription-api can create the trial
	// subscription. The user MUST have selected a plan in the signup wizard before submitting.
	SelectedPlan string `json:"selected_plan,omitempty"`
	// OrgAction is "join_existing" (default) or "create_new".
	// When "create_new", NewOrg must be populated and the registering user
	// becomes the tenant admin for the new organisation.
	OrgAction string `json:"org_action,omitempty"`
	// InviteToken is a platform owner's business invite (skips the review for a new organisation).
	InviteToken string         `json:"invite_token,omitempty"`
	NewOrg      *newOrgRequest `json:"new_org,omitempty"`
	// ReferralCode is a gift a friend link's code (kept only when well formed).
	ReferralCode string `json:"referral_code,omitempty"`
	// Role is an optional role hint for pre-invited users (e.g. "driver" for fleet invitations).
	Role string `json:"role,omitempty"`
	// TermsAccepted records whether the user accepted the Terms of Service at signup.
	TermsAccepted bool `json:"terms_accepted"`
}

type loginRequest struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	TenantSlug string `json:"tenant_slug"`
	ClientID   string `json:"client_id"`
	TOTPCode   string `json:"totp_code,omitempty"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
	ClientID     string `json:"client_id"`
}

type passwordResetRequest struct {
	Email      string `json:"email"`
	TenantSlug string `json:"tenant_slug"`
	// ServiceID identifies which service the user is resetting from (e.g. "truload").
	// Used to build a per-service reset link instead of the generic SSO reset page.
	ServiceID string `json:"service_id,omitempty"`
}

type passwordResetConfirmRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

type googleOAuthStartRequest struct {
	TenantSlug  string `json:"tenant_slug"`
	ClientID    string `json:"client_id"`
	Flow        string `json:"flow"`
	RedirectURI string `json:"redirect_uri"`
	// ReturnTo is where to send the person after sign-in (the app's authorize URL or a relative
	// path). It is validated before it goes into the signed OAuth state.
	ReturnTo string `json:"return_to"`
}

// oauthRegisterRequest is submitted by the signup wizard after an OAuth2 provider
// redirected a new (unregistered) user to /signup with pre-filled details.
// The oauth_token is a short-lived token issued by auth-api during the OAuth
// callback to let the signup wizard prove the identity claim.
type oauthRegisterRequest struct {
	Email         string         `json:"email"`
	OAuthProvider string         `json:"oauth_provider"` // e.g. "google", "github", "microsoft"
	OAuthToken    string         `json:"oauth_token"`    // short-lived token from auth-api OAuth callback
	TenantSlug    string         `json:"tenant_slug"`
	Profile       map[string]any `json:"profile"`
	ClientID      string         `json:"client_id"`
	SelectedPlan  string         `json:"selected_plan,omitempty"`
	OrgAction     string         `json:"org_action,omitempty"`
	// InviteToken is a platform owner's business invite (skips the review for a new organisation).
	InviteToken   string         `json:"invite_token,omitempty"`
	NewOrg        *newOrgRequest `json:"new_org,omitempty"`
	TermsAccepted bool           `json:"terms_accepted"`
	// ReferralCode is a gift a friend link's code (kept only when well formed).
	ReferralCode string `json:"referral_code,omitempty"`
}

// ListSessions returns all active sessions for the authenticated user.
func (h *AuthHandler) ListSessions(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return
	}
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id", nil)
		return
	}
	sessions, err := h.service.ListSessions(r.Context(), userID)
	if err != nil {
		h.logger.Error("failed to list sessions", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list sessions", nil)
		return
	}
	var result []map[string]any
	for _, s := range sessions {
		result = append(result, map[string]any{
			"id":         s.ID,
			"status":     s.Status,
			"ip_address": s.IPAddress,
			"user_agent": s.UserAgent,
			"issued_at":  s.IssuedAt,
			"expires_at": s.ExpiresAt,
			"is_current": claims.ID == s.ID.String(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": result})
}

// RevokeSession revokes a specific session for the authenticated user.
func (h *AuthHandler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return
	}
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id", nil)
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.SessionID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "session_id required", nil)
		return
	}
	sessionID, err := uuid.Parse(req.SessionID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid session id", nil)
		return
	}
	if err := h.service.RevokeSession(r.Context(), userID, sessionID); err != nil {
		h.logger.Error("failed to revoke session", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to revoke session", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// RevokeAllSessions revokes all sessions except the current one.
func (h *AuthHandler) RevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return
	}
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id", nil)
		return
	}
	// Keep the current session active
	currentSessionID, _ := uuid.Parse(claims.ID)
	if err := h.service.RevokeAllSessions(r.Context(), userID, currentSessionID); err != nil {
		h.logger.Error("failed to revoke all sessions", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to revoke sessions", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "all_revoked"})
}

// ChangePassword lets an authenticated user change their own password by supplying the current one.
// POST /api/v1/auth/me/change-password
func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id in token", nil)
		return
	}
	if demoSelfServiceBlocked(claims) {
		writeError(w, http.StatusForbidden, "demo_account_restricted", demoAccountRestrictedMessage, nil)
		return
	}

	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	if req.CurrentPassword == "" || req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "current_password and new_password are required", nil)
		return
	}

	if err := h.service.ChangePassword(r.Context(), auth.ChangePasswordInput{
		UserID:          userID,
		CurrentPassword: req.CurrentPassword,
		NewPassword:     req.NewPassword,
	}); err != nil {
		h.handleError(w, r, err)
		return
	}

	// Bust the /me cache so must_change_password clears immediately on reload.
	invalidateMeCacheKeys(r.Context(), h.redis, h.redisNamespace, userID)

	writeJSON(w, http.StatusOK, map[string]string{"status": "password_changed"})
}

// otpKey returns the Redis key for a pending OTP for a user.
func (h *AuthHandler) otpKey(userID uuid.UUID) string {
	return h.redisNamespace + ":vera:otp:" + userID.String()
}

// otpTokenKey returns the Redis key for a verified OTP token.
func (h *AuthHandler) otpTokenKey(tokenHash string) string {
	return h.redisNamespace + ":vera:otp_token:" + tokenHash
}

// generateOTP returns a zero-padded 6-digit OTP string using crypto/rand.
func generateOTP() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// maxTOTPFailures wrong authenticator codes per account within totpFailureWindow lock the password
// step's code check until the window passes.
const (
	maxTOTPFailures   = 5
	totpFailureWindow = 10 * time.Minute
)

// totpFailKey is the Redis key counting wrong authenticator codes for one account (by normalised
// email, hashed so no address sits in Redis). Empty without Redis: the per-address limiter remains.
func (h *AuthHandler) totpFailKey(email string) string {
	email = strings.ToLower(strings.TrimSpace(email))
	if h.redis == nil || h.redisNamespace == "" || email == "" {
		return ""
	}
	return h.redisNamespace + ":auth:totp_fail:" + hashOTP(email)
}

func hashOTP(otp string) string {
	sum := sha256.Sum256([]byte(otp))
	return hex.EncodeToString(sum[:])
}

// SendOTP generates a 6-digit OTP for the authenticated user and publishes it
// via NATS so the notifications service delivers it by email.
// POST /api/v1/auth/otp/send
func (h *AuthHandler) SendOTP(w http.ResponseWriter, r *http.Request) {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "OTP service not configured", nil)
		return
	}

	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return
	}
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id", nil)
		return
	}

	// Same send cap as the email-code flows: 5 codes per user per 10 minutes.
	if !h.allowCodeSend(r.Context(), h.redisNamespace+":vera:otp:rate:"+userID.String()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited",
			"Too many codes requested. Please try again later.", nil)
		return
	}

	otp, err := generateOTP()
	if err != nil {
		h.logger.Error("generate otp", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to generate OTP", nil)
		return
	}

	// Store hash in Redis for 5 minutes — one OTP per user at a time.
	_ = h.redis.Set(r.Context(), h.otpKey(userID), hashOTP(otp), 5*time.Minute).Err()

	// Publish event so notifications-service sends the OTP email.
	if tenantID, _ := uuid.Parse(claims.TenantID); tenantID != uuid.Nil {
		h.service.SendOTPEmail(r.Context(), tenantID, userID, claims.Email, otp)
	}

	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

// VerifyOTP checks the submitted OTP against the stored hash.
// On success it stores a short-lived token in Redis and returns it so the
// Vera widget can pass it to marketflow-ai for ticket creation.
// POST /api/v1/auth/otp/verify
func (h *AuthHandler) VerifyOTP(w http.ResponseWriter, r *http.Request) {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "OTP service not configured", nil)
		return
	}

	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return
	}
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id", nil)
		return
	}

	var req struct {
		OTP string `json:"otp"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.OTP) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "otp is required", nil)
		return
	}

	// Atomic compare-and-consume with an attempt cap (see code_attempts.go).
	if res := h.checkCode(r.Context(), h.otpKey(userID), strings.TrimSpace(req.OTP)); res != codeOK {
		writeCodeError(w, res, "otp")
		return
	}

	// Issue a short-lived otp_token for the Vera widget to present to marketflow-ai.
	rawToken := make([]byte, 24)
	_, _ = rand.Read(rawToken)
	otpToken := hex.EncodeToString(rawToken)
	tokenPayload, _ := json.Marshal(map[string]any{
		"user_id": userID.String(),
		"email":   claims.Email,
		"roles":   claims.Roles,
	})
	_ = h.redis.Set(r.Context(), h.otpTokenKey(hashOTP(otpToken)), string(tokenPayload), 10*time.Minute).Err()

	writeJSON(w, http.StatusOK, map[string]any{
		"verified":  true,
		"otp_token": otpToken,
	})
}

// ── Pre-signup email verification (unauthenticated) ──────────────────────────
// These power the auth-ui signup wizard's "Verify Email" step. They are keyed by
// email (not user id) because the user does not exist yet. The Register handler
// requires the verified marker before creating an email/password account.

func normalizeSignupEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func (h *AuthHandler) signupOTPKey(email string) string {
	return h.redisNamespace + ":signup:otp:" + normalizeSignupEmail(email)
}

func (h *AuthHandler) signupVerifiedKey(email string) string {
	return h.redisNamespace + ":signup:verified:" + normalizeSignupEmail(email)
}

func (h *AuthHandler) signupRateKey(email string) string {
	return h.redisNamespace + ":signup:otp:rate:" + normalizeSignupEmail(email)
}

// ── Authenticated email verification (existing accounts) ─────────────────────
// Existing SSO accounts are unverified until they complete this flow, and they are
// blocked from using the platform until they do. Crucially, an account provisioned
// with a placeholder/non-real address can supply a REAL email here — once the code is
// confirmed, that verified address REPLACES the one on file (and auth.user.updated
// propagates the change to every downstream service).

func (h *AuthHandler) myUserID(r *http.Request) (uuid.UUID, bool) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		return uuid.Nil, false
	}
	id, err := uuid.Parse(claims.Subject)
	if err != nil {
		return uuid.Nil, false
	}
	return id, true
}

// myEmailOTPKey scopes the OTP to the authenticated user AND the address being claimed,
// so a code issued for one address can never verify a different one.
func (h *AuthHandler) myEmailOTPKey(userID uuid.UUID, email string) string {
	return h.redisNamespace + ":verify:otp:" + userID.String() + ":" + normalizeSignupEmail(email)
}

// SendMyEmailCode emails a verification code to the address the logged-in user wants to
// prove (their current one, or a real one replacing a placeholder).
// POST /api/v1/auth/me/email/send-code  body: {email}
func (h *AuthHandler) SendMyEmailCode(w http.ResponseWriter, r *http.Request) {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "email verification not configured", nil)
		return
	}
	userID, ok := h.myUserID(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}

	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}

	// Send with the user's real tenant + user id so notifications-api can resolve tenant
	// branding (a nil tenant makes the tenant resolver fail and strips branding).
	tenantID := uuid.Nil
	if claims, ok := authmiddleware.ClaimsFromContext(r.Context()); ok && claims != nil && claims.TenantID != "" {
		tenantID, _ = uuid.Parse(claims.TenantID)
	}
	h.sendMyEmailCode(r.Context(), w, userID, tenantID, req.Email)
}

// S2SUserPlatformOwner answers whether a user is a platform owner (admin or superuser in the
// platform tenant), the same rule token minting uses. A downstream service that signs its own
// end users in (pos-api's staff PIN) asks it so a platform admin's session there is marked the
// same way as their SSO session. Gated by INTERNAL_SERVICE_KEY.
// GET /api/v1/s2s/users/{user_id}/platform-owner
func (h *AuthHandler) S2SUserPlatformOwner(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "user_id")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"is_platform_owner": h.service.IsPlatformOwner(r.Context(), userID)})
}

// S2SSendUserEmailCode is SendMyEmailCode for callers who authenticate their own end user
// (e.g. a downstream service's terminal/PIN JWT, which auth-api has no key to verify itself)
// and forward the request S2S instead of a user-held auth-api JWT. Gated by INTERNAL_SERVICE_KEY.
// POST /api/v1/s2s/users/{user_id}/email/send-code  body: {email, tenant_id?}
func (h *AuthHandler) S2SSendUserEmailCode(w http.ResponseWriter, r *http.Request) {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "email verification not configured", nil)
		return
	}
	userID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "user_id")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
		return
	}

	var req struct {
		Email    string `json:"email"`
		TenantID string `json:"tenant_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	tenantID := uuid.Nil
	if req.TenantID != "" {
		tenantID, _ = uuid.Parse(req.TenantID)
	}
	h.sendMyEmailCode(r.Context(), w, userID, tenantID, req.Email)
}

// sendMyEmailCode is the shared implementation behind SendMyEmailCode and
// S2SSendUserEmailCode — only how userID/tenantID are resolved differs between them.
func (h *AuthHandler) sendMyEmailCode(ctx context.Context, w http.ResponseWriter, userID, tenantID uuid.UUID, rawEmail string) {
	email := normalizeSignupEmail(rawEmail)
	if email == "" || !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "invalid_request", "a valid email is required", nil)
		return
	}
	// Never let a user claim an address that belongs to someone else.
	if h.service.EmailTakenByOther(ctx, email, userID) {
		writeError(w, http.StatusConflict, "email_exists",
			"That email is already used by another account.", nil)
		return
	}

	if !h.allowCodeSend(ctx, h.redisNamespace+":verify:otp:rate:"+userID.String()) {
		writeError(w, http.StatusTooManyRequests, "rate_limited",
			"Too many verification attempts. Please try again later.", nil)
		return
	}

	otp, err := generateOTP()
	if err != nil {
		h.logger.Error("generate verify otp", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to generate code", nil)
		return
	}
	_ = h.redis.Set(ctx, h.myEmailOTPKey(userID, email), hashOTP(otp), 10*time.Minute).Err()

	// Reuses the same OTP email path as signup verification. The notifications email gate
	// always allows auth/otp templates, so an unverified user can still receive this.
	h.service.SendOTPEmail(ctx, tenantID, userID, email, otp)

	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

// VerifyMyEmailCode confirms the code and marks the account verified, replacing the
// stored email when the proven address differs (placeholder → real).
// POST /api/v1/auth/me/email/verify-code  body: {email, code}
func (h *AuthHandler) VerifyMyEmailCode(w http.ResponseWriter, r *http.Request) {
	userID, ok := h.myUserID(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	var req struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	h.verifyMyEmailCode(r.Context(), w, userID, req.Email, req.Code)
}

// S2SVerifyUserEmailCode is VerifyMyEmailCode for callers who authenticate their own end user
// and forward the request S2S instead of a user-held auth-api JWT. Gated by INTERNAL_SERVICE_KEY.
// POST /api/v1/s2s/users/{user_id}/email/verify-code  body: {email, code}
func (h *AuthHandler) S2SVerifyUserEmailCode(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "user_id")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
		return
	}
	var req struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	h.verifyMyEmailCode(r.Context(), w, userID, req.Email, req.Code)
}

// verifyMyEmailCode is the shared implementation behind VerifyMyEmailCode and
// S2SVerifyUserEmailCode — only how userID is resolved differs between them.
func (h *AuthHandler) verifyMyEmailCode(ctx context.Context, w http.ResponseWriter, userID uuid.UUID, rawEmail, rawCode string) {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "email verification not configured", nil)
		return
	}
	email := normalizeSignupEmail(rawEmail)
	code := strings.TrimSpace(rawCode)
	if email == "" || code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "email and code are required", nil)
		return
	}

	if res := h.checkCode(ctx, h.myEmailOTPKey(userID, email), code); res != codeOK {
		writeCodeError(w, res, "code")
		return
	}

	if err := h.service.VerifyAndSetUserEmail(ctx, userID, email); err != nil {
		if errors.Is(err, auth.ErrEmailAlreadyExists) {
			writeError(w, http.StatusConflict, "email_exists",
				"That email is already used by another account.", nil)
			return
		}
		h.logger.Error("verify + set user email", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not verify email", nil)
		return
	}

	// Bust the cached /me so the next call reflects verified=true immediately.
	invalidateMeCacheKeys(ctx, h.redis, h.redisNamespace, userID)

	writeJSON(w, http.StatusOK, map[string]any{"verified": true, "email": email})
}

// SendEmailCode generates and emails a 6-digit verification code for a signup.
// POST /api/v1/auth/email/send-code  body: {email, tenant_slug?}
func (h *AuthHandler) SendEmailCode(w http.ResponseWriter, r *http.Request) {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "email verification not configured", nil)
		return
	}

	var req struct {
		Email      string `json:"email"`
		TenantSlug string `json:"tenant_slug"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	email := normalizeSignupEmail(req.Email)
	if email == "" || !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "invalid_request", "a valid email is required", nil)
		return
	}

	// An already-VERIFIED account should sign in, not re-verify. But an existing
	// UNVERIFIED account (e.g. admin-provisioned) is allowed through so it can verify
	// via the banner using this same OTP flow.
	if exists, verified := h.service.EmailAccountStatus(r.Context(), email); exists && verified {
		writeError(w, http.StatusConflict, "email_exists",
			"An account with this email already exists. Please sign in.", nil)
		return
	}

	// Simple per-email rate limit: max 5 codes per 10 minutes.
	if !h.allowCodeSend(r.Context(), h.signupRateKey(email)) {
		writeError(w, http.StatusTooManyRequests, "rate_limited",
			"Too many verification attempts. Please try again later.", nil)
		return
	}

	otp, err := generateOTP()
	if err != nil {
		h.logger.Error("generate signup otp", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to generate code", nil)
		return
	}
	// Store the hash for 10 minutes — one active code per email at a time.
	_ = h.redis.Set(r.Context(), h.signupOTPKey(email), hashOTP(otp), 10*time.Minute).Err()

	// Resolve a tenant for email branding: the provided slug (when joining an
	// existing org), otherwise the platform tenant "codevertex".
	brandingSlug := strings.TrimSpace(req.TenantSlug)
	if brandingSlug == "" {
		brandingSlug = "codevertex"
	}
	tenantID := uuid.Nil
	if t, terr := h.service.GetTenantBySlug(r.Context(), brandingSlug); terr == nil && t != nil {
		tenantID = t.ID
	}
	// Use a fresh per-send UUID so notifications-api's idempotency key (keyed by
	// user_id + 5-min bucket) does not de-duplicate legitimate resends.
	h.service.SendOTPEmail(r.Context(), tenantID, uuid.New(), email, otp)

	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

// VerifyEmailCode confirms a signup verification code and marks the email verified.
// POST /api/v1/auth/email/verify-code  body: {email, code}
func (h *AuthHandler) VerifyEmailCode(w http.ResponseWriter, r *http.Request) {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "email verification not configured", nil)
		return
	}

	var req struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	email := normalizeSignupEmail(req.Email)
	code := strings.TrimSpace(req.Code)
	if email == "" || code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "email and code are required", nil)
		return
	}

	if res := h.checkCode(r.Context(), h.signupOTPKey(email), code); res != codeOK {
		writeCodeError(w, res, "code")
		return
	}

	// The code is consumed; mark the email verified for 30 minutes (long enough to
	// finish the rest of the signup wizard).
	_ = h.redis.Set(r.Context(), h.signupVerifiedKey(email), "1", 30*time.Minute).Err()

	// If the email already belongs to an account (the verify-email banner flow for an
	// existing unverified user), promote the durable users.email_verified flag now.
	if uid, _, err := h.service.MarkEmailVerifiedByEmail(r.Context(), email); err != nil {
		h.logger.Warn("verify-code: mark existing user verified", zap.Error(err))
	} else if uid != uuid.Nil {
		// Drop every cached /me of that user (keyed per token, "<ns>:auth:me:<uid>:<iat>"), or the
		// verify-email banner keeps showing after a successful verification until the cache expires.
		invalidateMeCacheKeys(r.Context(), h.redis, h.redisNamespace, uid)
	}

	writeJSON(w, http.StatusOK, map[string]any{"verified": true})
}

// SetExtraLogoutHosts adds a source of allowed logout redirect hosts (active tenant domains).
func (h *AuthHandler) SetExtraLogoutHosts(f func(context.Context) []string) { h.extraLogoutHosts = f }
