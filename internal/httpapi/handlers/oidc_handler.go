package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bengobox/auth-api/internal/config"
	"github.com/bengobox/auth-api/internal/ent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/services/oidc"
	"github.com/bengobox/auth-api/internal/token"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// platformTenantSlug is the slug of the platform/owner tenant. Members of this
// tenant holding an admin-tier role are platform owners and may sign into ANY
// tenant — mirroring how the is_platform_owner claim grants cross-tenant access
// across the other services.
const platformTenantSlug = "codevertex"

// isPlatformAdminRole reports whether roles contains an admin-tier role name.
// Deliberately narrow: holding ANY role in the platform tenant (e.g. "member",
// or a custom role like "COO") must NOT grant platform-wide access — only an
// actual admin/superuser role does. Mirrors internal/services/auth's helper of
// the same name (duplicated here to avoid a cross-package import for one guard).
func isPlatformAdminRole(roles []string) bool {
	for _, r := range roles {
		if r == "superuser" || r == "admin" {
			return true
		}
	}
	return false
}

// RolesPermissionsProvider returns roles and canonical permission codes for a user (for JWT claims).
type RolesPermissionsProvider interface {
	GetUserRolesAndPermissions(ctx context.Context, userID uuid.UUID) (roles []string, permissions []string, err error)
	GetUserRolesAndPermissionsForTenant(ctx context.Context, userID, tenantID uuid.UUID) (roles []string, permissions []string, err error)
}

// SubscriptionEnricher populates subscription claims (plan, status, features, limits)
// on a token input so OIDC-issued access tokens carry the same entitlements as the
// REST login/refresh flow. Implemented by auth.Service. Fail-open by contract.
type SubscriptionEnricher interface {
	EnrichAccessTokenInput(ctx context.Context, tenantID uuid.UUID, in *token.AccessTokenInput)
}

// SelfServiceJoiner adds a signed-in person to a tenant with the client's self-signup role
// (customer, rider applicant, learner) when the client is customer-facing. Implemented by
// auth.Service; the same rule the password login applies.
type SelfServiceJoiner interface {
	JoinAsSelfServiceMember(ctx context.Context, userID uuid.UUID, tenantSlug, clientID string) (bool, error)
}

// MFAStepUpPolicy applies the MFA policy to an authorization request and a code exchange: a
// member the policy covers must come from a session that proved a second factor. Implemented by
// auth.Service.
type MFAStepUpPolicy interface {
	OIDCStepUpFor(ctx context.Context, userID uuid.UUID, tenantID *uuid.UUID, amr []string) auth.OIDCStepUp
	OIDCStepUpForSlug(ctx context.Context, userID uuid.UUID, tenantSlug string, amr []string) auth.OIDCStepUp
}

// OIDCHandler serves OIDC discovery and grant endpoints.
type OIDCHandler struct {
	cfg         *config.Config
	oidc        *oidc.Service
	auth        *authmiddleware.Auth
	tokenSvc    *token.Service
	rolesPerms  RolesPermissionsProvider // optional: for permissions in access token
	subEnricher SubscriptionEnricher     // optional: for subscription claims in access token
	joiner      SelfServiceJoiner        // optional: customer-facing apps join people as customers
	mfa         MFAStepUpPolicy          // optional: the MFA policy (nil leaves it unapplied, tests only)
	apps        *ent.Client              // optional: enables the client_credentials grant (SetAppStore)
	logger      *zap.Logger
}

// NewOIDCHandler constructs a handler.
func NewOIDCHandler(cfg *config.Config, svc *oidc.Service, auth *authmiddleware.Auth, tokenSvc *token.Service, logger *zap.Logger) *OIDCHandler {
	return &OIDCHandler{
		cfg:      cfg,
		oidc:     svc,
		auth:     auth,
		tokenSvc: tokenSvc,
		logger:   logger,
	}
}

// NewOIDCHandlerWithRolesPermissions constructs a handler with optional provider for JWT permissions.
func NewOIDCHandlerWithRolesPermissions(cfg *config.Config, svc *oidc.Service, auth *authmiddleware.Auth, tokenSvc *token.Service, rolesPerms RolesPermissionsProvider, logger *zap.Logger) *OIDCHandler {
	h := &OIDCHandler{
		cfg:        cfg,
		oidc:       svc,
		auth:       auth,
		tokenSvc:   tokenSvc,
		rolesPerms: rolesPerms,
		logger:     logger,
	}
	// The provider passed in (auth.Service) also enriches subscription claims;
	// reuse it so OIDC-issued tokens carry entitlements like the REST flow.
	if enr, ok := rolesPerms.(SubscriptionEnricher); ok {
		h.subEnricher = enr
	}
	if j, ok := rolesPerms.(SelfServiceJoiner); ok {
		h.joiner = j
	}
	if m, ok := rolesPerms.(MFAStepUpPolicy); ok {
		h.mfa = m
	}
	return h
}

// mfaRedirectReason is the sign-in page's reason for a step-up: mfa_required when the account has
// an authenticator the session never proved (sign in again and enter the code), mfa_setup when it
// has none yet (set one up first: asking for a code it cannot have was a dead end, and a social
// sign-in that landed in a tenant without the rule looped back here every time).
func mfaRedirectReason(step auth.OIDCStepUp) string {
	if step == auth.OIDCStepUpEnroll {
		return "mfa_setup"
	}
	return "mfa_required"
}

// redirectForMFA sends a person whose session did not prove the second factor the tenant's
// policy asks for back to sign-in, keeping this authorize request as return_to. The sign-in then
// asks for the authenticator code, or opens the authenticator setup when there is none. A silent
// probe (prompt=none) gets interaction_required at the client instead.
func (h *OIDCHandler) redirectForMFA(w http.ResponseWriter, r *http.Request, client *ent.OAuthClient, redirectURI, tenant string, step auth.OIDCStepUp) {
	if r.URL.Query().Get("prompt") == "none" {
		u, err := url.Parse(redirectURI)
		if err != nil || !h.oidc.ValidateRedirect(client, redirectURI) {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid redirect_uri", nil)
			return
		}
		uq := u.Query()
		uq.Set("error", "interaction_required")
		if state := r.URL.Query().Get("state"); state != "" {
			uq.Set("state", state)
		}
		u.RawQuery = uq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	u, _ := url.Parse(h.cfg.App.AuthUIURL + "/login")
	uq := u.Query()
	uq.Set("return_to", h.cfg.Token.Issuer+r.URL.RequestURI())
	if tenant != "" {
		uq.Set("tenant", tenant)
	}
	uq.Set("reason", mfaRedirectReason(step))
	u.RawQuery = uq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// WellKnownConfig returns OIDC discovery document.
func (h *OIDCHandler) WellKnownConfig(w http.ResponseWriter, r *http.Request) {
	issuer := h.cfg.Token.Issuer
	j := map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/api/v1/authorize",
		"token_endpoint":                        issuer + "/api/v1/token",
		"jwks_uri":                              issuer + "/api/v1/.well-known/jwks.json",
		"userinfo_endpoint":                     issuer + "/api/v1/userinfo",
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access"},
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token", GrantClientCredentials},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"code_challenge_methods_supported":      []string{"S256"},
	}
	writeJSON(w, http.StatusOK, j)
}

// JWKS returns JWKS set.
func (h *OIDCHandler) JWKS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, h.tokenSvc.JWKS())
}

// Authorize implements the Authorization Code + PKCE flow.
func (h *OIDCHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		// Silent-auth probe (OIDC prompt=none): the client is asking "is there an
		// SSO session?" without wanting a login screen. No session → bounce straight
		// back to the redirect_uri with error=login_required so the client can fall
		// back to its own login UX (e.g. inventory-ui's PIN page) instead of
		// stranding a kiosk user on the accounts login form.
		if r.URL.Query().Get("prompt") == "none" {
			redirectURI := r.URL.Query().Get("redirect_uri")
			client, err := h.oidc.ClientByID(r.Context(), r.URL.Query().Get("client_id"))
			if err != nil || !h.oidc.ValidateRedirect(client, redirectURI) {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid client or redirect for silent auth", nil)
				return
			}
			u, err := url.Parse(redirectURI)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_request", "invalid redirect_uri", nil)
				return
			}
			uq := u.Query()
			uq.Set("error", "login_required")
			if state := r.URL.Query().Get("state"); state != "" {
				uq.Set("state", state)
			}
			u.RawQuery = uq.Encode()
			http.Redirect(w, r, u.String(), http.StatusFound)
			return
		}

		// Unauthenticated: send the user to the Auth UI. A "sign-up" hint
		// (prompt=create or screen_hint=signup) routes new users to the signup
		// wizard instead of login; the originating service's full authorize URL
		// rides along as return_to so the flow lands back on its /auth/callback
		// (with the PKCE verifier it stored) after signup → login completes.
		dest := "/login"
		if hint := r.URL.Query().Get("prompt"); hint == "create" || hint == "signup" {
			dest = "/signup"
		}
		if hint := r.URL.Query().Get("screen_hint"); hint == "signup" || hint == "create" {
			dest = "/signup"
		}
		loginURL := h.cfg.App.AuthUIURL + dest

		// Preserve the original authorize request as return_to
		fullAuthorizeURL := h.cfg.Token.Issuer + r.URL.RequestURI()

		u, _ := url.Parse(loginURL)
		uq := u.Query()
		uq.Set("return_to", fullAuthorizeURL)

		// Propagate tenant slug only when the client provided one. Never invent a
		// default here: forcing e.g. codevertex-demo made every real user's login
		// resolve against a tenant they don't belong to (tenant_mismatch at the door).
		// With no tenant, login resolves the user's primary tenant.
		if tenant := r.URL.Query().Get("tenant"); tenant != "" {
			uq.Set("tenant", tenant)
		}
		// A platform owner's business invite rides along to the sign-up page (business_invite.go),
		// which sends it with the registration. It is checked there, never trusted here.
		if inv := r.URL.Query().Get("invite"); inv != "" && dest == "/signup" && len(inv) <= 2048 {
			uq.Set("invite", inv)
		}
		// A gift a friend link's code rides along the same way; Register keeps only a valid one.
		if ref := auth.NormalizeReferralCode(r.URL.Query().Get("ref")); ref != "" && dest == "/signup" {
			uq.Set("ref", ref)
		}

		u.RawQuery = uq.Encode()

		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	scope := q.Get("scope")
	state := q.Get("state")
	nonce := q.Get("nonce")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	if clientID == "" || redirectURI == "" || codeChallenge == "" || !strings.EqualFold(codeChallengeMethod, "S256") {
		writeError(w, http.StatusBadRequest, "invalid_request", "missing or invalid parameters", nil)
		return
	}
	client, err := h.oidc.ClientByID(r.Context(), clientID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_client", "client not found", nil)
		return
	}
	if !h.oidc.ValidateRedirect(client, redirectURI) {
		writeError(w, http.StatusBadRequest, "invalid_redirect", "redirect not allowed", nil)
		return
	}
	// Validate that user is a member of the requested tenant.
	// Platform owners bypass this — they may authorize against any tenant.
	tenantFromURL := q.Get("tenant")
	if tenantFromURL != "" && !claims.IsPlatformOwner {
		userID := parseUUID(claims.Subject)
		memberships, err := h.oidc.GetUserMemberships(r.Context(), userID)
		if err != nil {
			reqID := middleware.GetReqID(r.Context())
			h.logger.Error("failed to fetch user memberships", zap.String("request_id", reqID), zap.Error(err))
			writeError(w, http.StatusInternalServerError, "server_error", "failed to verify tenant membership", map[string]any{"request_id": reqID})
			return
		}
		isMember := false
		for _, m := range memberships {
			// Membership in the platform tenant grants cross-tenant access, exactly
			// like the /token endpoint. The is_platform_owner claim alone is not
			// enough: it is only stamped on sessions minted IN the codevertex
			// context, so a platform owner whose session was created against
			// another tenant would otherwise be denied here.
			if m.TenantSlug == tenantFromURL || (m.TenantSlug == platformTenantSlug && isPlatformAdminRole(m.Roles)) {
				isMember = true
				break
			}
		}
		// A customer-facing app (ordering, rider, Digitika) makes the signed-in person a
		// customer of the tenant they are ordering from, instead of the organisation picker.
		if !isMember && h.joiner != nil {
			if joined, jErr := h.joiner.JoinAsSelfServiceMember(r.Context(), userID, tenantFromURL, clientID); jErr == nil && joined {
				isMember = true
			} else if jErr != nil {
				h.logger.Warn("self-service join on authorize failed", zap.String("user_id", claims.Subject), zap.Error(jErr))
			}
		}
		if !isMember {
			h.logger.Warn("user not a member of requested tenant",
				zap.String("user_id", claims.Subject),
				zap.String("tenant", tenantFromURL))
			// Send the user to the auth-ui organisation picker instead of bouncing
			// access_denied back to the client callback (a dead-end the service UIs
			// cannot recover from). The picker lists the orgs the user belongs to
			// and re-enters this authorize flow with the tenant slug rewritten.
			picker, err := url.Parse(h.cfg.App.AuthUIURL + "/select-organisation")
			if err == nil {
				pq := picker.Query()
				pq.Set("return_to", h.cfg.Token.Issuer+r.URL.RequestURI())
				pq.Set("tenant", tenantFromURL)
				picker.RawQuery = pq.Encode()
				http.Redirect(w, r, picker.String(), http.StatusFound)
				return
			}
			writeError(w, http.StatusForbidden, "access_denied", "You are not a member of the requested tenant", nil)
			return
		}
	}

	// A member the tenant's MFA policy covers needs a session that proved a second factor. The
	// code exchange checks again, so a code minted before a policy change is refused there too.
	if h.mfa != nil {
		if step := h.mfa.OIDCStepUpForSlug(r.Context(), parseUUID(claims.Subject), tenantFromURL, claims.AMR); step != auth.OIDCStepUpNone {
			h.redirectForMFA(w, r, client, redirectURI, tenantFromURL, step)
			return
		}
	}

	// Generate code (include tenant from authorize URL so token exchange can prefer it, and the
	// session's amr so the token carries what the sign-in proved)
	codePlain := randomOIDCString(32)
	_, err = h.oidc.CreateAuthorizationCode(
		r.Context(),
		parseUUID(claims.Subject),
		clientID,
		redirectURI,
		scope,
		nonce,
		codePlain,
		codeChallenge,
		codeChallengeMethod,
		tenantFromURL,
		claims.AMR,
	)
	if err != nil {
		reqID := middleware.GetReqID(r.Context())
		h.logger.Error("create auth code failed", zap.String("request_id", reqID), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to create code", map[string]any{"request_id": reqID})
		return
	}
	// Redirect back with code and state
	u, _ := url.Parse(redirectURI)
	params := u.Query()
	params.Set("code", codePlain)
	if state != "" {
		params.Set("state", state)
	}
	u.RawQuery = params.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// Token exchanges authorization codes for token pairs.
func (h *OIDCHandler) Token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid form", nil)
		return
	}
	if r.FormValue("grant_type") == GrantClientCredentials {
		h.clientCredentialsToken(w, r)
		return
	}
	code := r.FormValue("code")
	redirectURI := r.FormValue("redirect_uri")
	clientID := r.FormValue("client_id")
	codeVerifier := r.FormValue("code_verifier")
	// client_secret_basic (advertised in .well-known) takes precedence; also accept
	// a plain client_secret form value for simpler/legacy clients.
	clientSecret := r.FormValue("client_secret")
	if basicID, basicSecret, ok := r.BasicAuth(); ok {
		if clientID == "" {
			clientID = basicID
		}
		clientSecret = basicSecret
	}
	if code == "" || redirectURI == "" || clientID == "" || codeVerifier == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "missing parameters", nil)
		return
	}

	userEntity, client, authCode, err := h.oidc.ExchangeCode(r.Context(), code, clientID, redirectURI, codeVerifier, clientSecret)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_grant", err.Error(), nil)
		return
	}

	scopes := userTokenScopes(authCode.Scope)

	// Fetch user memberships for enriched tokens
	memberships, _ := h.oidc.GetUserMemberships(r.Context(), userEntity.ID)
	var roles []string
	var tenantID *uuid.UUID
	var tenantSlug string
	// Platform owners (members of the platform tenant holding an admin-tier role)
	// may obtain a token scoped to ANY tenant — the same cross-tenant access the
	// is_platform_owner claim grants in pos-api / treasury / inventory.
	isPlatformOwner := false
	for _, m := range memberships {
		if m.TenantSlug == platformTenantSlug && isPlatformAdminRole(m.Roles) {
			isPlatformOwner = true
			break
		}
	}
	// Resolve the requested tenant and use ONLY that membership's roles — roles
	// must not be unioned across every tenant the user belongs to, or a role held
	// in tenant B (e.g. "admin") would leak into a token scoped to tenant A.
	requestedSlug, _ := authCode.Metadata["tenant_slug"].(string)
	for _, m := range memberships {
		if requestedSlug != "" && m.TenantSlug == requestedSlug {
			tid := m.TenantID
			tenantID = &tid
			tenantSlug = m.TenantSlug
			roles = m.Roles
			break
		}
	}
	// Platform owner signing into a tenant they are not a member of: resolve that
	// tenant directly so the token is scoped to it (e.g. cross-tenant POS support).
	if requestedSlug != "" && tenantID == nil && isPlatformOwner {
		if t, err := h.oidc.TenantBySlug(r.Context(), requestedSlug); err == nil && t != nil {
			tid := t.ID
			tenantID = &tid
			tenantSlug = t.Slug
		} else {
			h.logger.Warn("platform owner requested unknown tenant",
				zap.String("user_id", userEntity.ID.String()),
				zap.String("requested_tenant", requestedSlug),
				zap.Error(err))
		}
	}
	// If a specific tenant was requested but the user is neither a member nor a
	// platform owner (or the tenant doesn't exist), reject the token exchange.
	if requestedSlug != "" && tenantID == nil {
		h.logger.Warn("token exchange denied: user not a member of requested tenant",
			zap.String("user_id", userEntity.ID.String()),
			zap.String("requested_tenant", requestedSlug))
		writeError(w, http.StatusForbidden, "access_denied", "user is not a member of the requested tenant", nil)
		return
	}
	// Fallback: first or primary membership when no specific tenant was requested
	if tenantID == nil {
		for _, m := range memberships {
			if tenantID == nil || (userEntity.PrimaryTenantID != "" && m.TenantID.String() == userEntity.PrimaryTenantID) {
				tid := m.TenantID
				tenantID = &tid
				tenantSlug = m.TenantSlug
				roles = m.Roles
			}
		}
	}

	// The token carries what the single sign-on session proved, never more. A covered member from
	// a session without the second factor gets nothing (with an authenticator) or an enrolment-only
	// token (without one).
	amr := oidc.CodeAMR(authCode)
	enrollmentOnly := false
	if h.mfa != nil {
		switch h.mfa.OIDCStepUpFor(r.Context(), userEntity.ID, tenantID, amr) {
		case auth.OIDCStepUpSignIn:
			writeError(w, http.StatusBadRequest, "invalid_grant", "this organisation asks for an authenticator code: sign in again", nil)
			return
		case auth.OIDCStepUpEnroll:
			enrollmentOnly = true
		}
	}

	// Create session when offline_access is requested (enables refresh tokens)
	var sessionID uuid.UUID
	var refreshToken string
	if hasScope(scopes, "offline_access") {
		// The session keeps the tenant this token is for, so a refresh never switches tenant.
		session, sessErr := h.oidc.CreateSession(r.Context(), userEntity.ID, tenantID, clientID, r.RemoteAddr, r.UserAgent(),
			auth.SessionFactorsMetadata(amr, enrollmentOnly))
		if sessErr != nil {
			h.logger.Error("create oidc session failed", zap.Error(sessErr))
			writeError(w, http.StatusInternalServerError, "server_error", "session creation failed", nil)
			return
		}
		if session.LimitError != nil {
			h.logger.Warn("oidc session limit not applied", zap.Error(session.LimitError))
		}
		sessionID = session.SessionID
		refreshToken = session.RefreshToken
	} else {
		sessionID = uuid.New()
	}

	// Permissions are scoped to the resolved tenant, not unioned across every
	// tenant the user belongs to — otherwise a permission granted by a role
	// held in an unrelated tenant would leak into a token scoped to this one.
	var permissions []string
	if h.rolesPerms != nil {
		if tenantID != nil {
			_, permissions, _ = h.rolesPerms.GetUserRolesAndPermissionsForTenant(r.Context(), userEntity.ID, *tenantID)
		} else {
			_, permissions, _ = h.rolesPerms.GetUserRolesAndPermissions(r.Context(), userEntity.ID)
		}
	}

	// Mint access token with roles, permissions, and tenant info
	tokenInput := token.AccessTokenInput{
		UserID:          userEntity.ID,
		TenantID:        tenantID,
		TenantSlug:      tenantSlug,
		SessionID:       sessionID,
		Email:           userEntity.Email,
		EmailVerified:   userEntity.EmailVerified,
		Scopes:          scopes,
		Roles:           roles,
		Permissions:     permissions,
		IsPlatformOwner: isPlatformOwner,
		IsDemo:          tenantSlug == "codevertex-demo",
		Audience:        []string{client.ClientID, h.cfg.Token.Audience},
		AMR:             amr,
		// An enrolment-only token is stripped to identity when minted (token.AccessTokenInput).
		MFAEnrollmentRequired: enrollmentOnly,
	}
	// Enrich with subscription claims so OIDC-issued tokens gate features identically
	// to the REST login/refresh flow (fail-open). Without this, services that read
	// SubscriptionFeatures from the JWT (e.g. inventory-api RequireFeature) reject
	// entitled tenants with feature_not_available.
	if tenantID != nil && h.subEnricher != nil && !enrollmentOnly {
		h.subEnricher.EnrichAccessTokenInput(r.Context(), *tenantID, &tokenInput)
	}
	// Same exemption rule as the REST login/refresh flow: OIDC tokens never carried sub_exempt,
	// so a platform tenant member who is not a platform owner was refused by service gates.
	if tenantSlug != "" && !enrollmentOnly && !tokenInput.SubscriptionExempt {
		if t, err := h.oidc.TenantBySlug(r.Context(), tenantSlug); err == nil {
			tokenInput.SubscriptionExempt = auth.TenantSubscriptionExempt(t)
		}
	}
	access, accessExp, err := h.tokenSvc.MintAccessToken(tokenInput)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "mint access token failed", nil)
		return
	}

	// Build enriched ID token
	now := time.Now().UTC()
	idClaims := map[string]any{
		"iss":            h.cfg.Token.Issuer,
		"aud":            client.ClientID,
		"sub":            userEntity.ID.String(),
		"email":          userEntity.Email,
		"email_verified": userEntity.EmailVerified,
		"nonce":          authCode.Nonce,
		"iat":            now.Unix(),
		"exp":            now.Add(5 * time.Minute).Unix(),
		"name":           firstProfileString(userEntity.Profile, "name"),
		"phone":          firstProfileString(userEntity.Profile, "phone"),
		"roles":          roles,
	}
	if tenantID != nil {
		idClaims["tenant_id"] = tenantID.String()
		idClaims["tenant_slug"] = tenantSlug
	}
	if len(amr) > 0 {
		idClaims["amr"] = amr
	}
	if enrollmentOnly {
		idClaims["roles"] = []string{}
		idClaims["mfa_enrollment_required"] = true
		memberships = nil
	}
	if len(memberships) > 0 {
		tenants := make([]map[string]any, 0, len(memberships))
		for _, m := range memberships {
			tenants = append(tenants, map[string]any{
				"id":    m.TenantID.String(),
				"slug":  m.TenantSlug,
				"name":  m.TenantName,
				"roles": m.Roles,
			})
		}
		idClaims["tenants"] = tenants
	}

	idToken, err := h.tokenSvc.SignJWT(idClaims)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "mint id token failed", nil)
		return
	}

	resp := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(time.Until(accessExp).Seconds()),
		"id_token":     idToken,
	}
	if refreshToken != "" {
		resp["refresh_token"] = refreshToken
	}
	writeJSON(w, http.StatusOK, resp)
}

// UserInfo returns standard OIDC claims for the current user, including tenant and role data.
func (h *OIDCHandler) UserInfo(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return
	}
	userID := parseUUID(claims.Subject)
	u, err := h.oidc.GetUserByID(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "user not found", nil)
		return
	}
	writeJSON(w, http.StatusOK, h.oidc.UserInfoPayloadFull(r.Context(), u))
}

// helpers

func scopesFromString(s string) []string {
	var out []string
	for _, p := range strings.Fields(s) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hasScope(scopes []string, target string) bool {
	for _, s := range scopes {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func firstProfileString(profile map[string]any, key string) string {
	if profile == nil {
		return ""
	}
	if v, ok := profile[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func randomOIDCString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return uuid.New().String()
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func parseUUID(s string) uuid.UUID {
	id, _ := uuid.Parse(s)
	return id
}

// userTokenScopes turns a requested scope string into the scopes a sign-in (user) token may
// carry: the reserved platform scopes (admin, auth.admin, the internal service scope) are
// dropped, whatever the caller asked for. The admin gates trust those scopes as platform
// authority, so only API keys and platform apps may hold them (security audit 2026-11-10, C2).
func userTokenScopes(s string) []string {
	return userTokenScopesFromList(scopesFromString(s))
}

// userTokenScopesFromList is userTokenScopes for a scope list (case-insensitive).
func userTokenScopesFromList(in []string) []string {
	var out []string
	for _, sc := range in {
		if reservedPlatformScopes[strings.ToLower(sc)] {
			continue
		}
		out = append(out, sc)
	}
	return out
}
