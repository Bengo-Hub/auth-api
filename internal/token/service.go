package token

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/bengobox/auth-api/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// ScopeEquityPortal marks a narrowly-scoped, password-less equity-holder portal
// token. It is deliberately NOT a session token: middleware.RequireAuth/TryAuth
// reject any token carrying this scope, so it only works on the explicit
// /equity-portal/* routes gated by handlers.EquityPortalAuth. Without that
// rejection a portal link (mintable for any holder id, valid for hours) would
// double as a full session credential on every RequireAuth-protected route.
const ScopeEquityPortal = "equity_portal"

// AudienceEquityPortal is the JWT audience stamped on portal tokens so that any
// downstream consumer validating `aud` also refuses them as session tokens.
const AudienceEquityPortal = "equity-portal"

// AudienceMFAEnrollment is the only audience of an enrolment-only token (MFAEnrollmentRequired):
// a resource server that checks `aud` refuses it outright, and auth-api's own middleware lets it
// reach only the authenticator setup routes.
const AudienceMFAEnrollment = "mfa-enrollment"

// Claims represents the JWT registered claims plus auth specific metadata.
type Claims struct {
	SessionID   string   `json:"sid"`
	TenantID    string   `json:"tenant_id,omitempty"`
	TenantSlug  string   `json:"tenant_slug,omitempty"`
	Scope       []string `json:"scope,omitempty"`
	Roles       []string `json:"roles,omitempty"`       // User roles from TenantMembership (e.g., "superuser", "admin", "member")
	Permissions []string `json:"permissions,omitempty"` // Canonical permission codes for RBAC (e.g., "catalog:view", "orders:read")
	Email       string   `json:"email,omitempty"`
	// EmailVerified lets any downstream service gate access until the user has verified
	// their email (existing accounts are unverified until they complete the OTP flow).
	EmailVerified   bool `json:"email_verified,omitempty"`
	IsPlatformOwner bool `json:"is_platform_owner,omitempty"`
	// AccountType is "system" for a platform-management account (internal/memberkind), which keeps
	// its roles and logins but is never an employee or staff member of any tenant. Absent for a
	// normal person.
	AccountType string `json:"account_type,omitempty"`

	// Outlet / branch context — set after the user selects an outlet at login.
	// Single-outlet tenants get this populated automatically; multi-outlet tenants
	// go through the select-outlet flow before receiving a JWT with these claims.
	OutletID      string `json:"outlet_id,omitempty"`
	OutletCode    string `json:"outlet_code,omitempty"`
	OutletUseCase string `json:"outlet_use_case,omitempty"`
	IsHQUser      bool   `json:"is_hq_user,omitempty"`

	// Subscription claims (enriched from subscription-service)
	SubscriptionPlan     string         `json:"sub_plan,omitempty"`              // Plan code (STARTER, GROWTH, PROFESSIONAL)
	SubscriptionStatus   string         `json:"sub_status,omitempty"`            // Status (ACTIVE, TRIAL, EXPIRED, etc.)
	SubscriptionFeatures []string       `json:"subscription_features,omitempty"` // Feature codes enabled for this plan (must match authclient Claims field)
	SubscriptionLimits   map[string]int `json:"sub_limits,omitempty"`            // Plan limits (max_outlets, max_riders, etc.)
	SubscriptionExpires  *int64         `json:"sub_expires,omitempty"`           // Current period end as Unix timestamp
	SubscriptionTier     int            `json:"sub_tier,omitempty"`              // Resolved plan tier rank (must match authclient Claims field); for backend tier-aware gating
	// ActiveProducts is the product_code of every currently-active per-product subscription
	// line (must match authclient Claims field) — lets the app-switcher show only activated
	// apps without a per-page-load network call.
	ActiveProducts []string `json:"active_products,omitempty"`
	// ActiveServiceTags is the set of service_tags (ordering/pos/inventory/treasury/logistics/
	// erp/marketflow/...) the tenant currently has ANY entitlement in (must match authclient
	// Claims field) — lets RequireServiceAccess block a whole module the tenant's plan never
	// included at all, distinct from a specific feature lock within a module they do have.
	ActiveServiceTags []string `json:"active_service_tags,omitempty"`
	// UserServices is the services this member gets in this tenant (auth-api access package; must
	// match authclient Claims field): ["*"] for every service. Absent when it could not be decided,
	// which services treat as "not restricted".
	UserServices []string `json:"user_services,omitempty"`
	// OutletIDs is the outlets a manager is limited to (must match authclient Claims field). Absent
	// means the existing rules decide.
	OutletIDs []string `json:"outlet_ids,omitempty"`

	// Billing model and demo flags
	BillingMode  string `json:"billing_mode,omitempty"`      // "service_charge" bypasses subscription gating
	IsDemo       bool   `json:"is_demo,omitempty"`           // true for demo tenant/users
	AllowOverage bool   `json:"sub_allow_overage,omitempty"` // tenant opted in to pay-as-you-go extra usage
	// SubscriptionExempt = platform-granted per-tenant exemption (auth-api Tenant.subscription_exempt).
	// Mirrors the shared-auth-client Claims field; bypasses ALL subscription gating downstream.
	SubscriptionExempt bool `json:"sub_exempt,omitempty"`

	// SupportFeeStatus/SupportFeeDueAt (must match authclient Claims field) drive
	// RequireSupportFeeCurrentForMutations for a perpetual/one-time-license tenant's annual
	// support-fee obligation — an axis independent of SubscriptionStatus/SubscriptionExpires.
	// Absent/nil = no support-fee obligation at all, the gate always passes.
	SupportFeeStatus string `json:"support_fee_status,omitempty"`
	SupportFeeDueAt  *int64 `json:"support_fee_due_at,omitempty"`

	// AMR lists how the session behind this token was authenticated (RFC 8176 values): pwd,
	// otp (phone or email code), fed (social provider), hwk (passkey), pin, totp (authenticator
	// app code), and mfa once a second factor was verified. Refresh keeps the session's list.
	AMR []string `json:"amr,omitempty"`
	// MFAEnrollmentRequired marks an enrolment-only token: the sign-in is covered by an MFA policy
	// and the account has no authenticator yet. It carries no roles, permissions or services.
	MFAEnrollmentRequired bool `json:"mfa_enrollment_required,omitempty"`

	jwt.RegisteredClaims
}

// HasAMR reports whether the token's sign-in used the given method.
func (c *Claims) HasAMR(method string) bool {
	if c == nil {
		return false
	}
	for _, m := range c.AMR {
		if m == method {
			return true
		}
	}
	return false
}

// HasScope reports whether the token carries the given scope.
func (c *Claims) HasScope(scope string) bool {
	if c == nil {
		return false
	}
	for _, s := range c.Scope {
		if s == scope {
			return true
		}
	}
	return false
}

// IsEquityPortalOnly reports whether these claims come from an equity-holder
// portal link rather than an interactive login. Such tokens must never be
// accepted as a general session (see ScopeEquityPortal).
func (c *Claims) IsEquityPortalOnly() bool {
	return c.HasScope(ScopeEquityPortal)
}

// AccessTokenInput defines metadata for token minting.
type AccessTokenInput struct {
	UserID     uuid.UUID
	TenantID   *uuid.UUID
	TenantSlug string
	SessionID  uuid.UUID
	Email      string
	// EmailVerified mirrors users.email_verified. Carried in the JWT so every service
	// (and PIN-issued terminal tokens) can require verification before granting access.
	EmailVerified   bool
	Scopes          []string
	Roles           []string // User roles from TenantMembership
	Permissions     []string // Canonical permission codes (e.g., catalog:view, orders:read)
	IsPlatformOwner bool
	// AccountType is the account_type claim (see Claims.AccountType): "system" or empty.
	AccountType string
	Audience    []string

	// Outlet / branch context (optional — populated after outlet selection)
	OutletID      string
	OutletCode    string
	OutletUseCase string
	IsHQUser      bool

	// Subscription data (optional, from subscription-service)
	SubscriptionPlan     string
	SubscriptionStatus   string
	SubscriptionFeatures []string
	SubscriptionLimits   map[string]int
	SubscriptionExpires  *time.Time
	SubscriptionTier     int
	ActiveProducts       []string
	ActiveServiceTags    []string
	UserServices         []string // the member's services (see Claims.UserServices); nil = unknown
	OutletIDs            []string // the outlets a manager is limited to (see Claims.OutletIDs)

	// Billing model and demo flags
	BillingMode        string // "service_charge" bypasses subscription gating
	IsDemo             bool   // true for demo tenant/users
	AllowOverage       bool   // tenant opted in to pay-as-you-go extra usage
	SubscriptionExempt bool   // platform-granted per-tenant subscription exemption

	// Support-fee data (optional, from subscription-service — perpetual/one-time-license
	// tenants only). Empty/nil = tenant has no support-fee obligation at all.
	SupportFeeStatus string
	SupportFeeDueAt  *time.Time

	// AMR is the session's authentication methods (see Claims.AMR).
	AMR []string
	// MFAEnrollmentRequired mints an enrolment-only token (see Claims.MFAEnrollmentRequired).
	MFAEnrollmentRequired bool
}

// enrollmentOnly keeps only what the authenticator setup screens need: who the person is, the
// session, the tenant they signed in to and the demo flag. Everything a resource server could
// grant on (roles, permissions, services, outlets, plan and platform-owner status) is dropped,
// and the audience is AudienceMFAEnrollment alone.
func (in AccessTokenInput) enrollmentOnly() AccessTokenInput {
	return AccessTokenInput{
		UserID:                in.UserID,
		TenantID:              in.TenantID,
		TenantSlug:            in.TenantSlug,
		SessionID:             in.SessionID,
		Email:                 in.Email,
		EmailVerified:         in.EmailVerified,
		Scopes:                in.Scopes,
		IsDemo:                in.IsDemo,
		AMR:                   in.AMR,
		MFAEnrollmentRequired: true,
		Audience:              []string{AudienceMFAEnrollment},
	}
}

// Service handles JWT minting and verification.
type Service struct {
	cfg        config.TokenConfig
	privateKey *rsa.PrivateKey
	publicKey  *rsa.PublicKey
	parser     *jwt.Parser
	keyID      string
}

// NewService loads signing material and returns a token service.
func NewService(cfg config.TokenConfig) (*Service, error) {
	priv, err := loadPrivateKey(cfg.PrivateKeyPath)
	if err != nil {
		return nil, err
	}
	pub, err := loadPublicKey(cfg.PublicKeyPath)
	if err != nil {
		return nil, err
	}
	return &Service{
		cfg:        cfg,
		privateKey: priv,
		publicKey:  pub,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		),
		keyID: computeKeyID(pub),
	}, nil
}

// ReloadFromFiles reloads key material from disk and updates key id.
func (s *Service) ReloadFromFiles() error {
	priv, err := loadPrivateKey(s.cfg.PrivateKeyPath)
	if err != nil {
		return err
	}
	pub, err := loadPublicKey(s.cfg.PublicKeyPath)
	if err != nil {
		return err
	}
	s.privateKey = priv
	s.publicKey = pub
	s.keyID = computeKeyID(pub)
	return nil
}

// MintAccessToken generates a signed JWT representing the authenticated user.
func (s *Service) MintAccessToken(input AccessTokenInput) (string, time.Time, error) {
	if input.MFAEnrollmentRequired {
		// Enforced here as well as by the callers, so no path can mint an enrolment token that grants.
		input = input.enrollmentOnly()
	}
	now := time.Now().UTC()
	exp := now.Add(s.cfg.AccessTokenTTL)
	jti := uuid.NewString()

	claims := &Claims{
		SessionID:       input.SessionID.String(),
		Scope:           input.Scopes,
		Roles:           input.Roles,
		Permissions:     input.Permissions,
		Email:           input.Email,
		EmailVerified:   input.EmailVerified,
		IsPlatformOwner: input.IsPlatformOwner,
		AccountType:     input.AccountType,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    s.cfg.Issuer,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			Subject:   input.UserID.String(),
			ID:        jti,
			Audience:  jwt.ClaimStrings{s.cfg.Audience},
		},
	}
	if input.TenantID != nil {
		claims.TenantID = input.TenantID.String()
	}
	if input.TenantSlug != "" {
		claims.TenantSlug = input.TenantSlug
	}
	if len(input.Audience) > 0 {
		claims.RegisteredClaims.Audience = jwt.ClaimStrings(input.Audience)
	}
	if input.OutletID != "" {
		claims.OutletID = input.OutletID
		claims.OutletCode = input.OutletCode
		claims.OutletUseCase = input.OutletUseCase
		claims.IsHQUser = input.IsHQUser
	}

	// Add subscription claims if available
	if input.UserServices != nil {
		claims.UserServices = input.UserServices
	}
	claims.OutletIDs = input.OutletIDs
	if input.SubscriptionPlan != "" {
		claims.SubscriptionPlan = input.SubscriptionPlan
		claims.SubscriptionStatus = input.SubscriptionStatus
		claims.SubscriptionFeatures = input.SubscriptionFeatures
		claims.SubscriptionLimits = input.SubscriptionLimits
		claims.SubscriptionTier = input.SubscriptionTier
		claims.ActiveProducts = input.ActiveProducts
		claims.ActiveServiceTags = input.ActiveServiceTags
		if input.SubscriptionExpires != nil {
			ts := input.SubscriptionExpires.Unix()
			claims.SubscriptionExpires = &ts
		}
		claims.SupportFeeStatus = input.SupportFeeStatus
		if input.SupportFeeDueAt != nil {
			ts := input.SupportFeeDueAt.Unix()
			claims.SupportFeeDueAt = &ts
		}
	}
	if input.BillingMode != "" {
		claims.BillingMode = input.BillingMode
	}
	if input.IsDemo {
		claims.IsDemo = true
	}
	if input.AllowOverage {
		claims.AllowOverage = true
	}
	if input.SubscriptionExempt {
		claims.SubscriptionExempt = true
	}
	if len(input.AMR) > 0 {
		claims.AMR = append([]string(nil), input.AMR...)
	}
	claims.MFAEnrollmentRequired = input.MFAEnrollmentRequired

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = s.keyID
	signed, err := token.SignedString(s.privateKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign jwt: %w", err)
	}
	return signed, exp, nil
}

// Parse validates and parses a JWT token string.
func (s *Service) Parse(tokenString string) (*Claims, error) {
	token, err := s.parser.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
		return s.publicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}
	if !token.Valid {
		return nil, fmt.Errorf("token invalid")
	}
	claims, ok := token.Claims.(*Claims)
	if !ok {
		return nil, fmt.Errorf("token claims mismatch")
	}
	return claims, nil
}

// GenerateRefreshToken returns a new opaque refresh token and its hashed value.
func (s *Service) GenerateRefreshToken() (plain string, hashed string, err error) {
	buf := make([]byte, 64)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("random refresh token: %w", err)
	}
	plain = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(plain))
	hashed = hex.EncodeToString(sum[:])
	return plain, hashed, nil
}

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("decode private key pem: empty block")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err == nil {
		return key, nil
	}
	pkcs8Key, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err2 != nil {
		return nil, fmt.Errorf("parse private key: %v / %v", err, err2)
	}
	rsaKey, ok := pkcs8Key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is not RSA")
	}
	return rsaKey, nil
}

func loadPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("decode public key pem: empty block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not RSA")
	}
	return rsaPub, nil
}

// JWKS returns a minimal JWKS set for the active RSA public key.
func (s *Service) JWKS() map[string]any {
	n := base64.RawURLEncoding.EncodeToString(s.publicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(s.publicKey.E)).Bytes())
	jwk := map[string]any{
		"kty": "RSA",
		"kid": s.keyID,
		"use": "sig",
		"alg": "RS256",
		"n":   n,
		"e":   e,
	}
	return map[string]any{
		"keys": []any{jwk},
	}
}

func computeKeyID(pub *rsa.PublicKey) string {
	sum := sha256.Sum256(pub.N.Bytes())
	return hex.EncodeToString(sum[:8])
}

// KeyID exposes the current key ID.
func (s *Service) KeyID() string { return s.keyID }

// SignJWT signs arbitrary JWT claims using the active private key.
func (s *Service) SignJWT(claims map[string]any) (string, error) {
	token := jwt.New(jwt.SigningMethodRS256)
	token.Header["kid"] = s.keyID
	mc := jwt.MapClaims{}
	for k, v := range claims {
		mc[k] = v
	}
	token.Claims = mc
	return token.SignedString(s.privateKey)
}
