package handlers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	sharedevents "github.com/Bengo-Hub/shared-events"

	"github.com/Bengo-Hub/pagination"
	"github.com/bengobox/auth-api/internal/audit"
	subscriptionclient "github.com/bengobox/auth-api/internal/clients/subscription"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/mfatotpsecret"
	"github.com/bengobox/auth-api/internal/ent/oauthclient"
	"github.com/bengobox/auth-api/internal/ent/outlet"
	"github.com/bengobox/auth-api/internal/ent/tenant"
	"github.com/bengobox/auth-api/internal/ent/tenantdomain"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/ent/userphone"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/bengobox/auth-api/internal/modules/tenantbackup"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge"
	"github.com/bengobox/auth-api/internal/password"
	"github.com/bengobox/auth-api/internal/pkg/imageutil"
	"github.com/bengobox/auth-api/internal/services/access"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/services/entitlements"
	"github.com/bengobox/auth-api/internal/services/integrations"
	"github.com/bengobox/auth-api/internal/services/outletbrand"
	"github.com/bengobox/auth-api/internal/services/usage"
	"github.com/bengobox/auth-api/internal/token"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
)

// AdminHandler provides basic tenant/client admin APIs.
type AdminHandler struct {
	ent          *ent.Client
	logger       *zap.Logger
	entSvc       *entitlements.Service
	useSvc       *usage.Service
	tokens       *token.Service
	integrations *integrations.Service
	subClient    *subscriptionclient.Client
	hasher       *password.Hasher
	authUIURL    string
	// setPassword issues an invite's one-time set-password link (auth.Service); nil leaves the
	// welcome email with the sign-in link only.
	setPassword SetPasswordLinker
	tenantCache *redis.Client
	// tenantBackups builds tenant backups from every service's export (tenant_backup.go).
	tenantBackups *tenantbackup.Service
	tenantMerges  *tenantmerge.Service
	// access decides members' services (member service assignment, S2S ?service= filter).
	access *access.Resolver
	// db is the raw handle for the schema-driven tenant purge (tenant_purge.go).
	db *sql.DB
	// auditor records membership changes in audit_logs.
	auditor *audit.Logger
	// inviter and inviteAppURLs serve business invites (business_invite.go).
	inviter       BusinessInviter
	inviteAppURLs map[string]string
	// tenantAuthPerms are the auth.* codes the tenant permission view shows (tenant_rbac.go).
	tenantAuthPerms []string
	// roleUseCases limits floor roles to the kinds of business that run them (config
	// ROLE_USE_CASES); nil means usecase.DefaultRoleUseCases.
	roleUseCases map[string][]string
}

// writeAudit records an admin mutation against tenantID, with the caller as actor.
func (h *AdminHandler) writeAudit(r *http.Request, tenantID uuid.UUID, action, resourceType, resourceID string, extra map[string]any) {
	if h.auditor == nil {
		return
	}
	uid, email, actorTenant := requestActor(r)
	ctxData := map[string]any{}
	if email != "" {
		ctxData["actor_email"] = email
	}
	if actorTenant != nil && *actorTenant != tenantID {
		ctxData["actor_tenant_id"] = actorTenant.String()
	}
	for k, v := range extra {
		ctxData[k] = v
	}
	tid := tenantID
	h.auditor.Record(r.Context(), audit.Entry{
		TenantID:   &tid,
		UserID:     uid,
		Action:     action,
		Resource:   resourceType,
		ResourceID: resourceID,
		IPAddress:  clientIP(r),
		UserAgent:  userAgent(r),
		Context:    ctxData,
	})
}

// SetTenantCache lets tenant updates drop the shared "tenant:<slug>" entry that
// downstream services (ordering /config, notifications, ...) read, so a name,
// logo or service branding change shows up without waiting out the 6h TTL.
func (h *AdminHandler) SetTenantCache(rdb *redis.Client) {
	h.tenantCache = rdb
}

func (h *AdminHandler) invalidateTenantCache(ctx context.Context, slugs ...string) {
	if h.tenantCache == nil {
		return
	}
	for _, slug := range slugs {
		if slug == "" {
			continue
		}
		if err := h.tenantCache.Del(ctx, "tenant:"+slug).Err(); err != nil {
			h.logger.Warn("tenant cache invalidation failed", zap.String("slug", slug), zap.Error(err))
		}
	}
}

func NewAdminHandler(entClient *ent.Client, tokens *token.Service, integrationSvc *integrations.Service, subClient *subscriptionclient.Client, hasher *password.Hasher, authUIURL string, logger *zap.Logger) *AdminHandler {
	return &AdminHandler{
		ent:          entClient,
		logger:       logger,
		entSvc:       entitlements.New(entClient),
		useSvc:       usage.New(entClient),
		tokens:       tokens,
		integrations: integrationSvc,
		subClient:    subClient,
		hasher:       hasher,
		authUIURL:    authUIURL,
		auditor:      audit.New(entClient, logger),
	}
}

// requireAdmin gates PLATFORM-WIDE actions (tenant CRUD, OAuth client CRUD,
// key rotation, entitlements, integration configs, usage) that have no
// per-tenant scoping of their own. It MUST NOT accept a bare "admin"/
// "superuser" role string: those role names are reused by every ordinary
// tenant (e.g. the admin of Urban Loft Cafe), and TenantMembership roles are
// tenant-scoped, not global — accepting them here previously let any single
// tenant's admin manage every tenant on the platform. Use requireTenantAdmin
// instead for actions scoped to the caller's own tenant.
func (h *AdminHandler) requireAdmin(r *http.Request) bool {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		return false
	}

	// Platform owners (a platform owner role, superuser by default, within the "codevertex"
	// tenant) bypass all RBAC.
	if claims.IsPlatformOwner {
		return true
	}

	// Explicit admin scopes (for service-to-service tokens).
	for _, s := range claims.Scope {
		if s == "admin" || s == "auth.admin" {
			return true
		}
	}
	return false
}

// requireTenantAdmin authorizes admin actions that target a specific tenant.
// Platform owners and S2S admin-scoped tokens bypass the tenant check. A tenant
// admin/superuser is only allowed when their token's tenant matches the target
// tenant — this prevents cross-tenant writes (a tenant A admin acting on tenant B).
// CanManageTenant exposes the tenant-admin gate to other handlers (tenant domains) so every
// tenant-scoped admin screen authorises the same way.
func (h *AdminHandler) CanManageTenant(r *http.Request, tenantID uuid.UUID) bool {
	return h.requireTenantAdmin(r, tenantID)
}

// requireTenantMember allows a signed-in member of the tenant, a platform owner, or an
// admin-scoped service token. It guards reads of the tenant's own private details.
func (h *AdminHandler) requireTenantMember(r *http.Request, tenantID uuid.UUID) bool {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		return false
	}
	if claims.IsPlatformOwner {
		return true
	}
	for _, s := range claims.Scope {
		if s == "admin" || s == "auth.admin" {
			return true
		}
	}
	return claims.TenantID != "" && claims.TenantID == tenantID.String()
}

func (h *AdminHandler) requireTenantAdmin(r *http.Request, tenantID uuid.UUID) bool {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		h.logger.Warn("requireTenantAdmin: no claims in context", zap.String("target_tenant_id", tenantID.String()))
		return false
	}

	// Platform owners (primary tenant = "codevertex") bypass all RBAC.
	if claims.IsPlatformOwner {
		return true
	}

	// Service-to-service tokens with explicit admin scope (no tenant binding).
	for _, s := range claims.Scope {
		if s == "admin" || s == "auth.admin" {
			return true
		}
	}

	// Tenant admins may only act on their own tenant.
	if claims.TenantID == "" || claims.TenantID != tenantID.String() {
		h.logger.Warn("requireTenantAdmin: tenant mismatch or missing tenant_id claim",
			zap.String("target_tenant_id", tenantID.String()),
			zap.String("claims_tenant_id", claims.TenantID),
			zap.Strings("claims_roles", claims.Roles),
			zap.Strings("claims_scope", claims.Scope),
			zap.String("subject", claims.Subject))
		return false
	}
	for _, role := range claims.Roles {
		if role == "superuser" || role == "admin" {
			return true
		}
	}
	h.logger.Warn("requireTenantAdmin: tenant matches but no admin/superuser role",
		zap.String("target_tenant_id", tenantID.String()),
		zap.Strings("claims_roles", claims.Roles),
		zap.String("subject", claims.Subject))
	return false
}

// publishEvent writes a domain event to the outbox for async NATS publishing.
// SetDB wires the raw database handle used by the tenant purge.
func (h *AdminHandler) SetDB(db *sql.DB) { h.db = db }

// SetAccessResolver wires the member services resolver.
func (h *AdminHandler) SetAccessResolver(r *access.Resolver) { h.access = r }

func (h *AdminHandler) publishEvent(ctx context.Context, tenantID uuid.UUID, aggregateType string, aggregateID uuid.UUID, eventType string, data map[string]any) {
	writeOutboxEvent(ctx, h.ent, h.logger, tenantID, aggregateType, aggregateID, eventType, data)
}

func (h *AdminHandler) publishTenantEvent(ctx context.Context, t *ent.Tenant, createdBy string) {
	h.publishTenantLifecycleEvent(ctx, t, "created", createdBy)
}

// publishTenantLifecycleEvent emits auth.tenant.{created|updated} carrying the
// business identity + tax/KRA details so downstream services (treasury-api) can
// sync the tenant's invoice issuer block and payment-details config.
func (h *AdminHandler) publishTenantLifecycleEvent(ctx context.Context, t *ent.Tenant, eventType, actor string) {
	useCase := ""
	if t.UseCase != nil {
		useCase = *t.UseCase
	}
	data := map[string]any{
		"tenant_id":         t.ID.String(),
		"name":              t.Name,
		"slug":              t.Slug,
		"status":            t.Status,
		"use_case":          useCase,
		"created_by":        actor,
		"is_demo":           t.IsDemo,
		"tax_pin":           t.TaxPin,
		"vat_registered":    t.VatRegistered,
		"vat_registered_on": t.VatRegisteredOn,
		"country":           t.Country,
		"timezone":          t.Timezone,
		"contact_email":     t.ContactEmail,
		"contact_phone":     t.ContactPhone,
		"support":           tenantSupportPayload(t.Metadata),
		"opening_hours":     tenantOpeningHoursPayload(t.Metadata),
		"mailboxes":         tenantMailboxesPayload(t.Metadata),
	}
	// A merged business names the one it became an outlet of, so mirrors can retire it.
	if into := stringMeta(t.Metadata, tenantmerge.MetaMergedInto); into != "" && t.Status == tenantmerge.StatusMerged {
		data["merged_into"] = into
	}
	h.publishEvent(ctx, t.ID, "auth.tenant", t.ID, eventType, data)
}

// Tenants — accepts every field the tenant entity can carry so the frontend
// can POST/PUT a full tenant object without triggering DisallowUnknownFields.
// Fields the update handler ignores (status, subscription_*) are read-only.
type tenantRequest struct {
	ID                    string                 `json:"id,omitempty"`
	Name                  string                 `json:"name"`
	Slug                  string                 `json:"slug"`
	Status                string                 `json:"status,omitempty"`  // read-only; ignored on update
	IsDemo                *bool                  `json:"is_demo,omitempty"` // platform-admin only; excludes from platform revenue
	UseCase               string                 `json:"use_case,omitempty"`
	UseCases              []string               `json:"use_cases,omitempty"`
	ContactEmail          string                 `json:"contact_email,omitempty"`
	ContactPhone          string                 `json:"contact_phone,omitempty"`
	SubscriptionPlan      string                 `json:"subscription_plan,omitempty"`
	SubscriptionStatus    string                 `json:"subscription_status,omitempty"`
	SubscriptionExpiresAt *string                `json:"subscription_expires_at,omitempty"`
	HQBranchName          string                 `json:"hq_branch_name,omitempty"`
	LogoURL               string                 `json:"logo_url,omitempty"`
	Website               string                 `json:"website,omitempty"`
	BrandColors           map[string]any         `json:"brand_colors,omitempty"`
	OrgSize               string                 `json:"org_size,omitempty"`
	Country               string                 `json:"country,omitempty"`
	Timezone              string                 `json:"timezone,omitempty"`
	TierLimits            map[string]any         `json:"tier_limits,omitempty"`
	Metadata              map[string]interface{} `json:"metadata,omitempty"`
	// Tax / KRA compliance (Zoho Books-style). Pointers so update can tell
	// "field omitted" (nil) from "explicitly cleared" (empty/false).
	TaxPin          *string `json:"tax_pin,omitempty"`           // KRA PIN
	VatRegistered   *bool   `json:"vat_registered,omitempty"`    // registered for VAT?
	VatRegisteredOn *string `json:"vat_registered_on,omitempty"` // ISO date (YYYY-MM-DD)
	CreatedAt       *string `json:"created_at,omitempty"`
	UpdatedAt       *string `json:"updated_at,omitempty"`
}

// parseTenantTaxDate parses an optional ISO date/timestamp string into *time.Time.
func parseTenantTaxDate(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return &t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t
	}
	return nil
}

func (h *AdminHandler) CreateTenant(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	var req tenantRequest
	if err := decodeJSON(r, &req); err != nil || req.Name == "" || req.Slug == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	create := h.ent.Tenant.Create().
		SetName(req.Name).
		SetSlug(req.Slug).
		SetUseCase(req.UseCase).
		SetStatus("active")

	// Tax / KRA compliance captured at onboarding.
	if req.TaxPin != nil && strings.TrimSpace(*req.TaxPin) != "" {
		create.SetTaxPin(strings.TrimSpace(*req.TaxPin))
	}
	if req.VatRegistered != nil {
		create.SetVatRegistered(*req.VatRegistered)
	}
	if req.VatRegisteredOn != nil {
		if d := parseTenantTaxDate(*req.VatRegisteredOn); d != nil {
			create.SetVatRegisteredOn(*d)
		}
	}
	if req.IsDemo != nil {
		create.SetIsDemo(*req.IsDemo)
	}
	// IANA timezone (day/shift boundaries downstream). Falls back to the schema
	// default (Africa/Nairobi) when the request omits it.
	if tz := strings.TrimSpace(req.Timezone); tz != "" {
		create.SetTimezone(tz)
	}
	if c := strings.TrimSpace(req.Country); c != "" {
		create.SetCountry(c)
	}

	// If tenant ID is provided, use it (for cross-service tenant sync)
	if req.ID != "" {
		tenantID, err := uuid.Parse(req.ID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant ID format", nil)
			return
		}
		create.SetID(tenantID)
	}

	// Set optional fields (contact info stored in metadata since schema doesn't have those fields)
	metadata := make(map[string]interface{})
	if req.Metadata != nil {
		metadata = req.Metadata
	}
	if v, ok := metadata[MetadataKeySupport]; ok {
		if err := applyTenantSupportMetadata(metadata, v); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_support_contact", err.Error(), nil)
			return
		}
	}
	if v, ok := metadata[MetadataKeyOpeningHours]; ok {
		if err := applyTenantOpeningHoursMetadata(metadata, v); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_opening_hours", err.Error(), nil)
			return
		}
	}
	if v, ok := metadata[MetadataKeyMailboxes]; ok {
		if err := applyTenantMailboxesMetadata(metadata, v); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_mailboxes", err.Error(), nil)
			return
		}
	}
	if req.ContactEmail != "" {
		metadata["contact_email"] = req.ContactEmail
	}
	if req.ContactPhone != "" {
		metadata["contact_phone"] = req.ContactPhone
	}
	if len(metadata) > 0 {
		create.SetMetadata(metadata)
	}

	t, err := create.Save(r.Context())
	if err != nil {
		writeError(w, http.StatusBadRequest, "conflict", "could not create tenant", nil)
		return
	}

	// Provision live trial subscription from subscription-api.
	plan := req.SubscriptionPlan
	if plan == "" && h.subClient != nil {
		// Pull default STARTER plan from subscription-api if none specified
		p, err := h.subClient.GetPlanByCode(r.Context(), "STARTER")
		if err != nil {
			h.logger.Warn("failed to fetch default STARTER plan", zap.Error(err))
		} else if p != nil {
			plan = p.PlanCode
		}
	}

	if plan != "" && h.subClient != nil {
		sub, err := h.subClient.CreateTrialSubscription(r.Context(), t.ID, plan, t.Slug, t.Name, "")
		if err != nil {
			h.logger.Warn("failed to provision trial subscription", zap.String("tenant_id", t.ID.String()), zap.Error(err))
		} else {
			// Update tenant with live subscription data
			t, _ = h.ent.Tenant.UpdateOne(t).
				SetSubscriptionID(sub.ID.String()).
				SetSubscriptionPlan(sub.PlanCode).
				SetSubscriptionStatus(sub.Status).
				SetNillableSubscriptionExpiresAt(sub.TrialEndsAt).
				Save(r.Context())
		}
	}

	// Publish tenant.created event
	claims, _ := authmiddleware.ClaimsFromContext(r.Context())
	createdBy := ""
	if claims != nil {
		createdBy = claims.Subject
	}
	useCase := ""
	if t.UseCase != nil {
		useCase = *t.UseCase
	}
	h.publishTenantEvent(r.Context(), t, createdBy)

	// Initialize default HQ outlet — persisted to DB + event published.
	// This is the source-of-truth record that downstream services (pos-api, inventory-api)
	// sync from via auth.outlet.created NATS events.
	hqName := "Main / HQ"
	if req.HQBranchName != "" {
		hqName = req.HQBranchName
	}
	hqOutlet, err := h.ent.Outlet.Create().
		SetTenantID(t.ID).
		SetCode("MAIN").
		SetName(hqName).
		SetUseCase(useCase).
		SetIsHq(true).
		SetStatus("active").
		Save(r.Context())
	if err != nil {
		h.logger.Warn("failed to create default HQ outlet", zap.String("tenant_id", t.ID.String()), zap.Error(err))
	} else {
		h.publishEvent(r.Context(), t.ID, "auth.outlet", hqOutlet.ID, "created", map[string]any{
			"outlet_id": hqOutlet.ID.String(),
			"tenant_id": t.ID.String(),
			"code":      hqOutlet.Code,
			"name":      hqOutlet.Name,
			"use_case":  hqOutlet.UseCase,
			"is_hq":     hqOutlet.IsHq,
		})
	}

	// Register the new tenant's redirect URIs on the apps serving its use cases.
	if err := auth.AppendTenantRedirectURIs(r.Context(), h.ent, t); err != nil {
		h.logger.Warn("failed to append tenant redirect URIs",
			zap.String("tenant_slug", t.Slug),
			zap.Error(err),
		)
	}

	writeJSON(w, http.StatusCreated, t)
}

// CreateTenantPublic creates a tenant for cross-service tenant sync/auto-discovery.
// Despite the name, this is NOT reachable without authentication — router.go gates
// it behind the internal-service-key middleware (same as /api/v1/s2s/*), since it
// lets the caller choose the tenant's own ID and creates it active outright.
func (h *AdminHandler) CreateTenantPublic(w http.ResponseWriter, r *http.Request) {
	var req tenantRequest
	if err := decodeJSON(r, &req); err != nil || req.Slug == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload: slug is required", nil)
		return
	}

	// Name is required, use slug as fallback
	if req.Name == "" {
		req.Name = req.Slug
	}

	create := h.ent.Tenant.Create().
		SetName(req.Name).
		SetSlug(req.Slug).
		SetUseCase(req.UseCase).
		SetStatus("active")

	// Tax / KRA compliance captured at onboarding.
	if req.TaxPin != nil && strings.TrimSpace(*req.TaxPin) != "" {
		create.SetTaxPin(strings.TrimSpace(*req.TaxPin))
	}
	if req.VatRegistered != nil {
		create.SetVatRegistered(*req.VatRegistered)
	}
	if req.VatRegisteredOn != nil {
		if d := parseTenantTaxDate(*req.VatRegisteredOn); d != nil {
			create.SetVatRegisteredOn(*d)
		}
	}
	// IANA timezone (day/shift boundaries downstream); schema default Africa/Nairobi when omitted.
	if tz := strings.TrimSpace(req.Timezone); tz != "" {
		create.SetTimezone(tz)
	}
	if c := strings.TrimSpace(req.Country); c != "" {
		create.SetCountry(c)
	}

	// If tenant ID is provided, use it (for cross-service tenant sync with matching UUIDs)
	if req.ID != "" {
		tenantID, err := uuid.Parse(req.ID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant ID format", nil)
			return
		}
		create.SetID(tenantID)
	}

	// Set optional fields (contact info stored in metadata since schema doesn't have those fields)
	metadata := make(map[string]interface{})
	if req.Metadata != nil {
		metadata = req.Metadata
	}
	if v, ok := metadata[MetadataKeySupport]; ok {
		if err := applyTenantSupportMetadata(metadata, v); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_support_contact", err.Error(), nil)
			return
		}
	}
	if v, ok := metadata[MetadataKeyOpeningHours]; ok {
		if err := applyTenantOpeningHoursMetadata(metadata, v); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_opening_hours", err.Error(), nil)
			return
		}
	}
	if v, ok := metadata[MetadataKeyMailboxes]; ok {
		if err := applyTenantMailboxesMetadata(metadata, v); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_mailboxes", err.Error(), nil)
			return
		}
	}
	if req.ContactEmail != "" {
		metadata["contact_email"] = req.ContactEmail
	}
	if req.ContactPhone != "" {
		metadata["contact_phone"] = req.ContactPhone
	}
	if len(metadata) > 0 {
		create.SetMetadata(metadata)
	}

	t, err := create.Save(r.Context())
	if err != nil {
		// Check if tenant already exists (idempotent)
		existing, err := h.ent.Tenant.Query().
			Where(tenant.SlugEQ(req.Slug)).
			Only(r.Context())
		if err == nil && existing != nil {
			writeJSON(w, http.StatusOK, existing)
			return
		}
		writeError(w, http.StatusBadRequest, "conflict", "could not create tenant", nil)
		return
	}

	// Provision live trial subscription from subscription-api.
	plan := req.SubscriptionPlan
	if plan == "" && h.subClient != nil {
		// Pull default STARTER plan from subscription-api if none specified
		p, err := h.subClient.GetPlanByCode(r.Context(), "STARTER")
		if err != nil {
			h.logger.Warn("failed to fetch default STARTER plan", zap.Error(err))
		} else if p != nil {
			plan = p.PlanCode
		}
	}

	if plan != "" && h.subClient != nil {
		sub, err := h.subClient.CreateTrialSubscription(r.Context(), t.ID, plan, t.Slug, t.Name, "")
		if err != nil {
			h.logger.Warn("failed to provision trial subscription", zap.String("tenant_id", t.ID.String()), zap.Error(err))
		} else {
			t, _ = h.ent.Tenant.UpdateOne(t).
				SetSubscriptionID(sub.ID.String()).
				SetSubscriptionPlan(sub.PlanCode).
				SetSubscriptionStatus(sub.Status).
				SetNillableSubscriptionExpiresAt(sub.TrialEndsAt).
				Save(r.Context())
		}
	}

	// Publish tenant.created event
	useCase := ""
	if t.UseCase != nil {
		useCase = *t.UseCase
	}
	h.publishTenantEvent(r.Context(), t, "self-service")

	// Initialize default HQ outlet in DB + publish auth.outlet.created.
	hqName := "Main / HQ"
	if req.HQBranchName != "" {
		hqName = req.HQBranchName
	}
	hqOutletPub, pubErr := h.ent.Outlet.Create().
		SetTenantID(t.ID).
		SetCode("MAIN").
		SetName(hqName).
		SetUseCase(useCase).
		SetIsHq(true).
		SetStatus("active").
		Save(r.Context())
	if pubErr != nil {
		h.logger.Warn("failed to create default HQ outlet (public)", zap.String("tenant_id", t.ID.String()), zap.Error(pubErr))
	} else {
		h.publishEvent(r.Context(), t.ID, "auth.outlet", hqOutletPub.ID, "created", map[string]any{
			"outlet_id": hqOutletPub.ID.String(),
			"tenant_id": t.ID.String(),
			"code":      hqOutletPub.Code,
			"name":      hqOutletPub.Name,
			"use_case":  hqOutletPub.UseCase,
			"is_hq":     hqOutletPub.IsHq,
		})
	}

	writeJSON(w, http.StatusCreated, t)
}

// PublicTenantResponse is the response for GET /api/v1/tenants/by-slug/{slug} (public, no auth).
// Used by frontends for tenant auto-discovery and branding (name, slug, metadata.primary_color, etc.).
type PublicTenantResponse struct {
	ID                    string         `json:"id"`
	Name                  string         `json:"name"`
	Slug                  string         `json:"slug"`
	Status                string         `json:"status"`
	IsDemo                bool           `json:"is_demo"`
	ContactEmail          *string        `json:"contact_email,omitempty"`
	ContactPhone          *string        `json:"contact_phone,omitempty"`
	LogoURL               *string        `json:"logo_url,omitempty"`
	Website               *string        `json:"website,omitempty"`
	Country               *string        `json:"country,omitempty"`
	Timezone              *string        `json:"timezone,omitempty"`
	BrandColors           map[string]any `json:"brand_colors,omitempty"`
	OrgSize               *string        `json:"org_size,omitempty"`
	UseCase               *string        `json:"use_case,omitempty"`
	UseCases              []string       `json:"use_cases,omitempty"`
	SubscriptionPlan      *string        `json:"subscription_plan,omitempty"`
	SubscriptionStatus    *string        `json:"subscription_status,omitempty"`
	SubscriptionExpiresAt *time.Time     `json:"subscription_expires_at,omitempty"`
	TierLimits            map[string]any `json:"tier_limits,omitempty"`
	Metadata              map[string]any `json:"metadata,omitempty"`
	// StorefrontDomain is the tenant's active custom domain for the ordering storefront, when it
	// has one (for example alphachinamarket.co.ke). Frontends link to it in place of
	// ordering.codevertexafrica.com/{slug}; a website still takes precedence where one is set.
	StorefrontDomain *string `json:"storefront_domain,omitempty"`
	// Tax / KRA compliance. TaxPin is filled only on the signed-in GET /tenants/{tenant_id}: a sole
	// trader's PIN identifies a person, so the public lookups never carry it (2026-11-09).
	TaxPin          *string    `json:"tax_pin,omitempty"`
	VatRegistered   bool       `json:"vat_registered"`
	VatRegisteredOn *time.Time `json:"vat_registered_on,omitempty"`
	// Outlet is filled when the lookup names one with ?outlet=<code>: an app run for one outlet
	// (The Nook's panel, CODEVERTEX_OUTLET) shows that outlet's brand rather than the tenant's.
	Outlet *PublicOutletBrand `json:"outlet,omitempty"`
	// MergedInto is filled when the business was merged into another (status "merged").
	MergedInto *PublicMergedInto `json:"merged_into,omitempty"`
}

// PublicOutletBrand is one outlet and its effective brand in the public tenant lookups.
type PublicOutletBrand struct {
	ID    string            `json:"id"`
	Code  string            `json:"code"`
	Name  string            `json:"name"`
	Brand outletbrand.Brand `json:"brand"`
}

// publicOutletBrand finds the tenant's active outlet with the code from ?outlet=, or nil.
func (h *AdminHandler) publicOutletBrand(r *http.Request, t *ent.Tenant) *PublicOutletBrand {
	code := strings.TrimSpace(r.URL.Query().Get("outlet"))
	if code == "" {
		return nil
	}
	o, err := h.ent.Outlet.Query().Where(outlet.TenantID(t.ID), outlet.CodeEqualFold(code), outlet.StatusEQ("active")).First(r.Context())
	if err != nil {
		return nil
	}
	return &PublicOutletBrand{ID: o.ID.String(), Code: o.Code, Name: o.Name, Brand: outletbrand.Effective(t, o.Metadata)}
}

// internalMetadataKeys are tenant metadata kept by the platform for itself, never shown publicly:
// the backup record holds storage keys and the requesting user's id.
// Older tenants keep their KRA PIN in metadata, so those keys are private too.
var internalMetadataKeys = map[string]bool{"backup": true, "rejection_reason": true, "tax_pin": true, "kra_pin": true}

// credentialWords mark a metadata key as a credential, whatever else it is called.
var credentialWords = []string{"secret", "token", "password", "credential", "api_key", "apikey", "private"}

// publicMetadata is the tenant metadata safe for the unauthenticated lookups: everything a
// frontend brands with or a service reads for contact details, without the MFA policy, the
// platform's internal records or anything named like a credential. A denylist rather than an
// allowlist, because tenants and admins add branding keys that frontends read by name.
func publicMetadata(meta map[string]any) map[string]any {
	out := auth.WithoutMFAPolicyMetadata(meta)
	for k := range out {
		lk := strings.ToLower(k)
		if internalMetadataKeys[lk] {
			delete(out, k)
			continue
		}
		for _, w := range credentialWords {
			if strings.Contains(lk, w) {
				delete(out, k)
				break
			}
		}
	}
	return out
}

// GetTenantPrivate handles GET /api/v1/tenants/{tenant_id} (signed in): the public shape plus the
// tax PIN, for the tenant's own members, platform owners and admin-scoped service tokens.
// treasury-ui reads the PIN here to pre-fill its payment details.
func (h *AdminHandler) GetTenantPrivate(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}
	if !h.requireTenantMember(r, id) {
		writeError(w, http.StatusForbidden, "forbidden", "only the tenant's own members can read this", nil)
		return
	}
	t, err := h.ent.Tenant.Get(r.Context(), id)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "failed to get tenant", nil)
		return
	}
	resp := publicTenantResponseFrom(t)
	resp.StorefrontDomain = h.storefrontDomain(r.Context(), t.ID)
	resp.TaxPin = t.TaxPin
	// Its own members see the full metadata (older tenants' PIN lives there), but never the MFA policy.
	resp.Metadata = auth.WithoutMFAPolicyMetadata(t.Metadata)
	writeJSON(w, http.StatusOK, resp)
}

// GetTenantBySlugPublic retrieves a tenant by slug via public endpoint (for tenant auto-discovery and branding).
// No authentication required. Returns id, name, slug, status, and metadata (e.g. logo_url, primary_color for brand).
func (h *AdminHandler) GetTenantBySlugPublic(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if slug == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "slug is required", nil)
		return
	}

	t, err := h.ent.Tenant.Query().
		Where(tenant.SlugEQ(slug)).
		Only(r.Context())
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "failed to get tenant", nil)
		return
	}
	resp := publicTenantResponseFrom(t)
	resp.StorefrontDomain = h.storefrontDomain(r.Context(), t.ID)
	resp.Outlet = h.publicOutletBrand(r, t)
	resp.MergedInto = h.publicMergedInto(r.Context(), t)
	writeJSON(w, http.StatusOK, resp)
}

// storefrontDomain returns the hostname of the tenant's oldest active ordering domain, or nil.
// It reads the tenant's few domain rows through the tenant_id index; an error means no domain.
func (h *AdminHandler) storefrontDomain(ctx context.Context, tenantID uuid.UUID) *string {
	d, err := h.ent.TenantDomain.Query().
		Where(
			tenantdomain.TenantIDEQ(tenantID),
			tenantdomain.ServiceEQ("ordering"),
			tenantdomain.StatusEQ("active"),
		).
		Order(ent.Asc(tenantdomain.FieldCreatedAt)).
		First(ctx)
	if err != nil {
		return nil
	}
	host := d.Hostname
	return &host
}

// GetTenantByIDPublic retrieves a tenant by UUID via public endpoint. Mirrors
// GetTenantBySlugPublic but keyed by ID — used by S2S consumers that only carry a
// tenant_id (e.g. notifications-api's event-driven tenant resolver) to dynamically
// sync a local tenant projection without requiring a prior slug lookup.
// No authentication required (same trust boundary as by-slug: non-sensitive fields only).
func (h *AdminHandler) GetTenantByIDPublic(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "tenant_id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}

	t, err := h.ent.Tenant.Query().
		Where(tenant.IDEQ(id)).
		Only(r.Context())
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "failed to get tenant", nil)
		return
	}
	resp := publicTenantResponseFrom(t)
	resp.StorefrontDomain = h.storefrontDomain(r.Context(), t.ID)
	resp.Outlet = h.publicOutletBrand(r, t)
	resp.MergedInto = h.publicMergedInto(r.Context(), t)
	writeJSON(w, http.StatusOK, resp)
}

// publicTenantResponseFrom builds the shared public tenant response shape from an ent
// Tenant row. Shared by the by-slug and by-id public lookup endpoints.
func publicTenantResponseFrom(t *ent.Tenant) PublicTenantResponse {
	logo := t.LogoURL
	if logo != nil {
		// Oversized logos stored before the limits are served downscaled (memoised).
		fit := imageutil.FitStoredLogo(*logo)
		logo = &fit
	}
	resp := PublicTenantResponse{
		ID:                    t.ID.String(),
		Name:                  t.Name,
		Slug:                  t.Slug,
		Status:                t.Status,
		IsDemo:                t.IsDemo,
		ContactEmail:          t.ContactEmail,
		ContactPhone:          t.ContactPhone,
		LogoURL:               logo,
		Website:               t.Website,
		Country:               t.Country,
		Timezone:              t.Timezone,
		BrandColors:           t.BrandColors,
		OrgSize:               t.OrgSize,
		SubscriptionPlan:      t.SubscriptionPlan,
		SubscriptionStatus:    t.SubscriptionStatus,
		SubscriptionExpiresAt: t.SubscriptionExpiresAt,
		TierLimits:            t.TierLimits,
		Metadata:              publicMetadata(t.Metadata),
		VatRegistered:         t.VatRegistered,
		VatRegisteredOn:       t.VatRegisteredOn,
	}

	if t.UseCase != nil {
		resp.UseCase = t.UseCase
	}
	if len(t.UseCases) > 0 {
		resp.UseCases = t.UseCases
	}

	return resp
}

func (h *AdminHandler) ListTenants(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}

	p := pagination.Parse(r)
	// Trimmed, whitespace-collapsed and capped at 100 characters (shared rule with the UI).
	search := pagination.SearchTerm(r, "search")

	// ?status=pending_approval|rejected|suspended|inactive|all — default stays "active" so
	// every existing caller (org pickers, tenant search) is unaffected. "all" removes the
	// filter entirely — used by the platform-admin tenant-approvals queue.
	statusFilter := r.URL.Query().Get("status")
	if statusFilter == "" {
		statusFilter = "active"
	}
	query := h.ent.Tenant.Query()
	if statusFilter != "all" {
		query = query.Where(tenant.StatusEQ(statusFilter))
	}

	if search != "" {
		searchPred := tenant.Or(
			tenant.NameContainsFold(search),
			tenant.SlugContainsFold(search),
		)
		if id, err := uuid.Parse(search); err == nil {
			searchPred = tenant.Or(searchPred, tenant.IDEQ(id))
		}
		query = query.Where(searchPred)
	}

	total, err := query.Count(r.Context())
	if err != nil {
		h.logger.Error("failed to count tenants", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list tenants", nil)
		return
	}
	items, err := query.Order(ent.Asc(tenant.FieldCreatedAt)).Limit(p.Limit).Offset(p.Offset).All(r.Context())
	if err != nil {
		h.logger.Error("failed to list tenants", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list tenants", nil)
		return
	}
	// A list links each logo instead of inlining it (a platform owner's list was about 1 MB).
	for _, t := range items {
		t.LogoURL = logoRef(t)
	}
	writeJSON(w, http.StatusOK, pagination.NewResponse(items, total, p))
}

// tenantSlugPattern is the shape of a tenant slug: lowercase words joined by single hyphens.
var tenantSlugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func (h *AdminHandler) UpdateTenant(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "tenant_id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid id", nil)
		return
	}
	// A member of THIS tenant holding a tenant admin role or auth.tenants.change may update their
	// own organisation's profile (branding, contact info, tax details, ...); a platform owner or an
	// S2S admin-scoped token may update any. The platform-only parts stay with platform owners
	// below: is_demo, the platform-only metadata keys and the MFA policy (owner decision
	// 2026-12-02: tenants edit only their own non-critical profile fields).
	if !requireTenantPermission(r, id, permTenantsChange) {
		writeError(w, http.StatusForbidden, "forbidden", "You need permission to change this organisation's profile.", nil)
		return
	}

	var req tenantRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}

	update := h.ent.Tenant.UpdateOneID(id)
	if req.Name != "" {
		update.SetName(req.Name)
	}
	if req.LogoURL != "" && !isOwnLogoRef(req.LogoURL) {
		// A form re-saving the logo link it was given (isOwnLogoRef) leaves the stored logo as is.
		// logo_url has no object-storage backing — it's stored inline as a data
		// URI, so an unbounded upload bloats every /tenants/by-slug response and
		// can crash consumers that embed or cache it (pos-ui, inventory-ui, ...).
		// Validate size and downscale/re-encode oversized images server-side;
		// this is the authoritative check — auth-ui's client-side compression
		// is a UX nicety, not something we can trust alone.
		logoURL, err := imageutil.ValidateAndCompressLogoURL(req.LogoURL)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_logo", err.Error(), nil)
			return
		}
		// The validated image goes to object storage; the row keeps its public link.
		if logoURL, err = persistImageRef(r.Context(), id, logoURL, logoGroupBrand); err != nil {
			h.logger.Error("tenant logo not stored", zap.Error(err))
			writeError(w, http.StatusBadGateway, "storage_unavailable", "could not store the logo, try again", nil)
			return
		}
		update.SetLogoURL(logoURL)
	}
	if req.Website != "" {
		update.SetWebsite(req.Website)
	}
	if req.BrandColors != nil {
		update.SetBrandColors(req.BrandColors)
	}
	if req.OrgSize != "" {
		update.SetOrgSize(req.OrgSize)
	}
	if req.UseCase != "" {
		update.SetUseCase(req.UseCase)
	}
	if len(req.UseCases) > 0 {
		update.SetUseCases(req.UseCases)
	}
	if req.ContactEmail != "" {
		update.SetContactEmail(req.ContactEmail)
	}
	if req.ContactPhone != "" {
		update.SetContactPhone(req.ContactPhone)
	}
	if req.Country != "" {
		update.SetCountry(req.Country)
	}
	if req.Timezone != "" {
		update.SetTimezone(req.Timezone)
	}

	// Tax / KRA compliance — only touch fields that were explicitly supplied.
	if req.TaxPin != nil {
		if p := strings.TrimSpace(*req.TaxPin); p != "" {
			update.SetTaxPin(p)
		} else {
			update.ClearTaxPin()
		}
	}
	if req.VatRegistered != nil {
		update.SetVatRegistered(*req.VatRegistered)
	}
	// Fetched once and reused below (is_demo change-detection + metadata merge) so a
	// same-value resend (the frontend PUTs the whole tenant object back, not a partial
	// patch) never needs to compare against a second, redundant fetch.
	existing, _ := h.ent.Tenant.Get(r.Context(), id)
	// A real slug change is validated (the form re-sends the unchanged slug on every save, so a
	// legacy slug that is already stored is never re-checked) and its redirect URIs follow below.
	if slug := strings.ToLower(strings.TrimSpace(req.Slug)); slug != "" && (existing == nil || slug != existing.Slug) {
		if !tenantSlugPattern.MatchString(slug) {
			writeError(w, http.StatusBadRequest, "invalid_slug", "slug may use lowercase letters, numbers and single hyphens (2 to 63 characters)", nil)
			return
		}
		update.SetSlug(slug)
	}
	// Taken now: the metadata merge below edits existing.Metadata in place.
	imagesBefore := tenantImages(existing)
	if req.IsDemo != nil {
		// Platform-admin only (excludes a tenant from platform revenue, see
		// tenantRequest's own field comment) -- now that this handler accepts
		// a tenant's own admin (requireTenantAdmin above), that broader
		// audience must NOT be able to flip this on themselves. Gated on an
		// ACTUAL change, not mere presence in the payload: the frontend PUTs
		// the full tenant object back on every save (including is_demo's
		// current, unchanged value), so gating on presence alone made every
		// ordinary tenant-admin save 403 -- even ones that never touched
		// is_demo at all.
		if existing == nil || existing.IsDemo != *req.IsDemo {
			if !h.requireAdmin(r) {
				writeError(w, http.StatusForbidden, "forbidden", "platform admin scope required to change is_demo", nil)
				return
			}
		}
		update.SetIsDemo(*req.IsDemo)
	}
	if req.VatRegisteredOn != nil {
		if d := parseTenantTaxDate(*req.VatRegisteredOn); d != nil {
			update.SetVatRegisteredOn(*d)
		} else {
			update.ClearVatRegisteredOn()
		}
	}

	// Update metadata if provided
	if req.Metadata != nil || req.ContactEmail != "" || req.ContactPhone != "" {
		metadata := make(map[string]interface{})
		if existing != nil && existing.Metadata != nil {
			metadata = existing.Metadata
		}
		if req.Metadata != nil {
			for k, v := range req.Metadata {
				// Skip empty string values to avoid overwriting existing metadata
				if str, ok := v.(string); ok && str == "" {
					continue
				}
				// The MFA policy is written only through its platform-owner routes (audited), and
				// the keys that change what a token grants only by a platform owner. The form sends
				// the whole metadata back on every save, so these are skipped (the stored value
				// stays), not refused.
				if auth.IsMFAPolicyMetadataKey(k) || (auth.IsPlatformOnlyMetadataKey(k) && !h.requireAdmin(r)) {
					continue
				}
				if k == MetadataKeySupport {
					if err := applyTenantSupportMetadata(metadata, v); err != nil {
						writeError(w, http.StatusBadRequest, "invalid_support_contact", err.Error(), nil)
						return
					}
					continue
				}
				if k == MetadataKeyGoogleReviewSource {
					continue // server-owned: set with the link, never from the form
				}
				if k == MetadataKeyGoogleReview {
					if err := applyGoogleReviewMetadata(metadata, v); err != nil {
						writeError(w, http.StatusBadRequest, "invalid_google_review_url", err.Error(), nil)
						return
					}
					continue
				}
				if k == MetadataKeyOpeningHours {
					if err := applyTenantOpeningHoursMetadata(metadata, v); err != nil {
						writeError(w, http.StatusBadRequest, "invalid_opening_hours", err.Error(), nil)
						return
					}
					continue
				}
				if k == MetadataKeyMailboxes {
					if err := applyTenantMailboxesMetadata(metadata, v); err != nil {
						writeError(w, http.StatusBadRequest, "invalid_mailboxes", err.Error(), nil)
						return
					}
					continue
				}
				if k == MetadataKeyServiceBranding {
					branding, err := mergeServiceBranding(metadata[k], v)
					if err != nil {
						writeError(w, http.StatusBadRequest, "invalid_service_branding", err.Error(), nil)
						return
					}
					if err := persistBrandingIcons(r.Context(), id, branding); err != nil {
						h.logger.Error("service icons not stored", zap.Error(err))
						writeError(w, http.StatusBadGateway, "storage_unavailable", "could not store the service icon, try again", nil)
						return
					}
					metadata[k] = branding
					continue
				}
				metadata[k] = v
			}
		}
		if req.ContactEmail != "" {
			metadata["contact_email"] = req.ContactEmail
		}
		if req.ContactPhone != "" {
			metadata["contact_phone"] = req.ContactPhone
		}
		update.SetMetadata(metadata)
		// The metadata map is written whole, so only over the row it was read from: a policy change
		// or another save in between must not be reverted silently.
		if existing != nil {
			update.Where(tenant.UpdatedAtEQ(existing.UpdatedAt))
		}
	}

	t, err := update.Save(r.Context())
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusConflict, "tenant_changed", "This organisation was changed by someone else. Reload and try again.", nil)
			return
		}
		if ent.IsConstraintError(err) {
			writeError(w, http.StatusConflict, "slug_taken", "that slug is already used by another organization", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "failed to update tenant", nil)
		return
	}

	// A renamed tenant signs in through /{new-slug}/auth/callback, and a tenant whose use cases
	// changed signs in to a different set of apps; move the URIs now so login works at once. A
	// failure is logged and the Reprovision redirect URIs action repairs it.
	if existing != nil && (existing.Slug != t.Slug || !sameUseCases(auth.TenantUseCases(existing), auth.TenantUseCases(t))) {
		if err := auth.RenameTenantRedirectURIs(r.Context(), h.ent, existing.Slug, t); err != nil {
			h.logger.Error("tenant redirect URIs were not moved",
				zap.String("old_slug", existing.Slug), zap.String("new_slug", t.Slug), zap.Error(err))
		}
	}

	// Re-publish business identity + tax details so treasury-api can re-sync the
	// tenant's invoice issuer block / payment-details config on profile edits.
	actor := ""
	if claims, _ := authmiddleware.ClaimsFromContext(r.Context()); claims != nil {
		actor = claims.Subject
	}
	h.publishTenantLifecycleEvent(r.Context(), t, "updated", actor)

	oldSlug := ""
	if existing != nil {
		oldSlug = existing.Slug
	}
	h.invalidateTenantCache(r.Context(), t.Slug, oldSlug)
	h.releaseTenantImages(r.Context(), imagesBefore, tenantImages(t))

	// Which roles must prove a second factor is the platform's business: a tenant's own admin
	// gets the tenant back without it.
	if !h.requireAdmin(r) {
		t.Metadata = auth.WithoutMFAPolicyMetadata(t.Metadata)
	}
	writeJSON(w, http.StatusOK, t)
}

func (h *AdminHandler) DeleteTenant(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	idStr := chi.URLParam(r, "tenant_id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid id", nil)
		return
	}

	ctx := r.Context()
	t, err := h.ent.Tenant.Get(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
		return
	}
	// A deleted tenant goes from the whole platform, not just auth: purgeTenant removes its
	// accounts with no other tenant and its auth rows, then tells every service (tenant.purge).
	if err := h.purgeTenant(ctx, t, sharedevents.PurgeReasonTenantDeleted); err != nil {
		h.logger.Error("delete tenant: purge failed", zap.String("tenant_id", id.String()), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to delete tenant: "+err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ApproveTenant handles POST /api/v1/admin/tenants/{tenant_id}/approve — activates a
// self-registered tenant that's awaiting platform-admin review (Tenant.status ==
// auth.TenantStatusPendingApproval), letting its founder (and anyone else who tried to
// join it) actually log in for the first time. Everything else about the tenant (trial
// subscription, HQ outlet, redirect URIs) was already provisioned at registration time —
// this endpoint only flips status.
func (h *AdminHandler) ApproveTenant(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid id", nil)
		return
	}
	t, err := h.ent.Tenant.Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
		return
	}
	if t.Status != auth.TenantStatusPendingApproval {
		writeError(w, http.StatusConflict, "invalid_state",
			fmt.Sprintf("tenant status is %q, not pending approval", t.Status), nil)
		return
	}
	t, err = h.ent.Tenant.UpdateOneID(id).SetStatus("active").Save(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to approve tenant", nil)
		return
	}
	actor := ""
	if claims, _ := authmiddleware.ClaimsFromContext(r.Context()); claims != nil {
		actor = claims.Subject
	}
	// A tenant whose sign-up trial failed gets it now: without a plan every service refuses it.
	if auth.EnsureTrial(r.Context(), h.ent, h.subClient, h.logger, t) {
		if fresh, err := h.ent.Tenant.Get(r.Context(), id); err == nil {
			t = fresh
		}
	}
	h.publishTenantLifecycleEvent(r.Context(), t, "approved", actor)
	// Services listen for updated, not approved: without it they kept the tenant pending
	// (2026-11-25, MarketFlow showed no public page for an approved tenant).
	h.publishTenantLifecycleEvent(r.Context(), t, "updated", actor)
	h.notifyFounder(r.Context(), t, "approved", "")
	writeJSON(w, http.StatusOK, t)
}

// RejectTenant handles POST /api/v1/admin/tenants/{tenant_id}/reject — declines a
// pending_approval tenant registration. Optional JSON body {"reason": "..."} is stored in
// tenant metadata for the audit trail. A rejected tenant stays in the database (not
// deleted) so the decision and its reason remain visible; DeleteTenant is still available
// separately if a platform admin wants to remove it entirely.
func (h *AdminHandler) RejectTenant(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid id", nil)
		return
	}
	var req struct {
		Reason string `json:"reason,omitempty"`
	}
	_ = decodeJSON(r, &req) // body is optional; ignore a missing/empty one

	t, err := h.ent.Tenant.Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
		return
	}
	if t.Status != auth.TenantStatusPendingApproval {
		writeError(w, http.StatusConflict, "invalid_state",
			fmt.Sprintf("tenant status is %q, not pending approval", t.Status), nil)
		return
	}
	update := h.ent.Tenant.UpdateOneID(id).SetStatus(auth.TenantStatusRejected)
	if reason := strings.TrimSpace(req.Reason); reason != "" {
		meta := map[string]any{}
		if t.Metadata != nil {
			meta = t.Metadata
		}
		meta["rejection_reason"] = reason
		update = update.SetMetadata(meta)
	}
	t, err = update.Save(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to reject tenant", nil)
		return
	}
	actor := ""
	if claims, _ := authmiddleware.ClaimsFromContext(r.Context()); claims != nil {
		actor = claims.Subject
	}
	h.publishTenantLifecycleEvent(r.Context(), t, "rejected", actor)
	h.notifyFounder(r.Context(), t, "rejected", strings.TrimSpace(req.Reason))
	// A declined registration is hard deleted from the whole platform (user rule, 2026-11-03),
	// after the founder has been told: its data and accounts go, every service is told.
	if err := h.purgeTenant(r.Context(), t, sharedevents.PurgeReasonRegistrationRejected); err != nil {
		h.logger.Error("reject tenant: purge failed", zap.String("tenant_id", id.String()), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "tenant rejected but not deleted: "+err.Error(), nil)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// notifyFounder emails the tenant's founding user (its earliest TenantMembership — every
// self-registered org has exactly one at the moment it's pending_approval, see
// auth.Service.Register's create_new path) that their registration was approved or
// rejected. Publishes auth.tenant.{approved,rejected}.notify — a DEDICATED event, kept
// separate from publishTenantLifecycleEvent's generic created/updated/approved/rejected
// payload — so this founder lookup only ever runs for these two actions, not on every
// tenant profile edit. notifications-api's auth_consumer.go renders auth/tenant_approved
// or auth/tenant_rejected and sends it; best-effort, a lookup/publish failure here must
// never block the approve/reject response itself.
func (h *AdminHandler) notifyFounder(ctx context.Context, t *ent.Tenant, eventType, reason string) {
	membership, err := h.ent.TenantMembership.Query().
		Where(tenantmembership.TenantID(t.ID)).
		Order(ent.Asc(tenantmembership.FieldCreatedAt)).
		WithUser().
		First(ctx)
	if err != nil || membership.Edges.User == nil || membership.Edges.User.Email == "" {
		h.logger.Warn("notifyFounder: could not resolve a founding user to email",
			zap.String("tenant_id", t.ID.String()), zap.String("event_type", eventType), zap.Error(err))
		return
	}
	founder := membership.Edges.User
	name := profileStr(founder.Profile, "name")
	if name == "" {
		name = founder.Email
	}
	payload := map[string]any{
		"tenant_id": t.ID.String(),
		"email":     founder.Email,
		"name":      name,
		"org_name":  t.Name,
		"login_url": h.founderLoginURL(ctx, t),
	}
	if reason != "" {
		payload["reason"] = reason
	}
	h.publishEvent(ctx, t.ID, "auth.tenant", t.ID, eventType+".notify", payload)
}

// sameUseCases reports whether two use case lists hold the same values, ignoring order.
func sameUseCases(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]int, len(a))
	for _, u := range a {
		seen[u]++
	}
	for _, u := range b {
		if seen[u] == 0 {
			return false
		}
		seen[u]--
	}
	return true
}

// ProvisionTenantOAuthRedirects ensures the tenant's /{slug}/auth/callback URIs are
// registered on the OAuth clients serving its use cases and removed from the others. Safe to
// call any number of times.
// Called automatically on tenant creation; this endpoint lets admins re-trigger it
// retroactively for tenants that were created before OAuth clients existed.
// POST /api/v1/admin/tenants/{tenant_id}/provision-oauth-redirects
func (h *AdminHandler) ProvisionTenantOAuthRedirects(w http.ResponseWriter, r *http.Request) {
	tenantID, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}
	// Platform owners only (2026-12-02): OAuth client redirect URIs are platform configuration. A
	// tenant's own slug or use case change moves its URIs by itself (UpdateTenant).
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "platform owner required", nil)
		return
	}
	t, err := h.ent.Tenant.Get(r.Context(), tenantID)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
		} else {
			writeError(w, http.StatusInternalServerError, "server_error", "failed to load tenant", nil)
		}
		return
	}
	if err := auth.AppendTenantRedirectURIs(r.Context(), h.ent, t); err != nil {
		h.logger.Error("failed to provision tenant redirect URIs",
			zap.String("tenant_slug", t.Slug), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to provision redirect URIs", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "provisioned",
		"slug":    t.Slug,
		"message": fmt.Sprintf("Redirect URIs provisioned for tenant: %s", t.Slug),
	})
}

// randomString returns a cryptographically-random URL-safe string of length n.
func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return base64.URLEncoding.EncodeToString(b)[:n]
}

// Clients
type clientRequest struct {
	ClientID     string   `json:"client_id"`
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	Scopes       []string `json:"scopes"`
	Public       bool     `json:"public"`
	TenantID     string   `json:"tenant_id"`
}

// CreateClient registers an OAuth client. Confidential clients (public=false, the
// default for anything not explicitly marked public) get an auto-generated
// client_secret, returned ONCE in the response (never re-servable, mirroring the
// App/APIKey "shown once" pattern) and stored only as a SHA-256 hash — this is the
// single path that actually mints a usable OAuth client_id/client_secret pair
// (the previously-separate, redundant `/api/v1/developer/clients` endpoints are
// gone; this is the consolidated one). client_id is caller-supplied if given
// (e.g. a stable id for a known first-party frontend) or auto-generated otherwise.
func (h *AdminHandler) CreateClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	var req clientRequest
	if err := decodeJSON(r, &req); err != nil || req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	clientID := req.ClientID
	if clientID == "" {
		clientID = randomString(32)
	}
	create := h.ent.OAuthClient.Create().
		SetClientID(clientID).
		SetName(req.Name).
		SetRedirectUris(req.RedirectURIs).
		SetAllowedScopes(req.Scopes).
		SetPublic(req.Public)
	if req.TenantID != "" {
		create.SetTenantID(req.TenantID)
	}
	var plainSecret string
	if !req.Public {
		plainSecret = randomString(48)
		create.SetClientSecret(hashAPIKey(plainSecret))
	}
	c, err := create.Save(r.Context())
	if err != nil {
		writeError(w, http.StatusBadRequest, "conflict", "could not create client", nil)
		return
	}
	if plainSecret == "" {
		writeJSON(w, http.StatusCreated, c)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":             c.ID,
		"client_id":      c.ClientID,
		"client_secret":  plainSecret, // shown once — only the hash is stored
		"name":           c.Name,
		"redirect_uris":  c.RedirectUris,
		"allowed_scopes": c.AllowedScopes,
		"public":         c.Public,
		"tenant_id":      c.TenantID,
		"created_at":     c.CreatedAt,
	})
}

// RotateClientSecret regenerates a confidential client's secret. The old secret
// stops working immediately (same semantics as App.RotateToken).
func (h *AdminHandler) RotateClientSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "client_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid client id", nil)
		return
	}
	existing, err := h.ent.OAuthClient.Get(r.Context(), id)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "client not found", nil)
		} else {
			writeError(w, http.StatusInternalServerError, "server_error", "failed to load client", nil)
		}
		return
	}
	if existing.Public {
		writeError(w, http.StatusConflict, "invalid_state", "public clients have no secret to rotate", nil)
		return
	}
	plainSecret := randomString(48)
	c, err := h.ent.OAuthClient.UpdateOneID(id).SetClientSecret(hashAPIKey(plainSecret)).Save(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to rotate secret", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":            c.ID,
		"client_id":     c.ClientID,
		"client_secret": plainSecret,
	})
}

func (h *AdminHandler) ListClients(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	p := pagination.Parse(r)
	q := h.ent.OAuthClient.Query().Where(oauthclient.PublicEQ(true))
	total, err := q.Count(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list clients", nil)
		return
	}
	items, err := q.Limit(p.Limit).Offset(p.Offset).All(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list clients", nil)
		return
	}
	writeJSON(w, http.StatusOK, pagination.NewResponse(items, total, p))
}

// GetClient returns a single OAuth client by ID.
func (h *AdminHandler) GetClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "client_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid client id", nil)
		return
	}
	c, err := h.ent.OAuthClient.Get(r.Context(), id)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "client not found", nil)
		} else {
			writeError(w, http.StatusInternalServerError, "server_error", "failed to get client", nil)
		}
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// UpdateClient updates an existing OAuth client.
func (h *AdminHandler) UpdateClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "client_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid client id", nil)
		return
	}
	var req clientRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	update := h.ent.OAuthClient.UpdateOneID(id)
	if req.Name != "" {
		update = update.SetName(req.Name)
	}
	if req.RedirectURIs != nil {
		update = update.SetRedirectUris(req.RedirectURIs)
	}
	if req.Scopes != nil {
		update = update.SetAllowedScopes(req.Scopes)
	}
	update = update.SetPublic(req.Public)
	c, err := update.Save(r.Context())
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "client not found", nil)
		} else {
			writeError(w, http.StatusInternalServerError, "server_error", "failed to update client", nil)
		}
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// DeleteClient deletes an OAuth client by ID.
func (h *AdminHandler) DeleteClient(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	id, err := uuid.Parse(chi.URLParam(r, "client_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid client id", nil)
		return
	}
	err = h.ent.OAuthClient.DeleteOneID(id).Exec(r.Context())
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "client not found", nil)
		} else {
			writeError(w, http.StatusInternalServerError, "server_error", "failed to delete client", nil)
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// Key rotation
func (h *AdminHandler) RotateKeys(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	if h.tokens == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "token service not available", nil)
		return
	}
	if err := h.tokens.ReloadFromFiles(); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "reload failed", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "rotated"})
}

// Entitlements endpoints
type entitlementUpsertRequest struct {
	TenantID    string         `json:"tenant_id"`
	FeatureCode string         `json:"feature_code"`
	Limit       map[string]any `json:"limit"`
	PlanSource  string         `json:"plan_source"`
}

func (h *AdminHandler) UpsertEntitlement(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	var req entitlementUpsertRequest
	if err := decodeJSON(r, &req); err != nil || req.TenantID == "" || req.FeatureCode == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	tenantID, _ := uuid.Parse(req.TenantID)
	if err := h.entSvc.Upsert(r.Context(), entitlements.Entitlement{
		TenantID:    tenantID,
		FeatureCode: req.FeatureCode,
		Limit:       req.Limit,
		PlanSource:  req.PlanSource,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "upsert failed", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *AdminHandler) ListEntitlements(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	tenantIDStr := r.URL.Query().Get("tenant_id")
	tenantID, _ := uuid.Parse(tenantIDStr)
	items, err := h.entSvc.List(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "list failed", nil)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

// Usage endpoint (increment)
type usageIncRequest struct {
	TenantID string `json:"tenant_id"`
	Type     string `json:"type"`
	Amount   int    `json:"amount"`
}

func (h *AdminHandler) IncrementUsage(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	var req usageIncRequest
	if err := decodeJSON(r, &req); err != nil || req.TenantID == "" || req.Type == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	tenantID, _ := uuid.Parse(req.TenantID)
	var err error
	switch req.Type {
	case "auth_transactions":
		err = h.useSvc.IncrementAuthTransactions(r.Context(), tenantID, req.Amount)
	case "mfa_prompts":
		err = h.useSvc.IncrementMFAPrompts(r.Context(), tenantID, req.Amount)
	default:
		writeError(w, http.StatusBadRequest, "invalid_type", "unsupported usage type", nil)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "increment failed", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Integration Config endpoints
type integrationConfigRequest struct {
	TenantID    string            `json:"tenant_id,omitempty"`
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name"`
	Description string            `json:"description,omitempty"`
	BaseURL     string            `json:"base_url,omitempty"`
	Credentials map[string]string `json:"credentials"`
	Endpoints   map[string]string `json:"endpoints,omitempty"`
	IsActive    bool              `json:"is_active"`
	Environment string            `json:"environment,omitempty"`
}

type integrationConfigResponse struct {
	ID          string  `json:"id"`
	TenantID    *string `json:"tenant_id,omitempty"`
	Name        string  `json:"name"`
	DisplayName string  `json:"display_name"`
	Description string  `json:"description,omitempty"`
	IsActive    bool    `json:"is_active"`
	Status      string  `json:"status"`
	Environment string  `json:"environment"`
	CreatedAt   string  `json:"created_at"`
	UpdatedAt   string  `json:"updated_at"`
}

// platformOnlyIntegrations are integrations whose credentials MUST live at
// platform scope (tenant_id = NULL). OAuth identity providers are shared
// infrastructure: all tenants authenticate through the same Google/Microsoft/
// GitHub app, with per-tenant context carried in the OAuth state JWT rather
// than in a per-tenant client_id/secret. Duplicating credentials per tenant
// would also leak secrets across the admin surface — disallow it.
var platformOnlyIntegrations = map[string]bool{
	"google":    true,
	"microsoft": true,
	"github":    true,
	"tiktok":    true,
	// System keys must also stay platform-wide.
	"system_encryption_key":              true,
	platformAlertChannelsIntegrationName: true,
}

func (h *AdminHandler) CreateIntegrationConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}
	var req integrationConfigRequest
	if err := decodeJSON(r, &req); err != nil || req.Name == "" || req.Credentials == nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}

	var tenantID *uuid.UUID
	if req.TenantID != "" {
		tid, err := uuid.Parse(req.TenantID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
			return
		}
		tenantID = &tid
	}

	// Enforce platform scope for integrations that are inherently shared.
	// Silently drop the tenant_id instead of erroring — lets the admin UI
	// send the same shape for every provider without having to special-case.
	if platformOnlyIntegrations[req.Name] {
		tenantID = nil
	}

	err := h.integrations.SaveConfig(r.Context(), tenantID, req.Name, req.DisplayName, req.Credentials)
	if err != nil {
		h.logger.Error("Failed to save integration config", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not save config", nil)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"status": "ok"})
}

func (h *AdminHandler) GetIntegrationConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid id", nil)
		return
	}

	config, err := h.integrations.GetByID(r.Context(), id)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "config not found", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "failed to get config", nil)
		return
	}

	var tidStr *string
	if config.TenantID != nil {
		s := config.TenantID.String()
		tidStr = &s
	}

	writeJSON(w, http.StatusOK, integrationConfigResponse{
		ID:          config.ID.String(),
		TenantID:    tidStr,
		Name:        config.Name,
		DisplayName: config.DisplayName,
		Description: config.Description,
		IsActive:    config.IsActive,
		Status:      config.Status,
		Environment: config.Environment,
		CreatedAt:   config.CreatedAt.Format(time.RFC3339),
		UpdatedAt:   config.UpdatedAt.Format(time.RFC3339),
	})
}

func (h *AdminHandler) ListIntegrationConfigs(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}

	tenantIDStr := r.URL.Query().Get("tenant_id")
	var tenantID *uuid.UUID
	if tenantIDStr != "" {
		tid, err := uuid.Parse(tenantIDStr)
		if err == nil {
			tenantID = &tid
		}
	}

	configs, err := h.integrations.ListAll(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to list configs", nil)
		return
	}

	response := make([]integrationConfigResponse, 0)
	for _, c := range configs {
		var tidStr *string
		if c.TenantID != nil {
			s := c.TenantID.String()
			tidStr = &s
		}
		response = append(response, integrationConfigResponse{
			ID:          c.ID.String(),
			TenantID:    tidStr,
			Name:        c.Name,
			DisplayName: c.DisplayName,
			IsActive:    c.IsActive,
			Status:      c.Status,
			CreatedAt:   c.CreatedAt.Format(time.RFC3339),
			UpdatedAt:   c.UpdatedAt.Format(time.RFC3339),
		})
	}

	writeJSON(w, http.StatusOK, response)
}

func (h *AdminHandler) DeleteIntegrationConfig(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid id", nil)
		return
	}

	if err := h.integrations.Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to delete config", nil)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (h *AdminHandler) UpdateIntegrationStatus(w http.ResponseWriter, r *http.Request) {
	if !h.requireAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "admin scope required", nil)
		return
	}

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid id", nil)
		return
	}

	var req struct {
		IsActive bool `json:"is_active"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}

	if err := h.integrations.UpdateStatus(r.Context(), id, req.IsActive); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to update status", nil)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// platformAlertChannelsIntegrationName is the IntegrationConfig name platform
// admins use (via the existing generic integrations CRUD, POST /admin/integrations)
// to configure where fleet-health-watcher sends alerts — mirrors how OAuth
// provider credentials are already managed, per the 2026-08-16 incident
// follow-up decision to make this admin-UI-configurable rather than a bare
// kubectl-managed secret.
const platformAlertChannelsIntegrationName = "platform_alert_channels"

// S2SPlatformAlertSettings serves GET /api/v1/s2s/platform-alert-settings
// (X-API-Key gated, see requireInternalKey in router.go) for the
// fleet-health-watcher CronJob to fetch the admin-configured Slack webhook
// URL / alert email. Returns an empty object (200) rather than 404 when
// nothing has been configured yet — the caller falls back to its own static
// default in that case, so this is never a hard dependency for alerting to
// work at all.
func (h *AdminHandler) S2SPlatformAlertSettings(w http.ResponseWriter, r *http.Request) {
	creds, err := h.integrations.GetDecryptedConfig(r.Context(), nil, platformAlertChannelsIntegrationName)
	if err != nil {
		// Not configured yet, or decryption unavailable — degrade to empty,
		// never error, so the caller's static fallback still fires.
		writeJSON(w, http.StatusOK, map[string]string{})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"slack_webhook_url": creds["slack_webhook_url"],
		"alert_email_to":    creds["alert_email_to"],
		// alert_whatsapp_to: comma separated ops numbers for payment provider outage alerts
		// (notifications-api gateway_health_alert.go), sent with an approved WhatsApp template.
		"alert_whatsapp_to": creds["alert_whatsapp_to"],
	})
}

// Tenant Member Management Endpoints

type addTenantMemberRequest struct {
	UserID   string   `json:"user_id"`
	Email    string   `json:"email,omitempty"` // alternative to user_id; resolved server-side
	Roles    []string `json:"roles"`
	OutletID string   `json:"outlet_id,omitempty"`
	// OutletIDs limits a manager to these outlets (resolveMemberOutlets); absent = no limit set.
	OutletIDs []string `json:"outlet_ids,omitempty"`
	// Direct-add fields: when email is not an existing user, the account is
	// created on the fly (#3). Name/Phone seed the profile; PIN (4 digits) is
	// optionally provisioned for the given Service (default "pos") so terminal
	// login works immediately and independently of the SSO password.
	Name    string `json:"name,omitempty"`
	Phone   string `json:"phone,omitempty"`
	PIN     string `json:"pin,omitempty"`
	Service string `json:"service,omitempty"`
	// MergeRoles adds Roles to an existing member's roles instead of replacing them. Customer portal
	// invites (Maskani owners) set it, so inviting someone who is already staff keeps their staff roles.
	MergeRoles bool `json:"merge_roles,omitempty"`
	// SkipWelcome stops the generic welcome email for this add. Set by callers that send their
	// own onboarding email with the credentials (Digitika student and parent accounts).
	SkipWelcome bool `json:"skip_welcome,omitempty"`
	// Services assigns the member's services (pos, inventory, ...); omitted, the services follow
	// the roles. Each must be in the tenant's plan and backed by one of the roles.
	Services []string `json:"services,omitempty"`
}

// mergeRoleLists returns current plus any of extra not already present, in order.
func mergeRoleLists(current, extra []string) []string {
	out := append([]string{}, current...)
	seen := make(map[string]bool, len(out))
	for _, r := range out {
		seen[r] = true
	}
	for _, r := range extra {
		if r != "" && !seen[r] {
			out = append(out, r)
			seen[r] = true
		}
	}
	return out
}

// attachPhoneIfFree gives an existing account the phone when no account holds it yet, so a member
// added by email can also sign in with a phone code. A number held by a real account is left alone.
// A number held by a phone-only placeholder of this same person (minted by an earlier phone invite)
// moves to this account, but only when the placeholder belongs to no other tenant, so one tenant's
// admin can never take a number away from someone's access elsewhere. Without this the phone code
// lookup found the placeholder, which was not a member, and no code was ever sent.
func (h *AdminHandler) attachPhoneIfFree(ctx context.Context, tenantID, userID uuid.UUID, rawPhone string) {
	phone, err := validateAndNormalizePhone(strings.TrimSpace(rawPhone))
	if err != nil {
		return
	}
	// A phone is a way to sign in as the account. A tenant admin may set one only on an account
	// that belongs to their tenant alone; otherwise they could sign in as someone with access to
	// other organisations (audit H3). That person adds their own phone, verified by code.
	if !accountOnlyInTenant(ctx, h.ent, userID, tenantID) {
		h.logger.Info("member phone not attached: account belongs to other tenants",
			zap.String("tenant_id", tenantID.String()), zap.String("user_id", userID.String()))
		return
	}
	holder, err := h.ent.UserPhone.Query().Where(userphone.PhoneEQ(phone)).WithUser().Only(ctx)
	if err == nil {
		if holder.UserID != userID {
			h.reclaimPlaceholderPhone(ctx, tenantID, userID, holder)
		}
		return
	}
	if !ent.IsNotFound(err) {
		return
	}
	hasPrimary, _ := h.ent.UserPhone.Query().Where(userphone.UserIDEQ(userID), userphone.IsPrimaryEQ(true)).Exist(ctx)
	if _, err := h.ent.UserPhone.Create().SetUserID(userID).SetPhone(phone).SetIsPrimary(!hasPrimary).Save(ctx); err != nil && !ent.IsConstraintError(err) {
		h.logger.Warn("attach member phone", zap.Error(err))
	}
}

// reclaimPlaceholderPhone moves a phone from a phone-only placeholder account to userID when the
// placeholder has no active membership outside tenantID. Its membership here is retired, since
// the real account is being added in its place.
func (h *AdminHandler) reclaimPlaceholderPhone(ctx context.Context, tenantID, userID uuid.UUID, holder *ent.UserPhone) {
	if holder.Edges.User == nil || !strings.HasSuffix(strings.ToLower(holder.Edges.User.Email), "@placeholder.local") {
		return
	}
	elsewhere, err := h.ent.TenantMembership.Query().Where(
		tenantmembership.UserID(holder.UserID),
		tenantmembership.TenantIDNEQ(tenantID),
		tenantmembership.Status("active"),
	).Exist(ctx)
	if err != nil || elsewhere {
		return
	}
	hasPrimary, _ := h.ent.UserPhone.Query().Where(userphone.UserIDEQ(userID), userphone.IsPrimaryEQ(true)).Exist(ctx)
	tx, err := h.ent.Tx(ctx)
	if err != nil {
		return
	}
	if err := tx.UserPhone.UpdateOne(holder).SetUserID(userID).SetIsPrimary(!hasPrimary).Exec(ctx); err != nil {
		_ = tx.Rollback()
		h.logger.Warn("reclaim placeholder phone", zap.Error(err))
		return
	}
	if err := tx.TenantMembership.Update().Where(
		tenantmembership.UserID(holder.UserID), tenantmembership.TenantID(tenantID),
	).SetStatus("deactivated").Exec(ctx); err != nil {
		_ = tx.Rollback()
		h.logger.Warn("retire placeholder membership", zap.Error(err))
		return
	}
	if err := tx.Commit(); err != nil {
		h.logger.Warn("reclaim placeholder phone commit", zap.Error(err))
		return
	}
	h.logger.Info("member phone moved from placeholder account",
		zap.String("tenant_id", tenantID.String()), zap.String("to_user", userID.String()),
		zap.String("from_user", holder.UserID.String()))
}

// updateMemberRequest is used by UpdateTenantMember. All fields are optional:
// - roles: only updated when non-empty; omit to leave roles unchanged
// - outlet_id: non-empty UUID sets it; empty string or absent clears it
// - status: non-empty sets the membership status (active|suspended|deactivated)
type updateMemberRequest struct {
	Roles    []string `json:"roles"`
	OutletID *string  `json:"outlet_id"` // pointer: nil = omitted (no change), "" = clear
	Status   string   `json:"status,omitempty"`
	// OutletIDs limits a manager to these outlets; nil = no change, empty = tenant-wide. See
	// resolveMemberOutlets for which roles may hold more than one.
	OutletIDs *[]string `json:"outlet_ids,omitempty"`
	// Services assigns the member's services; nil = no change. Each must be in the tenant's plan
	// and backed by one of the member's (new) roles.
	Services *[]string `json:"services,omitempty"`
	// ServicesFollowRoles clears the assignment so the services follow the roles again.
	ServicesFollowRoles bool `json:"services_follow_roles,omitempty"`
}

type tenantMemberResponse struct {
	ID       string   `json:"id"`
	UserID   string   `json:"user_id"`
	TenantID string   `json:"tenant_id"`
	Roles    []string `json:"roles"`
	Status   string   `json:"status"`
	OutletID *string  `json:"outlet_id,omitempty"`
	// OutletIDs is the outlets a manager is limited to (absent: tenant-wide or one home outlet).
	OutletIDs []string `json:"outlet_ids,omitempty"`
	// Services is what a tenant admin assigned (absent: the services follow the roles);
	// EffectiveServices is what the member gets ("*" = every service).
	Services          []string `json:"services,omitempty"`
	EffectiveServices []string `json:"effective_services,omitempty"`
	CreatedAt         string   `json:"created_at"`
	UpdatedAt         string   `json:"updated_at"`
	// TempPassword is returned ONCE when a direct-add created a brand-new account,
	// so the admin can relay it. Never persisted in plaintext, never emailed.
	TempPassword string `json:"temp_password,omitempty"`
}

type directAddFailure struct {
	status  int
	code    string
	message string
}

// phonePlaceholderEmail mints the synthetic address for a phone-only account (shared with the
// phone self-signup in the auth service).
func phonePlaceholderEmail(e164 string) string {
	return auth.PhonePlaceholderEmail(e164)
}

// createDirectAddUser creates an active account for a direct-add member. With withPassword the
// account gets a temporary password (returned once) that must be changed on first SSO login;
// without it (phone-only members) the password is random and never revealed, so the account
// signs in only by phone code. A phone, when given and free, is stored as the primary UserPhone
// so phone code sign-in works.
func (h *AdminHandler) createDirectAddUser(ctx context.Context, tenantID uuid.UUID, email, name, rawPhone string, withPassword bool) (*ent.User, string, *directAddFailure) {
	fail := func(status int, code, msg string) *directAddFailure {
		return &directAddFailure{status: status, code: code, message: msg}
	}
	secret := generateTempPassword()
	hash, err := h.hasher.Hash(secret)
	if err != nil {
		h.logger.Error("hash direct-add password", zap.Error(err))
		return nil, "", fail(http.StatusInternalServerError, "server_error", "could not create account")
	}
	profile := map[string]any{}
	if withPassword {
		profile["must_change_password"] = true
	}
	if n := strings.TrimSpace(name); n != "" {
		profile["name"] = n
	}
	phone := ""
	if p := strings.TrimSpace(rawPhone); p != "" {
		profile["phone"] = p
		if norm, pErr := validateAndNormalizePhone(p); pErr == nil {
			phone = norm
		}
	}
	created, err := h.ent.User.Create().
		SetEmail(email).
		SetPasswordHash(hash).
		SetStatus("active").
		SetPrimaryTenantID(tenantID.String()).
		SetProfile(profile).
		Save(ctx)
	if err != nil {
		if ent.IsConstraintError(err) {
			return nil, "", fail(http.StatusConflict, "conflict", "email already in use")
		}
		h.logger.Error("create direct-add user", zap.Error(err))
		return nil, "", fail(http.StatusInternalServerError, "server_error", "could not create account")
	}
	if phone != "" {
		// Unique per platform: a number already held by another account is left there.
		if _, pErr := h.ent.UserPhone.Create().SetUserID(created.ID).SetPhone(phone).SetIsPrimary(true).Save(ctx); pErr != nil && !ent.IsConstraintError(pErr) {
			h.logger.Warn("store direct-add phone", zap.Error(pErr))
		}
	}
	if !withPassword {
		secret = ""
	}
	return created, secret, nil
}

// AddTenantMember adds a user to a tenant with specified roles.
// POST /api/v1/admin/tenants/{tenant_id}/members
func (h *AdminHandler) AddTenantMember(w http.ResponseWriter, r *http.Request) {
	tenantIDStr := chi.URLParam(r, "tenant_id")
	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}
	if !requireTenantPermission(r, tenantID, permUsersAdd) {
		writeError(w, http.StatusForbidden, "forbidden", "You need permission to add team members.", nil)
		return
	}

	var req addTenantMemberRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	if serviceAdminGrantRefused(r, req.Roles) {
		writeError(w, http.StatusForbidden, "admin_role_not_grantable",
			"Admin, owner and superuser roles are given by an organisation admin in the accounts site, not by an app.", nil)
		return
	}
	// Checked before any account is created, against the person's current membership when they
	// already have one: roles they hold pass, a member who outranks the caller is left alone, and
	// a new admin counts against the plan's admin limit. A service adding a member for itself
	// comes in with platform claims and may use its own roles.
	targetID, targetRoles, terr := h.existingAddTarget(r.Context(), tenantID, req)
	if terr != nil {
		h.logger.Error("Failed to look up the member being added", zap.Error(terr))
		writeError(w, http.StatusInternalServerError, "server_error", "user lookup failed", nil)
		return
	}
	if targetRoles != nil && checkCanManageMember(w, r, h.access, targetRoles) {
		return
	}
	if h.checkGrantableRoles(w, r, tenantID, req.Roles, targetRoles) {
		return
	}
	if h.checkAdminLimit(w, r, tenantID, targetID, targetRoles, req.Roles) {
		return
	}
	// Assigned services (optional), checked before any account is created: in the plan and backed
	// by the requested roles (merging roles only adds roles, so the check still holds after it).
	var services []string
	if req.Services != nil {
		var serr *memberServicesError
		if services, serr = h.checkMemberServices(r, tenantID, req.Roles, req.Services); serr != nil {
			writeMemberServicesError(w, serr)
			return
		}
	}

	// Resolve user: accept either user_id (UUID) or email. For invite/direct-add
	// by email, create the account on the fly when it does not yet exist (#3).
	var userID uuid.UUID
	var tempPassword string // set only when a brand-new account is created
	accountCreated := false // a phone-only account made by this call (no temporary password)
	if req.UserID != "" {
		if id, pErr := uuid.Parse(req.UserID); pErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
			return
		} else {
			userID = id
		}
	} else if req.Email != "" {
		email := strings.ToLower(strings.TrimSpace(req.Email))
		u, uErr := h.ent.User.Query().Where(user.EmailEQ(email)).Only(r.Context())
		if uErr == nil {
			userID = u.ID
			if strings.TrimSpace(req.Phone) != "" {
				h.attachPhoneIfFree(r.Context(), tenantID, userID, req.Phone)
			}
		} else if ent.IsNotFound(uErr) {
			// Direct-add: create a new active account with a temporary password.
			// The user must change it on first interactive (SSO) login; a PIN
			// (if provided below) works for terminal login independently.
			created, tp, fail := h.createDirectAddUser(r.Context(), tenantID, email, req.Name, req.Phone, true)
			if fail != nil {
				writeError(w, fail.status, fail.code, fail.message, nil)
				return
			}
			userID, tempPassword = created.ID, tp
		} else {
			writeError(w, http.StatusInternalServerError, "server_error", "user lookup failed", nil)
			return
		}
	} else if strings.TrimSpace(req.Phone) != "" {
		// Phone-only member (customer portals such as Maskani owners and occupants, who sign in
		// with a phone code). An existing account holding the phone is reused; otherwise one is
		// created with a placeholder email and no usable password.
		phone, pErr := validateAndNormalizePhone(strings.TrimSpace(req.Phone))
		if pErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_phone", "phone must include the country code", nil)
			return
		}
		if up, upErr := h.ent.UserPhone.Query().Where(userphone.PhoneEQ(phone)).Only(r.Context()); upErr == nil {
			userID = up.UserID
		} else if ent.IsNotFound(upErr) {
			created, _, fail := h.createDirectAddUser(r.Context(), tenantID, phonePlaceholderEmail(phone), req.Name, phone, false)
			if fail != nil {
				writeError(w, fail.status, fail.code, fail.message, nil)
				return
			}
			accountCreated = true
			userID = created.ID
		} else {
			writeError(w, http.StatusInternalServerError, "server_error", "user lookup failed", nil)
			return
		}
	} else {
		writeError(w, http.StatusBadRequest, "invalid_request", "user_id, email or phone is required", nil)
		return
	}

	// Create or update tenant membership
	existingMember, _ := h.ent.TenantMembership.Query().
		Where(
			tenantmembership.UserID(userID),
			tenantmembership.TenantID(tenantID),
		).
		Only(r.Context())

	// Parse optional outlet_id
	var outletID *uuid.UUID
	if req.OutletID != "" {
		if oid, oErr := uuid.Parse(req.OutletID); oErr == nil {
			outletID = &oid
		}
	}

	if existingMember == nil && outletID == nil && h.isStaffAddFromAccounts(r, req.Roles) {
		outletID = h.defaultOutletID(r.Context(), tenantID)
	}

	var existingRoles []string
	if existingMember != nil {
		existingRoles = existingMember.Roles
		if existingRoles == nil {
			existingRoles = []string{}
		}
	}
	memberRoles := memberRolesFor(r, existingRoles, req.Roles, req.MergeRoles)

	var outletLimit []string
	outletLimitChanged := false
	if len(req.OutletIDs) > 0 {
		var current []string
		if existingMember != nil {
			current = existingMember.OutletIds
		}
		limit, home, changed, oerr := resolveMemberOutlets(memberRoles, current, &req.OutletIDs)
		if oerr != nil {
			writeError(w, http.StatusBadRequest, "invalid_outlets", oerr.Error(), nil)
			return
		}
		check := limit
		if home != "" {
			check = []string{home}
		}
		ok, cerr := h.outletsActiveInTenant(r.Context(), tenantID, check)
		if cerr != nil {
			h.logger.Error("Failed to check member outlets", zap.Error(cerr))
			writeError(w, http.StatusInternalServerError, "server_error", "could not check outlets", nil)
			return
		}
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_outlets", "every outlet must be an active outlet of this organisation", nil)
			return
		}
		outletLimit, outletLimitChanged = limit, changed
		// The home outlet is the floor role's one outlet, or stays inside a manager's list.
		if home == "" && len(limit) > 0 && (outletID == nil || !containsFold(limit, outletID.String())) {
			home = limit[0]
		}
		if home != "" {
			if oid, oErr := uuid.Parse(home); oErr == nil {
				outletID = &oid
			}
		}
	}

	var membership *ent.TenantMembership
	invited := false
	if existingMember != nil && memberReAddRefused(existingMember.Status) {
		// Adding someone again (an invite from any app) never undoes a suspension: reactivating is
		// an explicit status change on the member by a tenant admin (audit H4 and MF #3).
		if existingMember.Status == memberStatusInvited {
			writeError(w, http.StatusConflict, "invitation_pending", "This person was already invited and has not accepted yet.", nil)
			return
		}
		writeError(w, http.StatusConflict, "member_inactive",
			"This person's membership is "+existingMember.Status+". A tenant admin can reactivate it on the member's page.", nil)
		return
	}
	if existingMember != nil {
		// Update existing. A portal invite adds its role; an admin add sets the roles as given.
		upd := existingMember.Update().
			SetRoles(memberRoles)
		if outletID != nil {
			upd = upd.SetOutletID(*outletID)
		}
		if outletLimitChanged {
			if len(outletLimit) > 0 {
				upd = upd.SetOutletIds(outletLimit)
			} else {
				upd = upd.ClearOutletIds()
			}
		}
		if services != nil {
			upd = upd.SetServices(services)
		}
		membership, err = upd.Save(r.Context())
	} else {
		// Create new. An account that already existed joins only after its owner accepts (audit H4,
		// owner decision 2026-11-10); a new account, or an interactive platform owner, joins at once.
		invited = needsMemberConsent(tempPassword != "" || accountCreated, interactivePlatformOwner(r), isPortalAdd(req.Phone, req.Roles))
		status := "active"
		if invited {
			status = memberStatusInvited
		}
		// Create new
		crt := h.ent.TenantMembership.Create().
			SetUserID(userID).
			SetTenantID(tenantID).
			SetRoles(req.Roles).
			SetStatus(status)
		if outletID != nil {
			crt = crt.SetOutletID(*outletID)
		}
		if len(outletLimit) > 0 {
			crt = crt.SetOutletIds(outletLimit)
		}
		if services != nil {
			crt = crt.SetServices(services)
		}
		membership, err = crt.Save(r.Context())
	}

	if err != nil {
		h.logger.Error("Failed to add tenant member", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not add member", nil)
		return
	}
	// A service adding a member for itself (its own team page, or a PIN for its terminal) grants
	// that service: before the created event below, which carries the member's services.
	if req.Service != "" && services == nil {
		membership = h.grantMemberService(r.Context(), membership, strings.ToLower(strings.TrimSpace(req.Service)))
	}
	if invited {
		h.notifyMemberInvite(r.Context(), tenantID, userID)
		h.writeAudit(r, tenantID, "auth.tenant_member.invited", "tenant_membership", userID.String(),
			map[string]any{"roles": membership.Roles})
		writeJSON(w, http.StatusAccepted, map[string]any{
			"id": membership.ID.String(), "user_id": userID.String(), "tenant_id": tenantID.String(),
			"roles": membership.Roles, "status": membership.Status,
			"message": "This person already has an account. They were emailed an invitation and join once they accept.",
		})
		return
	}

	// Publish auth.user.created so downstream services (pos-api, etc.) can provision the user.
	u, userErr := h.ent.User.Get(r.Context(), userID)
	if userErr == nil {
		tenantSlug := ""
		if t, tErr := h.ent.Tenant.Get(r.Context(), tenantID); tErr == nil {
			tenantSlug = t.Slug
		}
		payload := map[string]any{
			"user_id":        userID.String(),
			"email":          u.Email,
			"full_name":      profileStr(u.Profile, "name"),
			"phone":          profileStr(u.Profile, "phone"),
			"tenant_id":      tenantID.String(),
			"tenant_slug":    tenantSlug,
			"roles":          membership.Roles,
			"method":         "admin_provisioned",
			"email_verified": u.EmailVerified,
		}
		if outletID != nil {
			payload["outlet_id"] = outletID.String()
			// Also include the human-readable outlet code — the seed path
			// (cmd/seed/seed_users.go) already sends this so downstream services
			// (e.g. truload-backend's AuthDemoSyncService) can route a persona to
			// its outlet-scoped local org without reverse-engineering this UUID.
			// Without it, a member added here (rather than via seed) would silently
			// fall back to that consumer's primary/default outlet.
			if o, oErr := h.ent.Outlet.Get(r.Context(), *outletID); oErr == nil {
				payload["outlet_code"] = o.Code
			}
		}
		if len(outletLimit) > 0 {
			payload["outlet_ids"] = outletLimit
		}
		// For brand-new accounts, flag a welcome email with the SSO login link.
		// The plaintext temp password is never emitted — only the login URL is.
		if tempPassword != "" {
			payload["welcome"] = true
			payload["must_change_password"] = true
			payload["login_url"] = h.authUIURL
			// A one-time set-password link (72 hours) instead of a password nobody receives
			// (owner, 10 November 2026). Without it the welcome falls back to the sign-in link.
			if link := issueSetPasswordLink(r.Context(), h.setPassword, h.logger, userID, tenantSlug, req.Service); link != "" {
				payload["set_password_url"] = link
			}
		}
		if req.SkipWelcome {
			payload["skip_welcome"] = true
		}
		h.publishEvent(r.Context(), tenantID, "auth.user", userID, "created", payload)

		// Optionally provision a service PIN so terminal (POS) login works
		// immediately. Mirrors SetUserServicePIN: hash + publish pin_set.
		if req.PIN != "" {
			h.provisionMemberPIN(r.Context(), tenantID, userID, tenantSlug, req.Service, req.PIN, req.Roles, profileStr(u.Profile, "name"), u.Email)
		}
	}

	var outletIDStr *string
	if membership.OutletID != nil {
		s := membership.OutletID.String()
		outletIDStr = &s
	}
	writeJSON(w, http.StatusCreated, tenantMemberResponse{
		ID:                membership.ID.String(),
		UserID:            membership.UserID.String(),
		TenantID:          membership.TenantID.String(),
		Roles:             membership.Roles,
		Status:            membership.Status,
		OutletID:          outletIDStr,
		Services:          membership.Services,
		EffectiveServices: h.effectiveMemberServices(r.Context(), membership),
		CreatedAt:         membership.CreatedAt.Format(time.RFC3339),
		UpdatedAt:         membership.UpdatedAt.Format(time.RFC3339),
		TempPassword:      tempPassword,
	})
}

// weakServicePINs blocks the handful of trivially guessable 4-digit PINs (every digit the
// same, or a sequential run) for admin/manager-tier staff. PIN uniqueness is enforced only
// PER TENANT, not globally, so two unrelated tenants both defaulting their admin account to
// "1111" means anyone who learns/guesses tenant A's admin PIN can log in as tenant B's admin
// too, by simply trying the same PIN against tenant B's PIN-login endpoint — confirmed live
// against two real production tenants. A 4-digit PIN can't be made unguessable, so the
// practical mitigation is making sure privileged accounts across different tenants don't all
// converge on the same handful of trivial values.
var weakServicePINs = map[string]bool{
	"0000": true, "1111": true, "2222": true, "3333": true, "4444": true,
	"5555": true, "6666": true, "7777": true, "8888": true, "9999": true,
	"0123": true, "1234": true, "2345": true, "3456": true, "4567": true, "5678": true, "6789": true,
	"9876": true, "8765": true, "7654": true, "6543": true, "5432": true, "4321": true, "3210": true,
}

// isAdminOrManagerRole reports whether any of the given (global/service) role names are
// admin/manager tier — the roles whose PIN is worth restricting given the blast radius of a
// cross-tenant collision (full business access vs. a single cashier till).
func isAdminOrManagerRole(roles []string) bool {
	for _, r := range roles {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "admin", "superuser", "owner", "super_admin", "tenant_admin", "system_admin", "pos_admin", "administrator",
			"manager", "store_manager", "outlet_manager", "supervisor", "inventory_admin", "warehouse_manager":
			return true
		}
	}
	return false
}

// provisionMemberPIN hashes a 4-digit service PIN and publishes auth.user.pin_set
// so downstream services (pos-api etc.) can store the hash. Best-effort: invalid
// PINs are skipped with a warning rather than failing the add. Shared by the
// direct-add flow and SetUserServicePIN.
func (h *AdminHandler) provisionMemberPIN(ctx context.Context, tenantID, userID uuid.UUID, tenantSlug, service, pin string, roles []string, fullName, email string) {
	if len(pin) != 4 {
		h.logger.Warn("skipping PIN provision: pin must be 4 digits")
		return
	}
	for _, ch := range pin {
		if !unicode.IsDigit(ch) {
			h.logger.Warn("skipping PIN provision: pin must be numeric")
			return
		}
	}
	if isAdminOrManagerRole(roles) && weakServicePINs[pin] {
		h.logger.Warn("skipping PIN provision: pin is too common/predictable for an admin/manager role")
		return
	}
	if service == "" {
		service = "pos"
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pin), bcrypt.DefaultCost)
	if err != nil {
		h.logger.Error("Failed to hash PIN", zap.Error(err))
		return
	}
	if fullName == "" {
		fullName = email
	}
	h.publishEvent(ctx, tenantID, "auth.user", userID, "pin_set", map[string]any{
		"user_id":     userID.String(),
		"tenant_id":   tenantID.String(),
		"tenant_slug": tenantSlug,
		"service":     service,
		"pin_hash":    string(hash),
		// Raw 4-digit PIN: downstream (pos-api) needs it to compute the user-scoped
		// pin_fast_hash used for terminal fast-login. Without it the consumer stores
		// only pin_hash (no fast_hash) and PIN login silently fails. Internal NATS bus
		// only; the bcrypt hash above is already on the same message.
		"pin":       pin,
		"roles":     roles,
		"full_name": fullName,
	})
}

// ListTenantMembers lists all members of a tenant.
// GET /api/v1/admin/tenants/{tenant_id}/members
// Query params: page, limit, search (email/name), role, status, kind (staff, customer, system or
// all; default all). Each member carries kind and account_type (memberkind).
func (h *AdminHandler) ListTenantMembers(w http.ResponseWriter, r *http.Request) {
	tenantIDStr := chi.URLParam(r, "tenant_id")
	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}
	// The team list: tenant admins, or members holding auth.users.view (a manager who may change
	// members has to see them first).
	if !requireTenantPermission(r, tenantID, permUsersView) {
		writeError(w, http.StatusForbidden, "forbidden", "You need permission to view team members.", nil)
		return
	}
	kindFilter, ok := memberkind.ParseFilter(r.URL.Query().Get("kind"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "kind must be staff, customer, system or all", nil)
		return
	}

	// Determine whether the requester is a platform owner. Non-platform users
	// must NOT see platform staff (e.g. admin@codevertexafrica.com) even
	// though those accounts hold a membership in every tenant (#1).
	requesterIsPlatform := false
	if claims, ok := authmiddleware.ClaimsFromContext(r.Context()); ok && claims != nil {
		requesterIsPlatform = claims.IsPlatformOwner
	}
	platformTenantID := ""
	if !requesterIsPlatform {
		if pt, ptErr := h.ent.Tenant.Query().Where(tenant.SlugEQ("codevertex")).Only(r.Context()); ptErr == nil {
			platformTenantID = pt.ID.String()
		}
	}

	pg := pagination.Parse(r)
	q := r.URL.Query()
	searchQ := strings.ToLower(strings.TrimSpace(q.Get("search")))
	roleFilter := strings.ToLower(strings.TrimSpace(q.Get("role")))
	statusFilter := strings.TrimSpace(q.Get("status"))

	memberQ := h.ent.TenantMembership.Query().
		Where(tenantmembership.TenantID(tenantID)).
		Order(ent.Asc(tenantmembership.FieldCreatedAt))
	if statusFilter != "" {
		memberQ = memberQ.Where(tenantmembership.StatusEQ(statusFilter))
	}

	// Fetch memberships (with DB-level status filter; role/search need user join so kept in-memory)
	members, err := memberQ.All(r.Context())
	if err != nil {
		h.logger.Error("Failed to list tenant members", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not list members", nil)
		return
	}

	// Batch fetch user details to avoid N+1
	userIDs := make([]uuid.UUID, 0, len(members))
	for _, m := range members {
		userIDs = append(userIDs, m.UserID)
	}
	userMap := make(map[uuid.UUID]*ent.User)
	if len(userIDs) > 0 {
		users, uErr := h.ent.User.Query().
			Where(user.IDIn(userIDs...)).
			All(r.Context())
		if uErr != nil {
			h.logger.Warn("Failed to batch-fetch users for member list", zap.Error(uErr))
		}
		for _, u := range users {
			userMap[u.ID] = u
		}
	}

	// Build enriched entries and apply in-memory filters
	type memberEntry struct {
		ID       string   `json:"id"`
		UserID   string   `json:"user_id"`
		TenantID string   `json:"tenant_id"`
		Roles    []string `json:"roles"`
		Status   string   `json:"status"`
		OutletID *string  `json:"outlet_id,omitempty"`
		// OutletIDs: the outlets a manager is limited to.
		OutletIDs []string `json:"outlet_ids,omitempty"`
		// Services: assigned by a tenant admin (absent: follow the roles); EffectiveServices:
		// what the member gets ("*" = every service).
		Services          []string `json:"services,omitempty"`
		EffectiveServices []string `json:"effective_services,omitempty"`
		Email             string   `json:"email,omitempty"`
		Name              string   `json:"name,omitempty"`
		AvatarURL         string   `json:"avatar_url,omitempty"`
		// Kind is staff, customer or system; AccountType is system or person (memberkind).
		Kind        string `json:"kind"`
		AccountType string `json:"account_type"`
		CreatedAt   string `json:"created_at"`
		UpdatedAt   string `json:"updated_at"`
	}

	all := make([]memberEntry, 0, len(members))
	for _, m := range members {
		// Hide platform staff from non-platform requesters (#1): any member whose
		// primary tenant is the platform ("codevertex") tenant is platform staff.
		if platformTenantID != "" {
			if u, ok := userMap[m.UserID]; ok && u.PrimaryTenantID == platformTenantID {
				continue
			}
		}

		accountType := memberkind.AccountTypePerson
		if u, ok := userMap[m.UserID]; ok {
			accountType = memberkind.AccountType(u.Profile)
		}
		kind := memberkind.Kind(accountType, m.Roles)
		if !memberkind.Matches(kindFilter, kind) {
			continue
		}

		roles := m.Roles
		if roles == nil {
			roles = []string{"member"}
		}
		var outletIDStr *string
		if m.OutletID != nil {
			s := m.OutletID.String()
			outletIDStr = &s
		}
		entry := memberEntry{
			Kind:              kind,
			AccountType:       accountType,
			ID:                m.ID.String(),
			UserID:            m.UserID.String(),
			TenantID:          m.TenantID.String(),
			Roles:             roles,
			Status:            m.Status,
			OutletID:          outletIDStr,
			OutletIDs:         m.OutletIds,
			Services:          m.Services,
			EffectiveServices: h.effectiveMemberServices(r.Context(), m),
			CreatedAt:         m.CreatedAt.Format(time.RFC3339),
			UpdatedAt:         m.UpdatedAt.Format(time.RFC3339),
		}
		if u, ok := userMap[m.UserID]; ok {
			entry.Email = u.Email
			if u.Profile != nil {
				if v, ok := u.Profile["name"].(string); ok && v != "" {
					entry.Name = v
				} else if v, ok := u.Profile["full_name"].(string); ok && v != "" {
					entry.Name = v
				}
				if v, ok := u.Profile["avatar_url"].(string); ok {
					entry.AvatarURL = v
				}
			}
		}

		// Apply in-memory filters (role, search — require user join for DB-level)
		if roleFilter != "" {
			found := false
			for _, r := range roles {
				if strings.ToLower(r) == roleFilter {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if searchQ != "" {
			emailMatch := strings.Contains(strings.ToLower(entry.Email), searchQ)
			nameMatch := strings.Contains(strings.ToLower(entry.Name), searchQ)
			if !emailMatch && !nameMatch {
				continue
			}
		}

		all = append(all, entry)
	}

	// Paginate using shared library offsets
	total := len(all)
	start := pg.Offset
	end := start + pg.Limit
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}

	writeJSON(w, http.StatusOK, pagination.NewResponse(all[start:end], total, pg))
}

// S2SUserEmailVerification returns the computed email-verification enforcement state for a
// user (verified, is_placeholder, strict, stage, days_until_disable, wait_seconds, ...) so a
// downstream service's /auth/me can forward the SAME block auth-api's own /me returns, giving
// every frontend an identical graduated verify banner. Gated by INTERNAL_SERVICE_KEY.
// GET /api/v1/s2s/users/{user_id}/email-verification
func (h *AdminHandler) S2SUserEmailVerification(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(strings.TrimSpace(chi.URLParam(r, "user_id")))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
		return
	}
	u, err := h.ent.User.Get(r.Context(), userID)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "user not found", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "could not load user", nil)
		return
	}
	// Start the clock on first exposure (via any service), same as auth-api's own /me.
	if !u.EmailVerified && u.EmailVerificationRequiredAt == nil {
		if updated, uerr := u.Update().SetEmailVerificationRequiredAt(time.Now()).Save(r.Context()); uerr == nil {
			u = updated
		}
	}

	// Union the user's roles across ALL active memberships: strict enforcement applies if
	// the user holds a notification-bearing role in ANY tenant.
	var roles []string
	if memberships, mErr := h.ent.TenantMembership.Query().
		Where(tenantmembership.UserID(userID), tenantmembership.StatusEQ("active")).
		All(r.Context()); mErr == nil {
		seen := map[string]bool{}
		for _, m := range memberships {
			for _, role := range m.Roles {
				if role != "" && !seen[role] {
					seen[role] = true
					roles = append(roles, role)
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, auth.EmailVerificationStateFor(u, roles, time.Now()))
}

// S2SMFAStatus reports whether the auth-api User matching the given email has
// TOTP MFA enabled, for services (mail-ui) whose own login credential is a
// different account entirely (a Stalwart mailbox password, not this user's
// auth-api password) but that still want to require this same second factor
// when the two happen to share an email. A non-matching email is not an
// error — it just means MFA isn't offered on that other service.
func (h *AdminHandler) S2SMFAStatus(w http.ResponseWriter, r *http.Request) {
	email := strings.TrimSpace(strings.ToLower(r.URL.Query().Get("email")))
	if email == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "email is required", nil)
		return
	}
	u, err := h.ent.User.Query().Where(user.EmailEQ(email)).First(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"linked": false, "mfa_required": false})
		return
	}
	enabled, _ := h.ent.MFATOTPSecret.Query().
		Where(mfatotpsecret.UserID(u.ID), mfatotpsecret.EnabledAtNotNil()).
		Exist(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"linked": true, "mfa_required": enabled})
}

// S2SMFAVerify validates a TOTP code for the auth-api User matching the given
// email, on behalf of a caller (mail-ui) that authenticated the underlying
// mailbox credential itself and only needs the second factor checked here.
// Never returns or accepts the secret itself - code in, valid/invalid out.
func (h *AdminHandler) S2SMFAVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	email := strings.TrimSpace(strings.ToLower(req.Email))
	code := strings.TrimSpace(req.Code)
	if email == "" || code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "email and code are required", nil)
		return
	}
	u, err := h.ent.User.Query().Where(user.EmailEQ(email)).First(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "mfa_required": false})
		return
	}
	rec, err := h.ent.MFATOTPSecret.Query().
		Where(mfatotpsecret.UserID(u.ID), mfatotpsecret.EnabledAtNotNil()).
		Only(r.Context())
	if err != nil {
		// No enabled TOTP for this user - nothing to verify, so don't block login.
		writeJSON(w, http.StatusOK, map[string]any{"valid": true, "mfa_required": false})
		return
	}
	ok := totp.Validate(code, rec.Secret)
	if ok {
		_ = h.ent.MFATOTPSecret.UpdateOneID(rec.ID).SetLastUsedAt(time.Now()).Exec(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": ok, "mfa_required": true})
}

// S2SListTenantUsers lists a tenant's active members for service-to-service callers.
// GET /api/v1/s2s/{tenant}/users  (auth: INTERNAL_SERVICE_KEY via X-API-Key middleware)
//
// {tenant} accepts either the tenant UUID or its slug. Returns active memberships only,
// as [{id,email,name,roles,outlet_id,kind,account_type}] where id is the auth user id. Reuses the
// same TenantMembership + User read path as the JWT-admin ListTenantMembers. erp-api's
// employee backfill consumes this to project auth users into employees: with ?kind=staff it gets
// staff only, never customers or system accounts (docs/developer-api.md, "Staff, customers and
// system accounts").
func (h *AdminHandler) S2SListTenantUsers(w http.ResponseWriter, r *http.Request) {
	tenantRef := strings.TrimSpace(chi.URLParam(r, "tenant"))
	if tenantRef == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "tenant is required", nil)
		return
	}
	kindFilter, ok := memberkind.ParseFilter(r.URL.Query().Get("kind"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "kind must be staff, customer, system or all", nil)
		return
	}

	t, err := h.tenantByRef(r.Context(), tenantRef)
	if ent.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
		return
	}
	if err != nil {
		h.logger.Error("S2S list users: resolve tenant", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not resolve tenant", nil)
		return
	}

	// ?status=all also lists suspended and invited members, each with its status, for callers
	// that must see everyone holding a role (pos's staff bind check refuses binding a row to an
	// admin even when that admin is suspended or has not accepted yet). The default stays active
	// members only, which every other caller (erp's employee backfill) relies on.
	allStatuses := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("status")), "all")
	memberQ := h.ent.TenantMembership.Query().Where(tenantmembership.TenantID(t.ID))
	if !allStatuses {
		memberQ = memberQ.Where(tenantmembership.StatusEQ("active"))
	}
	members, err := memberQ.Order(ent.Asc(tenantmembership.FieldCreatedAt)).All(r.Context())
	if err != nil {
		h.logger.Error("S2S list users: query memberships", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not list users", nil)
		return
	}

	userIDs := make([]uuid.UUID, 0, len(members))
	for _, m := range members {
		userIDs = append(userIDs, m.UserID)
	}
	userMap := make(map[uuid.UUID]*ent.User, len(userIDs))
	if len(userIDs) > 0 {
		users, uErr := h.ent.User.Query().Where(user.IDIn(userIDs...)).All(r.Context())
		if uErr != nil {
			h.logger.Error("S2S list users: batch-fetch users", zap.Error(uErr))
			writeError(w, http.StatusInternalServerError, "server_error", "could not list users", nil)
			return
		}
		for _, u := range users {
			userMap[u.ID] = u
		}
	}

	type s2sUser struct {
		ID       string   `json:"id"`
		Email    string   `json:"email"`
		Name     string   `json:"name"`
		Roles    []string `json:"roles"`
		OutletID *string  `json:"outlet_id,omitempty"`
		// Services the member gets (absent when unknown, "*" = every service).
		Services []string `json:"services,omitempty"`
		// Status is the membership status (active, suspended, invited); sent with ?status=all.
		Status string `json:"status,omitempty"`
		// Kind is staff, customer or system; AccountType is system or person (memberkind).
		Kind        string `json:"kind"`
		AccountType string `json:"account_type"`
	}
	// ?service=pos lists only the members that service should keep (access rules); a member
	// whose services are unknown is kept, so a lookup failure never hides anyone.
	serviceFilter := strings.TrimSpace(r.URL.Query().Get("service"))
	out := make([]s2sUser, 0, len(members))
	for _, m := range members {
		accountType := memberkind.AccountTypePerson
		if u, ok := userMap[m.UserID]; ok {
			accountType = memberkind.AccountType(u.Profile)
		}
		kind := memberkind.Kind(accountType, m.Roles)
		if !memberkind.Matches(kindFilter, kind) {
			continue
		}
		services := h.effectiveMemberServices(r.Context(), m)
		if serviceFilter != "" && services != nil && !access.Allows(services, serviceFilter) {
			continue
		}
		roles := m.Roles
		if roles == nil {
			roles = []string{"member"}
		}
		var outletIDStr *string
		if m.OutletID != nil {
			s := m.OutletID.String()
			outletIDStr = &s
		}
		entry := s2sUser{ID: m.UserID.String(), Roles: roles, OutletID: outletIDStr, Services: services,
			Kind: kind, AccountType: accountType}
		if allStatuses {
			entry.Status = m.Status
		}
		if u, ok := userMap[m.UserID]; ok {
			entry.Email = u.Email
			if u.Profile != nil {
				if v, ok := u.Profile["name"].(string); ok && v != "" {
					entry.Name = v
				} else if v, ok := u.Profile["full_name"].(string); ok && v != "" {
					entry.Name = v
				}
			}
		}
		out = append(out, entry)
	}

	writeJSON(w, http.StatusOK, out)
}

// UpdateTenantMember updates a member's roles.
// PUT /api/v1/admin/tenants/{tenant_id}/members/{user_id}
func (h *AdminHandler) UpdateTenantMember(w http.ResponseWriter, r *http.Request) {
	tenantIDStr := chi.URLParam(r, "tenant_id")
	userIDStr := chi.URLParam(r, "user_id")

	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}
	if !requireTenantPermission(r, tenantID, permUsersChange) {
		writeError(w, http.StatusForbidden, "forbidden", "You need permission to change team members.", nil)
		return
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
		return
	}

	var req updateMemberRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}

	membership, err := h.ent.TenantMembership.Query().
		Where(
			tenantmembership.UserID(userID),
			tenantmembership.TenantID(tenantID),
		).
		Only(r.Context())
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "member not found", nil)
			return
		}
		h.logger.Error("Failed to find tenant member", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not find member", nil)
		return
	}

	if checkCanManageMember(w, r, h.access, membership.Roles) {
		return
	}
	if h.checkGrantableRoles(w, r, tenantID, req.Roles, membership.Roles) {
		return
	}
	if len(req.Roles) > 0 && h.checkAdminLimit(w, r, tenantID, userID, membership.Roles, req.Roles) {
		return
	}
	losesAdminRole := len(req.Roles) > 0 && !hasTenantAdminRole(req.Roles)
	losesActiveStatus := req.Status != "" && req.Status != "active"
	if (losesAdminRole || losesActiveStatus) && h.checkKeepsAnAdmin(w, r, tenantID, membership) {
		return
	}

	upd := membership.Update()
	// Only overwrite roles when the caller explicitly supplies them.
	memberRoles := membership.Roles
	if len(req.Roles) > 0 {
		upd = upd.SetRoles(req.Roles)
		memberRoles = req.Roles
	}
	// Service assignment: a new list is checked against the plan and the member's roles (a role
	// change alone needs no check: services no longer backed by a role simply drop out).
	switch {
	case req.ServicesFollowRoles:
		upd = upd.ClearServices()
	case req.Services != nil:
		services, serr := h.checkMemberServices(r, tenantID, memberRoles, *req.Services)
		if serr != nil {
			writeMemberServicesError(w, serr)
			return
		}
		upd = upd.SetServices(services)
	}
	// Tenant-scoped lifecycle: suspend/activate/deactivate a member (#3). This is
	// distinct from the platform-wide user.status managed by platform admins.
	// Only the person turns an invitation into a membership (audit H4).
	if membership.Status == memberStatusInvited && req.Status == "active" {
		writeError(w, http.StatusConflict, "invitation_pending", "This person has not accepted the invitation yet. Only they can accept it.", nil)
		return
	}
	if req.Status != "" {
		switch req.Status {
		case "active", "suspended", "deactivated", "inactive":
			upd = upd.SetStatus(req.Status)
		default:
			writeError(w, http.StatusBadRequest, "invalid_request", "status must be active, suspended, deactivated or inactive", nil)
			return
		}
	}
	limit, home, limitChanged, oerr := resolveMemberOutlets(memberRoles, membership.OutletIds, req.OutletIDs)
	if oerr != nil {
		writeError(w, http.StatusBadRequest, "invalid_outlets", oerr.Error(), nil)
		return
	}
	// Services mirror the whole list; an empty one clears their assignments (tenant-wide). A floor
	// role's one outlet travels as outlet_id instead.
	publishLimit := limitChanged && home == ""
	check := limit
	if home != "" {
		check = []string{home}
	}
	if req.OutletID != nil && *req.OutletID != "" {
		if len(limit) > 0 && !containsFold(limit, *req.OutletID) {
			writeError(w, http.StatusBadRequest, "invalid_outlets", "the home outlet must be one of the member's outlets", nil)
			return
		}
		check = append(append([]string{}, check...), *req.OutletID)
	}
	if len(check) > 0 && (req.OutletIDs != nil || req.OutletID != nil) {
		ok, cerr := h.outletsActiveInTenant(r.Context(), tenantID, check)
		if cerr != nil {
			h.logger.Error("Failed to check member outlets", zap.Error(cerr))
			writeError(w, http.StatusInternalServerError, "server_error", "could not check outlets", nil)
			return
		}
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_outlets", "every outlet must be an active outlet of this organisation", nil)
			return
		}
	}
	var outletIDPtr *uuid.UUID
	if req.OutletID != nil {
		if *req.OutletID == "" {
			// Explicit empty string → clear outlet assignment.
			upd = upd.ClearOutletID()
		} else if oid, oErr := uuid.Parse(*req.OutletID); oErr == nil {
			upd = upd.SetOutletID(oid)
			outletIDPtr = &oid
		}
	}
	if limitChanged {
		if len(limit) > 0 {
			upd = upd.SetOutletIds(limit)
		} else {
			upd = upd.ClearOutletIds()
		}
		// The home outlet follows: a floor role's one outlet, or the first of a list that no longer
		// holds the current home.
		if home == "" && len(limit) > 0 && outletIDPtr == nil &&
			(membership.OutletID == nil || !containsFold(limit, membership.OutletID.String())) {
			home = limit[0]
		}
		if outletIDPtr == nil && home != "" {
			if oid, oErr := uuid.Parse(home); oErr == nil {
				upd = upd.SetOutletID(oid)
				outletIDPtr = &oid
			}
		}
	}
	updated, err := upd.Save(r.Context())
	if err != nil {
		h.logger.Error("Failed to update tenant member", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not update member", nil)
		return
	}
	// A member suspended or deactivated here is signed out of this tenant at once (audit H2).
	if req.Status != "" && req.Status != "active" {
		revokeMemberSessions(r.Context(), h.ent, tenantID, updated.UserID)
	}

	// Publish auth.user.updated so downstream services can sync role/outlet changes.
	// tenant_slug and email are REQUIRED by at least one consumer (truload-backend's
	// AuthDemoSyncService gates every event on both before doing anything) — omitting
	// them here meant every role/outlet change made through this endpoint was silently
	// dropped downstream, never just the outlet routing.
	eventPayload := map[string]any{
		"user_id":   userID.String(),
		"tenant_id": tenantID.String(),
		"roles":     updated.Roles,
	}
	if u, uErr := h.ent.User.Get(r.Context(), userID); uErr == nil {
		eventPayload["email"] = u.Email
		eventPayload["full_name"] = profileStr(u.Profile, "name")
	}
	if t, tErr := h.ent.Tenant.Get(r.Context(), tenantID); tErr == nil {
		eventPayload["tenant_slug"] = t.Slug
	}
	if outletIDPtr != nil {
		eventPayload["outlet_id"] = outletIDPtr.String()
		if o, oErr := h.ent.Outlet.Get(r.Context(), *outletIDPtr); oErr == nil {
			eventPayload["outlet_code"] = o.Code
		}
	}
	if publishLimit {
		eventPayload["outlet_ids"] = append([]string{}, limit...)
	}
	h.publishEvent(r.Context(), tenantID, "auth.user", userID, "updated", eventPayload)

	var outletIDStr *string
	if updated.OutletID != nil {
		s := updated.OutletID.String()
		outletIDStr = &s
	}
	writeJSON(w, http.StatusOK, tenantMemberResponse{
		ID:                updated.ID.String(),
		UserID:            updated.UserID.String(),
		TenantID:          updated.TenantID.String(),
		Roles:             updated.Roles,
		Status:            updated.Status,
		OutletID:          outletIDStr,
		OutletIDs:         updated.OutletIds,
		Services:          updated.Services,
		EffectiveServices: h.effectiveMemberServices(r.Context(), updated),
		CreatedAt:         updated.CreatedAt.Format(time.RFC3339),
		UpdatedAt:         updated.UpdatedAt.Format(time.RFC3339),
	})
}

// RemoveTenantMember removes a user from a tenant.
// DELETE /api/v1/admin/tenants/{tenant_id}/members/{user_id}
func (h *AdminHandler) RemoveTenantMember(w http.ResponseWriter, r *http.Request) {
	tenantIDStr := chi.URLParam(r, "tenant_id")
	userIDStr := chi.URLParam(r, "user_id")

	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}
	if !requireTenantPermission(r, tenantID, permUsersDelete) {
		writeError(w, http.StatusForbidden, "forbidden", "You need permission to remove team members.", nil)
		return
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
		return
	}

	member, err := h.ent.TenantMembership.Query().
		Where(tenantmembership.UserID(userID), tenantmembership.TenantID(tenantID)).Only(r.Context())
	if err != nil && !ent.IsNotFound(err) {
		h.logger.Error("Failed to find tenant member", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not remove member", nil)
		return
	}
	if member != nil && checkCanManageMember(w, r, h.access, member.Roles) {
		return
	}
	if member != nil && h.checkKeepsAnAdmin(w, r, tenantID, member) {
		return
	}

	_, err = h.ent.TenantMembership.Delete().
		Where(
			tenantmembership.UserID(userID),
			tenantmembership.TenantID(tenantID),
		).
		Exec(r.Context())
	if err != nil {
		h.logger.Error("Failed to remove tenant member", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not remove member", nil)
		return
	}
	// A removed member is signed out of this tenant at once, not at their next refresh.
	revokeMemberSessions(r.Context(), h.ent, tenantID, userID)
	if member != nil {
		h.writeAudit(r, tenantID, "auth.tenant_member.removed", "tenant_membership", userID.String(),
			map[string]any{"removed_roles": member.Roles})
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "removed"})
}

// profileStr extracts a string value from a user's Profile JSON map.
func profileStr(profile map[string]any, key string) string {
	if profile == nil {
		return ""
	}
	v, _ := profile[key].(string)
	return v
}

type setUserServicePINRequest struct {
	Service string `json:"service"`
	PIN     string `json:"pin"`
}

// SetUserServicePIN allows tenant admins to set a service-level PIN for a user.
// POST /api/v1/admin/tenants/{tenant_id}/members/{user_id}/service-pin
// Publishes auth.user.pin_set so downstream services (pos-api etc.) can store the PIN hash.
func (h *AdminHandler) SetUserServicePIN(w http.ResponseWriter, r *http.Request) {
	tenantIDStr := chi.URLParam(r, "tenant_id")
	userIDStr := chi.URLParam(r, "user_id")

	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return
	}
	if !requireTenantPermission(r, tenantID, permUsersChange) {
		writeError(w, http.StatusForbidden, "forbidden", "You need permission to change team members.", nil)
		return
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid user_id", nil)
		return
	}

	var req setUserServicePINRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}

	// Validate PIN: must be exactly 4 digits.
	if len(req.PIN) != 4 {
		writeError(w, http.StatusBadRequest, "invalid_request", "pin must be exactly 4 digits", nil)
		return
	}
	for _, ch := range req.PIN {
		if !unicode.IsDigit(ch) {
			writeError(w, http.StatusBadRequest, "invalid_request", "pin must be numeric", nil)
			return
		}
	}

	if req.Service == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "service is required", nil)
		return
	}

	// Verify user exists in this tenant and fetch their roles.
	membership, err := h.ent.TenantMembership.Query().
		Where(
			tenantmembership.UserID(userID),
			tenantmembership.TenantID(tenantID),
		).
		Only(r.Context())
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "member not found", nil)
			return
		}
		h.logger.Error("Failed to find tenant member", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not verify member", nil)
		return
	}
	// A PIN signs the member in: nobody sets one for a member who outranks them.
	if checkCanManageMember(w, r, h.access, membership.Roles) {
		return
	}

	// Admin/manager PINs are a much higher-value target than a cashier's — a collision with
	// another tenant's admin PIN grants full cross-tenant business access (confirmed live), so
	// these roles may not use a trivially guessable PIN.
	if isAdminOrManagerRole(membership.Roles) && weakServicePINs[req.PIN] {
		writeError(w, http.StatusBadRequest, "invalid_request", "this PIN is too common for an admin/manager account — choose a less predictable 4-digit PIN", nil)
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.PIN), bcrypt.DefaultCost)
	if err != nil {
		h.logger.Error("Failed to hash PIN", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not hash pin", nil)
		return
	}

	// Resolve the user's display name for pos-api StaffMember creation.
	fullName := ""
	if u, uErr := h.ent.User.Get(r.Context(), userID); uErr == nil {
		fullName = profileStr(u.Profile, "name")
		if fullName == "" {
			fullName = profileStr(u.Profile, "full_name")
		}
		if fullName == "" {
			fullName = u.Email
		}
	}

	// A terminal PIN for a service means the member works there: grant it before the event,
	// which carries the member's services.
	membership = h.grantMemberService(r.Context(), membership, strings.ToLower(strings.TrimSpace(req.Service)))

	// Resolve tenant slug so downstream services (pos-api) can sync tenant + outlets
	// on demand without a separate lookup.
	tenantSlug := ""
	if t, tErr := h.ent.Tenant.Get(r.Context(), tenantID); tErr == nil {
		tenantSlug = t.Slug
	}

	h.publishEvent(r.Context(), tenantID, "auth.user", userID, "pin_set", map[string]any{
		"user_id":     userID.String(),
		"tenant_id":   tenantID.String(),
		"tenant_slug": tenantSlug,
		"service":     req.Service,
		"pin_hash":    string(hash),
		// Raw PIN so pos-api can compute the user-scoped pin_fast_hash for terminal
		// fast-login (pin_hash alone leaves fast_hash NULL and login fails).
		"pin":       req.PIN,
		"roles":     membership.Roles,
		"full_name": fullName,
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "pin_set"})
}
