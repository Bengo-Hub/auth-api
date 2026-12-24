package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bengobox/auth-api/internal/clients/subscription"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outlet"
	"github.com/bengobox/auth-api/internal/ent/tenant"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/platform/outbox"
	"github.com/bengobox/auth-api/internal/services/outletbrand"
	"github.com/bengobox/auth-api/internal/services/usecase"
	"github.com/bengobox/auth-api/internal/token"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// OutletHandler manages outlet/branch CRUD and the outlet-selection SSO step.
// mfaCoverageChecker is the part of the auth service that applies the MFA policy (it is also the
// SubscriptionEnricher passed to NewOutletHandler). It fails closed: a lookup error counts as covered.
type mfaCoverageChecker interface {
	MFACovered(ctx context.Context, userID uuid.UUID, t *ent.Tenant) (covered, hasAuthenticator bool)
}

type OutletHandler struct {
	ent    *ent.Client
	tokens *token.Service
	// subs resolves the tenant's current max_outlets structural limit at CreateOutlet time.
	// Nil in local/dev setups without a subscription client configured — that degrades to
	// "no limit enforced" (fail open), matching every other subscription-lookup call site on
	// this platform (see [[subscription-gate-fail-open]]).
	subs *subscription.Client
	// subEnricher re-populates the full subscription claim set (plan, status, features,
	// limits, active_service_tags, expiry, tier, overage, billing_mode) on the outlet-select
	// re-mint, exactly like the OIDC and REST login/refresh flows — implemented by auth.Service,
	// same interface oidc_handler.go already consumes. Nil-safe: EnrichAccessTokenInput's
	// caller (SelectOutlet) only invokes it when non-nil.
	subEnricher SubscriptionEnricher
	logger      *zap.Logger
}

func NewOutletHandler(entClient *ent.Client, tokens *token.Service, subs *subscription.Client, subEnricher SubscriptionEnricher, logger *zap.Logger) *OutletHandler {
	return &OutletHandler{ent: entClient, tokens: tokens, subs: subs, subEnricher: subEnricher, logger: logger}
}

// outletLimitReached reports whether creating one more outlet for tenantID would exceed the
// tenant's current composite `max_outlets` structural limit. Fails OPEN (returns false, 0) on
// any subscription-lookup failure, a missing subscription, or an unconfigured/unlimited (<=0)
// limit — a subscriptions-api hiccup must never block a tenant from managing their own outlets,
// mirroring [[subscription-gate-fail-open]]'s platform-wide "backend enforces mutations, but
// never on a transient lookup failure" convention. Exempt tenants (platform owner/demo/
// service_charge) get back an empty Limits map from subscriptions-api's exemptResult, so
// `limit <= 0` already covers them correctly with no separate exemption check needed.
func (h *OutletHandler) outletLimitReached(ctx context.Context, tenantID uuid.UUID) (reached bool, limit int) {
	if h.subs == nil {
		return false, 0
	}
	sub, err := h.subs.GetTenantSubscription(ctx, tenantID)
	if err != nil || sub == nil {
		return false, 0
	}
	limit, ok := sub.Limits["max_outlets"]
	if !ok || limit <= 0 {
		return false, 0
	}
	count, err := h.ent.Outlet.Query().Where(outlet.TenantID(tenantID)).Count(ctx)
	if err != nil {
		return false, 0
	}
	return count >= limit, limit
}

// defaultOutletUseCase is the tenant's own primary use case, so an outlet created without one does
// not become hospitality (and offer POS and ordering) for a gift registry or a library.
func defaultOutletUseCase(t *ent.Tenant) string {
	if t.UseCase != nil && *t.UseCase != "" && usecase.IsValidUseCase(*t.UseCase) {
		return *t.UseCase
	}
	return "hospitality"
}

// ─── Request / Response types ────────────────────────────────────────────────

type outletRequest struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	UseCase  string `json:"use_case"`
	Address  string `json:"address,omitempty"`
	Timezone string `json:"timezone,omitempty"`
	// IsHQ is a pointer so an update that leaves it out keeps the outlet's flag; a plain bool read
	// as false and silently took HQ away from the outlet.
	IsHQ            *bool          `json:"is_hq,omitempty"`
	Status          string         `json:"status,omitempty"`
	PinLoginMessage string         `json:"pin_login_message,omitempty"`
	Metadata        map[string]any `json:"metadata,omitempty"`
	// Map pin of the outlet. Stored in metadata; logistics uses it for delivery quotes
	// and dispatch, ordering for distances. Send both to set, omit both to keep.
	Latitude  *float64 `json:"latitude,omitempty"`
	Longitude *float64 `json:"longitude,omitempty"`
}

type outletResponse struct {
	ID                 string         `json:"id"`
	TenantID           string         `json:"tenant_id"`
	Code               string         `json:"code"`
	Name               string         `json:"name"`
	UseCase            string         `json:"use_case"`
	ApplicableServices []string       `json:"applicable_services"`
	Address            *string        `json:"address,omitempty"`
	Timezone           *string        `json:"timezone,omitempty"`
	IsHQ               bool           `json:"is_hq"`
	Status             string         `json:"status"`
	PinLoginMessage    *string        `json:"pin_login_message,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
	Latitude           *float64       `json:"latitude,omitempty"`
	Longitude          *float64       `json:"longitude,omitempty"`
	// EffectiveBrand is the outlet's own metadata.brand with the tenant's brand for the rest.
	EffectiveBrand outletbrand.Brand `json:"effective_brand"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

type selectOutletRequest struct {
	SSOExchangeToken string `json:"sso_exchange_token"`
	OutletID         string `json:"outlet_id"`
}

// outletToResponse builds the outlet view; t is the outlet's tenant, for the inherited brand.
func outletToResponse(t *ent.Tenant, o *ent.Outlet) outletResponse {
	lat, lng := outletPin(o.Metadata)
	return outletResponse{
		ID:                 o.ID.String(),
		TenantID:           o.TenantID.String(),
		Code:               o.Code,
		Name:               o.Name,
		UseCase:            o.UseCase,
		ApplicableServices: usecase.ApplicableServices(o.UseCase),
		Address:            o.Address,
		Timezone:           o.Timezone,
		IsHQ:               o.IsHq,
		Status:             o.Status,
		PinLoginMessage:    o.PinLoginMessage,
		Metadata:           o.Metadata,
		Latitude:           lat,
		Longitude:          lng,
		EffectiveBrand:     outletbrand.Effective(t, o.Metadata),
		CreatedAt:          o.CreatedAt,
		UpdatedAt:          o.UpdatedAt,
	}
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

func (h *OutletHandler) resolveTenantFromSlug(ctx context.Context, slug string) (*ent.Tenant, error) {
	return h.ent.Tenant.Query().Where(tenant.Slug(slug)).Only(ctx)
}

func (h *OutletHandler) requireTenantAdmin(r *http.Request) bool {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		return false
	}
	if claims.IsPlatformOwner {
		return true
	}
	// Accept every tenant-admin-equivalent role. This MUST stay in sync with the
	// auth-ui TENANT_ADMIN_ROLES set (useAuth.ts) — otherwise a user the UI shows the
	// branch-management form to (e.g. role "owner"/"tenant_admin") gets a 403 here.
	for _, role := range claims.Roles {
		switch role {
		case "superuser", "admin", "owner", "super_admin", "tenant_admin":
			return true
		}
	}
	return false
}

// requireTenantAdminOf is requireTenantAdmin for one tenant: a tenant admin's roles apply only
// in the tenant of their token, so they may manage that tenant's outlets and no other.
func (h *OutletHandler) requireTenantAdminOf(r *http.Request, tenantID uuid.UUID) bool {
	if !h.requireTenantAdmin(r) {
		return false
	}
	claims, _ := authmiddleware.ClaimsFromContext(r.Context())
	return claims.IsPlatformOwner || claims.TenantID == tenantID.String()
}

func (h *OutletHandler) isPlatformOwner(r *http.Request) bool {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	return ok && claims != nil && claims.IsPlatformOwner
}

// restrictFacilityTypeMetadata prevents an ordinary tenant admin from writing
// metadata.facility_type on their own outlet. facility_type drives hospital-ui's whole
// adaptive sidebar (which nav tier a login sees) and is meant to track what the tenant
// actually subscribes to (hospital-api's own Outlet.facility_type schema comment: this field
// is "NOT a licensing/feature-gating field — that stays the subscription plan's job", the flip
// side of which is that IT must track the real plan, not be self-service). hospital-api's own
// backend feature access stays correctly gated on the real subscription regardless
// (subscriptions.RequireFeature reads the JWT's plan-derived feature list, never facility_type),
// so this is a presentation-only exposure, not a security hole — but it is real: found live
// 2026-09-02 that any tenant-admin-equivalent role (not just platform staff) could inflate their
// own outlet's nav to a richer tier than they pay for by editing outlet metadata, with nothing
// to stop or flag the mismatch. keepExisting is the outlet's CURRENT facility_type (empty string
// on create, or the pre-update value) — re-applied after stripping the caller's attempted value so
// SetMetadata's whole-map-replace semantics can't also silently wipe a value platform staff
// legitimately set earlier.
func restrictFacilityTypeMetadata(isPlatformOwnerCaller bool, metadata map[string]any, keepExisting string) {
	if isPlatformOwnerCaller || metadata == nil {
		return
	}
	if keepExisting != "" {
		metadata["facility_type"] = keepExisting
	} else {
		delete(metadata, "facility_type")
	}
}

// withOutletContacts merges the location/contact payload keys into an outlet event payload so
// downstream mirrors (pos receipts, inventory) stay in sync: the physical address/location and
// the freeform metadata — notably metadata.contact_phones, a list of {label, value} pairs
// (e.g. {label:"MTN", value:"+256782323113"}) printed on receipts as the "Mobile:" line. It also
// carries the outlet's effective brand (its own metadata.brand, the tenant's t for the rest) so
// services cache it the way they cache the tenant brand.
func withOutletContacts(data map[string]any, t *ent.Tenant, o *ent.Outlet) map[string]any {
	data["brand"] = outletbrand.Effective(t, o.Metadata).Map()
	if o.Address != nil && *o.Address != "" {
		data["address"] = *o.Address
	}
	if lat, lng := outletPin(o.Metadata); lat != nil && lng != nil {
		data["latitude"], data["longitude"] = *lat, *lng
	}
	if len(o.Metadata) > 0 {
		data["metadata"] = o.Metadata
	}
	return data
}

// outletPin reads the outlet's map pin from metadata.
func outletPin(md map[string]any) (*float64, *float64) {
	lat, ok1 := md["latitude"].(float64)
	lng, ok2 := md["longitude"].(float64)
	if !ok1 || !ok2 {
		return nil, nil
	}
	return &lat, &lng
}

// applyOutletPin merges the request's pin into the metadata that will be stored. The
// pin survives a metadata replace that does not mention it, and a request pin wins.
func applyOutletPin(next, existing map[string]any, lat, lng *float64) (map[string]any, error) {
	if lat != nil || lng != nil {
		if lat == nil || lng == nil {
			return nil, fmt.Errorf("send both latitude and longitude")
		}
		if *lat < -90 || *lat > 90 || *lng < -180 || *lng > 180 || (*lat == 0 && *lng == 0) {
			return nil, fmt.Errorf("latitude or longitude is out of range")
		}
	}
	if next == nil {
		if lat == nil {
			return nil, nil // nothing to change
		}
		next = map[string]any{}
		for k, v := range existing {
			next[k] = v
		}
	}
	if lat != nil {
		next["latitude"], next["longitude"] = *lat, *lng
		return next, nil
	}
	if _, has := next["latitude"]; !has {
		if el, eg := outletPin(existing); el != nil {
			next["latitude"], next["longitude"] = *el, *eg
		}
	}
	return next, nil
}

// logoGroupOutletBrand is the object storage folder for outlet logos.
const logoGroupOutletBrand = "outlet-brand"

// applyOutletBrand validates the brand in an outlet's metadata (cleaned in place) and stores an
// uploaded logo on the shared storage like the tenant logo, so events carry a link, not an image.
func applyOutletBrand(ctx context.Context, tenantID uuid.UUID, md map[string]any) error {
	raw, has := md[outletbrand.MetadataKey]
	if !has {
		return nil
	}
	b, err := outletbrand.Validate(raw)
	if err != nil {
		return err
	}
	if logo, _ := b["logo_url"].(string); logo != "" {
		link, err := persistImageRef(ctx, tenantID, logo, logoGroupOutletBrand)
		if err != nil {
			return fmt.Errorf("brand: %w", err)
		}
		b["logo_url"] = link
	}
	if len(b) == 0 {
		delete(md, outletbrand.MetadataKey)
	} else {
		md[outletbrand.MetadataKey] = b
	}
	return nil
}

func (h *OutletHandler) publishOutletEvent(ctx context.Context, tenantID, outletID uuid.UUID, eventType string, data map[string]any) {
	if err := outbox.Write(ctx, h.ent, tenantID, "auth.outlet", outletID, eventType, "", data); err != nil {
		h.logger.Warn("failed to write outlet outbox event", zap.Error(err))
	}
}

// ─── CRUD handlers ────────────────────────────────────────────────────────────

// ensureHQOutlet get-or-creates a tenant's HQ "MAIN" outlet so a tenant is never
// left with zero outlets (which would block the SSO "Select View" / outlet picker
// with "No outlets found"). Auth-api OWNS outlets, so creating it here guarantees a
// single stable UUID that every downstream service (inventory, pos, library,
// treasury) mirrors via the auth.outlet.created event — UUID uniformity is automatic
// because the UUID is minted once, by the owner, and propagated, never re-minted.
//
// Idempotent: the unique (tenant_id, code) index makes a concurrent second create
// fail harmlessly, and we re-query on a lost race. Mirrors the get-or-create-HQ
// pattern library-service uses in EnsureDefaultBranch.
//
// Returns the full outlet list for the tenant (existing or freshly seeded).
func (h *OutletHandler) ensureHQOutlet(ctx context.Context, t *ent.Tenant) ([]*ent.Outlet, error) {
	outlets, err := h.ent.Outlet.Query().
		Where(outlet.TenantID(t.ID)).
		Order(ent.Asc(outlet.FieldCreatedAt)).
		All(ctx)
	if err != nil {
		return nil, err
	}
	if len(outlets) > 0 {
		return outlets, nil
	}

	// No outlets for this tenant — provision the default HQ "MAIN" outlet on the fly.
	// Reuse the tenant's primary use_case so downstream route-gating is correct.
	hqUseCase := defaultOutletUseCase(t)
	hqName := "Main / HQ"
	if t.Name != "" {
		hqName = t.Name + " HQ"
	}

	created, cerr := h.ent.Outlet.Create().
		SetTenantID(t.ID).
		SetCode("MAIN").
		SetName(hqName).
		SetUseCase(hqUseCase).
		SetIsHq(true).
		SetStatus("active").
		Save(ctx)
	if cerr != nil {
		// Lost a race (another request created MAIN) — re-query and return whatever exists.
		outlets, qerr := h.ent.Outlet.Query().
			Where(outlet.TenantID(t.ID)).
			Order(ent.Asc(outlet.FieldCreatedAt)).
			All(ctx)
		if qerr == nil && len(outlets) > 0 {
			return outlets, nil
		}
		return nil, cerr
	}

	// Emit auth.outlet.created so inventory/pos/library/treasury mirror the SAME UUID.
	h.publishOutletEvent(ctx, t.ID, created.ID, "created", withOutletContacts(map[string]any{
		"outlet_id":           created.ID.String(),
		"tenant_id":           t.ID.String(),
		"tenant_slug":         t.Slug,
		"code":                created.Code,
		"name":                created.Name,
		"use_case":            created.UseCase,
		"is_hq":               created.IsHq,
		"status":              created.Status,
		"applicable_services": usecase.ApplicableServices(created.UseCase),
	}, t, created))
	h.logger.Info("auto-provisioned default HQ outlet for tenant with none",
		zap.String("tenant_slug", t.Slug),
		zap.String("outlet_id", created.ID.String()))

	return []*ent.Outlet{created}, nil
}

// ListOutlets GET /api/v1/tenants/{slug}/outlets
func (h *OutletHandler) ListOutlets(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	t, err := h.resolveTenantFromSlug(r.Context(), slug)
	if err != nil {
		http.Error(w, "tenant not found", http.StatusNotFound)
		return
	}

	// Never let the SSO outlet picker hit "No outlets found": get-or-create the HQ
	// MAIN outlet when the tenant has none (heals tenants provisioned before HQ
	// auto-creation existed, or whose HQ event was never delivered).
	outlets, err := h.ensureHQOutlet(r.Context(), t)
	if err != nil {
		h.logger.Error("list outlets", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// This route is public, but the apps' outlet pickers call it with the user's token. A limited
	// manager's picker offers only what they may open.
	var limit []string
	if raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); raw != "" {
		if c, cErr := h.tokens.Parse(raw); cErr == nil && c.TenantID == t.ID.String() && !c.IsPlatformOwner && !hasTenantAdminRole(c.Roles) {
			limit = c.OutletIDs
		}
	}
	resp := make([]outletResponse, 0, len(outlets))
	for _, o := range outlets {
		if len(limit) == 0 || containsFold(limit, o.ID.String()) {
			resp = append(resp, outletToResponse(t, o))
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// CreateOutlet POST /api/v1/tenants/{slug}/outlets
func (h *OutletHandler) CreateOutlet(w http.ResponseWriter, r *http.Request) {
	if !h.requireTenantAdmin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	slug := chi.URLParam(r, "slug")
	t, err := h.resolveTenantFromSlug(r.Context(), slug)
	if err != nil {
		http.Error(w, "tenant not found", http.StatusNotFound)
		return
	}
	// The {slug} tenant must be the caller's own (audit H1); platform owners act for any.
	if !h.requireTenantAdminOf(r, t.ID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	var req outletRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if req.Code == "" || req.Name == "" {
		http.Error(w, "code and name are required", http.StatusBadRequest)
		return
	}

	// Structural plan limit: max_outlets. Same 402 body shape pos-api's CheckStructuralLimit
	// already emits (code/error "usage_limit_exceeded", metric "outlets") so any UI already
	// wired to the shared LimitReachedModal handles this for free.
	if reached, limit := h.outletLimitReached(r.Context(), t.ID); reached {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{
			"code":    "usage_limit_exceeded",
			"error":   "usage_limit_exceeded",
			"message": fmt.Sprintf("You've reached your plan's outlet limit (%d). Upgrade your plan to add more outlets.", limit),
			"metric":  "outlets",
			"limit":   limit,
		})
		return
	}

	// If is_hq is set, clear it from existing outlets first (only one HQ allowed).
	isHQ := req.IsHQ != nil && *req.IsHQ
	if isHQ {
		h.ent.Outlet.Update().
			Where(outlet.TenantID(t.ID), outlet.IsHq(true)).
			SetIsHq(false).
			Exec(r.Context()) //nolint:errcheck
	}

	useCase := req.UseCase
	if useCase == "" {
		useCase = defaultOutletUseCase(t)
	}
	if !usecase.IsValidUseCase(useCase) {
		http.Error(w, "invalid use_case: must be one of "+strings.Join(usecase.KnownUseCases, ", "), http.StatusUnprocessableEntity)
		return
	}
	status := req.Status
	if status == "" {
		status = "active"
	}
	tz := req.Timezone
	if tz == "" {
		tz = "Africa/Nairobi"
	}

	create := h.ent.Outlet.Create().
		SetTenantID(t.ID).
		SetCode(req.Code).
		SetName(req.Name).
		SetUseCase(useCase).
		SetStatus(status).
		SetTimezone(tz).
		SetIsHq(isHQ)

	if req.Address != "" {
		create = create.SetAddress(req.Address)
	}
	if req.PinLoginMessage != "" {
		create = create.SetPinLoginMessage(req.PinLoginMessage)
	}
	if req.Metadata != nil {
		restrictFacilityTypeMetadata(h.isPlatformOwner(r), req.Metadata, "")
		if err := applyOutletBrand(r.Context(), t.ID, req.Metadata); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	md, perr := applyOutletPin(req.Metadata, nil, req.Latitude, req.Longitude)
	if perr != nil {
		http.Error(w, perr.Error(), http.StatusBadRequest)
		return
	}
	if md != nil {
		create = create.SetMetadata(md)
	}

	o, err := create.Save(r.Context())
	if err != nil {
		if ent.IsConstraintError(err) {
			http.Error(w, "outlet code already exists for this tenant", http.StatusConflict)
			return
		}
		h.logger.Error("create outlet", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	h.publishOutletEvent(r.Context(), t.ID, o.ID, "created", withOutletContacts(map[string]any{
		"outlet_id":           o.ID.String(),
		"tenant_id":           t.ID.String(),
		"tenant_slug":         t.Slug,
		"code":                o.Code,
		"name":                o.Name,
		"use_case":            o.UseCase,
		"is_hq":               o.IsHq,
		"applicable_services": usecase.ApplicableServices(o.UseCase),
	}, t, o))

	writeJSON(w, http.StatusCreated, outletToResponse(t, o))
}

// UpdateOutlet PUT /api/v1/tenants/{slug}/outlets/{outlet_id}
func (h *OutletHandler) UpdateOutlet(w http.ResponseWriter, r *http.Request) {
	if !h.requireTenantAdmin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	slug := chi.URLParam(r, "slug")
	outletIDStr := chi.URLParam(r, "outlet_id")
	outletID, err := uuid.Parse(outletIDStr)
	if err != nil {
		http.Error(w, "invalid outlet id", http.StatusBadRequest)
		return
	}

	t, err := h.resolveTenantFromSlug(r.Context(), slug)
	if err != nil {
		http.Error(w, "tenant not found", http.StatusNotFound)
		return
	}
	// The {slug} tenant must be the caller's own (audit H1); platform owners act for any.
	if !h.requireTenantAdminOf(r, t.ID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	var req outletRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}

	// Verify the outlet belongs to this tenant.
	existing, err := h.ent.Outlet.Get(r.Context(), outletID)
	if err != nil || existing.TenantID != t.ID {
		http.Error(w, "outlet not found", http.StatusNotFound)
		return
	}

	// If promoting to HQ, demote any existing HQ.
	if req.IsHQ != nil && *req.IsHQ && !existing.IsHq {
		h.ent.Outlet.Update().
			Where(outlet.TenantID(t.ID), outlet.IsHq(true)).
			SetIsHq(false).
			Exec(r.Context()) //nolint:errcheck
	}

	if req.UseCase != "" && !usecase.IsValidUseCase(req.UseCase) {
		http.Error(w, "invalid use_case: must be one of "+strings.Join(usecase.KnownUseCases, ", "), http.StatusUnprocessableEntity)
		return
	}

	update := h.ent.Outlet.UpdateOneID(outletID)
	if req.Name != "" {
		update = update.SetName(req.Name)
	}
	if req.UseCase != "" {
		update = update.SetUseCase(req.UseCase)
	}
	if req.Status != "" {
		update = update.SetStatus(req.Status)
	}
	if req.Address != "" {
		update = update.SetAddress(req.Address)
	}
	if req.Timezone != "" {
		update = update.SetTimezone(req.Timezone)
	}
	if req.PinLoginMessage != "" {
		update = update.SetPinLoginMessage(req.PinLoginMessage)
	}
	if req.Metadata != nil {
		existingFacilityType, _ := existing.Metadata["facility_type"].(string)
		restrictFacilityTypeMetadata(h.isPlatformOwner(r), req.Metadata, existingFacilityType)
		// A metadata replace that does not name the brand keeps it; "brand": null clears it.
		req.Metadata = outletbrand.KeepStored(req.Metadata, existing.Metadata)
		if err := applyOutletBrand(r.Context(), t.ID, req.Metadata); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	md, perr := applyOutletPin(req.Metadata, existing.Metadata, req.Latitude, req.Longitude)
	if perr != nil {
		http.Error(w, perr.Error(), http.StatusBadRequest)
		return
	}
	if md != nil {
		update = update.SetMetadata(md)
	}
	if req.IsHQ != nil {
		update = update.SetIsHq(*req.IsHQ)
	}

	o, err := update.Save(r.Context())
	if err != nil {
		h.logger.Error("update outlet", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	h.publishOutletEvent(r.Context(), t.ID, o.ID, "updated", withOutletContacts(map[string]any{
		"outlet_id":           o.ID.String(),
		"tenant_id":           t.ID.String(),
		"tenant_slug":         t.Slug,
		"code":                o.Code,
		"name":                o.Name,
		"use_case":            o.UseCase,
		"is_hq":               o.IsHq,
		"status":              o.Status,
		"applicable_services": usecase.ApplicableServices(o.UseCase),
	}, t, o))

	writeJSON(w, http.StatusOK, outletToResponse(t, o))
}

// ArchiveOutlet DELETE /api/v1/tenants/{slug}/outlets/{outlet_id}
func (h *OutletHandler) ArchiveOutlet(w http.ResponseWriter, r *http.Request) {
	if !h.requireTenantAdmin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	slug := chi.URLParam(r, "slug")
	outletIDStr := chi.URLParam(r, "outlet_id")
	outletID, err := uuid.Parse(outletIDStr)
	if err != nil {
		http.Error(w, "invalid outlet id", http.StatusBadRequest)
		return
	}

	t, err := h.resolveTenantFromSlug(r.Context(), slug)
	if err != nil {
		http.Error(w, "tenant not found", http.StatusNotFound)
		return
	}
	// The {slug} tenant must be the caller's own (audit H1); platform owners act for any.
	if !h.requireTenantAdminOf(r, t.ID) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	existing, err := h.ent.Outlet.Get(r.Context(), outletID)
	if err != nil || existing.TenantID != t.ID {
		http.Error(w, "outlet not found", http.StatusNotFound)
		return
	}

	if _, err := h.ent.Outlet.UpdateOneID(outletID).SetStatus("archived").Save(r.Context()); err != nil {
		h.logger.Error("archive outlet", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	h.publishOutletEvent(r.Context(), t.ID, outletID, "archived", map[string]any{
		"outlet_id": outletID.String(),
		"tenant_id": t.ID.String(),
	})

	w.WriteHeader(http.StatusNoContent)
}

// SelectOutlet POST /api/v1/auth/select-outlet
//
// After SSO login, a multi-outlet user is issued a short-lived sso_exchange_token
// (plain JWT with no outlet claim). This endpoint receives that token + the chosen
// outletID and re-issues a full access token with outlet claims embedded.
func (h *OutletHandler) SelectOutlet(w http.ResponseWriter, r *http.Request) {
	var req selectOutletRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if req.SSOExchangeToken == "" || req.OutletID == "" {
		http.Error(w, "sso_exchange_token and outlet_id are required", http.StatusBadRequest)
		return
	}

	// Validate the exchange token.
	claims, err := h.tokens.Parse(req.SSOExchangeToken)
	if err != nil {
		http.Error(w, "invalid or expired exchange token", http.StatusUnauthorized)
		return
	}
	// An enrolment-only token opens nothing but the authenticator setup, and never an outlet.
	if claims.MFAEnrollmentRequired {
		http.Error(w, "set up an authenticator app, then sign in again", http.StatusForbidden)
		return
	}

	outletID, err := uuid.Parse(req.OutletID)
	if err != nil {
		http.Error(w, "invalid outlet_id", http.StatusBadRequest)
		return
	}

	// Resolve the outlet and verify it belongs to the user's tenant.
	tenantID, err := uuid.Parse(claims.TenantID)
	if err != nil {
		http.Error(w, "token missing tenant_id", http.StatusUnauthorized)
		return
	}

	o, err := h.ent.Outlet.Get(r.Context(), outletID)
	if err != nil || o.TenantID != tenantID {
		http.Error(w, "outlet not found or access denied", http.StatusForbidden)
		return
	}
	if o.Status != "active" {
		http.Error(w, "outlet is not active", http.StatusForbidden)
		return
	}

	// Re-mint the access token with outlet claims.
	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		http.Error(w, "invalid token subject", http.StatusUnauthorized)
		return
	}
	// The new token lives as long as a fresh one, so it is minted only for a session that is still
	// signed in: a token from a session that was logged out, revoked or has expired cannot renew
	// itself here.
	sessionID, err := uuid.Parse(claims.SessionID)
	if err != nil {
		http.Error(w, "token is not bound to a session", http.StatusUnauthorized)
		return
	}
	sess, err := h.ent.Session.Get(r.Context(), sessionID)
	if err != nil || sess.UserID != userID || sess.Status != "active" || time.Now().After(sess.ExpiresAt) {
		http.Error(w, "the session has ended, sign in again", http.StatusUnauthorized)
		return
	}
	// A session that never proved a second factor is refused when the MFA policy now covers the
	// member (the same check a refresh makes), so a token from before a policy cannot outlive it.
	if checker, ok := h.subEnricher.(mfaCoverageChecker); ok && !containsFold(claims.AMR, "mfa") {
		t, tErr := h.ent.Tenant.Get(r.Context(), tenantID)
		if tErr != nil {
			http.Error(w, "outlet not found or access denied", http.StatusForbidden)
			return
		}
		if covered, _ := checker.MFACovered(r.Context(), userID, t); covered {
			http.Error(w, "this account must sign in with its authenticator app", http.StatusUnauthorized)
			return
		}
	}

	// A manager limited to certain outlets can only open one of them.
	if m, mErr := h.ent.TenantMembership.Query().
		Where(tenantmembership.UserID(userID), tenantmembership.TenantID(tenantID)).
		Only(r.Context()); mErr == nil && len(m.OutletIds) > 0 && !hasTenantAdminRole(m.Roles) && !containsFold(m.OutletIds, o.ID.String()) {
		http.Error(w, "outlet not assigned to this user", http.StatusForbidden)
		return
	}

	// Carry forward tenant-level flags that gate/seed EnrichAccessTokenInput below (it does
	// not itself set IsDemo/SubscriptionExempt — those come from the caller, per its own
	// contract) — these are static per tenant/session, not something the outlet-select step
	// changes, so it's correct to copy them from the just-validated exchange token rather than
	// reloading the tenant entity.
	tokenInput := token.AccessTokenInput{
		UserID:             userID,
		TenantID:           &tenantID,
		TenantSlug:         claims.TenantSlug,
		SessionID:          sessionID,
		Email:              claims.Email,
		Scopes:             userTokenScopesFromList(claims.Scope),
		Roles:              claims.Roles,
		Permissions:        claims.Permissions,
		IsPlatformOwner:    claims.IsPlatformOwner,
		AccountType:        claims.AccountType,
		IsDemo:             claims.IsDemo,
		SubscriptionExempt: claims.SubscriptionExempt,
		OutletID:           o.ID.String(),
		OutletCode:         o.Code,
		OutletUseCase:      o.UseCase,
		IsHQUser:           o.IsHq,
		// The outlet step proves nothing new: the session's methods carry over unchanged.
		AMR: claims.AMR,
	}
	// Re-fetch the full subscription claim set fresh from subscription-service rather than
	// copying it from the old token — this is the same EnrichAccessTokenInput call the OIDC and
	// REST login/refresh flows already use, and fixes a prior bug here where ActiveServiceTags,
	// SubscriptionExpires, SubscriptionTier, AllowOverage and BillingMode were never carried
	// forward at all, so a fresh outlet-select token could fail RequireServiceAccess/
	// RequireActiveSubscriptionForMutationsWithGrace checks that a plain login token passed.
	if h.subEnricher != nil {
		h.subEnricher.EnrichAccessTokenInput(r.Context(), tenantID, &tokenInput)
	}

	newToken, _, err := h.tokens.MintAccessToken(tokenInput)
	if err != nil {
		h.logger.Error("mint outlet token", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": newToken,
		"outlet": map[string]any{
			"id":       o.ID.String(),
			"code":     o.Code,
			"name":     o.Name,
			"use_case": o.UseCase,
			"is_hq":    o.IsHq,
		},
	})
}

// GetCurrentOutlet GET /api/v1/auth/outlets/current
// Returns the outlet embedded in the authenticated user's JWT.
func (h *OutletHandler) GetCurrentOutlet(w http.ResponseWriter, r *http.Request) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if claims.OutletID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"outlet": nil})
		return
	}

	outletID, err := uuid.Parse(claims.OutletID)
	if err != nil {
		http.Error(w, "invalid outlet claim", http.StatusBadRequest)
		return
	}

	o, err := h.ent.Outlet.Get(r.Context(), outletID)
	if err != nil {
		http.Error(w, "outlet not found", http.StatusNotFound)
		return
	}

	// A missing tenant only leaves the brand without the tenant's values.
	t, _ := h.ent.Tenant.Get(r.Context(), o.TenantID)
	writeJSON(w, http.StatusOK, map[string]any{"outlet": outletToResponse(t, o)})
}

// RepublishOutletEvents POST /internal/outlets/republish?slug={tenantSlug}
// Re-publishes auth.outlet.updated events for all active outlets of the given tenant.
// Secured by INTERNAL_SERVICE_KEY (X-API-Key header). Used to re-sync downstream
// services (ordering-backend, pos-api) when NATS events have expired from the stream.
func (h *OutletHandler) RepublishOutletEvents(w http.ResponseWriter, r *http.Request) {
	slug := r.URL.Query().Get("slug")
	if slug == "" {
		http.Error(w, "slug query param required", http.StatusBadRequest)
		return
	}

	t, err := h.resolveTenantFromSlug(r.Context(), slug)
	if err != nil {
		http.Error(w, "tenant not found", http.StatusNotFound)
		return
	}

	outlets, err := h.ent.Outlet.Query().
		Where(outlet.TenantID(t.ID)).
		All(r.Context())
	if err != nil {
		h.logger.Error("republish: query outlets", zap.Error(err))
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	count := 0
	for _, o := range outlets {
		eventType := "updated"
		if o.Status == "archived" {
			eventType = "archived"
		}
		h.publishOutletEvent(r.Context(), t.ID, o.ID, eventType, withOutletContacts(map[string]any{
			"outlet_id":           o.ID.String(),
			"tenant_id":           t.ID.String(),
			"tenant_slug":         t.Slug,
			"code":                o.Code,
			"name":                o.Name,
			"use_case":            o.UseCase,
			"is_hq":               o.IsHq,
			"status":              o.Status,
			"applicable_services": usecase.ApplicableServices(o.UseCase),
		}, t, o))
		count++
	}

	h.logger.Info("outlet events republished", zap.String("tenant", slug), zap.Int("count", count))
	writeJSON(w, http.StatusOK, map[string]any{
		"republished": count,
		"tenant":      slug,
	})
}
