package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outlet"
	"github.com/bengobox/auth-api/internal/ent/tenant"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge"
)

// SetTenantMerges wires the tenant merge service (nil leaves the endpoints answering 503).
func (h *AdminHandler) SetTenantMerges(svc *tenantmerge.Service) { h.tenantMerges = svc }

// MergeRoleRanker ranks memberships for the merge the way billing and broadcasts pick a business's
// owner (businessAdminRank), with platform staff looked up the same way.
func (h *AdminHandler) MergeRoleRanker() tenantmerge.RoleRanker { return mergeRoleRanker{h: h} }

type mergeRoleRanker struct{ h *AdminHandler }

func (mergeRoleRanker) Rank(roles []string, platformStaff bool) int {
	return businessAdminRank(roles, platformStaff)
}

func (m mergeRoleRanker) PlatformStaff(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	return m.h.platformStaffSet(ctx, ids)
}

func (mergeRoleRanker) IsAdmin(roles []string) bool { return hasTenantAdminRole(roles) }

func (mergeRoleRanker) MultiOutlet(roles []string) bool { return holdsMultiOutletRole(roles) }

func (mergeRoleRanker) JoinRoles(roles []string) []string { return mergeJoinRoles(roles) }

// mergeJoinRoles swaps a merged business's admin and superuser roles for manager, once, and keeps
// every other role.
func mergeJoinRoles(roles []string) []string {
	out := make([]string, 0, len(roles))
	manager := false
	for _, r := range roles {
		if isTenantAdminRole(r) || r == "manager" {
			if !manager {
				out = append(out, "manager")
				manager = true
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// PreviewTenantMerge is the dry run of merging the {tenant_id} business into another as one more
// of its outlets. Platform owners only; it changes nothing but records who looked.
// GET /api/v1/admin/tenants/{tenant_id}/merge/preview?into=<tenant id or slug>&services=treasury,marketflow
func (h *AdminHandler) PreviewTenantMerge(w http.ResponseWriter, r *http.Request) {
	sourceID, ok := h.mergeGate(w, r)
	if !ok {
		return
	}
	into := strings.TrimSpace(r.URL.Query().Get("into"))
	if into == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "into (the business to merge into) is required", nil)
		return
	}
	targetID, err := h.tenantIDFromRef(r.Context(), into)
	if err != nil {
		h.mergeError(w, err)
		return
	}
	var services []string
	if raw := r.URL.Query().Get("services"); raw != "" {
		services = strings.Split(raw, ",")
	}
	report, err := h.tenantMerges.DryRun(r.Context(), sourceID, targetID, services)
	if err != nil {
		h.mergeError(w, err)
		return
	}
	h.writeAudit(r, sourceID, "auth.tenant_merge.previewed", "tenant", sourceID.String(), map[string]any{
		"target_tenant_id": targetID.String(),
		"blocker_codes":    report.BlockerCodes(),
		"can_merge":        report.CanMerge,
	})
	writeJSON(w, http.StatusOK, report)
}

type startMergeRequest struct {
	Into        string   `json:"into"`
	Services    []string `json:"services"`
	ConfirmSlug string   `json:"confirm_slug"`
}

// mergeGate answers for a caller who is not a platform owner, or when merges are not wired, and
// reads the {tenant_id} source. ok is false once it has written the response.
func (h *AdminHandler) mergeGate(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	if !requirePlatformOwner(r) {
		writeError(w, http.StatusForbidden, "forbidden", "only a platform owner can merge businesses", nil)
		return uuid.Nil, false
	}
	if h.tenantMerges == nil {
		writeError(w, http.StatusServiceUnavailable, "merge_unavailable", "tenant merges are not configured", nil)
		return uuid.Nil, false
	}
	id, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
		return uuid.Nil, false
	}
	return id, true
}

func claimsActor(r *http.Request) string {
	if claims, _ := authmiddleware.ClaimsFromContext(r.Context()); claims != nil {
		return claims.Subject
	}
	return ""
}

// StartTenantMerge merges the {tenant_id} business into another: auth's account move now, then
// each service's step. Platform owners only, with the source's slug typed to confirm.
// POST /api/v1/admin/tenants/{tenant_id}/merge  {"into": "<id or slug>", "services": [...], "confirm_slug": "the-nook"}
func (h *AdminHandler) StartTenantMerge(w http.ResponseWriter, r *http.Request) {
	sourceID, ok := h.mergeGate(w, r)
	if !ok {
		return
	}
	var req startMergeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body", nil)
		return
	}
	if strings.TrimSpace(req.Into) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "into (the business to merge into) is required", nil)
		return
	}
	targetID, err := h.tenantIDFromRef(r.Context(), strings.TrimSpace(req.Into))
	if err != nil {
		h.mergeError(w, err)
		return
	}
	actor := claimsActor(r)
	m, report, err := h.tenantMerges.Start(r.Context(), tenantmerge.StartInput{
		SourceID: sourceID, TargetID: targetID, Services: req.Services, ConfirmSlug: req.ConfirmSlug, RequestedBy: actor,
	})
	if err != nil {
		h.mergeError(w, err)
		return
	}
	// The source is now merged: tell every service, then drop both businesses' cached lookups.
	if src, err := h.ent.Tenant.Get(r.Context(), sourceID); err == nil {
		h.publishTenantLifecycleEvent(r.Context(), src, "updated", actor)
	}
	h.invalidateTenantCache(r.Context(), report.Source.Slug, report.Target.Slug)
	h.writeAudit(r, sourceID, "auth.tenant_merge.started", "tenant", sourceID.String(), map[string]any{
		"merge_id":         m.ID.String(),
		"target_tenant_id": targetID.String(),
		"services":         m.Services,
		"steps":            report.Steps,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"merge": m, "report": report})
}

// GetTenantMerge returns the newest merge of the {tenant_id} business, with any step left
// unanswered past the step timeout shown as failed.
// GET /api/v1/admin/tenants/{tenant_id}/merge
func (h *AdminHandler) GetTenantMerge(w http.ResponseWriter, r *http.Request) {
	sourceID, ok := h.mergeGate(w, r)
	if !ok {
		return
	}
	m, err := h.tenantMerges.Status(r.Context(), sourceID)
	if err != nil {
		h.mergeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

// RetryTenantMerge asks one service again for its failed step of a merge that needs attention.
// POST /api/v1/admin/tenants/{tenant_id}/merge/{merge_id}/retry?service=treasury
func (h *AdminHandler) RetryTenantMerge(w http.ResponseWriter, r *http.Request) {
	sourceID, ok := h.mergeGate(w, r)
	if !ok {
		return
	}
	mergeID, err := uuid.Parse(chi.URLParam(r, "merge_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid merge_id", nil)
		return
	}
	service := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("service")))
	if service == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "service is required", nil)
		return
	}
	m, err := h.ent.TenantMerge.Get(r.Context(), mergeID)
	if ent.IsNotFound(err) || (err == nil && m.SourceTenantID != sourceID) {
		h.mergeError(w, tenantmerge.ErrMergeNotFound)
		return
	}
	if err != nil {
		h.mergeError(w, err)
		return
	}
	if err := h.tenantMerges.Retry(r.Context(), mergeID, service); err != nil {
		h.mergeError(w, err)
		return
	}
	h.writeAudit(r, sourceID, "auth.tenant_merge.retried", "tenant", sourceID.String(), map[string]any{
		"merge_id": mergeID.String(),
		"service":  service,
	})
	m, err = h.ent.TenantMerge.Get(r.Context(), mergeID)
	if err != nil {
		h.mergeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, m)
}

// PublicMergedInto is where a merged business went: the parent business and the outlet it is
// there. An app built for the old business switches to CODEVERTEX_TENANT=<slug> and
// CODEVERTEX_OUTLET=<outlet_code>.
type PublicMergedInto struct {
	ID         string `json:"id"`
	Slug       string `json:"slug"`
	OutletCode string `json:"outlet_code,omitempty"`
}

// publicMergedInto reads the parent of a merged business, with the current slug and outlet code
// so a later rename in the parent still resolves. Nil for any other business.
func (h *AdminHandler) publicMergedInto(ctx context.Context, t *ent.Tenant) *PublicMergedInto {
	if t.Status != tenantmerge.StatusMerged {
		return nil
	}
	parentID, err := uuid.Parse(stringMeta(t.Metadata, tenantmerge.MetaMergedInto))
	if err != nil {
		return nil
	}
	parent, err := h.ent.Tenant.Get(ctx, parentID)
	if err != nil {
		return nil
	}
	out := &PublicMergedInto{ID: parent.ID.String(), Slug: parent.Slug}
	if outletID, err := uuid.Parse(stringMeta(t.Metadata, tenantmerge.MetaMergedIntoOutlet)); err == nil {
		if o, err := h.ent.Outlet.Query().Where(outlet.ID(outletID), outlet.TenantID(parent.ID)).Only(ctx); err == nil {
			out.OutletCode = o.Code
		}
	}
	return out
}

func stringMeta(md map[string]any, key string) string {
	s, _ := md[key].(string)
	return s
}

// tenantIDFromRef reads a tenant given by id or by slug.
func (h *AdminHandler) tenantIDFromRef(ctx context.Context, ref string) (uuid.UUID, error) {
	if id, err := uuid.Parse(ref); err == nil {
		return id, nil
	}
	id, err := h.ent.Tenant.Query().Where(tenant.SlugEQ(strings.ToLower(ref))).OnlyID(ctx)
	if ent.IsNotFound(err) {
		return uuid.Nil, tenantmerge.ErrTenantNotFound
	}
	return id, err
}

func (h *AdminHandler) mergeError(w http.ResponseWriter, err error) {
	var blocked *tenantmerge.BlockedError
	switch {
	case errors.As(err, &blocked):
		writeError(w, http.StatusConflict, "merge_blocked", "the merge cannot start yet", map[string]any{"report": blocked.Report})
	case errors.Is(err, tenantmerge.ErrConfirmMismatch):
		writeError(w, http.StatusBadRequest, "confirm_mismatch", "type the slug of the business being merged to confirm", nil)
	case errors.Is(err, tenantmerge.ErrStepNotFailed):
		writeError(w, http.StatusConflict, "step_not_failed", "only a failed step of a merge that needs attention can be retried", nil)
	case errors.Is(err, tenantmerge.ErrTenantNotFound):
		writeError(w, http.StatusNotFound, "not_found", "business not found", nil)
	case errors.Is(err, tenantmerge.ErrMergeNotFound):
		writeError(w, http.StatusNotFound, "not_found", "merge not found", nil)
	case errors.Is(err, tenantmerge.ErrUnknownService):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	default:
		h.logger.Error("tenant merge", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not prepare the merge", nil)
	}
}
