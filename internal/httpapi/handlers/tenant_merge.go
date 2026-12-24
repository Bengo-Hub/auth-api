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
	"github.com/bengobox/auth-api/internal/ent/tenant"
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

// PreviewTenantMerge is the dry run of merging the {tenant_id} business into another as one more
// of its outlets. Platform owners only; it changes nothing but records who looked.
// GET /api/v1/admin/tenants/{tenant_id}/merge/preview?into=<tenant id or slug>&services=treasury,marketflow
func (h *AdminHandler) PreviewTenantMerge(w http.ResponseWriter, r *http.Request) {
	if !requirePlatformOwner(r) {
		writeError(w, http.StatusForbidden, "forbidden", "only a platform owner can merge businesses", nil)
		return
	}
	if h.tenantMerges == nil {
		writeError(w, http.StatusServiceUnavailable, "merge_unavailable", "tenant merges are not configured", nil)
		return
	}
	sourceID, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid tenant_id", nil)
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
	switch {
	case errors.Is(err, tenantmerge.ErrTenantNotFound):
		writeError(w, http.StatusNotFound, "not_found", "business not found", nil)
	case errors.Is(err, tenantmerge.ErrUnknownService):
		writeError(w, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	default:
		h.logger.Error("tenant merge", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not prepare the merge", nil)
	}
}
