package handlers

import (
	"net/http"

	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/audit"
)

// Both endpoints use requirePlatformOwner (mfa_policy_handler.go): a platform owner's session only,
// not a tenant admin and not an admin-scoped service token. The clean-up is an owner decision.

// UnusedRoles is the dry run of the role clean-up. It lists roles no service declared in its latest
// sync, that no membership holds and that are not protected (CORE_ROLES, CUSTOMER_ROLES, platform
// owner and wildcard roles), each with its permission links. It changes nothing.
// GET /api/v1/admin/roles/unused
func (h *RBACHandler) UnusedRoles(w http.ResponseWriter, r *http.Request) {
	if !requirePlatformOwner(r) {
		writeError(w, http.StatusForbidden, "forbidden", "platform owner required", nil)
		return
	}
	rep, err := h.svc.UnusedRoles(r.Context())
	if err != nil {
		h.logger.Error("unused roles report", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to build the unused-role report", nil)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

type deleteUnusedRolesRequest struct {
	RoleCodes []string `json:"role_codes"`
}

// DeleteUnusedRoles deletes the listed roles and detaches their permission links. Every code must be
// in the dry run's "unused" group at the moment of the call (checked again inside the transaction);
// otherwise nothing is deleted and the response names each refused code and why. Audited per role.
// POST /api/v1/admin/roles/unused/delete
func (h *RBACHandler) DeleteUnusedRoles(w http.ResponseWriter, r *http.Request) {
	if !requirePlatformOwner(r) {
		writeError(w, http.StatusForbidden, "forbidden", "platform owner required", nil)
		return
	}
	var req deleteUnusedRolesRequest
	if err := decodeJSON(r, &req); err != nil || len(req.RoleCodes) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "role_codes is required", nil)
		return
	}
	if len(req.RoleCodes) > 200 {
		writeError(w, http.StatusBadRequest, "invalid_request", "at most 200 role codes per call", nil)
		return
	}
	uid, email, tid := h.actor(r)
	actor := audit.Entry{TenantID: tid, UserID: uid, IPAddress: clientIP(r), UserAgent: userAgent(r),
		Context: map[string]any{"actor_email": email}}
	deleted, refusals, err := h.svc.DeleteUnusedRoles(r.Context(), req.RoleCodes, actor)
	if err != nil {
		h.logger.Error("delete unused roles", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to delete roles; nothing was deleted", nil)
		return
	}
	if len(refusals) > 0 {
		writeError(w, http.StatusConflict, "roles_not_deletable",
			"Nothing was deleted: some roles are not in the unused list.", map[string]any{"refused": refusals})
		return
	}
	h.logger.Info("unused roles deleted", zap.Int("count", len(deleted)), zap.String("actor", email))
	writeJSON(w, http.StatusOK, map[string]any{"deleted": deleted})
}
