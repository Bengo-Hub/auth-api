package handlers

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
)

// MetadataKeyOrgSwitcherMembers is the tenant metadata key listing the members (user ids), beyond
// its owners and admins, who see this organisation in their in-app organisation switcher. Owner
// decision 2026-12-19: by default only owners, admins and platform owners see an organisation
// there; a tenant admin grants other staff cross-business access here.
const MetadataKeyOrgSwitcherMembers = "org_switcher_member_ids"

// orgSwitcherGrants reads the granted user ids from tenant metadata.
func orgSwitcherGrants(t *ent.Tenant) map[uuid.UUID]bool {
	out := map[uuid.UUID]bool{}
	if t == nil {
		return out
	}
	raw, _ := t.Metadata[MetadataKeyOrgSwitcherMembers].([]any)
	for _, v := range raw {
		if s, ok := v.(string); ok {
			if id, err := uuid.Parse(s); err == nil {
				out[id] = true
			}
		}
	}
	return out
}

type orgSwitcherMembersBody struct {
	UserIDs []string `json:"user_ids"`
}

// GetOrgSwitcherMembers lists the members granted the organisation switcher for this tenant.
// GET /api/v1/admin/tenants/{tenant_id}/org-switcher-members (tenant admin or platform owner).
func (h *AdminHandler) GetOrgSwitcherMembers(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_tenant_id", "invalid tenant id", nil)
		return
	}
	if !h.requireTenantAdmin(r, id) {
		writeError(w, http.StatusForbidden, "forbidden", "only this organisation's admins can see this", nil)
		return
	}
	t, err := h.ent.Tenant.Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "tenant_not_found", "tenant not found", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_ids": sortedIDs(orgSwitcherGrants(t))})
}

// PutOrgSwitcherMembers replaces the granted members. Every id must be an active member of the
// tenant; owners and admins need no grant and are accepted but not stored.
// PUT /api/v1/admin/tenants/{tenant_id}/org-switcher-members {"user_ids": [...]}.
func (h *AdminHandler) PutOrgSwitcherMembers(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_tenant_id", "invalid tenant id", nil)
		return
	}
	if !h.requireTenantAdmin(r, id) {
		writeError(w, http.StatusForbidden, "forbidden", "only this organisation's admins can change this", nil)
		return
	}
	var body orgSwitcherMembersBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body", nil)
		return
	}
	want := map[uuid.UUID]bool{}
	for _, s := range body.UserIDs {
		uid, err := uuid.Parse(s)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_user_id", "invalid user id: "+s, nil)
			return
		}
		want[uid] = true
	}
	ctx := r.Context()
	members, err := h.ent.TenantMembership.Query().
		Where(tenantmembership.TenantID(id), tenantmembership.StatusEQ("active")).
		All(ctx)
	if err != nil {
		h.logger.Error("org switcher grants: list members", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not read members", nil)
		return
	}
	byUser := make(map[uuid.UUID]*ent.TenantMembership, len(members))
	for _, m := range members {
		byUser[m.UserID] = m
	}
	grants := map[uuid.UUID]bool{}
	var notMembers []string
	for uid := range want {
		m, ok := byUser[uid]
		if !ok {
			notMembers = append(notMembers, uid.String())
			continue
		}
		if !hasTenantAdminRole(m.Roles) {
			grants[uid] = true
		}
	}
	if len(notMembers) > 0 {
		sort.Strings(notMembers)
		writeError(w, http.StatusUnprocessableEntity, "not_tenant_member",
			"only active members of this organisation can be granted the switcher", map[string]any{"user_ids": notMembers})
		return
	}
	t, err := h.ent.Tenant.Get(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "tenant_not_found", "tenant not found", nil)
		return
	}
	meta := make(map[string]any, len(t.Metadata)+1)
	for k, v := range t.Metadata {
		meta[k] = v
	}
	ids := sortedIDs(grants)
	if len(ids) == 0 {
		delete(meta, MetadataKeyOrgSwitcherMembers)
	} else {
		list := make([]any, len(ids))
		for i, s := range ids {
			list[i] = s
		}
		meta[MetadataKeyOrgSwitcherMembers] = list
	}
	if _, err := h.ent.Tenant.UpdateOneID(id).SetMetadata(meta).Save(ctx); err != nil {
		h.logger.Error("org switcher grants: save", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not save", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_ids": ids})
}

func sortedIDs(set map[uuid.UUID]bool) []string {
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id.String())
	}
	sort.Strings(out)
	return out
}
