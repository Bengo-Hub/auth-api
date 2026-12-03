package handlers

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/memberkind"
)

type accountTypeRequest struct {
	AccountType string `json:"account_type"`
}

// AdminSetAccountType marks a user as a system account or a person (owner request 2026-12-02). A
// system account (a platform-management account such as admin@codevertexafrica.com) keeps its
// roles and logins but is never an employee or staff member of any tenant: tokens carry
// account_type "system", and member lists show it as kind "system". Only a platform owner (a
// signed-in person, not a service key) may change it, and every change is audited. The new value
// reaches tokens at the person's next sign-in or refresh.
// PATCH /api/v1/admin/users/{user_id}/account-type  {"account_type": "system" | "person"}
func (h *UserHandler) AdminSetAccountType(w http.ResponseWriter, r *http.Request) {
	if !h.requirePlatformAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "platform owner required", nil)
		return
	}
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user ID", nil)
		return
	}
	var req accountTypeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid request body", nil)
		return
	}
	accountType, ok := memberkind.ParseAccountType(req.AccountType)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", `account_type must be "system" or "person"`, nil)
		return
	}
	u, err := h.ent.User.Get(r.Context(), userID)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "user not found", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "failed to load user", nil)
		return
	}
	previous := memberkind.AccountType(u.Profile)
	if previous != accountType {
		profile := make(map[string]any, len(u.Profile)+1)
		for k, v := range u.Profile {
			profile[k] = v
		}
		// A person is the default: clearing the key keeps profiles as they were before.
		if accountType == memberkind.AccountTypeSystem {
			profile[memberkind.ProfileKey] = memberkind.AccountTypeSystem
		} else {
			delete(profile, memberkind.ProfileKey)
		}
		if err := h.ent.User.UpdateOneID(userID).SetProfile(profile).Exec(r.Context()); err != nil {
			h.logger.Error("set account type", zap.String("user_id", userID.String()), zap.Error(err))
			writeError(w, http.StatusInternalServerError, "server_error", "failed to update the account type", nil)
			return
		}
		h.invalidateMeCache(r.Context(), userID)
		uid, email, tid := requestActor(r)
		ctxData := map[string]any{"previous": previous, "account_type": accountType, "email": u.Email}
		if email != "" {
			ctxData["actor_email"] = email
		}
		audit.New(h.ent, h.logger).Record(r.Context(), audit.Entry{
			TenantID: tid, UserID: uid,
			Action: "auth.user.account_type_changed", Resource: "user", ResourceID: userID.String(),
			IPAddress: clientIP(r), UserAgent: userAgent(r), Context: ctxData,
		})
		h.logger.Info("account type changed", zap.String("user_id", userID.String()),
			zap.String("from", previous), zap.String("to", accountType))
	}
	updated, err := h.ent.User.Query().Where(user.ID(userID)).WithMemberships().Only(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to load user", nil)
		return
	}
	writeJSON(w, http.StatusOK, mapUser(updated))
}
