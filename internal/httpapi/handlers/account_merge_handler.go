package handlers

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
)

// AdminMergeUser folds one account into another for a person found with two (a phone-only
// account made beside their email or Google one). A platform owner decides, so the automatic
// rule (only phone-only accounts) does not apply; the merge is logged with the actor.
// POST /api/v1/admin/users/{user_id}/merge-into {"into_user_id": "..."}
func (h *AuthHandler) AdminMergeUser(w http.ResponseWriter, r *http.Request) {
	if !requirePlatformOwner(r) || isServiceActor(r) {
		writeError(w, http.StatusForbidden, "forbidden", "platform owner required", nil)
		return
	}
	fromID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user_id", "user_id must be a UUID", nil)
		return
	}
	var req struct {
		IntoUserID string `json:"into_user_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body", nil)
		return
	}
	intoID, err := uuid.Parse(req.IntoUserID)
	if err != nil || intoID == fromID {
		writeError(w, http.StatusBadRequest, "invalid_request", "into_user_id must be another account's UUID", nil)
		return
	}
	if err := h.service.MergeUsers(r.Context(), intoID, fromID, "platform_owner"); err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "account not found", nil)
			return
		}
		h.logger.Error("admin merge failed", zap.String("from", fromID.String()), zap.String("into", intoID.String()), zap.Error(err))
		writeError(w, http.StatusUnprocessableEntity, "merge_failed", err.Error(), nil)
		return
	}
	actor, _ := callerUserID(r)
	h.logger.Info("admin merged accounts", zap.String("from", fromID.String()), zap.String("into", intoID.String()),
		zap.String("actor", actor.String()))
	writeJSON(w, http.StatusOK, map[string]any{"user_id": intoID, "merged_user_id": fromID})
}

// S2SUserMergedFrom lists the accounts folded into a user, so a service that keys data by user
// (Hadia's owner profiles) can move what the old accounts held. Internal service key only.
// GET /api/v1/s2s/users/{user_id}/merged-from
func (h *AuthHandler) S2SUserMergedFrom(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user_id", "user_id must be a UUID", nil)
		return
	}
	ids, err := h.service.MergedFrom(r.Context(), userID)
	if ent.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "not_found", "user not found", nil)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "lookup_failed", "could not read merges", nil)
		return
	}
	if ids == nil {
		ids = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": userID, "merged_from": ids})
}
