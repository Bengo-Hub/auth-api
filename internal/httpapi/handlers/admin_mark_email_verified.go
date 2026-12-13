package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/services/auth"
)

// ActionEmailVerifiedByAdmin is the audit action of a platform owner confirming an account's login
// email on the holder's behalf.
const ActionEmailVerifiedByAdmin = "auth.user.email_verified_by_admin"

// AdminMarkEmailVerified lets a platform owner confirm an account's login email after checking it
// with the holder by hand, for accounts from before email verification that never signed in again
// to verify (the FBO admins Jacinta and Herine missed the 12 Dec 2026 greeting this way). A minted
// placeholder address is refused: it is not a mailbox. The change is audited with the reason and
// published as auth.user.updated so every service's copy of the account agrees.
// POST /api/v1/admin/users/{user_id}/mark-email-verified  {"reason": "..."}
func (h *UserHandler) AdminMarkEmailVerified(w http.ResponseWriter, r *http.Request) {
	if !h.requirePlatformAdmin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "platform admin required", nil)
		return
	}
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user ID", nil)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(r, &body)
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "reason_required", "say how the email was confirmed", nil)
		return
	}

	ctx := r.Context()
	u, err := h.ent.User.Get(ctx, userID)
	if err != nil {
		if ent.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "not_found", "user not found", nil)
			return
		}
		writeError(w, http.StatusInternalServerError, "server_error", "failed to load user", nil)
		return
	}
	if auth.IsPlaceholderEmail(u.Email) {
		writeError(w, http.StatusUnprocessableEntity, "placeholder_email", "this account has no real email to confirm", nil)
		return
	}
	if u.EmailVerified {
		writeJSON(w, http.StatusOK, map[string]any{"id": u.ID, "email_verified": true, "changed": false})
		return
	}

	tx, err := h.ent.Tx(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to update user", nil)
		return
	}
	updated, err := tx.User.UpdateOneID(userID).SetEmailVerified(true).SetEmailVerifiedAt(time.Now()).Save(ctx)
	if err == nil {
		actor, actorEmail, _ := requestActor(r)
		data := map[string]any{"email": u.Email, "reason": reason}
		if actorEmail != "" {
			data["actor_email"] = actorEmail
		}
		b := tx.AuditLog.Create().
			SetAction(ActionEmailVerifiedByAdmin).
			SetResourceType("user").
			SetResourceID(u.ID.String()).
			SetOccurredAt(time.Now().UTC()).
			SetIPAddress(clientIP(r)).
			SetUserAgent(userAgent(r)).
			SetContext(data)
		if actor != nil {
			b.SetUserID(*actor)
		}
		if tid, perr := uuid.Parse(u.PrimaryTenantID); perr == nil {
			b.SetTenantID(tid)
		}
		err = b.Exec(ctx)
	}
	if err != nil {
		_ = tx.Rollback()
		h.logger.Error("admin mark email verified", zap.String("user_id", userID.String()), zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to update user", nil)
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to update user", nil)
		return
	}

	tenantID := uuid.Nil
	if updated.PrimaryTenantID != "" {
		tenantID, _ = uuid.Parse(updated.PrimaryTenantID)
	}
	fullName := ""
	if updated.Profile != nil {
		fullName, _ = updated.Profile["name"].(string)
	}
	writeOutboxEvent(ctx, h.ent, h.logger, tenantID, "auth.user", updated.ID, "updated", map[string]any{
		"user_id":        updated.ID.String(),
		"email":          updated.Email,
		"full_name":      fullName,
		"tenant_id":      updated.PrimaryTenantID,
		"email_verified": true,
	})
	h.logger.Info("email verified by platform admin", zap.String("user_id", userID.String()))
	writeJSON(w, http.StatusOK, map[string]any{"id": updated.ID, "email_verified": true, "changed": true})
}
