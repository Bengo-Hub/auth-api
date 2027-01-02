package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/services/auth"
)

// AppAccessLinker makes the one-time link with which a person chooses the first password of an account
// and then lands in an app (auth.Service.IssueAppAccessLink).
type AppAccessLinker interface {
	IssueAppAccessLink(ctx context.Context, userID uuid.UUID, tenantSlug, returnTo string) (string, error)
}

type appAccessRequest struct {
	// Service is the app to open, "erp". The member keeps the apps they have.
	Service string `json:"service"`
	// ReturnTo is where the person lands after choosing a password: a page of the app.
	ReturnTo string `json:"return_to"`
	// Email corrects the address of an account nobody has used yet and that is in no other company.
	Email string `json:"email,omitempty"`
}

// AppAccess is how a member gets into an app.
type AppAccess struct {
	UserID string `json:"user_id"`
	// Email is the address the person signs in with.
	Email string `json:"email"`
	// Claimed says that the person uses the account already, so there is no link: they have a password.
	Claimed        bool       `json:"claimed"`
	SetPasswordURL string     `json:"set_password_url,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

// WithAppAccessLinks lets S2SMemberAppAccess make first-password links.
func (h *AdminHandler) WithAppAccessLinks(l AppAccessLinker) *AdminHandler {
	h.appAccess = l
	return h
}

// accountClaimed reports whether the person took the account over: they signed in with a password of their
// own. An account a till or an admin made, with a password nobody received, is not claimed.
func accountClaimed(u *ent.User) bool {
	temporary, _ := u.Profile["must_change_password"].(bool)
	return !u.LastLoginAt.IsZero() && !temporary
}

// S2SMemberAppAccess opens an app to a member and says how they get in, so the app can write to them. It is
// how erp-api gives staff their self-service login.
//
//	POST /api/v1/s2s/tenants/{tenant_id}/members/{user_id}/app-access
//
// A link is made only for an account nobody has used yet, and never for an administrator: a service key must
// not be able to take over an account (the same rule as S2SPortalPasswordReset).
func (h *AdminHandler) S2SMemberAppAccess(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, err := uuid.Parse(chi.URLParam(r, "tenant_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid tenant ID", nil)
		return
	}
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_id", "invalid user ID", nil)
		return
	}
	var req appAccessRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	req.Service = strings.ToLower(strings.TrimSpace(req.Service))
	if req.Service == "" || !strings.HasPrefix(req.ReturnTo, "https://") || auth.SafeOAuthReturnTo(req.ReturnTo, "") == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "service and a return_to on one of our apps are required", nil)
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email != "" {
		if a, err := mail.ParseAddress(email); err != nil || a.Address != email {
			writeError(w, http.StatusBadRequest, "invalid_email", "this is not an email address", nil)
			return
		}
	}

	member, err := h.ent.TenantMembership.Query().Where(tenantmembership.TenantID(tenantID), tenantmembership.UserID(userID)).
		WithTenant().WithUser().Only(ctx)
	if ent.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "not_found", "the user is not a member of this tenant", nil)
		return
	}
	if err != nil || member.Edges.User == nil || member.Edges.Tenant == nil {
		h.logger.Error("app access: load member", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "failed to load the member", nil)
		return
	}
	switch member.Status {
	case "active":
	case memberStatusInvited:
		writeError(w, http.StatusConflict, "invitation_pending", "This person was invited and has not accepted yet.", nil)
		return
	default:
		writeError(w, http.StatusConflict, "member_inactive", "This person's membership is "+member.Status+".", nil)
		return
	}

	account, out := member.Edges.User, AppAccess{UserID: userID.String()}
	out.Claimed = accountClaimed(account)
	if email != "" && email != account.Email && !out.Claimed {
		taken, err := h.ent.User.Query().Where(user.EmailEQ(email), user.IDNEQ(userID)).Exist(ctx)
		shared, err2 := h.ent.TenantMembership.Query().Where(tenantmembership.UserID(userID), tenantmembership.TenantIDNEQ(tenantID)).Exist(ctx)
		if err = errors.Join(err, err2); err != nil {
			h.logger.Error("app access: look for the address", zap.Error(err))
			writeError(w, http.StatusInternalServerError, "server_error", "could not check the address", nil)
			return
		}
		if shared {
			writeError(w, http.StatusConflict, "shared_account", "This login is also used in another company, so only the person can change its email address.", nil)
			return
		}
		if taken {
			writeError(w, http.StatusConflict, "email_taken", "Another account uses this email address.", nil)
			return
		}
		if account, err = account.Update().SetEmail(email).SetEmailVerified(false).ClearEmailVerifiedAt().Save(ctx); err != nil {
			h.logger.Error("app access: change the address", zap.Error(err))
			writeError(w, http.StatusInternalServerError, "server_error", "could not change the address", nil)
			return
		}
	}
	out.Email = account.Email
	roles, slug := h.grantMemberService(ctx, member, req.Service).Roles, member.Edges.Tenant.Slug

	if !out.Claimed && !hasTenantAdminRole(roles) && h.appAccess != nil {
		link, err := h.appAccess.IssueAppAccessLink(ctx, userID, slug, req.ReturnTo)
		if err != nil {
			h.logger.Error("app access: link", zap.Stringer("user_id", userID), zap.Error(err))
			writeError(w, http.StatusInternalServerError, "server_error", "could not make the link", nil)
			return
		}
		until := time.Now().Add(auth.SetPasswordLinkTTL).UTC()
		out.SetPasswordURL, out.ExpiresAt = link, &until
	}

	h.publishEvent(ctx, tenantID, "auth.user", userID, "updated", map[string]any{
		"user_id": userID.String(), "tenant_id": tenantID.String(), "tenant_slug": slug,
		"email": account.Email, "full_name": profileStr(account.Profile, "name"), "roles": roles,
	})
	h.writeAudit(r, tenantID, "auth.tenant_member.app_access", "tenant_membership", userID.String(),
		map[string]any{"service": req.Service, "link": out.SetPasswordURL != "", "address_changed": account.Email != member.Edges.User.Email})
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
