package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
)

// ActionUserPurged is the audit action of a platform owner's hard delete of an account.
const ActionUserPurged = "auth.user.purged"

// purgeAuditRow writes the purge's audit row inside the purge transaction, so the account and the
// record of who removed it commit or fail together. The purged account's email, sign-up method,
// phone and tenants stay in the row: the account itself is gone, and services that kept data under
// its id (a Hadia owner's registries, say) need to know what it was.
func purgeAuditRow(ctx context.Context, tx *ent.Tx, r *http.Request, u *ent.User, tenantIDs []string) error {
	actor, actorEmail, _ := requestActor(r)
	data := map[string]any{
		"email":      u.Email,
		"tenant_ids": tenantIDs,
	}
	if actorEmail != "" {
		data["actor_email"] = actorEmail
	}
	if m := profileStr(u.Profile, "signup_method"); m != "" {
		data["signup_method"] = m
	}
	if p := profileStr(u.Profile, "phone"); p != "" {
		data["phone"] = p
	}
	b := tx.AuditLog.Create().
		SetAction(ActionUserPurged).
		SetResourceType("user").
		SetResourceID(u.ID.String()).
		SetOccurredAt(time.Now().UTC()).
		SetIPAddress(clientIP(r)).
		SetUserAgent(userAgent(r)).
		SetContext(data)
	if actor != nil {
		b.SetUserID(*actor)
	}
	if tid, err := uuid.Parse(u.PrimaryTenantID); err == nil {
		b.SetTenantID(tid)
	}
	return b.Exec(ctx)
}
