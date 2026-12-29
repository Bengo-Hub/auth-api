// Package members holds what happens to a person's login when their place in a company changes,
// shared by the admin handlers and by the events other services send.
package members

import (
	"context"

	"entgo.io/ent/dialect/sql"
	"entgo.io/ent/dialect/sql/sqljson"
	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/session"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
)

// Membership statuses this package sets or reads. Only an active membership signs in.
const (
	StatusActive = "active"
	// StatusExited is a membership closed because HR recorded that the person left the company. It
	// is kept apart from "deactivated" so that taking the person back reopens only what the exit
	// closed, never what an admin switched off.
	StatusExited = "exited"
)

// RevokeSessions ends a member's active sessions in one tenant and returns how many ended. Their
// sessions in other tenants stay.
func RevokeSessions(ctx context.Context, client *ent.Client, tenantID, userID uuid.UUID) (int, error) {
	return client.Session.Update().
		Where(session.UserID(userID), session.TenantID(tenantID), session.StatusEQ("active")).
		SetStatus("revoked").
		Save(ctx)
}

// OnlyInTenant reports whether the account belongs to no tenant other than tenantID.
func OnlyInTenant(ctx context.Context, client *ent.Client, userID, tenantID uuid.UUID) (bool, error) {
	n, err := client.TenantMembership.Query().
		Where(tenantmembership.UserID(userID), tenantmembership.TenantIDNEQ(tenantID)).
		Count(ctx)
	return err == nil && n == 0, err
}

// ActiveAdmins counts the tenant's active admins without one person.
func ActiveAdmins(ctx context.Context, client *ent.Client, tenantID, exclude uuid.UUID) (int, error) {
	return client.TenantMembership.Query().
		Where(
			tenantmembership.TenantID(tenantID),
			tenantmembership.StatusEQ(StatusActive),
			tenantmembership.UserIDNEQ(exclude),
			func(s *sql.Selector) {
				s.Where(sql.Or(
					sqljson.ValueContains(tenantmembership.FieldRoles, "admin"),
					sqljson.ValueContains(tenantmembership.FieldRoles, "superuser"),
					sqljson.ValueContains(tenantmembership.FieldRoles, "superusers"),
				))
			},
		).Count(ctx)
}
