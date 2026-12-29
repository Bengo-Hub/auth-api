package members

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/platform/outbox"
	"github.com/bengobox/auth-api/internal/services/auth"
)

// Outcomes of an employment change.
const (
	OutcomeClosed    = "closed"
	OutcomeReopened  = "reopened"
	OutcomeUnchanged = "unchanged"
	OutcomeLastAdmin = "kept_last_admin"
	OutcomeNoMember  = "no_member"
)

// Employment applies what HR (erp-api) records about a person's job to their login.
type Employment struct {
	ent *ent.Client
	log *zap.Logger
}

func NewEmployment(client *ent.Client, log *zap.Logger) *Employment {
	return &Employment{ent: client, log: log.Named("members.employment")}
}

// Apply closes the person's login in the company when they left it and reopens it when they were
// taken back. The company's only active admin keeps their login: closing it would lock everyone
// out. Applying the same change again does nothing.
//
// An account that belongs to this company alone is closed as a whole, and auth.user.deactivated
// tells the other services. An account that is also used elsewhere (a second company, a customer
// login) stays open there; only this company is closed to it.
func (e *Employment) Apply(ctx context.Context, tenantID, userID uuid.UUID, left bool) (string, error) {
	m, err := e.ent.TenantMembership.Query().
		Where(tenantmembership.UserID(userID), tenantmembership.TenantID(tenantID)).Only(ctx)
	if ent.IsNotFound(err) {
		return OutcomeNoMember, nil
	}
	if err != nil {
		return "", fmt.Errorf("members: load membership: %w", err)
	}
	if left {
		return e.close(ctx, m)
	}
	return e.reopen(ctx, m)
}

func (e *Employment) close(ctx context.Context, m *ent.TenantMembership) (string, error) {
	if m.Status != StatusActive && m.Status != "invited" {
		return OutcomeUnchanged, nil
	}
	if isAdmin(m.Roles) {
		others, err := ActiveAdmins(ctx, e.ent, m.TenantID, m.UserID)
		if err != nil {
			return "", fmt.Errorf("members: count admins: %w", err)
		}
		if others == 0 {
			e.log.Warn("the only active admin left the company in HR; login kept open",
				zap.String("tenant_id", m.TenantID.String()), zap.String("user_id", m.UserID.String()))
			return OutcomeLastAdmin, nil
		}
	}
	alone, err := OnlyInTenant(ctx, e.ent, m.UserID, m.TenantID)
	if err != nil {
		return "", fmt.Errorf("members: other companies: %w", err)
	}
	err = e.inTx(ctx, func(c *ent.Client) error {
		if err := c.TenantMembership.UpdateOneID(m.ID).SetStatus(StatusExited).Exec(ctx); err != nil {
			return err
		}
		if _, err := RevokeSessions(ctx, c, m.TenantID, m.UserID); err != nil {
			return err
		}
		if !alone {
			return nil
		}
		u, err := c.User.Get(ctx, m.UserID)
		if err != nil {
			return err
		}
		if !auth.UserCanSignIn(u.Status) {
			return nil
		}
		if err := u.Update().SetStatus(auth.UserStatusInactive).Exec(ctx); err != nil {
			return err
		}
		return outbox.Write(ctx, c, m.TenantID, "auth.user", u.ID, "deactivated", "", map[string]any{
			"user_id": u.ID.String(), "tenant_id": m.TenantID.String(), "email": u.Email,
			"status": auth.UserStatusInactive, "reason": "left_company",
		})
	})
	if err != nil {
		return "", fmt.Errorf("members: close login: %w", err)
	}
	return OutcomeClosed, nil
}

func (e *Employment) reopen(ctx context.Context, m *ent.TenantMembership) (string, error) {
	if m.Status != StatusExited {
		return OutcomeUnchanged, nil
	}
	err := e.inTx(ctx, func(c *ent.Client) error {
		if err := c.TenantMembership.UpdateOneID(m.ID).SetStatus(StatusActive).Exec(ctx); err != nil {
			return err
		}
		u, err := c.User.Get(ctx, m.UserID)
		if err != nil {
			return err
		}
		// The exit sets "inactive"; a suspended or deactivated account was closed by the platform.
		if u.Status == auth.UserStatusInactive {
			if u, err = u.Update().SetStatus(auth.UserStatusActive).Save(ctx); err != nil {
				return err
			}
		}
		name, _ := u.Profile["name"].(string)
		return outbox.Write(ctx, c, m.TenantID, "auth.user", u.ID, "updated", "", map[string]any{
			"user_id": u.ID.String(), "tenant_id": m.TenantID.String(), "email": u.Email, "full_name": name,
			"roles": m.Roles, "status": u.Status,
		})
	})
	if err != nil {
		return "", fmt.Errorf("members: reopen login: %w", err)
	}
	return OutcomeReopened, nil
}

func (e *Employment) inTx(ctx context.Context, fn func(*ent.Client) error) error {
	tx, err := e.ent.Tx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx.Client()); err != nil {
		return err
	}
	return tx.Commit()
}

func isAdmin(roles []string) bool {
	for _, r := range roles {
		switch r {
		case "admin", "superuser", "superusers":
			return true
		}
	}
	return false
}
