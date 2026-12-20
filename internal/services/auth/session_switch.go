package auth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/session"
	"github.com/bengobox/auth-api/internal/ent/tenant"
)

// SwitchSessionTenant moves a signed-in session (the accounts dashboard's SSO session) to another
// organisation the person belongs to, for auth-ui's organisation switcher. It proves nothing new:
// it runs the same checks a refresh runs, against the organisation chosen.
//   - The session must be active, unexpired, not enrolment-only, and its account able to sign in.
//   - The person must be an active member of the organisation, or a platform owner.
//   - The organisation's MFA policy applies to what the session already proved. A covered person
//     whose session has no second factor is refused (ErrMFARequired), and signs in again for that
//     organisation, where the sign-in asks for the code or the set-up.
//
// Access tokens minted before the switch keep their old organisation until they expire (minutes).
func (s *Service) SwitchSessionTenant(ctx context.Context, sessionID uuid.UUID, slug, ip, ua string) (*AuthResult, error) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	if sessionID == uuid.Nil || slug == "" {
		return nil, ErrInvalidCredentials
	}
	sess, err := s.entClient.Session.Query().
		Where(session.ID(sessionID), session.StatusEQ("active")).
		WithUser().
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, ErrInvalidCredentials
		}
		return nil, fmt.Errorf("query session: %w", err)
	}
	if sess.ExpiresAt.Before(time.Now()) {
		return nil, ErrInvalidCredentials
	}
	u := sess.Edges.User
	if u == nil || !UserCanSignIn(u.Status) {
		return nil, ErrAccountDisabled
	}
	amr, enrollmentOnly := sessionFactors(sess)
	if enrollmentOnly {
		return nil, ErrMFARequired
	}
	target, err := s.entClient.Tenant.Query().Where(tenant.SlugEQ(slug)).Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return nil, ErrNotTenantMember
		}
		return nil, fmt.Errorf("load tenant: %w", err)
	}
	if target.Status != "" && target.Status != "active" {
		return nil, ErrNotTenantMember
	}
	if !s.hasActiveMembership(ctx, sess.UserID, target.ID) && !s.isPlatformOwnerUser(ctx, sess.UserID) {
		return nil, ErrNotTenantMember
	}
	if !hasMethod(amr, AMRMFA) {
		// Unlike a refresh, a switch never turns into an enrolment-only session: a covered person
		// without the second factor signs in again for that organisation.
		enrol, gateErr := s.gateRefresh(ctx, u, target, amr)
		if gateErr != nil {
			return nil, gateErr
		}
		if enrol {
			return nil, ErrMFARequired
		}
	}
	updated, err := sess.Update().SetTenantID(target.ID).Save(ctx)
	if err != nil {
		return nil, fmt.Errorf("move session: %w", err)
	}
	updated.Edges.User = u
	// The refresh token is kept: another tab or app may hold it, and rotating it here would make
	// that holder's next refresh look like a stolen-token replay and revoke the whole session.
	// The reply therefore carries no refresh token.
	return s.issueSessionWithExisting(ctx, updated, target, "", ip, ua, s.cfg.Token.DefaultScopes)
}
