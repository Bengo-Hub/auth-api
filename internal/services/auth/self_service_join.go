package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/oauthclient"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// ErrRoleNotAllowed is returned when a public registration asks for a role people may not give
// themselves (any staff or admin role). Staff roles come only from an invite or a tenant admin.
var ErrRoleNotAllowed = errors.New("role cannot be self-assigned")

// selfServiceRoles are the only roles a person may take on in a tenant without an invite: the
// customer of a storefront, a learner or a learner's parent, a rider applicant (riders are
// not dispatchable until logistics approves their KYC), and a firm's client in the projects
// portal. "member" is the long-standing default of the auth-ui "Join organisation" signup and
// carries no service permissions on its own.
//
// "client" is not a staff role: it is scoped to projects (seed role catalogue), carries only the
// auth.* self-service codes here, and projects-api maps it to its portal-only role, whose single
// code (projects.portal.view) shows nothing until the firm invites that person's email to a
// project. Joining by self sign-up therefore grants no access to the firm's data.
var selfServiceRoles = map[string]bool{
	"member":   true,
	"customer": true,
	"student":  true,
	"parent":   true,
	"driver":   true,
	"client":   true,
}

// IsSelfServiceRole reports whether role may be self-assigned at signup.
func IsSelfServiceRole(role string) bool {
	return selfServiceRoles[strings.TrimSpace(role)]
}

// clientSelfSignupRoleKey is the OAuthClient metadata key that marks a customer-facing app. Its
// value is the role a signed-in person gets in the requested tenant when they have none yet
// (ordering-ui: customer, rider-app: driver, codevertex-website: student, projects-portal:
// client). Staff apps leave it
// unset, so they keep requiring an invite.
const clientSelfSignupRoleKey = "self_signup_role"

// SelfSignupRole returns the role clientID lets people join a tenant with, or "" when the client
// is not customer-facing (or unknown). Only self-service roles are honoured, so a mistyped or
// tampered metadata value can never grant staff access.
func (s *Service) SelfSignupRole(ctx context.Context, clientID string) string {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return ""
	}
	c, err := s.entClient.OAuthClient.Query().Where(oauthclient.ClientID(clientID)).Only(ctx)
	if err != nil {
		return ""
	}
	role, _ := c.Metadata[clientSelfSignupRoleKey].(string)
	role = strings.TrimSpace(role)
	if role == "" || role == "member" || !IsSelfServiceRole(role) {
		return ""
	}
	return role
}

// clientSignupServiceKey is the OAuthClient metadata key naming the service a customer-facing
// app's sign-ups belong to. It overrides config CLIENT_SIGNUP_SERVICES (memberkind).
const clientSignupServiceKey = "signup_service"

// SignupService returns the service people who sign up through clientID belong to: the client's
// metadata signup_service, else config CLIENT_SIGNUP_SERVICES; "" when neither names one.
func (s *Service) SignupService(ctx context.Context, clientID string) string {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return ""
	}
	if c, err := s.entClient.OAuthClient.Query().Where(oauthclient.ClientID(clientID)).Only(ctx); err == nil {
		if v, _ := c.Metadata[clientSignupServiceKey].(string); strings.TrimSpace(v) != "" {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return memberkind.SignupService(clientID)
}

// customerSignupServices is what a new membership with role records as its services when it was
// created by a sign-up through clientID (owner request 2026-12-02): a customer keeps access only to
// the service they signed up from. A staff role, or a client no service is known for, records
// nothing (nil), so the existing access rules apply; for a customer that means only the services
// their roles back, never every service.
func (s *Service) customerSignupServices(ctx context.Context, role, clientID string) []string {
	if !memberkind.IsCustomerRole(role) {
		return nil
	}
	if svc := s.SignupService(ctx, clientID); svc != "" {
		return []string{svc}
	}
	return nil
}

// JoinAsSelfServiceMember gives userID a membership in tenantSlug with the client's self-signup
// role when the client is customer-facing and the user has no membership there yet. It returns
// true when the user is (now) a member. Existing memberships are never changed: a staff member
// signing in to the storefront keeps their staff roles. A customer membership records the
// client's signup service.
func (s *Service) JoinAsSelfServiceMember(ctx context.Context, userID uuid.UUID, tenantSlug, clientID string) (bool, error) {
	role := s.SelfSignupRole(ctx, clientID)
	if role == "" || strings.TrimSpace(tenantSlug) == "" {
		return false, nil
	}
	tenantEntity, err := s.GetTenantBySlug(ctx, tenantSlug)
	if err != nil {
		return false, nil
	}
	userEntity, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return false, err
	}
	if !UserCanSignIn(userEntity.Status) {
		return false, ErrAccountDisabled
	}
	return s.joinTenantWith(ctx, userEntity, tenantEntity, role, s.customerSignupServices(ctx, role, clientID), "self_signup")
}

// joinTenantAs creates the membership (idempotent under the user+tenant unique index) and
// publishes auth.user.created so the tenant's services provision the person, exactly like a
// registration into an existing tenant does.
func (s *Service) joinTenantAs(ctx context.Context, userEntity *ent.User, tenantEntity *ent.Tenant, role, method string) (bool, error) {
	return s.joinTenantWith(ctx, userEntity, tenantEntity, role, nil, method)
}

// joinTenantWith is joinTenantAs with the member's services set at creation (nil leaves them
// unassigned, so the member follows their roles). A service that lets people sign up for itself
// grants itself, as an S2S member add does.
func (s *Service) joinTenantWith(ctx context.Context, userEntity *ent.User, tenantEntity *ent.Tenant, role string, services []string, method string) (bool, error) {
	existing, err := s.entClient.TenantMembership.Query().
		Where(tenantmembership.UserID(userEntity.ID), tenantmembership.TenantID(tenantEntity.ID)).
		First(ctx)
	if err != nil && !ent.IsNotFound(err) {
		return false, err
	}
	if existing != nil {
		// Only an active membership counts; a suspended or deactivated member is never
		// re-joined by signing in again (audit H2).
		return existing.Status == "active", nil
	}
	create := s.entClient.TenantMembership.Create().
		SetUserID(userEntity.ID).
		SetTenantID(tenantEntity.ID).
		SetRoles([]string{role}).
		SetStatus("active")
	if services != nil {
		create = create.SetServices(services)
	}
	if _, err := create.Save(ctx); err != nil {
		if ent.IsConstraintError(err) {
			return true, nil
		}
		return false, err
	}
	s.logger.Info("self-service tenant join",
		zap.String("user_id", userEntity.ID.String()),
		zap.String("tenant", tenantEntity.Slug),
		zap.String("role", role))
	// The tenant's admins see every automatic join in the audit log, so a role nobody assigned
	// (a company account made "student" by the website's sign-in, 2026-11-30) is noticed.
	if s.auditor != nil {
		s.auditor.Record(ctx, audit.Entry{
			UserID: &userEntity.ID, TenantID: &tenantEntity.ID,
			Action: "auth.member.self_joined", Resource: "membership", ResourceID: userEntity.ID.String(),
			Context: map[string]any{"role": role, "method": method, "email": userEntity.Email,
				"platform_tenant": tenantEntity.Slug == platformTenantSlug},
		})
	}
	s.publishEvent(ctx, tenantEntity.ID, "auth.user", userEntity.ID, "created", withCustomerBirthday(map[string]any{
		"user_id":        userEntity.ID.String(),
		"email":          userEntity.Email,
		"full_name":      profileStr(userEntity.Profile, "name"),
		"phone":          profileStr(userEntity.Profile, "phone"),
		"tenant_id":      tenantEntity.ID.String(),
		"tenant_slug":    tenantEntity.Slug,
		"roles":          []string{role},
		"method":         method,
		"email_verified": userEntity.EmailVerified,
	}, role, userEntity.Profile))
	return true, nil
}

// withCustomerBirthday adds the optional profile.birthday ("DD/MM" or "DD/MM/YYYY") to an
// auth.user.created payload, for a customer only: the storefront passes it to the CRM. Staff and
// owner birthdays stay in auth-api, since the event reaches every service.
func withCustomerBirthday(payload map[string]any, role string, profile map[string]any) map[string]any {
	if strings.TrimSpace(role) != "customer" {
		return payload
	}
	if b := strings.TrimSpace(profileStr(profile, "birthday")); b != "" {
		payload["birthday"] = b
	}
	return payload
}

// selfJoinAllowed reports whether a public sign-up may join an existing tenant without an invite
// (audit M1, owner decision 2026-11-10): only with a customer-app role (customer, student,
// parent, driver, client), or into the platform tenant. A plain "member" of a business is invite only.
func selfJoinAllowed(tenantSlug, requestedRole, clientRole string) bool {
	if tenantSlug == platformTenantSlug {
		return true
	}
	role := strings.TrimSpace(requestedRole)
	if role == "" {
		role = strings.TrimSpace(clientRole)
	}
	return role != "" && role != "member" && IsSelfServiceRole(role)
}
