package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/ent/useridentity"
)

var (
	// ErrSocialEmailInUse: the provider gave an email it does not vouch for, and an account already
	// uses it. Matching on it would hand that account to whoever controls the provider profile.
	ErrSocialEmailInUse = errors.New("an account with this email already exists: sign in with your email, then link this provider in Account settings")
	// ErrSocialIdentityLinkedElsewhere: the provider account already signs in to another person.
	ErrSocialIdentityLinkedElsewhere = errors.New("this sign-in account is already linked to a different Codevertex account")
	// ErrSocialLinkSessionMismatch: the link callback did not come from the browser of the person who
	// started it (no session, another person's session, or a tampered state).
	ErrSocialLinkSessionMismatch = errors.New("sign in again, then link the account from Account settings")
	// ErrSocialIdentityNotFound: no such linked sign-in method on this account.
	ErrSocialIdentityNotFound = errors.New("sign-in method not found")
	// ErrLastSignInMethod: unlinking would leave the account with no way to sign in.
	ErrLastSignInMethod = errors.New("this is your only way to sign in: set a password or link another account first")
	// ErrSocialAccountNotLinked: a provider that proves no email (TikTok) signed in with an account
	// nobody has linked, and the organisation does not take new accounts. Without an email there is
	// nothing to match, so the person signs in another way and links the provider. It also matches
	// ErrTenantMembershipRequired.
	ErrSocialAccountNotLinked = errors.New("this sign-in account is not linked to a Codevertex account yet")
)

// socialProviderNames are the provider names people read in messages.
var socialProviderNames = map[string]string{
	googleProviderName: "Google", githubProviderName: "GitHub", microsoftProviderName: "Microsoft", tiktokProviderName: "TikTok",
}

func socialProviderName(provider string) string {
	if n, ok := socialProviderNames[provider]; ok {
		return n
	}
	return provider
}

// socialNotLinkedError is ErrSocialAccountNotLinked naming the provider.
type socialNotLinkedError struct {
	provider string
	// account is the provider account's display name ("Eng.T"), so a person signed in to another
	// TikTok account in the browser sees which one tried (2026-11-30).
	account string
}

func (e *socialNotLinkedError) Error() string {
	n := socialProviderName(e.provider)
	which := "this " + n + " account"
	if a := strings.TrimSpace(e.account); a != "" {
		which = "the " + n + " account \"" + a + "\""
	}
	return fmt.Sprintf("%s is not linked to a Codevertex account yet: %s shares no email, so sign in with your email or Google, then link %s (if you linked a different %s account, sign out of %s first)", which, n, n, n, n)
}

func (e *socialNotLinkedError) Is(target error) bool {
	return target == ErrSocialAccountNotLinked || target == ErrTenantMembershipRequired
}

// linkedElsewhereError is ErrSocialIdentityLinkedElsewhere for the link flow, with a masked hint of
// the account that already uses the provider account. The person proved they control the provider
// account, which already signs in to that account, so the hint reveals nothing they could not reach.
type linkedElsewhereError struct {
	provider string
	hint     string
}

func (e *linkedElsewhereError) Error() string {
	n := socialProviderName(e.provider)
	other := "another Codevertex account"
	if e.hint != "" {
		other = "another Codevertex account (" + e.hint + ")"
	}
	return fmt.Sprintf("this %s account already signs in to %s: sign in to that account, unlink %s under Sign-in methods, then link it here", n, other, n)
}

func (e *linkedElsewhereError) Is(target error) bool {
	return target == ErrSocialIdentityLinkedElsewhere
}

// maskEmail keeps the first and last letter of the address's name part ("t***0@gmail.com"). A
// placeholder address (an account made by TikTok or a phone) gives no hint.
func maskEmail(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 1 || IsPlaceholderEmail(email) {
		return ""
	}
	name, domain := email[:at], email[at:]
	if len(name) <= 2 {
		return name[:1] + "***" + domain
	}
	return name[:1] + "***" + name[len(name)-1:] + domain
}

// SocialLinkError marks a failure of the link flow, so the callback returns the person to Account
// settings instead of the sign-in page.
type SocialLinkError struct {
	Provider string
	Err      error
}

func (e *SocialLinkError) Error() string { return e.Err.Error() }
func (e *SocialLinkError) Unwrap() error { return e.Err }

// socialPlaceholderEmail is the address of an account a provider created without an email it
// vouches for. It is stable per provider account, and the verify-email dialog asks the person for a
// real address (IsPlaceholderEmail).
func socialPlaceholderEmail(provider, subject string) string {
	sum := sha256.Sum256([]byte(subject))
	return provider + "-" + hex.EncodeToString(sum[:8]) + "@placeholder.local"
}

// resolveSocialUser is the one account resolver of every social sign-in:
//  1. the provider identity is already linked: that account, whatever its email
//  2. otherwise a TRUSTED provider email matches an existing account: link it there
//  3. an untrusted email that an account already uses is refused with a hint to link instead
//  4. otherwise a new account (a placeholder address when there is no trusted email)
//
// ensureMembership then decides whether the person may be in the tenant. An existing account is
// returned with the refusal (the caller may fall back to the person's home tenant); a new account
// that is refused is deleted again, so a refused sign-up leaves nothing behind.
func (s *Service) resolveSocialUser(ctx context.Context, tenantEntity *ent.Tenant, joinRole string, sp *SocialProfile) (*ent.User, error) {
	identity, err := s.entClient.UserIdentity.Query().
		Where(useridentity.ProviderEQ(sp.Provider), useridentity.ProviderSubjectEQ(sp.Subject)).
		WithUser().
		Only(ctx)
	if err == nil {
		userEntity := identity.Edges.User
		if userEntity == nil {
			if userEntity, err = s.entClient.User.Get(ctx, identity.UserID); err != nil {
				return nil, fmt.Errorf("load user for identity: %w", err)
			}
		}
		if !s.isDomainAllowed(userEntity.Email) && !(sp.EmailTrusted && s.isDomainAllowed(sp.Email)) {
			return nil, ErrEmailDomainNotAllowed
		}
		if err := s.ensureMembership(ctx, userEntity, tenantEntity, joinRole, sp.JoinServices); err != nil {
			return userEntity, err
		}
		if err := s.updateIdentity(ctx, identity.ID, sp); err != nil {
			return nil, err
		}
		s.setPrimaryTenantIfEmpty(ctx, userEntity, tenantEntity)
		return userEntity, nil
	}
	if !ent.IsNotFound(err) {
		return nil, fmt.Errorf("query user identity: %w", err)
	}

	if sp.Email != "" {
		existing, err := s.entClient.User.Query().Where(user.EmailEQ(sp.Email)).Only(ctx)
		if err != nil && !ent.IsNotFound(err) {
			return nil, fmt.Errorf("lookup user by email: %w", err)
		}
		if existing != nil {
			if !sp.EmailTrusted {
				return nil, ErrSocialEmailInUse
			}
			return s.linkByTrustedEmail(ctx, existing, tenantEntity, joinRole, sp)
		}
	}
	return s.createSocialUser(ctx, tenantEntity, joinRole, sp)
}

// linkByTrustedEmail links the provider to the account that owns the provider-verified email.
// The identity is linked before the membership check: the email proves it is the same person,
// whichever tenant they may enter.
func (s *Service) linkByTrustedEmail(ctx context.Context, userEntity *ent.User, tenantEntity *ent.Tenant, joinRole string, sp *SocialProfile) (*ent.User, error) {
	if !s.isDomainAllowed(sp.Email) {
		return nil, ErrEmailDomainNotAllowed
	}
	if err := s.createIdentity(ctx, userEntity.ID, sp); err != nil {
		return nil, err
	}
	if !userEntity.EmailVerified {
		// The provider proved the address, so the verify-email banner can go.
		if u, err := userEntity.Update().SetEmailVerified(true).SetEmailVerifiedAt(time.Now()).Save(ctx); err == nil {
			userEntity = u
		}
	}
	if err := s.ensureMembership(ctx, userEntity, tenantEntity, joinRole, sp.JoinServices); err != nil {
		return userEntity, err
	}
	s.setPrimaryTenantIfEmpty(ctx, userEntity, tenantEntity)
	return userEntity, nil
}

// createSocialUser makes the account of a person new to the platform.
func (s *Service) createSocialUser(ctx context.Context, tenantEntity *ent.Tenant, joinRole string, sp *SocialProfile) (*ent.User, error) {
	email := sp.Email
	if !sp.EmailTrusted || email == "" {
		email = socialPlaceholderEmail(sp.Provider, sp.Subject)
		if taken, err := s.entClient.User.Query().Where(user.EmailEQ(email)).Exist(ctx); err != nil {
			return nil, fmt.Errorf("lookup user: %w", err)
		} else if taken {
			email = strings.TrimSuffix(email, "@placeholder.local") + "-" + uuid.NewString()[:8] + "@placeholder.local"
		}
	}
	if !s.isDomainAllowed(email) {
		// Sign-in is locked to named email domains; a placeholder address never qualifies.
		return nil, ErrEmailDomainNotAllowed
	}
	profile := map[string]any{"signup_method": sp.Provider}
	if name := strings.TrimSpace(sp.Name); name != "" {
		profile["name"] = name
	}
	if sp.Picture != "" {
		profile["picture"] = sp.Picture
	}
	if locale, _ := sp.Profile["locale"].(string); locale != "" {
		profile["locale"] = locale
	}
	create := s.entClient.User.Create().
		SetEmail(email).
		SetStatus(UserStatusActive).
		SetPrimaryTenantID(tenantEntity.ID.String()).
		SetProfile(profile)
	if email == sp.Email && sp.EmailTrusted {
		create = create.SetEmailVerified(true).SetEmailVerifiedAt(time.Now())
	}
	userEntity, err := create.Save(ctx)
	if err != nil {
		return nil, fmt.Errorf("create user from %s profile: %w", sp.Provider, err)
	}
	if err := s.ensureMembership(ctx, userEntity, tenantEntity, joinRole, sp.JoinServices); err != nil {
		s.removeRefusedSignup(ctx, userEntity)
		if errors.Is(err, ErrTenantMembershipRequired) && !sp.EmailTrusted {
			// No proven email to match an existing account with: the person most likely has one and
			// needs to link this provider to it (TikTok never shares an email).
			return nil, &socialNotLinkedError{provider: sp.Provider, account: sp.Name}
		}
		return nil, err
	}
	if err := s.createIdentity(ctx, userEntity.ID, sp); err != nil {
		return nil, err
	}
	s.publishEvent(ctx, tenantEntity.ID, "auth.user", userEntity.ID, "created", map[string]any{
		"user_id":     userEntity.ID.String(),
		"email":       userEntity.Email,
		"full_name":   profileStr(userEntity.Profile, "name"),
		"phone":       profileStr(userEntity.Profile, "phone"),
		"tenant_id":   tenantEntity.ID.String(),
		"tenant_slug": tenantEntity.Slug,
		"roles":       []string{joinRole},
		"method":      sp.Provider,
	})
	return userEntity, nil
}

// removeRefusedSignup deletes an account made a moment ago for a sign-up the membership policy refused.
func (s *Service) removeRefusedSignup(ctx context.Context, userEntity *ent.User) {
	if err := s.entClient.User.DeleteOneID(userEntity.ID).Exec(ctx); err != nil {
		s.logger.Warn("social sign-up: could not remove refused account", zap.String("user_id", userEntity.ID.String()), zap.Error(err))
	}
}

func (s *Service) setPrimaryTenantIfEmpty(ctx context.Context, userEntity *ent.User, tenantEntity *ent.Tenant) {
	if userEntity.PrimaryTenantID != "" {
		return
	}
	if err := s.entClient.User.UpdateOneID(userEntity.ID).SetPrimaryTenantID(tenantEntity.ID.String()).Exec(ctx); err != nil {
		s.logger.Warn("failed to set primary tenant from oauth", zap.Error(err))
	}
}

// identityEmail is the provider_email column (required): the provider's address, or the
// placeholder for a provider that shares none.
func identityEmail(sp *SocialProfile) string {
	if sp.Email != "" {
		return sp.Email
	}
	return socialPlaceholderEmail(sp.Provider, sp.Subject)
}

// createIdentity links a provider account to the user, under the provider name the lookup queries
// by (an identity saved under another name would never be found again). The provider's access
// and refresh tokens are never stored: sign-in needs them only for the profile call, and the
// privacy policy (section 5A) says they are not kept.
func (s *Service) createIdentity(ctx context.Context, userID uuid.UUID, sp *SocialProfile) error {
	if _, err := s.entClient.UserIdentity.Create().
		SetUserID(userID).
		SetProvider(sp.Provider).
		SetProviderSubject(sp.Subject).
		SetProviderEmail(identityEmail(sp)).
		SetEmailVerified(sp.EmailTrusted).
		SetTokenExpiry(tokenExpiry(sp.Token)).
		SetScope(scopeFromToken(sp.Token)).
		SetProfile(sp.Profile).
		Save(ctx); err != nil {
		if ent.IsConstraintError(err) {
			return ErrSocialIdentityLinkedElsewhere
		}
		return fmt.Errorf("create user identity: %w", err)
	}
	return nil
}

// updateIdentity refreshes the identity after a sign-in and clears any provider tokens left from
// before they stopped being stored.
func (s *Service) updateIdentity(ctx context.Context, identityID uuid.UUID, sp *SocialProfile) error {
	if err := s.entClient.UserIdentity.UpdateOneID(identityID).
		SetProviderEmail(identityEmail(sp)).
		SetEmailVerified(sp.EmailTrusted).
		SetTokenExpiry(tokenExpiry(sp.Token)).
		SetScope(scopeFromToken(sp.Token)).
		SetProfile(sp.Profile).
		ClearAccessToken().
		ClearRefreshToken().
		Exec(ctx); err != nil {
		return fmt.Errorf("update user identity: %w", err)
	}
	return nil
}

// linkSocialIdentity adds the provider account to userID. A provider account already linked to
// someone else is refused; linking it again to the same person only refreshes it.
func (s *Service) linkSocialIdentity(ctx context.Context, userID uuid.UUID, sp *SocialProfile, ip, ua string) error {
	userEntity, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		if ent.IsNotFound(err) {
			return ErrSocialLinkSessionMismatch
		}
		return fmt.Errorf("load user: %w", err)
	}
	identity, err := s.entClient.UserIdentity.Query().
		Where(useridentity.ProviderEQ(sp.Provider), useridentity.ProviderSubjectEQ(sp.Subject)).
		Only(ctx)
	switch {
	case err == nil && identity.UserID != userID:
		s.auditSecurityEvent(ctx, userEntity, nil, "auth.identity.link_refused",
			map[string]any{"provider": sp.Provider, "reason": "linked_to_another_user"}, ip, ua)
		hint := ""
		if owner, oErr := s.entClient.User.Get(ctx, identity.UserID); oErr == nil {
			hint = maskEmail(owner.Email)
		}
		return &linkedElsewhereError{provider: sp.Provider, hint: hint}
	case err == nil:
		return s.updateIdentity(ctx, identity.ID, sp)
	case !ent.IsNotFound(err):
		return fmt.Errorf("query user identity: %w", err)
	}
	if err := s.createIdentity(ctx, userID, sp); err != nil {
		return err
	}
	s.auditSecurityEvent(ctx, userEntity, nil, "auth.identity.linked", map[string]any{"provider": sp.Provider}, ip, ua)
	return nil
}

// SocialIdentities lists the provider accounts linked to the user, and whether the account also
// has a password (the UI shows which methods can be unlinked).
func (s *Service) SocialIdentities(ctx context.Context, userID uuid.UUID) ([]*ent.UserIdentity, bool, error) {
	userEntity, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return nil, false, fmt.Errorf("load user: %w", err)
	}
	rows, err := s.entClient.UserIdentity.Query().
		Where(useridentity.UserIDEQ(userID)).
		Order(ent.Asc(useridentity.FieldLinkedAt)).
		All(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("list user identities: %w", err)
	}
	return rows, userEntity.PasswordHash != "", nil
}

// UnlinkSocialIdentity removes a linked provider account, unless it is the account's only way to
// sign in (no password and no other linked provider).
func (s *Service) UnlinkSocialIdentity(ctx context.Context, userID, identityID uuid.UUID, ip, ua string) error {
	identity, err := s.entClient.UserIdentity.Query().
		Where(useridentity.IDEQ(identityID), useridentity.UserIDEQ(userID)).
		Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return ErrSocialIdentityNotFound
		}
		return fmt.Errorf("load user identity: %w", err)
	}
	rows, hasPassword, err := s.SocialIdentities(ctx, userID)
	if err != nil {
		return err
	}
	if !hasPassword && len(rows) <= 1 {
		return ErrLastSignInMethod
	}
	if err := s.entClient.UserIdentity.DeleteOneID(identity.ID).Exec(ctx); err != nil {
		return fmt.Errorf("delete user identity: %w", err)
	}
	if userEntity, err := s.entClient.User.Get(ctx, userID); err == nil {
		s.auditSecurityEvent(ctx, userEntity, nil, "auth.identity.unlinked", map[string]any{"provider": identity.Provider}, ip, ua)
	}
	return nil
}
