package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/useridentity"
	"github.com/bengobox/auth-api/internal/ent/userphone"
	"github.com/bengobox/auth-api/internal/ent/webauthncredential"
)

// One person, one account (owner, 11 December 2026: "phone and email are the unique identifiers").
// A person who signed up by phone (a placeholder address) and later by Google or email had two
// accounts with nothing tying them together, and an owner lost sight of her registry. Once the
// same person proves both, the phone-only account is folded into the other one: its phone and
// memberships move, it is deactivated and marked merged_into, and the other account lists it in
// merged_from so services that key data by user (Hadia's owner profiles) can move theirs
// (GET /api/v1/s2s/users/{id}/merged-from).

// Profile keys written by a merge.
const (
	ProfileMergedInto = "merged_into"
	ProfileMergedFrom = "merged_from"
)

// ErrNotAbsorbable refuses an automatic merge of an account that has a credential of its own
// besides the phone (a real email, a password, a social login, a passkey) or a staff role.
var ErrNotAbsorbable = errors.New("account has its own credentials and is not merged automatically")

// absorbable reports whether the account's only way in is its phone, so proving the phone already
// gives full access to it and folding it into the prover's account grants nothing new.
func (s *Service) absorbable(ctx context.Context, u *ent.User) (bool, error) {
	if u == nil || !IsPlaceholderEmail(u.Email) || u.PasswordHash != "" || !UserCanSignIn(u.Status) {
		return false, nil
	}
	if has, err := s.entClient.UserIdentity.Query().Where(useridentity.UserID(u.ID)).Exist(ctx); err != nil || has {
		return false, err
	}
	if has, err := s.entClient.WebAuthnCredential.Query().Where(webauthncredential.UserID(u.ID)).Exist(ctx); err != nil || has {
		return false, err
	}
	members, err := s.entClient.TenantMembership.Query().Where(tenantmembership.UserID(u.ID)).All(ctx)
	if err != nil {
		return false, err
	}
	for _, m := range members {
		for _, role := range m.Roles {
			if !IsSelfServiceRole(role) {
				return false, nil
			}
		}
	}
	return true, nil
}

// MergeUsers folds the account fromID into intoID: its phones and the memberships intoID lacks
// move over, fromID is deactivated with merged_into, intoID lists it in merged_from, and fromID's
// sessions end. Callers decide whether the merge is allowed (absorbable, or a platform owner).
func (s *Service) MergeUsers(ctx context.Context, intoID, fromID uuid.UUID, reason string) error {
	if intoID == fromID {
		return fmt.Errorf("merge: an account cannot be merged into itself")
	}
	tx, err := s.entClient.Tx(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	into, err := tx.User.Get(ctx, intoID)
	if err != nil {
		return err
	}
	from, err := tx.User.Get(ctx, fromID)
	if err != nil {
		return err
	}
	if !UserCanSignIn(into.Status) {
		return fmt.Errorf("merge: the account to keep cannot sign in (%s)", into.Status)
	}

	// Phones: user_id is immutable, so each row is written again on intoID.
	hasPrimary, err := tx.UserPhone.Query().Where(userphone.UserID(intoID), userphone.IsPrimary(true)).Exist(ctx)
	if err != nil {
		return err
	}
	phones, err := tx.UserPhone.Query().Where(userphone.UserID(fromID)).All(ctx)
	if err != nil {
		return err
	}
	var movedPhone string
	for _, p := range phones {
		if err := tx.UserPhone.DeleteOne(p).Exec(ctx); err != nil {
			return err
		}
		c := tx.UserPhone.Create().SetUserID(intoID).SetPhone(p.Phone).SetIsVerified(p.IsVerified).
			SetIsPrimary(p.IsPrimary && !hasPrimary).SetCreatedAt(p.CreatedAt)
		if p.VerifiedAt != nil {
			c.SetVerifiedAt(*p.VerifiedAt)
		}
		if err := c.Exec(ctx); err != nil {
			return fmt.Errorf("merge: move phone: %w", err)
		}
		if p.IsPrimary && !hasPrimary {
			hasPrimary = true
		}
		if movedPhone == "" && p.IsVerified {
			movedPhone = p.Phone
		}
	}

	// Memberships: intoID keeps its own where it has one; the others move.
	members, err := tx.TenantMembership.Query().Where(tenantmembership.UserID(fromID)).All(ctx)
	if err != nil {
		return err
	}
	var tenants []uuid.UUID
	for _, m := range members {
		tenants = append(tenants, m.TenantID)
		has, err := tx.TenantMembership.Query().Where(tenantmembership.UserID(intoID), tenantmembership.TenantID(m.TenantID)).Exist(ctx)
		if err != nil {
			return err
		}
		if !has {
			c := tx.TenantMembership.Create().SetUserID(intoID).SetTenantID(m.TenantID).
				SetRoles(m.Roles).SetServices(m.Services).SetStatus(m.Status).SetOutletIds(m.OutletIds)
			if m.OutletID != nil {
				c.SetOutletID(*m.OutletID)
			}
			if err := c.Exec(ctx); err != nil {
				return fmt.Errorf("merge: move membership: %w", err)
			}
		}
		if err := tx.TenantMembership.DeleteOne(m).Exec(ctx); err != nil {
			return err
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	fromProfile := copyProfile(from.Profile)
	fromProfile[ProfileMergedInto] = intoID.String()
	fromProfile["merged_at"] = now
	fromProfile["merge_reason"] = reason
	if err := tx.User.UpdateOne(from).SetStatus(UserStatusDeactivated).SetProfile(fromProfile).Exec(ctx); err != nil {
		return err
	}
	intoProfile := copyProfile(into.Profile)
	intoProfile[ProfileMergedFrom] = appendUnique(profileStrings(into.Profile[ProfileMergedFrom]), fromID.String())
	if cur, _ := intoProfile["phone"].(string); cur == "" && movedPhone != "" {
		intoProfile["phone"] = movedPhone
	}
	if into.PrimaryTenantID == "" && from.PrimaryTenantID != "" {
		if err := tx.User.UpdateOne(into).SetPrimaryTenantID(from.PrimaryTenantID).SetProfile(intoProfile).Exec(ctx); err != nil {
			return err
		}
	} else if err := tx.User.UpdateOne(into).SetProfile(intoProfile).Exec(ctx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	if err := s.RevokeAllSessions(ctx, fromID, uuid.Nil); err != nil {
		s.logger.Warn("merge: sessions of the merged account not revoked", zap.Error(err))
	}
	s.logger.Info("accounts merged", zap.String("into", intoID.String()), zap.String("from", fromID.String()),
		zap.String("reason", reason))
	for _, t := range tenants {
		s.publishEvent(ctx, t, "auth.user", intoID, "merged", map[string]any{
			"user_id": intoID.String(), "merged_user_id": fromID.String(), "tenant_id": t.String(), "reason": reason,
		})
	}
	return nil
}

// MergedFrom lists the accounts folded into userID.
func (s *Service) MergedFrom(ctx context.Context, userID uuid.UUID) ([]string, error) {
	u, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	return profileStrings(u.Profile[ProfileMergedFrom]), nil
}

func copyProfile(p map[string]any) map[string]any {
	out := make(map[string]any, len(p)+3)
	for k, v := range p {
		out[k] = v
	}
	return out
}

func profileStrings(v any) []string {
	var out []string
	switch list := v.(type) {
	case []string:
		out = append(out, list...)
	case []any:
		for _, item := range list {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func appendUnique(list []string, v string) []string {
	for _, s := range list {
		if s == v {
			return list
		}
	}
	return append(list, v)
}
