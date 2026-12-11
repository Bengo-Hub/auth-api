package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/userphone"
)

// One person, one account (11 December 2026): an owner who signed up by email and typed her
// number into her profile signed in by phone a few days later and got a second, empty account.
func TestPhoneSignupRefusedWhenAnAccountListsThePhone(t *testing.T) {
	s, client, _ := newPhoneSignupTestService(t)
	ctx := context.Background()
	suffix := uuid.NewString()[:8]
	tn, err := client.Tenant.Create().SetName("hadia").SetSlug("hadia-" + suffix).SetStatus("active").
		SetMetadata(map[string]any{"phone_self_signup": true, "self_signup_services": []any{"hadia"}}).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Her email account: the phone only in the free-text profile, typed the Kenyan way.
	if _, err := client.User.Create().SetEmail("owner-" + suffix + "@mail.test").SetStatus("active").
		SetProfile(map[string]any{"phone": "0722 000 011"}).Save(ctx); err != nil {
		t.Fatal(err)
	}
	const phone = "+254722000011"
	target, err := s.FindPhoneLoginTarget(ctx, tn.Slug, phone)
	if err != nil || target.Signup == nil {
		t.Fatalf("target: %+v %v", target, err)
	}
	if _, err := s.LoginWithPhoneOTP(ctx, target, "hadia-ui", "", ""); !errors.Is(err, ErrPhoneOnMemberProfile) {
		t.Fatalf("login = %v, want ErrPhoneOnMemberProfile", err)
	}
	if n, _ := client.User.Query().Count(ctx); n != 1 {
		t.Fatalf("%d accounts, want only her own", n)
	}

	// A number no account lists still signs up.
	other, err := s.FindPhoneLoginTarget(ctx, tn.Slug, "+254722000012")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoginWithPhoneOTP(ctx, other, "hadia-ui", "", ""); err != nil {
		t.Fatalf("new number: %v", err)
	}
}

// Proving the phone of a phone-only account folds it in; an account with its own credentials is
// never folded in automatically.
func TestProvenPhoneMergesPhoneOnlyAccount(t *testing.T) {
	s, client, _ := newPhoneSignupTestService(t)
	ctx := context.Background()
	suffix := uuid.NewString()[:8]
	tn, err := client.Tenant.Create().SetName("hadia").SetSlug("hadia-" + suffix).SetStatus("active").
		SetMetadata(map[string]any{"phone_self_signup": true, "self_signup_services": []any{"hadia"}}).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const phone = "+254722000021"
	// The phone-only account made first, by phone sign-in.
	target, err := s.FindPhoneLoginTarget(ctx, tn.Slug, phone)
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.LoginWithPhoneOTP(ctx, target, "hadia-ui", "", "")
	if err != nil {
		t.Fatal(err)
	}
	phoneOnly := res.User
	// Then her email account, which proves the same phone (account Security, or Hadia's code).
	main, err := client.User.Create().SetEmail("main-" + suffix + "@mail.test").SetStatus("active").Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAndSetUserPhone(ctx, main.ID, phone); err != nil {
		t.Fatalf("prove phone: %v", err)
	}
	up, err := client.UserPhone.Query().Where(userphone.PhoneEQ(phone)).Only(ctx)
	if err != nil || up.UserID != main.ID || !up.IsVerified || !up.IsPrimary {
		t.Fatalf("phone after merge: %+v %v", up, err)
	}
	if ok, _ := client.TenantMembership.Query().Where(tenantmembership.UserID(main.ID), tenantmembership.TenantID(tn.ID)).Exist(ctx); !ok {
		t.Fatal("the membership must move to the kept account")
	}
	gone, _ := client.User.Get(ctx, phoneOnly.ID)
	if gone.Status != UserStatusDeactivated || gone.Profile[ProfileMergedInto] != main.ID.String() {
		t.Fatalf("merged account: status %s profile %v", gone.Status, gone.Profile)
	}
	from, err := s.MergedFrom(ctx, main.ID)
	if err != nil || len(from) != 1 || from[0] != phoneOnly.ID.String() {
		t.Fatalf("merged_from = %v %v", from, err)
	}
	// Signing in by phone now reaches the kept account.
	again, err := s.FindPhoneLoginTarget(ctx, tn.Slug, phone)
	if err != nil || again.User == nil || again.User.ID != main.ID {
		t.Fatalf("phone sign-in after merge: %+v %v", again, err)
	}

	// An account with a password of its own is not folded in.
	const phone2 = "+254722000022"
	owner2, _ := client.User.Create().SetEmail("p254722000022@placeholder.local").SetPasswordHash("x").SetStatus("active").Save(ctx)
	if _, err := client.UserPhone.Create().SetUserID(owner2.ID).SetPhone(phone2).SetIsVerified(true).SetIsPrimary(true).Save(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAndSetUserPhone(ctx, main.ID, phone2); !errors.Is(err, ErrPhoneAlreadyExists) {
		t.Fatalf("account with a password: %v, want ErrPhoneAlreadyExists", err)
	}
}
