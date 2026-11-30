package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/database"
	"github.com/bengobox/auth-api/internal/ent/useridentity"
)

func TestMaskEmail(t *testing.T) {
	for in, want := range map[string]string{
		"titusowuor30@gmail.com":            "t***0@gmail.com",
		"ab@x.org":                          "a***@x.org",
		"tiktok-0123abcd@placeholder.local": "",
		"not-an-email":                      "",
		"@nobody.org":                       "",
	} {
		if got := maskEmail(in); got != want {
			t.Errorf("maskEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSocialNotLinkedErrorMatchesBoth(t *testing.T) {
	err := error(&socialNotLinkedError{provider: tiktokProviderName})
	if !errors.Is(err, ErrSocialAccountNotLinked) || !errors.Is(err, ErrTenantMembershipRequired) {
		t.Fatalf("%v must match both errors", err)
	}
	if !errors.Is(&linkedElsewhereError{provider: tiktokProviderName}, ErrSocialIdentityLinkedElsewhere) {
		t.Fatal("linkedElsewhereError must match ErrSocialIdentityLinkedElsewhere")
	}
}

// A GitHub identity an old build saved under "google" showed as a second Google sign-in method
// (titusowuor30, 2026-11-30). The fixup files it back under "github"; a real Google row stays.
func TestRefileGitHubIdentities(t *testing.T) {
	_, client, _ := newPhoneSignupTestService(t)
	ctx := context.Background()
	u, err := client.User.Create().SetEmail("refile-" + uuid.NewString()[:8] + "@example.org").SetStatus(UserStatusActive).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	googleSub := "104276310130778370609"
	mk := func(provider, subject string) {
		if _, err := client.UserIdentity.Create().SetUserID(u.ID).SetProvider(provider).SetProviderSubject(subject).SetProviderEmail(u.Email).Save(ctx); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = client.UserIdentity.Delete().Where(useridentity.ProviderSubjectIn("54272773", googleSub)).Exec(ctx)
	mk("google", "54272773")
	mk("google", googleSub)

	if _, err := database.RefileGitHubIdentities(ctx, client); err != nil {
		t.Fatal(err)
	}
	if n, _ := client.UserIdentity.Query().Where(useridentity.ProviderEQ("github"), useridentity.ProviderSubjectEQ("54272773")).Count(ctx); n != 1 {
		t.Fatalf("github identity not refiled (n=%d)", n)
	}
	if n, _ := client.UserIdentity.Query().Where(useridentity.ProviderEQ("google"), useridentity.ProviderSubjectEQ(googleSub)).Count(ctx); n != 1 {
		t.Fatalf("real google identity moved (n=%d)", n)
	}
	// Idempotent: a second run moves nothing.
	if moved, err := database.RefileGitHubIdentities(ctx, client); err != nil || moved != 0 {
		t.Fatalf("second run moved %d, err %v", moved, err)
	}
	_, _ = client.UserIdentity.Delete().Where(useridentity.UserIDEQ(u.ID)).Exec(ctx)
}
