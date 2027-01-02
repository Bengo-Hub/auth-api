package auth

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/config"
	"github.com/bengobox/auth-api/internal/ent/passwordresettoken"
	"github.com/bengobox/auth-api/internal/password"
)

// An invite's set-password link (owner, 10 November 2026): one-time, 72 hours, on the tenant's own
// app path, and setting a password from it ends the pending "change your temporary password".
func TestSetPasswordLink(t *testing.T) {
	s, client, _ := newPhoneSignupTestService(t)
	s.hasher = password.NewHasher(config.SecurityConfig{})
	ctx := context.Background()
	suffix := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	tn, err := client.Tenant.Create().SetName("hadia").SetSlug("hadia-" + suffix).SetStatus("active").
		SetMetadata(map[string]any{"app_url": "https://staging.hadiafrica.com"}).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u, err := client.User.Create().SetEmail("staff-" + suffix + "@mail.test").SetStatus("active").
		SetProfile(map[string]any{"must_change_password": true, "name": "Wanjiru"}).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(tn.ID).SetRoles([]string{"hadia_staff"}).SetStatus("active").Save(ctx); err != nil {
		t.Fatal(err)
	}

	link, err := s.IssueSetPasswordLink(ctx, u.ID, tn.Slug, "")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Host != "staging.hadiafrica.com" || parsed.Path != "/"+tn.Slug+"/auth/reset-password" {
		t.Fatalf("link = %s", link)
	}
	tok := parsed.Query().Get("token")
	row, err := client.PasswordResetToken.Query().Where(passwordresettoken.TokenHashEQ(hashToken(tok))).Only(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(row.ExpiresAt); d < 71*time.Hour || d > 73*time.Hour {
		t.Fatalf("link lasts %s, want 72 hours", d)
	}

	if err := s.ConfirmPasswordReset(ctx, PasswordResetConfirmInput{Token: tok, NewPassword: "Kiondo!Basket2026x"}); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	after, err := client.User.Get(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, pending := after.Profile["must_change_password"]; pending || after.Profile["name"] != "Wanjiru" {
		t.Fatalf("profile after = %v", after.Profile)
	}
	if err := s.ConfirmPasswordReset(ctx, PasswordResetConfirmInput{Token: tok, NewPassword: "Another!Pass2026y"}); !errors.Is(err, ErrPasswordResetTokenInvalid) {
		t.Fatalf("a used link worked again: %v", err)
	}
}

// The link of an app access goes to the accounts site and on to the app, and ends the earlier one.
func TestAppAccessLink(t *testing.T) {
	s, client, _ := newPhoneSignupTestService(t)
	s.hasher = password.NewHasher(config.SecurityConfig{})
	ctx := context.Background()
	slug := "acme-" + uuid.NewString()[:8]
	tn := client.Tenant.Create().SetName("Acme").SetSlug(slug).SetStatus("active").SetMetadata(map[string]any{"app_url": "https://shop.example"}).SaveX(ctx)
	u := client.User.Create().SetEmail(slug + "@mail.test").SetStatus("active").SetProfile(map[string]any{"must_change_password": true}).SaveX(ctx)
	client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(tn.ID).SetRoles([]string{"waiter"}).SetStatus("active").ExecX(ctx)

	const home = "https://erp.codevertexafrica.com/acme/ess"
	var tokens []string
	for range 2 {
		link, err := s.IssueAppAccessLink(ctx, u.ID, slug, home)
		if err != nil {
			t.Fatal(err)
		}
		at, err := url.Parse(link)
		if err != nil || at.Host != "accounts.codevertexafrica.com" || at.Path != "/reset-password" {
			t.Fatalf("link = %s", link)
		}
		if q := at.Query(); q.Get("return_to") != home || q.Get("tenant") != slug || q.Get("email") != u.Email {
			t.Fatalf("link = %s", link)
		}
		tokens = append(tokens, at.Query().Get("token"))
	}
	const chosen = "Kiondo!Basket2026x"
	if err := s.ConfirmPasswordReset(ctx, PasswordResetConfirmInput{Token: tokens[0], NewPassword: chosen}); !errors.Is(err, ErrPasswordResetTokenInvalid) {
		t.Errorf("the earlier link still works: %v", err)
	}
	if err := s.ConfirmPasswordReset(ctx, PasswordResetConfirmInput{Token: tokens[1], NewPassword: chosen}); err != nil {
		t.Errorf("the new link: %v", err)
	}
}
