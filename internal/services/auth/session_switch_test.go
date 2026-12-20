package auth

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
)

// The accounts dashboard's switcher moves the SSO session to another organisation only under the
// rules a refresh applies there: active membership (or platform owner) and that organisation's
// MFA policy against what the sign-in proved. It never mints an enrolment-only session.
func TestSwitchSessionTenant(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	other, err := w.client.Tenant.Create().SetName("Other").SetSlug("other-" + uuid.NewString()[:8]).SetStatus("active").Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := w.client.Tenant.Create().SetName("Stranger").SetSlug("stranger-" + uuid.NewString()[:8]).SetStatus("active").Save(ctx)
	if err != nil {
		t.Fatal(err)
	}

	u, _ := w.member(t, w.plain, []string{"cashier"}, false)
	if _, err := w.client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(other.ID).SetRoles([]string{"cashier"}).Save(ctx); err != nil {
		t.Fatal(err)
	}
	signedIn, err := w.login(u, w.plain, "")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a member moves and the session stays there", func(t *testing.T) {
		res, err := w.s.SwitchSessionTenant(ctx, signedIn.SessionID, other.Slug, "", "")
		if err != nil {
			t.Fatalf("switch: %v", err)
		}
		if c := w.claims(t, res); c.TenantID != other.ID.String() || c.SessionID != signedIn.SessionID.String() {
			t.Fatalf("token tenant %s session %s", c.TenantID, c.SessionID)
		}
		if res.RefreshToken != "" {
			t.Fatal("the reply must not carry a refresh token")
		}
		// The refresh token is kept, and refreshes into the new organisation.
		again, err := w.s.Refresh(ctx, RefreshInput{RefreshToken: signedIn.RefreshToken})
		if err != nil {
			t.Fatalf("refresh after switch: %v", err)
		}
		if c := w.claims(t, again); c.TenantID != other.ID.String() {
			t.Fatalf("refresh went back to %s", c.TenantID)
		}
		signedIn.RefreshToken = again.RefreshToken
	})

	t.Run("not a member, unknown or suspended", func(t *testing.T) {
		for _, slug := range []string{stranger.Slug, "no-such-org-" + uuid.NewString()[:8]} {
			if _, err := w.s.SwitchSessionTenant(ctx, signedIn.SessionID, slug, "", ""); err != ErrNotTenantMember {
				t.Errorf("%s: got %v, want ErrNotTenantMember", slug, err)
			}
		}
		w.client.TenantMembership.Update().
			Where(tenantmembership.UserID(u.ID), tenantmembership.TenantID(w.plain.ID)).
			SetStatus("suspended").ExecX(ctx)
		if _, err := w.s.SwitchSessionTenant(ctx, signedIn.SessionID, w.plain.Slug, "", ""); err != ErrNotTenantMember {
			t.Errorf("suspended: got %v, want ErrNotTenantMember", err)
		}
		w.client.TenantMembership.Update().
			Where(tenantmembership.UserID(u.ID), tenantmembership.TenantID(w.plain.ID)).
			SetStatus("active").ExecX(ctx)
	})

	t.Run("a covered organisation without the second factor is refused", func(t *testing.T) {
		if _, err := w.client.TenantMembership.Create().SetUserID(u.ID).SetTenantID(w.hadia.ID).SetRoles([]string{"hadia_admin"}).Save(ctx); err != nil {
			t.Fatal(err)
		}
		// No authenticator yet: a refresh would turn enrolment-only; a switch is refused.
		if _, err := w.s.SwitchSessionTenant(ctx, signedIn.SessionID, w.hadia.Slug, "", ""); err != ErrMFARequired {
			t.Fatalf("no authenticator: got %v, want ErrMFARequired", err)
		}
		if _, err := w.client.MFATOTPSecret.Create().SetUserID(u.ID).SetSecret("JBSWY3DPEHPK3PXP").SetEnabledAt(time.Now()).Save(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := w.s.SwitchSessionTenant(ctx, signedIn.SessionID, w.hadia.Slug, "", ""); err != ErrMFARequired {
			t.Fatalf("with an authenticator: got %v, want ErrMFARequired", err)
		}
	})

	t.Run("a session that proved the second factor moves into a covered organisation", func(t *testing.T) {
		admin, secret := w.member(t, w.hadia, []string{"hadia_admin"}, true)
		if _, err := w.client.TenantMembership.Create().SetUserID(admin.ID).SetTenantID(w.plain.ID).SetRoles([]string{"cashier"}).Save(ctx); err != nil {
			t.Fatal(err)
		}
		code, _ := totp.GenerateCode(secret, time.Now())
		res, err := w.login(admin, w.hadia, code)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.s.SwitchSessionTenant(ctx, res.SessionID, w.plain.Slug, "", ""); err != nil {
			t.Fatalf("to plain: %v", err)
		}
		back, err := w.s.SwitchSessionTenant(ctx, res.SessionID, w.hadia.Slug, "", "")
		if err != nil {
			t.Fatalf("back to hadia: %v", err)
		}
		if c := w.claims(t, back); c.TenantID != w.hadia.ID.String() {
			t.Fatalf("tenant %s", c.TenantID)
		}
	})

	t.Run("a dead session does not switch", func(t *testing.T) {
		if err := w.s.Logout(ctx, signedIn.SessionID, "", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := w.s.SwitchSessionTenant(ctx, signedIn.SessionID, other.Slug, "", ""); err != ErrInvalidCredentials {
			t.Fatalf("got %v, want ErrInvalidCredentials", err)
		}
		if _, err := w.s.SwitchSessionTenant(ctx, uuid.Nil, other.Slug, "", ""); err != ErrInvalidCredentials {
			t.Fatalf("nil session: got %v", err)
		}
	})
}
