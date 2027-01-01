package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	"github.com/bengobox/auth-api/internal/ent/userphone"
	"github.com/bengobox/auth-api/internal/services/mfa"
)

// setSecurityProfile writes recovery contacts and the default method straight into the profile,
// as the security endpoints would after their codes.
func setSecurityProfile(t *testing.T, w *mfaTestWorld, u *ent.User, def, email, phone string) *ent.User {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339)
	updated, err := w.s.updateProfile(context.Background(), u.ID, func(p map[string]any) {
		if def != "" {
			p[ProfileMFADefaultMethod] = def
		}
		if email != "" {
			p[ProfileRecoveryEmail], p[ProfileRecoveryEmailVerifiedAt] = email, now
		}
		if phone != "" {
			p[ProfileRecoveryPhone], p[ProfileRecoveryPhoneVerifiedAt] = phone, now
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return updated
}

func methodNames(ms []SecondFactorMethod) string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Method)
	}
	return strings.Join(out, ",")
}

func TestSecondFactorMethodsOrder(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	u, _ := w.member(t, w.plain, []string{"member"}, true)

	if ms, _, _ := w.s.secondFactorMethods(ctx, u); methodNames(ms) != "totp" {
		t.Fatalf("authenticator only: %s", methodNames(ms))
	}
	u = setSecurityProfile(t, w, u, "", "me@example.org", "+254711222333")
	if ms, _, _ := w.s.secondFactorMethods(ctx, u); methodNames(ms) != "totp,phone,email" {
		t.Fatalf("no chosen default: %s", methodNames(ms))
	}
	u = setSecurityProfile(t, w, u, MFAMethodEmail, "", "")
	ms, _, _ := w.s.secondFactorMethods(ctx, u)
	if methodNames(ms) != "email,totp,phone" {
		t.Fatalf("email default goes first: %s", methodNames(ms))
	}
	if ms[0].Destination == "me@example.org" || ms[0].Target() != "me@example.org" {
		t.Fatalf("destination must be masked, target kept: %+v", ms[0])
	}

	// A contact without its verified_at never counts.
	raw, _ := w.client.User.Create().SetEmail(uuid.NewString()[:8] + "@example.com").SetStatus("active").
		SetProfile(map[string]any{ProfileRecoveryEmail: "x@example.org", ProfileMFADefaultMethod: MFAMethodEmail}).Save(ctx)
	if ms, owed := w.s.secondFactorOwed(ctx, raw); len(ms) != 0 || owed {
		t.Fatalf("unverified contact counted: %s %v", methodNames(ms), owed)
	}
}

// A password sign-in for an account whose default is email (no authenticator) owes the second step;
// the first method that passes ends it and the session records pwd, otp and mfa.
func TestPasswordSignInSecondStepByEmail(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	u, _ := w.member(t, w.plain, []string{"member"}, false)
	if _, err := w.login(u, w.plain, ""); err != nil {
		t.Fatalf("no second factor chosen: plain sign-in expected, got %v", err)
	}
	setSecurityProfile(t, w, u, MFAMethodEmail, "me@example.org", "")

	_, err := w.login(u, w.plain, "")
	var owed *MFARequiredError
	if !errors.As(err, &owed) || owed.Challenge == "" || methodNames(owed.Methods) != "email" {
		t.Fatalf("want a challenge for email, got %v", err)
	}

	ch, err := w.s.SecondFactorChallengeInfo(ctx, owed.Challenge)
	if err != nil || ch.DefaultMethod != MFAMethodEmail {
		t.Fatalf("challenge info: %+v %v", ch, err)
	}
	if err := w.s.SendSecondFactorCode(ctx, ch, MFAMethodEmail, "123456", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := w.s.SendSecondFactorCode(ctx, ch, MFAMethodPhone, "123456", time.Minute); !errors.Is(err, ErrMFAMethodUnavailable) {
		t.Fatalf("phone is not set up: %v", err)
	}
	ev, err := w.client.OutboxEvent.Query().
		Where(outboxevent.AggregateID(u.ID), outboxevent.EventType("otp.requested")).Only(ctx)
	if err != nil || !strings.Contains(string(ev.Payload), "me@example.org") {
		t.Fatalf("email code event: %v", err)
	}

	if _, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Method: MFAMethodEmail, Code: "123456"}); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("an email method without the handler's code check must fail: %v", err)
	}
	if _, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Method: MFAMethodTOTP, Code: "123456"}); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("no authenticator: %v", err)
	}
	res, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Method: MFAMethodEmail, Code: "123456", CodeChecked: true})
	if err != nil {
		t.Fatal(err)
	}
	if c := w.claims(t, res); strings.Join(c.AMR, ",") != "pwd,otp,mfa" {
		t.Fatalf("amr %v", c.AMR)
	}
}

// A WhatsApp code names the email it may go to when the tenant has no WhatsApp number or credits
// (owner, 1 January 2027), except when the code proves that the person holds the phone.
func TestWhatsAppCodeNamesItsEmail(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	const phone = "+254711222334"
	u, _ := w.member(t, w.plain, []string{"member"}, false)
	u, err := w.client.User.UpdateOne(u).SetEmail(uuid.NewString()[:8] + "@mail.test").Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	signIn := u.Email
	u = setSecurityProfile(t, w, u, "", "me@example.org", phone)
	target := &PhoneLoginTarget{User: u, Tenant: w.plain, Phone: phone}

	for _, c := range []struct {
		name, channel, codeEmail, loginEmail string
		send                                 func()
	}{
		{"sign-in, WhatsApp asked for", "whatsapp", signIn, "", func() { w.s.SendPhoneOTP(ctx, target, "123456", time.Minute, PhoneOTPChannelWhatsApp) }},
		{"sign-in, email first", "email", "", signIn, func() { w.s.SendPhoneOTP(ctx, target, "123456", time.Minute, "") }},
		{"recovery", "whatsapp", "me@example.org", "", func() {
			w.s.SendRecoveryCode(ctx, &RecoveryTarget{User: u, Tenant: w.plain, Phone: phone}, MFAMethodPhone, "123456", time.Minute)
		}},
		{"adding a phone", "whatsapp", "", "", func() { w.s.SendAccountPhoneOTP(ctx, u, w.plain, phone, "123456", time.Minute) }},
		{"a new recovery phone", "whatsapp", "", "", func() {
			if err := w.s.SendSecurityContactCode(ctx, u.ID, w.plain.ID, MFAMethodPhone, phone, "123456", time.Minute); err != nil {
				t.Error(err)
			}
		}},
	} {
		if _, err := w.client.OutboxEvent.Delete().Where(outboxevent.AggregateID(u.ID)).Exec(ctx); err != nil {
			t.Fatal(err)
		}
		c.send()
		ev, err := w.client.OutboxEvent.Query().Where(outboxevent.AggregateID(u.ID), outboxevent.EventType("otp.requested")).Only(ctx)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		var body struct {
			Payload struct {
				Phone      string `json:"phone"`
				Channel    string `json:"channel"`
				CodeEmail  string `json:"code_email"`
				LoginEmail string `json:"login_email"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(ev.Payload, &body); err != nil {
			t.Fatal(err)
		}
		if p := body.Payload; p.Phone != phone || p.Channel != c.channel || p.CodeEmail != c.codeEmail || p.LoginEmail != c.loginEmail {
			t.Errorf("%s: %+v, want channel %s, code_email %q, login_email %q", c.name, p, c.channel, c.codeEmail, c.loginEmail)
		}
	}
}

// The authenticator still completes a password challenge (and older clients still resubmit with
// totp_code); the amr then names totp.
func TestPasswordSignInSecondStepByAuthenticator(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	u, secret := w.member(t, w.plain, []string{"member"}, true)
	setSecurityProfile(t, w, u, MFAMethodPhone, "", "+254711222334")

	_, err := w.login(u, w.plain, "")
	var owed *MFARequiredError
	if !errors.As(err, &owed) || methodNames(owed.Methods) != "phone,totp" {
		t.Fatalf("want phone first then totp: %v %+v", err, owed)
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	res, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Code: code})
	if err != nil {
		t.Fatal(err)
	}
	if c := w.claims(t, res); strings.Join(c.AMR, ",") != "pwd,totp,mfa" {
		t.Fatalf("amr %v", c.AMR)
	}
	if res, err := w.login(u, w.plain, code); err != nil || res.AccessToken == "" {
		t.Fatalf("resubmit with totp_code: %v", err)
	}
}

// A lost authenticator is not a lockout: an unused backup code completes the second step once,
// and is offered only while the authenticator is on and unused codes remain.
func TestPasswordSignInSecondStepByBackupCode(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	u, _ := w.member(t, w.plain, []string{"member"}, true)
	store := mfa.New(w.client, "test")
	w.s.SetBackupCodes(store)

	_, err := w.login(u, w.plain, "")
	var owed *MFARequiredError
	if !errors.As(err, &owed) {
		t.Fatalf("want a challenge: %v", err)
	}
	if ch, _ := w.s.SecondFactorChallengeInfo(ctx, owed.Challenge); methodNames(ch.Methods) != "totp" {
		t.Fatalf("no codes yet, no backup method: %s", methodNames(ch.Methods))
	}
	codes, err := store.RegenerateBackupCodes(ctx, u.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	ch, _ := w.s.SecondFactorChallengeInfo(ctx, owed.Challenge)
	if methodNames(ch.Methods) != "totp,backup_code" || ch.DefaultMethod != MFAMethodTOTP {
		t.Fatalf("backup code offered last, never default: %s", methodNames(ch.Methods))
	}
	if _, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Method: MFAMethodBackupCode, Code: "not-a-code"}); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("wrong backup code: %v", err)
	}
	res, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Method: MFAMethodBackupCode, Code: " " + strings.ToUpper(codes[0]) + " "})
	if err != nil {
		t.Fatal(err)
	}
	if c := w.claims(t, res); strings.Join(c.AMR, ",") != "pwd,otp,mfa" {
		t.Fatalf("amr %v", c.AMR)
	}
	_, err = w.login(u, w.plain, "")
	if !errors.As(err, &owed) {
		t.Fatalf("want a second challenge: %v", err)
	}
	if _, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Method: MFAMethodBackupCode, Code: codes[0]}); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("a used code must not work twice: %v", err)
	}

	// After an admin reset the authenticator and its codes are gone: no backup method, no session.
	if _, err := w.s.ResetUserMFA(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.CompleteSocialMFA(ctx, SocialMFAInput{Challenge: owed.Challenge, Method: MFAMethodBackupCode, Code: codes[1]}); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("backup code after reset: %v", err)
	}
}

func TestRegistrationCannotSetSecurityKeys(t *testing.T) {
	in := map[string]any{"name": "A", ProfileRecoveryEmail: "x@example.org", ProfileRecoveryEmailVerifiedAt: "2026-01-01T00:00:00Z", ProfileMFADefaultMethod: "email"}
	got := withoutRegistrantOnlyKeys(in)
	if len(got) != 1 || got["name"] != "A" {
		t.Fatalf("got %v", got)
	}
	if len(in) != 4 {
		t.Fatal("the input must not be changed")
	}
}

// phoneSecurityTenant is a phone self-signup tenant (Hadia) with a member holding a verified phone.
func phoneSecurityMember(t *testing.T, w *mfaTestWorld, withTOTP bool) (*ent.Tenant, *ent.User, string, string) {
	t.Helper()
	ctx := context.Background()
	tn, err := w.client.Tenant.Create().SetName("hadia-ph").SetSlug("hadia-ph-" + uuid.NewString()[:8]).SetStatus("active").
		SetMetadata(map[string]any{"phone_self_signup": true, "self_signup_role": "customer"}).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	u, secret := w.member(t, tn, []string{"customer"}, withTOTP)
	phone := fmt.Sprintf("+2547%08d", rand.Intn(100000000))
	if _, err := w.client.UserPhone.Create().SetUserID(u.ID).SetPhone(phone).SetIsPrimary(true).SetIsVerified(true).SetVerifiedAt(time.Now()).Save(ctx); err != nil {
		t.Fatal(err)
	}
	return tn, u, secret, phone
}

// Hadia: a phone sign-in makes the phone the recovery phone and the default method when none is
// set (sign-up, staff-created owner, older accounts on their next sign-in).
func TestPhoneSignInSetsSecurityDefaults(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	tn, u, _, phone := phoneSecurityMember(t, w, false)
	target, err := w.s.FindPhoneLoginTarget(ctx, tn.Slug, phone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.LoginWithPhoneOTP(ctx, target, "", "", ""); err != nil {
		t.Fatal(err)
	}
	got, _ := w.client.User.Get(ctx, u.ID)
	prefs := securityPreferences(got)
	if prefs.RecoveryPhone != phone || prefs.DefaultMethod != MFAMethodPhone {
		t.Fatalf("defaults not set: %+v", prefs)
	}

	// A chosen default is never overwritten, and a tenant without phone self-signup changes nothing.
	_, _ = w.s.updateProfile(ctx, u.ID, func(p map[string]any) { p[ProfileMFADefaultMethod] = MFAMethodEmail })
	got, _ = w.client.User.Get(ctx, u.ID)
	w.s.applyPhoneSecurityDefaults(ctx, got, tn, phone)
	got, _ = w.client.User.Get(ctx, u.ID)
	if securityPreferences(got).DefaultMethod != MFAMethodEmail {
		t.Fatal("a chosen default was overwritten")
	}
	other, _ := w.member(t, w.plain, []string{"member"}, false)
	w.s.applyPhoneSecurityDefaults(ctx, other, w.plain, phone)
	other, _ = w.client.User.Get(ctx, other.ID)
	if profileStr(other.Profile, ProfileRecoveryPhone) != "" {
		t.Fatal("a tenant without phone self-signup set a recovery phone")
	}
}

// A code that may have been read in the account's mailbox does not prove the phone: the number can be
// a stranger's. Without an email only WhatsApp carries the code, so the phone is proven.
func TestPhoneSignInProvesThePhoneOnlyOnWhatsApp(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	for _, c := range []struct {
		name, email string
		proven      bool
	}{
		{"the code may have gone by email", uuid.NewString()[:8] + "@mail.test", false},
		{"only WhatsApp carries the code", "254700000000@phone.local", true},
	} {
		tn, u, _, phone := phoneSecurityMember(t, w, false)
		w.client.User.UpdateOne(u).SetEmail(c.email).ExecX(ctx)
		w.client.UserPhone.Update().Where(userphone.PhoneEQ(phone)).SetIsVerified(false).ClearVerifiedAt().ExecX(ctx)
		target, err := w.s.FindPhoneLoginTarget(ctx, tn.Slug, phone)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := signInEmail(target.User) == ""; got != c.proven {
			t.Fatalf("%s: %q", c.name, target.User.Email)
		}
		if _, err := w.s.LoginWithPhoneOTP(ctx, target, "", "", ""); err != nil {
			t.Fatalf("%s: the sign-in itself must work: %v", c.name, err)
		}
		if up := w.client.UserPhone.Query().Where(userphone.PhoneEQ(phone)).OnlyX(ctx); up.IsVerified != c.proven {
			t.Errorf("%s: verified = %v", c.name, up.IsVerified)
		}
		if prefs := securityPreferences(w.client.User.GetX(ctx, u.ID)); (prefs.RecoveryPhone == phone) != c.proven {
			t.Errorf("%s: recovery phone %q", c.name, prefs.RecoveryPhone)
		}
	}
}

func TestLoginWithPhoneTOTP(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	tn, _, secret, phone := phoneSecurityMember(t, w, true)
	target, err := w.s.FindPhoneLoginTarget(ctx, tn.Slug, phone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.LoginWithPhoneTOTP(ctx, target, "000000", "", "", ""); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("wrong code: %v", err)
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	res, err := w.s.LoginWithPhoneTOTP(ctx, target, code, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c := w.claims(t, res); strings.Join(c.AMR, ",") != "totp,mfa" {
		t.Fatalf("amr %v", c.AMR)
	}

	// No authenticator, and a phone that would sign up, answer exactly like a wrong code.
	tn2, _, _, phone2 := phoneSecurityMember(t, w, false)
	target2, _ := w.s.FindPhoneLoginTarget(ctx, tn2.Slug, phone2)
	if _, err := w.s.LoginWithPhoneTOTP(ctx, target2, code, "", "", ""); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("no authenticator: %v", err)
	}
	if _, err := w.s.LoginWithPhoneTOTP(ctx, &PhoneLoginTarget{Tenant: tn2, Phone: "+254799000000", Signup: &PhoneSignupPolicy{}}, code, "", "", ""); !errors.Is(err, ErrMFACodeInvalid) {
		t.Fatalf("signup target: %v", err)
	}
}

func TestRecoveryTargetAndReset(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	u, _ := w.member(t, w.plain, []string{"member"}, false)
	if _, err := w.s.FindRecoveryTarget(ctx, u.Email); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("no recovery contact must look like no account: %v", err)
	}
	if _, err := w.s.FindRecoveryTarget(ctx, "nobody-"+uuid.NewString()[:6]+"@example.com"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown: %v", err)
	}
	setSecurityProfile(t, w, u, "", "back@example.org", "")
	target, err := w.s.FindRecoveryTarget(ctx, strings.ToUpper(u.Email))
	if err != nil || target.Email != "back@example.org" {
		t.Fatalf("target: %+v %v", target, err)
	}
	if ch := w.s.SendRecoveryCode(ctx, target, MFAMethodPhone, "654321", time.Minute); ch != MFAMethodEmail {
		t.Fatalf("no phone set: falls back to email, got %s", ch)
	}
	tok, err := w.s.IssueRecoveryResetToken(ctx, u.ID, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.s.ConfirmPasswordReset(ctx, PasswordResetConfirmInput{Token: tok, NewPassword: "Another-Horse-77"}); err != nil {
		t.Fatalf("reset with the recovery token: %v", err)
	}

	// By verified phone too.
	tn, pu, _, phone := phoneSecurityMember(t, w, false)
	_ = tn
	setSecurityProfile(t, w, pu, "", "", phone)
	if target, err := w.s.FindRecoveryTarget(ctx, phone); err != nil || target.User.ID != pu.ID {
		t.Fatalf("by phone: %v", err)
	}
	_ = w.client.UserPhone.Update().Where(userphone.PhoneEQ(phone)).SetIsVerified(false).Exec(ctx)
	if _, err := w.s.FindRecoveryTarget(ctx, phone); err == nil {
		t.Fatal("an unverified phone must not identify an account")
	}
}

// Changing a contact or the default method tells the old contacts and the default must be set up.
func TestSecurityChangesNotifyOldContacts(t *testing.T) {
	w := newMFATestWorld(t)
	ctx := context.Background()
	u, _ := w.member(t, w.plain, []string{"member"}, false)
	setSecurityProfile(t, w, u, "", "old@example.org", "")

	if err := w.s.SetDefaultMFAMethod(ctx, u.ID, MFAMethodPhone); !errors.Is(err, ErrMFAMethodUnavailable) {
		t.Fatalf("phone is not set up: %v", err)
	}
	if err := w.s.SetRecoveryContact(ctx, u.ID, MFAMethodEmail, "new@example.org"); err != nil {
		t.Fatal(err)
	}
	ev, err := w.client.OutboxEvent.Query().
		Where(outboxevent.AggregateID(u.ID), outboxevent.EventType("security_changed")).Only(ctx)
	if err != nil || !strings.Contains(string(ev.Payload), "old@example.org") {
		t.Fatalf("old contact not told: %v", err)
	}
	got, _ := w.client.User.Get(ctx, u.ID)
	if securityPreferences(got).RecoveryEmail != "new@example.org" {
		t.Fatal("new contact not stored")
	}
	if err := w.s.SetDefaultMFAMethod(ctx, u.ID, MFAMethodEmail); err != nil {
		t.Fatal(err)
	}
	// Removing the contact clears a default that pointed at it.
	if err := w.s.SetRecoveryContact(ctx, u.ID, MFAMethodEmail, ""); err != nil {
		t.Fatal(err)
	}
	got, _ = w.client.User.Get(ctx, u.ID)
	if p := securityPreferences(got); p.RecoveryEmail != "" || p.DefaultMethod != "" {
		t.Fatalf("after removal: %+v", p)
	}

	// Proofs: the password and nothing else for this account.
	if err := w.s.VerifySecurityProof(ctx, u.ID, "password", mfaTestPassword, false); err != nil {
		t.Fatal(err)
	}
	if err := w.s.VerifySecurityProof(ctx, u.ID, "password", "wrong", false); !errors.Is(err, ErrSecurityProofInvalid) {
		t.Fatal("wrong password accepted")
	}
	if err := w.s.VerifySecurityProof(ctx, u.ID, MFAMethodPhone, "", true); !errors.Is(err, ErrSecurityProofInvalid) {
		t.Fatal("a phone proof without a phone accepted")
	}
}
