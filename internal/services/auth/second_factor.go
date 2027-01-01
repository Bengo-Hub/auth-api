package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/audit"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/mfatotpsecret"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/user"
	"github.com/bengobox/auth-api/internal/ent/userphone"
	"github.com/bengobox/auth-api/internal/oauth/state"
)

// One second-factor engine for every sign-in path (owner decisions, 3 December 2026).
//
// An account has up to three second-factor methods: the authenticator app (totp), a code to the
// recovery email (email) and a WhatsApp code to the recovery phone (phone). It picks one as its
// default; sign-in offers the default first and the rest as alternatives, and whichever passes
// first ends the step. The preferences live in the user's profile JSON (no schema change):
//
//   - mfa_default_method: totp, email or phone. Empty means totp when the authenticator is on,
//     else phone, else email.
//   - recovery_email, recovery_email_verified_at: a proven address for codes.
//   - recovery_phone, recovery_phone_verified_at: a proven E.164 number for WhatsApp codes.
//
// A recovery contact counts only with its verified_at set, which is written only after the person
// typed a code sent to it. A recovery contact is never a sign-in on its own: it resets a forgotten
// password or stands in for the authenticator on the second step.

// Second-factor methods.
const (
	MFAMethodTOTP  = "totp"
	MFAMethodEmail = "email"
	MFAMethodPhone = "phone"
	// MFAMethodBackupCode is a one-time backup code from the authenticator setup. It is only an
	// alternative on the second step, never a default, and only while unused codes remain.
	MFAMethodBackupCode = "backup_code"
)

// BackupCodeStore is the part of the MFA service the second step needs for backup codes.
type BackupCodeStore interface {
	HasUnusedBackupCodes(ctx context.Context, userID uuid.UUID) (bool, error)
	ConsumeBackupCode(ctx context.Context, userID uuid.UUID, code string) (bool, error)
}

// SetBackupCodes lets the second step accept backup codes. Without it they are not offered.
func (s *Service) SetBackupCodes(b BackupCodeStore) { s.backupCodes = b }

// challengeMethods are the methods a pending second step offers: the account's methods, then a
// backup code when the authenticator is on and unused codes remain (so a lost phone is not a
// lockout).
func (s *Service) challengeMethods(ctx context.Context, u *ent.User) []SecondFactorMethod {
	methods, totpOn, _ := s.secondFactorMethods(ctx, u)
	if totpOn && s.backupCodes != nil {
		if has, err := s.backupCodes.HasUnusedBackupCodes(ctx, u.ID); err == nil && has {
			methods = append(methods, SecondFactorMethod{Method: MFAMethodBackupCode})
		}
	}
	return methods
}

// Profile keys holding the security preferences.
const (
	ProfileMFADefaultMethod        = "mfa_default_method"
	ProfileRecoveryEmail           = "recovery_email"
	ProfileRecoveryEmailVerifiedAt = "recovery_email_verified_at"
	ProfileRecoveryPhone           = "recovery_phone"
	ProfileRecoveryPhoneVerifiedAt = "recovery_phone_verified_at"
)

var securityProfileKeys = map[string]bool{
	ProfileMFADefaultMethod:        true,
	ProfileRecoveryEmail:           true,
	ProfileRecoveryEmailVerifiedAt: true,
	ProfileRecoveryPhone:           true,
	ProfileRecoveryPhoneVerifiedAt: true,
}

// IsSecurityProfileKey reports whether a profile key is a security preference. Those change only
// through the security endpoints (a code to the new contact plus a current factor), never through a
// profile edit or a registration body.
func IsSecurityProfileKey(k string) bool { return securityProfileKeys[k] }

// ErrMFAMethodUnavailable is returned when a method is not set up on the account.
var ErrMFAMethodUnavailable = errors.New("second-factor method not available")

// ErrSecurityProofInvalid is returned when the proof of a current factor does not check out.
var ErrSecurityProofInvalid = errors.New("current factor not proven")

// SecurityPreferences is what an account chose, read from its profile.
type SecurityPreferences struct {
	DefaultMethod           string
	RecoveryEmail           string
	RecoveryEmailVerifiedAt *time.Time
	RecoveryPhone           string
	RecoveryPhoneVerifiedAt *time.Time
}

func profileTime(profile map[string]any, key string) *time.Time {
	raw := profileStr(profile, key)
	if raw == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil
	}
	return &t
}

// securityPreferences reads the preferences. A contact without its verified_at is ignored.
func securityPreferences(u *ent.User) SecurityPreferences {
	if u == nil {
		return SecurityPreferences{}
	}
	p := SecurityPreferences{DefaultMethod: profileStr(u.Profile, ProfileMFADefaultMethod)}
	if at := profileTime(u.Profile, ProfileRecoveryEmailVerifiedAt); at != nil {
		if e := strings.TrimSpace(profileStr(u.Profile, ProfileRecoveryEmail)); e != "" {
			p.RecoveryEmail, p.RecoveryEmailVerifiedAt = e, at
		}
	}
	if at := profileTime(u.Profile, ProfileRecoveryPhoneVerifiedAt); at != nil {
		if ph := strings.TrimSpace(profileStr(u.Profile, ProfileRecoveryPhone)); ph != "" {
			p.RecoveryPhone, p.RecoveryPhoneVerifiedAt = ph, at
		}
	}
	return p
}

// SecondFactorMethod is one method offered on the second step. Destination is masked; the full
// address stays on the server.
type SecondFactorMethod struct {
	Method      string `json:"method"`
	Destination string `json:"destination,omitempty"`
	target      string
}

// Target is the unmasked address of a code method (empty for totp).
func (m SecondFactorMethod) Target() string { return m.target }

// secondFactorMethods lists the account's methods, the default first. totpErr is set when the
// authenticator lookup failed; the caller then fails closed.
func (s *Service) secondFactorMethods(ctx context.Context, u *ent.User) (methods []SecondFactorMethod, totpOn bool, totpErr error) {
	totpOn, totpErr = s.IsMFAEnabled(ctx, u.ID)
	prefs := securityPreferences(u)
	var all []SecondFactorMethod
	if totpOn || totpErr != nil {
		all = append(all, SecondFactorMethod{Method: MFAMethodTOTP})
	}
	if prefs.RecoveryPhone != "" {
		all = append(all, SecondFactorMethod{Method: MFAMethodPhone, Destination: maskPhone(prefs.RecoveryPhone), target: prefs.RecoveryPhone})
	}
	if prefs.RecoveryEmail != "" {
		all = append(all, SecondFactorMethod{Method: MFAMethodEmail, Destination: maskEmail(prefs.RecoveryEmail), target: prefs.RecoveryEmail})
	}
	// The chosen default goes first when it is set up; otherwise the order above is the default
	// order (authenticator, then phone, then email).
	for i, m := range all {
		if m.Method == prefs.DefaultMethod {
			methods = append(methods, m)
			methods = append(methods, all[:i]...)
			methods = append(methods, all[i+1:]...)
			return methods, totpOn, totpErr
		}
	}
	return all, totpOn, totpErr
}

func findMethod(methods []SecondFactorMethod, method string) (SecondFactorMethod, bool) {
	for _, m := range methods {
		if m.Method == method {
			return m, true
		}
	}
	return SecondFactorMethod{}, false
}

// secondFactorOwed reports whether a password, social or passkey sign-in must pass the second
// step: the account has an authenticator (or the lookup failed, which fails closed), or it chose a
// code method as its default and that method is set up.
func (s *Service) secondFactorOwed(ctx context.Context, u *ent.User) ([]SecondFactorMethod, bool) {
	methods, totpOn, totpErr := s.secondFactorMethods(ctx, u)
	if totpOn || totpErr != nil {
		return methods, true
	}
	def := securityPreferences(u).DefaultMethod
	if def == MFAMethodEmail || def == MFAMethodPhone {
		if _, ok := findMethod(methods, def); ok {
			return methods, true
		}
	}
	return methods, false
}

// methodAMR is the amr value a method adds to the session (RFC 8176): totp for the authenticator,
// otp for a code sent by email or WhatsApp.
func methodAMR(method string) string {
	if method == MFAMethodTOTP || method == "" {
		return AMRTOTP
	}
	return AMROTP
}

// withSecondFactorMethod adds the method's amr and mfa to a first factor.
func withSecondFactorMethod(first, method string) []string {
	return normalizeAMR([]string{first, methodAMR(method), AMRMFA})
}

// encodeSecondFactorChallenge signs the short-lived challenge a sign-in gets instead of a session
// while it still owes the second factor.
func (s *Service) encodeSecondFactorChallenge(u *ent.User, t *ent.Tenant, payload state.Payload) (string, error) {
	firstFactor := payload.FirstFactor
	if firstFactor == "" {
		firstFactor = AMRFederated
	}
	return state.Encode(s.cfg.Security.OAuthStateSecret, state.Payload{
		TenantSlug:  t.Slug,
		ClientID:    payload.ClientID,
		Portal:      payload.Portal,
		Flow:        defaultFlow(payload.Flow),
		Nonce:       randomNonce(),
		ReturnTo:    payload.ReturnTo,
		Purpose:     state.PurposeSocialMFA,
		UserID:      u.ID.String(),
		FirstFactor: firstFactor,
	}, socialMFAChallengeTTL)
}

// SecondFactorChallenge is a pending second step, as the code page sees it.
type SecondFactorChallenge struct {
	User          *ent.User
	Tenant        *ent.Tenant
	Nonce         string
	TTL           time.Duration
	Methods       []SecondFactorMethod
	DefaultMethod string
}

// SecondFactorChallengeInfo decodes a challenge and lists the methods it may be completed with.
func (s *Service) SecondFactorChallengeInfo(ctx context.Context, challenge string) (*SecondFactorChallenge, error) {
	payload, err := s.decodeSocialMFAChallenge(challenge)
	if err != nil {
		return nil, err
	}
	userID, err := uuid.Parse(payload.UserID)
	if err != nil {
		return nil, ErrOAuthStateInvalid
	}
	u, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return nil, ErrOAuthStateInvalid
	}
	t, err := s.GetTenantBySlug(ctx, payload.TenantSlug)
	if err != nil {
		return nil, ErrOAuthStateInvalid
	}
	methods := s.challengeMethods(ctx, u)
	out := &SecondFactorChallenge{User: u, Tenant: t, Nonce: payload.Nonce, TTL: socialMFAChallengeTTL, Methods: methods}
	if len(methods) > 0 {
		out.DefaultMethod = methods[0].Method
	}
	return out, nil
}

// SendSecondFactorCode sends a code for an email or phone method of a pending challenge. The
// caller generates and stores the code (the shared code engine in the handlers package).
func (s *Service) SendSecondFactorCode(ctx context.Context, ch *SecondFactorChallenge, method, otp string, ttl time.Duration) error {
	m, ok := findMethod(ch.Methods, method)
	if !ok || m.Method == MFAMethodTOTP {
		return ErrMFAMethodUnavailable
	}
	s.sendSecurityCode(ctx, ch.User, ch.Tenant, m.Method, m.target, s.proofTarget(ctx, ch.User, MFAMethodEmail), otp, ttl)
	return nil
}

// sendSecurityCode publishes the code on the existing otp.requested event: by email through the
// auth/otp_verification template, by WhatsApp through auth/otp. codeEmail as in sendWhatsAppCode.
func (s *Service) sendSecurityCode(ctx context.Context, u *ent.User, t *ent.Tenant, channel, dest, codeEmail, otp string, ttl time.Duration) {
	switch channel {
	case MFAMethodPhone:
		s.sendWhatsAppCode(ctx, &PhoneLoginTarget{User: u, Tenant: t, Phone: dest}, otp, ttl, codeEmail)
	case MFAMethodEmail:
		s.SendOTPEmail(ctx, t.ID, u.ID, dest, otp)
	}
}

// LoginWithPhoneTOTP is the phone sign-in for a member whose WhatsApp code did not arrive: the
// authenticator code stands in for the phone code and the session gets the same standing (amr
// totp + mfa), as the phone code is treated as both factors (owner decision, 3 December 2026). A
// phone that would sign up, a member without an authenticator and a wrong code all answer
// ErrMFACodeInvalid, so the caller cannot tell them apart.
func (s *Service) LoginWithPhoneTOTP(ctx context.Context, target *PhoneLoginTarget, code, clientID, ip, ua string) (*AuthResult, error) {
	if target == nil || target.User == nil || target.Signup != nil {
		return nil, ErrMFACodeInvalid
	}
	rec, err := s.entClient.MFATOTPSecret.Query().
		Where(mfatotpsecret.UserID(target.User.ID), mfatotpsecret.EnabledAtNotNil()).
		Only(ctx)
	code = strings.TrimSpace(code)
	if err != nil || code == "" || !totp.Validate(code, rec.Secret) {
		if err == nil {
			s.auditSecurityEvent(ctx, target.User, target.Tenant, "auth.phone.totp.failed", map[string]any{"reason": "bad_code"}, ip, ua)
		}
		return nil, ErrMFACodeInvalid
	}
	s.applyPhoneSecurityDefaults(ctx, target.User, target.Tenant, target.Phone)
	return s.issueSession(ctx, issueSessionInput{
		User:      target.User,
		Tenant:    target.Tenant,
		ClientID:  clientID,
		IPAddress: ip,
		UserAgent: ua,
		AMR:       []string{AMRTOTP, AMRMFA},
	})
}

// updateProfile applies change to a fresh copy of the user's profile and saves it.
func (s *Service) updateProfile(ctx context.Context, userID uuid.UUID, change func(p map[string]any)) (*ent.User, error) {
	u, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	profile := copyMetadata(u.Profile)
	change(profile)
	return u.Update().SetProfile(profile).Save(ctx)
}

// applyPhoneSecurityDefaults runs after a phone is proven by a sign-in code in a tenant with phone
// self-signup (Hadia): the phone becomes the recovery phone, and the default method when the
// account has chosen none and has no authenticator. It covers the phone given at sign-up, the
// phone a staff member put on an owner's account, and accounts from before this change (their
// next phone sign-in), so no migration is needed. A phone that is not verified on the account
// changes nothing: sign-in and recovery codes must never go to a number nobody proved. Best effort: a
// failure only logs.
func (s *Service) applyPhoneSecurityDefaults(ctx context.Context, u *ent.User, t *ent.Tenant, phone string) {
	if u == nil || phone == "" {
		return
	}
	if _, on := TenantPhoneSignupPolicy(t); !on {
		return
	}
	prefs := securityPreferences(u)
	setPhone := prefs.RecoveryPhone == "" && profileStr(u.Profile, ProfileRecoveryPhone) == ""
	setDefault := prefs.DefaultMethod == ""
	if setDefault {
		if on, err := s.IsMFAEnabled(ctx, u.ID); err != nil || on {
			setDefault = false
		}
	}
	if !setPhone && !setDefault {
		return
	}
	if proven, err := s.entClient.UserPhone.Query().
		Where(userphone.UserID(u.ID), userphone.PhoneEQ(phone), userphone.IsVerifiedEQ(true)).Exist(ctx); err != nil || !proven {
		return
	}
	updated, err := s.updateProfile(ctx, u.ID, func(p map[string]any) {
		if setPhone {
			p[ProfileRecoveryPhone] = phone
			p[ProfileRecoveryPhoneVerifiedAt] = time.Now().UTC().Format(time.RFC3339)
		}
		if setDefault && (setPhone || securityPreferences(u).RecoveryPhone != "") {
			p[ProfileMFADefaultMethod] = MFAMethodPhone
		}
	})
	if err != nil {
		s.logger.Warn("phone security defaults not saved", zap.String("user_id", u.ID.String()), zap.Error(err))
		return
	}
	u.Profile = updated.Profile
}

// ── Recovery ──

// RecoveryTarget is an account found by a recovery request, with the contacts a code may go to.
type RecoveryTarget struct {
	User   *ent.User
	Tenant *ent.Tenant
	Email  string
	Phone  string
}

// FindRecoveryTarget resolves an identifier (the sign-in email, or a verified phone) to an account
// with at least one verified recovery contact. Every miss is ErrInvalidCredentials, and the caller
// answers the same either way.
func (s *Service) FindRecoveryTarget(ctx context.Context, identifier string) (*RecoveryTarget, error) {
	identifier = strings.TrimSpace(identifier)
	var u *ent.User
	if strings.Contains(identifier, "@") {
		found, err := s.entClient.User.Query().Where(user.EmailEQ(normalizeEmail(identifier))).Only(ctx)
		if err != nil {
			return nil, ErrInvalidCredentials
		}
		u = found
	} else {
		pu, err := s.LookupVerifiedPhone(ctx, identifier)
		if err != nil {
			return nil, ErrInvalidCredentials
		}
		found, err := s.entClient.User.Get(ctx, pu.UserID)
		if err != nil {
			return nil, ErrInvalidCredentials
		}
		u = found
	}
	if !UserCanSignIn(u.Status) {
		return nil, ErrInvalidCredentials
	}
	prefs := securityPreferences(u)
	if prefs.RecoveryEmail == "" && prefs.RecoveryPhone == "" {
		return nil, ErrInvalidCredentials
	}
	t, err := s.passwordResetTenant(ctx, u, "")
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	return &RecoveryTarget{User: u, Tenant: t, Email: prefs.RecoveryEmail, Phone: prefs.RecoveryPhone}, nil
}

// SendRecoveryCode sends the code to the requested channel when it is set up, else to the phone,
// else to the email. It reports the channel used.
func (s *Service) SendRecoveryCode(ctx context.Context, target *RecoveryTarget, channel, otp string, ttl time.Duration) string {
	pick := channel
	if (pick == MFAMethodPhone && target.Phone == "") || (pick == MFAMethodEmail && target.Email == "") ||
		(pick != MFAMethodPhone && pick != MFAMethodEmail) {
		pick = MFAMethodPhone
		if target.Phone == "" {
			pick = MFAMethodEmail
		}
	}
	dest := target.Phone
	if pick == MFAMethodEmail {
		dest = target.Email
	}
	s.sendSecurityCode(ctx, target.User, target.Tenant, pick, dest, s.proofTarget(ctx, target.User, MFAMethodEmail), otp, ttl)
	return pick
}

// IssueRecoveryResetToken makes a password reset token for an account whose recovery code was just
// verified. The person then sets a new password on the usual reset page.
func (s *Service) IssueRecoveryResetToken(ctx context.Context, userID uuid.UUID, ip, ua string) (string, error) {
	tokenPlain, tokenHash, err := generatePasswordResetToken()
	if err != nil {
		return "", err
	}
	if err := s.entClient.PasswordResetToken.Create().
		SetUserID(userID).
		SetTokenHash(tokenHash).
		SetExpiresAt(time.Now().Add(30 * time.Minute)).
		Exec(ctx); err != nil {
		return "", fmt.Errorf("create password reset token: %w", err)
	}
	s.auditor.Record(ctx, audit.Entry{
		UserID:     &userID,
		Action:     "auth.password_reset.recovery_code",
		Resource:   "user",
		ResourceID: userID.String(),
		IPAddress:  ip,
		UserAgent:  ua,
	})
	return tokenPlain, nil
}

// ── Security settings ──

// SecuritySettingsView is the signed-in person's own security settings.
type SecuritySettingsView struct {
	DefaultMethod           string               `json:"default_method"`
	ChosenDefaultMethod     string               `json:"chosen_default_method,omitempty"`
	Methods                 []SecondFactorMethod `json:"methods"`
	RecoveryEmail           string               `json:"recovery_email,omitempty"`
	RecoveryEmailVerifiedAt *time.Time           `json:"recovery_email_verified_at,omitempty"`
	RecoveryPhone           string               `json:"recovery_phone,omitempty"`
	RecoveryPhoneVerifiedAt *time.Time           `json:"recovery_phone_verified_at,omitempty"`
	HasPassword             bool                 `json:"has_password"`
	HasAuthenticator        bool                 `json:"has_authenticator"`
	// ProofMethods are the current factors this person can prove a change with.
	ProofMethods []SecondFactorMethod `json:"proof_methods"`
}

// SecuritySettings returns the view for userID.
func (s *Service) SecuritySettings(ctx context.Context, userID uuid.UUID) (*SecuritySettingsView, error) {
	u, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return nil, err
	}
	methods, totpOn, _ := s.secondFactorMethods(ctx, u)
	prefs := securityPreferences(u)
	view := &SecuritySettingsView{
		ChosenDefaultMethod:     prefs.DefaultMethod,
		Methods:                 methods,
		RecoveryEmail:           prefs.RecoveryEmail,
		RecoveryEmailVerifiedAt: prefs.RecoveryEmailVerifiedAt,
		RecoveryPhone:           prefs.RecoveryPhone,
		RecoveryPhoneVerifiedAt: prefs.RecoveryPhoneVerifiedAt,
		HasPassword:             strings.TrimSpace(u.PasswordHash) != "",
		HasAuthenticator:        totpOn,
		ProofMethods:            s.proofMethods(ctx, u, totpOn),
	}
	if len(methods) > 0 {
		view.DefaultMethod = methods[0].Method
	}
	return view, nil
}

// proofMethods lists the current factors a change can be proven with: the password, the
// authenticator, and a code to the recovery contacts, or to the account's own verified phone or
// real verified email when no recovery contact is set yet.
func (s *Service) proofMethods(ctx context.Context, u *ent.User, totpOn bool) []SecondFactorMethod {
	var out []SecondFactorMethod
	if strings.TrimSpace(u.PasswordHash) != "" {
		out = append(out, SecondFactorMethod{Method: "password"})
	}
	if totpOn {
		out = append(out, SecondFactorMethod{Method: MFAMethodTOTP})
	}
	if phone := s.proofTarget(ctx, u, MFAMethodPhone); phone != "" {
		out = append(out, SecondFactorMethod{Method: MFAMethodPhone, Destination: maskPhone(phone), target: phone})
	}
	if email := s.proofTarget(ctx, u, MFAMethodEmail); email != "" {
		out = append(out, SecondFactorMethod{Method: MFAMethodEmail, Destination: maskEmail(email), target: email})
	}
	return out
}

func (s *Service) proofTarget(ctx context.Context, u *ent.User, method string) string {
	prefs := securityPreferences(u)
	switch method {
	case MFAMethodPhone:
		if prefs.RecoveryPhone != "" {
			return prefs.RecoveryPhone
		}
		if p, err := s.VerifiedPhoneOf(ctx, u.ID); err == nil {
			return p
		}
	case MFAMethodEmail:
		if prefs.RecoveryEmail != "" {
			return prefs.RecoveryEmail
		}
		if u.EmailVerified && u.Email != "" && !isPlaceholderEmail(u.Email) {
			return u.Email
		}
	}
	return ""
}

// SendSecurityProofCode sends a code to a current contact so the person can prove a change with it.
func (s *Service) SendSecurityProofCode(ctx context.Context, userID, tenantID uuid.UUID, method, otp string, ttl time.Duration) error {
	u, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return err
	}
	dest := s.proofTarget(ctx, u, method)
	if dest == "" {
		return ErrMFAMethodUnavailable
	}
	t, err := s.securityTenant(ctx, u, tenantID)
	if err != nil {
		return err
	}
	s.sendSecurityCode(ctx, u, t, method, dest, s.proofTarget(ctx, u, MFAMethodEmail), otp, ttl)
	return nil
}

// SendSecurityContactCode sends a code to a new recovery contact, proving the person holds it.
func (s *Service) SendSecurityContactCode(ctx context.Context, userID, tenantID uuid.UUID, kind, dest, otp string, ttl time.Duration) error {
	if kind != MFAMethodEmail && kind != MFAMethodPhone {
		return ErrMFAMethodUnavailable
	}
	u, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return err
	}
	t, err := s.securityTenant(ctx, u, tenantID)
	if err != nil {
		return err
	}
	s.sendSecurityCode(ctx, u, t, kind, dest, "", otp, ttl)
	return nil
}

// securityTenant brands a security code: the session's tenant when the person belongs to it, else
// their own tenant.
func (s *Service) securityTenant(ctx context.Context, u *ent.User, tenantID uuid.UUID) (*ent.Tenant, error) {
	if tenantID != uuid.Nil {
		ok, err := s.entClient.TenantMembership.Query().
			Where(tenantmembership.UserID(u.ID), tenantmembership.TenantID(tenantID)).Exist(ctx)
		if err == nil && ok {
			if t, err := s.entClient.Tenant.Get(ctx, tenantID); err == nil {
				return t, nil
			}
		}
	}
	return s.passwordResetTenant(ctx, u, "")
}

// VerifySecurityProof checks a password or authenticator proof. A code proof (email or phone) is
// checked by the handler's code engine before this is called with codeChecked set; it is accepted
// only when the method is still one of the person's proof methods.
func (s *Service) VerifySecurityProof(ctx context.Context, userID uuid.UUID, method, secret string, codeChecked bool) error {
	u, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return ErrSecurityProofInvalid
	}
	switch method {
	case "password":
		if strings.TrimSpace(u.PasswordHash) == "" || secret == "" || s.hasher.Compare(u.PasswordHash, secret) != nil {
			return ErrSecurityProofInvalid
		}
		return nil
	case MFAMethodTOTP:
		rec, err := s.entClient.MFATOTPSecret.Query().
			Where(mfatotpsecret.UserID(userID), mfatotpsecret.EnabledAtNotNil()).Only(ctx)
		if err != nil || !totp.Validate(strings.TrimSpace(secret), rec.Secret) {
			return ErrSecurityProofInvalid
		}
		return nil
	case MFAMethodEmail, MFAMethodPhone:
		if !codeChecked || s.proofTarget(ctx, u, method) == "" {
			return ErrSecurityProofInvalid
		}
		return nil
	}
	return ErrSecurityProofInvalid
}

// SetRecoveryContact stores a recovery email or phone the person has just proven (the handler
// checked the code to it and the proof of a current factor). An empty value removes the contact,
// and the default method falls back when it pointed at it. The old contacts get a notice.
func (s *Service) SetRecoveryContact(ctx context.Context, userID uuid.UUID, kind, value string) error {
	before, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return err
	}
	valueKey, atKey := ProfileRecoveryEmail, ProfileRecoveryEmailVerifiedAt
	switch kind {
	case MFAMethodEmail:
	case MFAMethodPhone:
		valueKey, atKey = ProfileRecoveryPhone, ProfileRecoveryPhoneVerifiedAt
	default:
		return ErrMFAMethodUnavailable
	}
	_, err = s.updateProfile(ctx, userID, func(p map[string]any) {
		if value == "" {
			delete(p, valueKey)
			delete(p, atKey)
			if profileStr(p, ProfileMFADefaultMethod) == kind {
				delete(p, ProfileMFADefaultMethod)
			}
			return
		}
		p[valueKey] = value
		p[atKey] = time.Now().UTC().Format(time.RFC3339)
	})
	if err != nil {
		return err
	}
	s.notifySecurityChange(ctx, before, "recovery_"+kind)
	return nil
}

// SetDefaultMFAMethod stores the default method, which must be set up on the account.
func (s *Service) SetDefaultMFAMethod(ctx context.Context, userID uuid.UUID, method string) error {
	before, err := s.entClient.User.Get(ctx, userID)
	if err != nil {
		return err
	}
	methods, _, _ := s.secondFactorMethods(ctx, before)
	if _, ok := findMethod(methods, method); !ok {
		return ErrMFAMethodUnavailable
	}
	if _, err := s.updateProfile(ctx, userID, func(p map[string]any) { p[ProfileMFADefaultMethod] = method }); err != nil {
		return err
	}
	s.notifySecurityChange(ctx, before, ProfileMFADefaultMethod)
	return nil
}

// notifySecurityChange tells the old contacts that the security details changed, so a takeover
// cannot quietly swap them. It publishes auth.user security_changed with the contacts to tell; the
// notifications template for it is pending (see the plan file).
func (s *Service) notifySecurityChange(ctx context.Context, before *ent.User, change string) {
	prefs := securityPreferences(before)
	var emails, phones []string
	if prefs.RecoveryEmail != "" {
		emails = append(emails, prefs.RecoveryEmail)
	}
	if before.Email != "" && !isPlaceholderEmail(before.Email) && before.Email != prefs.RecoveryEmail {
		emails = append(emails, before.Email)
	}
	if prefs.RecoveryPhone != "" {
		phones = append(phones, prefs.RecoveryPhone)
	}
	tenantID := uuid.Nil
	if t, err := s.passwordResetTenant(ctx, before, ""); err == nil {
		tenantID = t.ID
	}
	s.publishEvent(ctx, tenantID, "auth.user", before.ID, "security_changed", map[string]any{
		"user_id":       before.ID.String(),
		"tenant_id":     tenantID.String(),
		"change":        change,
		"notify_emails": emails,
		"notify_phones": phones,
		"full_name":     profileStr(before.Profile, "name"),
		"changed_at":    time.Now().UTC().Format(time.RFC3339),
	})
	s.auditor.Record(ctx, audit.Entry{
		UserID:     &before.ID,
		Action:     "auth.security.changed",
		Resource:   "user",
		ResourceID: before.ID.String(),
		Context:    map[string]any{"change": change},
	})
}
