package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/token"
)

// secondFactorFake answers the second-step, recovery and security calls. Challenge "ok" is a
// pending sign-in with the phone and the authenticator; "999999" is the only valid authenticator
// code and "hunter2" the only valid password.
type secondFactorFake struct {
	AuthService
	user      *ent.User
	sentCodes map[string]string // method or channel -> last code
	completed []auth.SocialMFAInput
	contacts  map[string]string
}

func newSecondFactorFake() *secondFactorFake {
	return &secondFactorFake{user: &ent.User{ID: uuid.New()}, sentCodes: map[string]string{}, contacts: map[string]string{}}
}

func (f *secondFactorFake) SocialMFAChallengeNonce(challenge string) (string, time.Duration, error) {
	if challenge != "ok" {
		return "", 0, auth.ErrOAuthStateInvalid
	}
	return "nonce-ok", 5 * time.Minute, nil
}

func (f *secondFactorFake) SecondFactorChallengeInfo(_ context.Context, challenge string) (*auth.SecondFactorChallenge, error) {
	if challenge != "ok" {
		return nil, auth.ErrOAuthStateInvalid
	}
	return &auth.SecondFactorChallenge{User: f.user, Tenant: &ent.Tenant{ID: uuid.New()}, Nonce: "nonce-ok",
		Methods: []auth.SecondFactorMethod{{Method: "phone", Destination: "*********333"}, {Method: "totp"}}, DefaultMethod: "phone"}, nil
}

func (f *secondFactorFake) SendSecondFactorCode(_ context.Context, _ *auth.SecondFactorChallenge, method, otp string, _ time.Duration) error {
	if method != "phone" {
		return auth.ErrMFAMethodUnavailable
	}
	f.sentCodes[method] = otp
	return nil
}

func (f *secondFactorFake) CompleteSocialMFA(_ context.Context, in auth.SocialMFAInput) (*auth.AuthResult, error) {
	if in.Method == "totp" && in.Code != "999999" {
		return nil, auth.ErrMFACodeInvalid
	}
	if in.Method == "phone" && !in.CodeChecked {
		return nil, auth.ErrMFACodeInvalid
	}
	f.completed = append(f.completed, in)
	return &auth.AuthResult{User: f.user, SessionID: uuid.New(), AccessToken: "access", AccessTokenExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *secondFactorFake) FindPhoneLoginTarget(_ context.Context, slug, phone string) (*auth.PhoneLoginTarget, error) {
	if slug != "hadia" || phone != "+254711000001" {
		return nil, auth.ErrInvalidCredentials
	}
	return &auth.PhoneLoginTarget{User: f.user, Tenant: &ent.Tenant{ID: uuid.New(), Slug: slug}, Phone: phone}, nil
}

func (f *secondFactorFake) LoginWithPhoneTOTP(_ context.Context, _ *auth.PhoneLoginTarget, code, _, _, _ string) (*auth.AuthResult, error) {
	if code != "999999" {
		return nil, auth.ErrMFACodeInvalid
	}
	return &auth.AuthResult{User: f.user, Tenant: &ent.Tenant{ID: uuid.New()}, AccessToken: "access", RefreshToken: "refresh",
		AccessTokenExpiresAt: time.Now().Add(time.Hour), RefreshTokenExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *secondFactorFake) FindRecoveryTarget(_ context.Context, identifier string) (*auth.RecoveryTarget, error) {
	if identifier != "known@example.com" {
		return nil, auth.ErrInvalidCredentials
	}
	return &auth.RecoveryTarget{User: f.user, Phone: "+254711000002"}, nil
}

func (f *secondFactorFake) SendRecoveryCode(_ context.Context, _ *auth.RecoveryTarget, _, otp string, _ time.Duration) string {
	f.sentCodes["recovery"] = otp
	return "phone"
}

func (f *secondFactorFake) IssueRecoveryResetToken(context.Context, uuid.UUID, string, string) (string, error) {
	return "reset-token", nil
}

func (f *secondFactorFake) SecuritySettings(context.Context, uuid.UUID) (*auth.SecuritySettingsView, error) {
	return &auth.SecuritySettingsView{RecoveryEmail: f.contacts["email"]}, nil
}

func (f *secondFactorFake) SendSecurityContactCode(_ context.Context, _, _ uuid.UUID, kind, _, otp string, _ time.Duration) error {
	f.sentCodes["contact:"+kind] = otp
	return nil
}

func (f *secondFactorFake) VerifySecurityProof(_ context.Context, _ uuid.UUID, method, secret string, _ bool) error {
	if method == "password" && secret == "hunter2" {
		return nil
	}
	return auth.ErrSecurityProofInvalid
}

func (f *secondFactorFake) SetRecoveryContact(_ context.Context, _ uuid.UUID, kind, value string) error {
	f.contacts[kind] = value
	return nil
}

func newSecondFactorHandler(t *testing.T) (*AuthHandler, *secondFactorFake, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	f := newSecondFactorFake()
	return &AuthHandler{service: f, logger: zap.NewNop(), redis: redis.NewClient(&redis.Options{Addr: mr.Addr()}), redisNamespace: "test"}, f, mr
}

func post(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	return phoneOTPPost(h, body)
}

// The first method that passes ends the step: after the phone code, the authenticator (or a second
// phone code) is refused on the same challenge.
func TestSecondStepFirstMethodWins(t *testing.T) {
	h, f, _ := newSecondFactorHandler(t)

	if rec := post(h.SocialMFAMethods, `{"challenge":"ok"}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"default_method":"phone"`) || strings.Contains(rec.Body.String(), "+254") {
		t.Fatalf("methods: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h.SocialMFASendCode, `{"challenge":"ok","method":"phone"}`); rec.Code != http.StatusOK {
		t.Fatalf("send: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h.SocialMFASendCode, `{"challenge":"ok","method":"email"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("email is not set up: %d", rec.Code)
	}
	if rec := post(h.SocialMFAVerify, `{"challenge":"ok","method":"phone","code":"000000"}`); rec.Code != http.StatusBadRequest || len(f.completed) != 0 {
		t.Fatalf("wrong phone code: %d %s", rec.Code, rec.Body)
	}
	rec := post(h.SocialMFAVerify, `{"challenge":"ok","method":"phone","code":"`+f.sentCodes["phone"]+`"}`)
	if rec.Code != http.StatusOK || len(f.completed) != 1 || !f.completed[0].CodeChecked {
		t.Fatalf("phone verify: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h.SocialMFAVerify, `{"challenge":"ok","method":"totp","code":"999999"}`); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "challenge_invalid") {
		t.Fatalf("second method on a used challenge: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h.SocialMFASendCode, `{"challenge":"ok","method":"phone"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("send on a used challenge: %d", rec.Code)
	}
}

// Older clients send {challenge, totp_code}; method defaults to totp.
func TestSecondStepTOTPBackwardCompatible(t *testing.T) {
	h, f, _ := newSecondFactorHandler(t)
	if rec := post(h.SocialMFAVerify, `{"challenge":"ok","totp_code":"111111"}`); rec.Code != http.StatusUnauthorized ||
		!strings.Contains(rec.Body.String(), "invalid_totp") {
		t.Fatalf("wrong totp: %d %s", rec.Code, rec.Body)
	}
	if rec := post(h.SocialMFAVerify, `{"challenge":"ok","totp_code":"999999"}`); rec.Code != http.StatusOK || f.completed[0].Method != "totp" {
		t.Fatalf("totp: %d %s", rec.Code, rec.Body)
	}
}

// Sends and attempts keep the existing caps: 5 codes per 10 minutes per account (a resend spends
// the same budget), and 5 attempts per challenge across all methods.
func TestSecondStepLimits(t *testing.T) {
	h, _, _ := newSecondFactorHandler(t)
	for i := 0; i < maxCodeSends; i++ {
		if rec := post(h.SocialMFASendCode, `{"challenge":"ok","method":"phone"}`); rec.Code != http.StatusOK {
			t.Fatalf("send %d: %d", i+1, rec.Code)
		}
	}
	if rec := post(h.SocialMFASendCode, `{"challenge":"ok","method":"phone"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the send cap: %d", rec.Code)
	}
	for i := 0; i < socialMFAMaxAttempts; i++ {
		post(h.SocialMFAVerify, `{"challenge":"ok","method":"totp","code":"000000"}`)
	}
	if rec := post(h.SocialMFAVerify, `{"challenge":"ok","method":"totp","code":"999999"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the attempt cap: %d", rec.Code)
	}
}

// Recovery never says whether the account exists; the code is checked by the shared engine.
func TestRecoveryAntiEnumeration(t *testing.T) {
	h, f, _ := newSecondFactorHandler(t)
	known := post(h.RecoveryStart, `{"identifier":"Known@example.com"}`)
	unknown := post(h.RecoveryStart, `{"identifier":"nobody@example.com"}`)
	if known.Code != http.StatusOK || known.Body.String() != unknown.Body.String() {
		t.Fatalf("answers differ: %s / %s", known.Body, unknown.Body)
	}
	if rec := post(h.RecoveryVerify, `{"identifier":"nobody@example.com","code":"123456"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown verify: %d", rec.Code)
	}
	rec := post(h.RecoveryVerify, `{"identifier":"known@example.com","code":"`+f.sentCodes["recovery"]+`"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reset_token":"reset-token"`) {
		t.Fatalf("known verify: %d %s", rec.Code, rec.Body)
	}
	// The code works once.
	if rec := post(h.RecoveryVerify, `{"identifier":"known@example.com","code":"`+f.sentCodes["recovery"]+`"}`); rec.Code == http.StatusOK {
		t.Fatal("a recovery code worked twice")
	}
	// The send cap answers the same for known and unknown identifiers.
	for i := 0; i < maxCodeSends; i++ {
		post(h.RecoveryStart, `{"identifier":"nobody@example.com"}`)
	}
	if rec := post(h.RecoveryStart, `{"identifier":"nobody@example.com"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("unknown over the cap: %d", rec.Code)
	}
}

// Phone sign-in with the authenticator: an unknown phone and a wrong code answer the same, and wrong
// codes per phone are capped.
func TestPhoneTOTPAntiEnumerationAndCap(t *testing.T) {
	h, _, _ := newSecondFactorHandler(t)
	unknown := post(h.VerifyPhoneTOTP, `{"tenant_slug":"hadia","phone":"+254711000009","totp_code":"999999"}`)
	wrong := post(h.VerifyPhoneTOTP, `{"tenant_slug":"hadia","phone":"+254711000001","totp_code":"123123"}`)
	if unknown.Code != http.StatusUnauthorized || unknown.Code != wrong.Code || unknown.Body.String() != wrong.Body.String() {
		t.Fatalf("answers differ: %d %s / %d %s", unknown.Code, unknown.Body, wrong.Code, wrong.Body)
	}
	if rec := post(h.VerifyPhoneTOTP, `{"tenant_slug":"hadia","phone":"+254711000001","totp_code":"999999","client_id":"hadia-ui"}`); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), `"access_token":"access"`) {
		t.Fatalf("good code: %d %s", rec.Code, rec.Body)
	}
	for i := 0; i < maxTOTPFailures; i++ {
		post(h.VerifyPhoneTOTP, `{"tenant_slug":"hadia","phone":"+254711000001","totp_code":"123123"}`)
	}
	if rec := post(h.VerifyPhoneTOTP, `{"tenant_slug":"hadia","phone":"+254711000001","totp_code":"999999"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the cap: %d", rec.Code)
	}
}

func authedPost(h http.HandlerFunc, userID uuid.UUID, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	claims := &token.Claims{}
	claims.Subject = userID.String()
	req = req.WithContext(authmiddleware.ContextWithClaims(req.Context(), claims))
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

// A new recovery contact needs both the code sent to it and a fresh proof of a current factor.
func TestRecoveryContactChangeRule(t *testing.T) {
	h, f, _ := newSecondFactorHandler(t)
	uid := f.user.ID
	if rec := authedPost(h.SendMySecurityContactCode, uid, `{"kind":"email","value":"New@Example.org"}`); rec.Code != http.StatusOK {
		t.Fatalf("send: %d %s", rec.Code, rec.Body)
	}
	code := f.sentCodes["contact:email"]

	if rec := authedPost(h.SetMyRecoveryEmail, uid, `{"email":"new@example.org","code":"`+code+`","proof":{"method":"password","code":"wrong"}}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad proof: %d %s", rec.Code, rec.Body)
	}
	if rec := authedPost(h.SetMyRecoveryEmail, uid, `{"email":"new@example.org","code":"000000","proof":{"method":"password","code":"hunter2"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad contact code: %d %s", rec.Code, rec.Body)
	}
	if f.contacts["email"] != "" {
		t.Fatal("stored without both proofs")
	}
	// The wrong guess above counted against the code; a fresh code is needed.
	authedPost(h.SendMySecurityContactCode, uid, `{"kind":"email","value":"new@example.org"}`)
	code = f.sentCodes["contact:email"]
	if rec := authedPost(h.SetMyRecoveryEmail, uid, `{"email":"new@example.org","code":"`+code+`","proof":{"method":"password","code":"hunter2"}}`); rec.Code != http.StatusOK {
		t.Fatalf("good change: %d %s", rec.Code, rec.Body)
	}
	if f.contacts["email"] != "new@example.org" {
		t.Fatalf("stored %q", f.contacts["email"])
	}
	// Removing needs the proof but no contact code.
	if rec := authedPost(h.SetMyRecoveryEmail, uid, `{"email":"","proof":{"method":"password","code":"hunter2"}}`); rec.Code != http.StatusOK || f.contacts["email"] != "" {
		t.Fatalf("remove: %d", rec.Code)
	}
	// Wrong proofs are capped per account.
	for i := 0; i < maxTOTPFailures; i++ {
		authedPost(h.SetMyRecoveryEmail, uid, `{"email":"","proof":{"method":"password","code":"nope"}}`)
	}
	if rec := authedPost(h.SetMyRecoveryEmail, uid, `{"email":"","proof":{"method":"password","code":"hunter2"}}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the proof cap: %d", rec.Code)
	}
}
