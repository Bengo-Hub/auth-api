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
	"github.com/bengobox/auth-api/internal/services/auth"
)

// phoneSignupFakeService answers the phone code calls: tenant "open" admits unknown phones
// (phone self-signup on), tenant "closed" refuses them like any miss.
type phoneSignupFakeService struct {
	AuthService
	sent      []*auth.PhoneLoginTarget
	logins    []*auth.PhoneLoginTarget
	perMinute int
}

var openTenant = uuid.New()

func (f *phoneSignupFakeService) FindPhoneLoginTarget(_ context.Context, slug, phone string) (*auth.PhoneLoginTarget, error) {
	if slug == "member" {
		return &auth.PhoneLoginTarget{User: &ent.User{ID: uuid.New()}, Tenant: &ent.Tenant{ID: uuid.New(), Slug: slug}, Phone: phone}, nil
	}
	if slug != "open" {
		return nil, auth.ErrInvalidCredentials
	}
	return &auth.PhoneLoginTarget{Tenant: &ent.Tenant{ID: openTenant, Slug: slug}, Phone: phone,
		Signup: &auth.PhoneSignupPolicy{Role: "customer", Services: []string{"hadia"}, PerMinute: f.perMinute}}, nil
}

func (f *phoneSignupFakeService) SendPhoneOTP(_ context.Context, t *auth.PhoneLoginTarget, _ string, _ time.Duration, _ string) {
	f.sent = append(f.sent, t)
}

func (f *phoneSignupFakeService) LoginWithPhoneOTP(_ context.Context, t *auth.PhoneLoginTarget, _, _, _ string) (*auth.AuthResult, error) {
	f.logins = append(f.logins, t)
	return &auth.AuthResult{User: &ent.User{ID: uuid.New()}, Tenant: t.Tenant, AccessToken: "access", RefreshToken: "refresh",
		AccessTokenExpiresAt: time.Now().Add(time.Hour), RefreshTokenExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *phoneSignupFakeService) IsMFAEnabled(context.Context, uuid.UUID) (bool, error) {
	panic("a phone code sign-in never asks for the authenticator code")
}

func phoneOTPPost(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	return rec
}

func TestPhoneSelfSignupHandlers(t *testing.T) {
	mr := miniredis.RunT(t)
	svc := &phoneSignupFakeService{perMinute: 100}
	h := &AuthHandler{service: svc, logger: zap.NewNop(), redis: redis.NewClient(&redis.Options{Addr: mr.Addr()}), redisNamespace: "test"}

	open := phoneOTPPost(h.RequestPhoneOTP, `{"tenant_slug":"open","phone":"+254711000001"}`)
	closed := phoneOTPPost(h.RequestPhoneOTP, `{"tenant_slug":"closed","phone":"+254711000001"}`)
	if open.Code != http.StatusOK || closed.Code != http.StatusOK || open.Body.String() != closed.Body.String() {
		t.Fatalf("answers differ: %d %s / %d %s", open.Code, open.Body, closed.Code, closed.Body)
	}
	if len(svc.sent) != 1 {
		t.Fatalf("codes sent = %d, want 1 (only the opted-in tenant)", len(svc.sent))
	}

	t.Run("verify signs the new phone up and returns tokens", func(t *testing.T) {
		code := "123456"
		_ = h.redis.Set(context.Background(), h.phoneOTPKey("open", "+254711000009"), hashOTP(code), time.Minute).Err()
		rec := phoneOTPPost(h.VerifyPhoneOTP, `{"tenant_slug":"open","phone":"+254711000009","code":"123456","client_id":"hadia-ui"}`)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"access_token":"access"`) {
			t.Fatalf("verify: %d %s", rec.Code, rec.Body)
		}
		if len(svc.logins) != 1 || svc.logins[0].Signup == nil {
			t.Fatal("login did not get the signup target")
		}
	})

	// Owner decision 2026-12-03: the phone code is the second factor, so a member (who may have an
	// authenticator app) gets tokens straight away and the handler never checks for one.
	t.Run("member verify returns tokens without an authenticator step", func(t *testing.T) {
		_ = h.redis.Set(context.Background(), h.phoneOTPKey("member", "+254711000012"), hashOTP("333333"), time.Minute).Err()
		rec := phoneOTPPost(h.VerifyPhoneOTP, `{"tenant_slug":"member","phone":"+254711000012","code":"333333","client_id":"hadia-ui"}`)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "mfa_required") {
			t.Fatalf("member verify: %d %s", rec.Code, rec.Body)
		}
		svc.logins = svc.logins[:1]
	})

	t.Run("wrong code never reaches signup", func(t *testing.T) {
		_ = h.redis.Set(context.Background(), h.phoneOTPKey("open", "+254711000010"), hashOTP("111111"), time.Minute).Err()
		rec := phoneOTPPost(h.VerifyPhoneOTP, `{"tenant_slug":"open","phone":"+254711000010","code":"222222"}`)
		if rec.Code == http.StatusOK || len(svc.logins) != 1 {
			t.Fatalf("wrong code: %d, logins %d", rec.Code, len(svc.logins))
		}
	})

	t.Run("send rate limit is unchanged for signups", func(t *testing.T) {
		body := `{"tenant_slug":"open","phone":"+254711000011"}`
		for i := 0; i < maxCodeSends; i++ {
			if rec := phoneOTPPost(h.RequestPhoneOTP, body); rec.Code != http.StatusOK {
				t.Fatalf("send %d: %d", i+1, rec.Code)
			}
		}
		if rec := phoneOTPPost(h.RequestPhoneOTP, body); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("over the cap: %d, want 429", rec.Code)
		}
	})
}

// Review M2: signup codes have a per-tenant budget per minute and fail closed when Redis cannot
// count; member sign-in codes are unchanged. Every answer stays the same.
func TestPhoneSignupBudgetAndFailClosed(t *testing.T) {
	mr := miniredis.RunT(t)
	svc := &phoneSignupFakeService{perMinute: 2}
	h := &AuthHandler{service: svc, logger: zap.NewNop(), redis: redis.NewClient(&redis.Options{Addr: mr.Addr()}), redisNamespace: "test"}
	for i, p := range []string{"+254711000021", "+254711000022", "+254711000023"} {
		rec := phoneOTPPost(h.RequestPhoneOTP, `{"tenant_slug":"open","phone":"`+p+`"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, rec.Code)
		}
	}
	if len(svc.sent) != 2 {
		t.Fatalf("sent %d signup codes, want the budget of 2", len(svc.sent))
	}

	mr.Close() // Redis away
	before := len(svc.sent)
	if rec := phoneOTPPost(h.RequestPhoneOTP, `{"tenant_slug":"open","phone":"+254711000024"}`); rec.Code != http.StatusOK {
		t.Fatalf("signup with redis down: %d", rec.Code)
	}
	if len(svc.sent) != before {
		t.Fatal("a signup code was sent without the rate store")
	}
	// A member sign-in goes on to the send step as before (the code store then answers 503).
	if rec := phoneOTPPost(h.RequestPhoneOTP, `{"tenant_slug":"member","phone":"+254711000025"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("member with redis down: %d", rec.Code)
	}
}
