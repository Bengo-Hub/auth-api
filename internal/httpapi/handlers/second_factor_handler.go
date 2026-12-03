package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"go.uber.org/zap"

	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/services/auth"
)

// HTTP side of the shared second-factor engine (services/auth/second_factor.go). Every code here
// goes through the one code engine: SHA-256 hash in Redis, phoneOTPTTL expiry, checkCode with its
// attempt cap, and codeSendAllowed (5 sends per 10 minutes) per account or identifier. A resend
// spends the same budget as the first send.

func (h *AuthHandler) socialMFAUsedKey(nonce string) string {
	return h.redisNamespace + ":social_mfa_used:" + nonce
}

// mfaChallengeCodeKey stores the code sent for one method of one pending challenge.
func (h *AuthHandler) mfaChallengeCodeKey(nonce, method string) string {
	return h.redisNamespace + ":mfa_challenge:code:" + nonce + ":" + method
}

func (h *AuthHandler) codesConfigured(w http.ResponseWriter) bool {
	if h.redis == nil || h.redisNamespace == "" {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "codes are not configured", nil)
		return false
	}
	return true
}

// SocialMFAMethods lists the methods a pending challenge may be completed with, the default first.
// POST /api/v1/auth/oauth/mfa/methods {challenge}
func (h *AuthHandler) SocialMFAMethods(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Challenge) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge is required", nil)
		return
	}
	ch, err := h.service.SecondFactorChallengeInfo(r.Context(), req.Challenge)
	if err != nil {
		writeError(w, http.StatusBadRequest, "challenge_invalid", "this sign-in has expired, start again", nil)
		return
	}
	methods := ch.Methods
	if methods == nil {
		methods = []auth.SecondFactorMethod{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"default_method": ch.DefaultMethod,
		"methods":        methods,
		"code_ttl":       int(phoneOTPTTL.Seconds()),
	})
}

// SocialMFASendCode sends a code for the email or phone method of a pending challenge (also the
// resend). POST /api/v1/auth/oauth/mfa/send {challenge, method}
func (h *AuthHandler) SocialMFASendCode(w http.ResponseWriter, r *http.Request) {
	if !h.codesConfigured(w) {
		return
	}
	var req struct {
		Challenge string `json:"challenge"`
		Method    string `json:"method"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Challenge) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "challenge and method are required", nil)
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != auth.MFAMethodEmail && method != auth.MFAMethodPhone {
		writeError(w, http.StatusBadRequest, "invalid_method", "method must be email or phone", nil)
		return
	}
	ch, err := h.service.SecondFactorChallengeInfo(r.Context(), req.Challenge)
	if err != nil {
		writeError(w, http.StatusBadRequest, "challenge_invalid", "this sign-in has expired, start again", nil)
		return
	}
	if n, _ := h.redis.Exists(r.Context(), h.socialMFAUsedKey(ch.Nonce)).Result(); n > 0 {
		writeError(w, http.StatusBadRequest, "challenge_invalid", "this sign-in has already been used, start again", nil)
		return
	}
	allowed, rateErr := h.codeSendAllowed(r.Context(), h.redisNamespace+":mfa_challenge:rate:"+ch.User.ID.String())
	if !allowed || rateErr != nil {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many codes requested. Please try again later.", nil)
		return
	}
	otp, err := generateOTP()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to generate code", nil)
		return
	}
	key := h.mfaChallengeCodeKey(ch.Nonce, method)
	if err := h.redis.Set(r.Context(), key, hashOTP(otp), phoneOTPTTL).Err(); err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "could not store the code", nil)
		return
	}
	if err := h.service.SendSecondFactorCode(r.Context(), ch, method, otp, phoneOTPTTL); err != nil {
		_ = h.redis.Del(r.Context(), key).Err()
		writeError(w, http.StatusBadRequest, "method_unavailable", "this method is not set up on the account", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true, "expires_in": int(phoneOTPTTL.Seconds())})
}

// ── Phone sign-in with the authenticator ──

func (h *AuthHandler) phoneTOTPFailKey(tenantSlug, phone string) string {
	return h.redisNamespace + ":phone_totp:fail:" + strings.ToLower(strings.TrimSpace(tenantSlug)) + ":" + phone
}

// VerifyPhoneTOTP signs a member in by phone with the authenticator code, for when the WhatsApp code
// did not arrive. Every failure answers the same (unknown phone, no authenticator, wrong code), and
// wrong codes per phone are capped like the password step's. The route carries the sensitive IP
// limit.
// POST /api/v1/auth/phone/totp/verify {tenant_slug, phone, totp_code, client_id}
func (h *AuthHandler) VerifyPhoneTOTP(w http.ResponseWriter, r *http.Request) {
	if !h.codesConfigured(w) {
		return
	}
	var req struct {
		TenantSlug string `json:"tenant_slug"`
		Phone      string `json:"phone"`
		TOTPCode   string `json:"totp_code"`
		ClientID   string `json:"client_id"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.TenantSlug) == "" || strings.TrimSpace(req.TOTPCode) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "tenant_slug, phone and totp_code are required", nil)
		return
	}
	phone, err := validateAndNormalizePhone(strings.TrimSpace(req.Phone))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_phone", "Enter the phone number with its country code.", nil)
		return
	}
	failKey := h.phoneTOTPFailKey(req.TenantSlug, phone)
	if n, _ := h.redis.Get(r.Context(), failKey).Int(); n >= maxTOTPFailures {
		writeError(w, http.StatusTooManyRequests, "too_many_attempts", "Too many wrong codes. Wait a few minutes and try again.", nil)
		return
	}
	fail := func() {
		pipe := h.redis.TxPipeline()
		pipe.Incr(r.Context(), failKey)
		pipe.Expire(r.Context(), failKey, totpFailureWindow)
		_, _ = pipe.Exec(r.Context())
		writeError(w, http.StatusUnauthorized, "invalid_totp", "The code is incorrect.", nil)
	}
	target, err := h.service.FindPhoneLoginTarget(r.Context(), req.TenantSlug, phone)
	if err != nil {
		fail()
		return
	}
	result, err := h.service.LoginWithPhoneTOTP(r.Context(), target, req.TOTPCode, req.ClientID, clientIP(r), userAgent(r))
	if err != nil {
		if errors.Is(err, auth.ErrMFACodeInvalid) {
			fail()
			return
		}
		h.handleError(w, r, err)
		return
	}
	_ = h.redis.Del(r.Context(), failKey).Err()
	writeJSON(w, http.StatusOK, browserAuthBody(r, h.cookieOnlyOrigins, h.toAuthResponse(result)))
}

// ── Recovery ──

// recoveryIdentifier normalises an email or phone identifier; ok is false when it is neither.
func recoveryIdentifier(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "@") {
		e := normalizeSignupEmail(raw)
		return e, e != ""
	}
	p, err := validateAndNormalizePhone(raw)
	return p, err == nil
}

func (h *AuthHandler) recoveryCodeKey(identifier string) string {
	return h.redisNamespace + ":recovery:code:" + identifier
}

// RecoveryStart sends a code to the verified recovery email or phone of the account named by
// identifier (its sign-in email or a verified phone). The answer never says whether the account
// exists or has recovery contacts.
// POST /api/v1/auth/recovery/start {identifier, channel?}
func (h *AuthHandler) RecoveryStart(w http.ResponseWriter, r *http.Request) {
	if !h.codesConfigured(w) {
		return
	}
	var req struct {
		Identifier string `json:"identifier"`
		Channel    string `json:"channel"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "identifier is required", nil)
		return
	}
	identifier, ok := recoveryIdentifier(req.Identifier)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_identifier", "Enter your email address or phone number with its country code.", nil)
		return
	}
	// Counted before the lookup, so the cap answers the same for every identifier.
	if allowed, _ := h.codeSendAllowed(r.Context(), h.recoveryCodeKey(identifier)+":rate"); !allowed {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many codes requested. Please try again later.", nil)
		return
	}
	accepted := map[string]any{"sent": true, "expires_in": int(phoneOTPTTL.Seconds())}
	target, err := h.service.FindRecoveryTarget(r.Context(), identifier)
	if err != nil {
		writeJSON(w, http.StatusOK, accepted)
		return
	}
	otp, err := generateOTP()
	if err != nil {
		writeJSON(w, http.StatusOK, accepted)
		return
	}
	if err := h.redis.Set(r.Context(), h.recoveryCodeKey(identifier), hashOTP(otp), phoneOTPTTL).Err(); err != nil {
		h.logger.Error("recovery code not stored", zap.Error(err))
		writeJSON(w, http.StatusOK, accepted)
		return
	}
	h.service.SendRecoveryCode(r.Context(), target, strings.ToLower(strings.TrimSpace(req.Channel)), otp, phoneOTPTTL)
	writeJSON(w, http.StatusOK, accepted)
}

// RecoveryVerify checks a recovery code. With {identifier, code} it returns a password reset token
// for the usual reset page. With {challenge, method, code} it completes a pending second step with
// a code sent to a recovery contact (the same as /auth/oauth/mfa/verify).
// POST /api/v1/auth/recovery/verify
func (h *AuthHandler) RecoveryVerify(w http.ResponseWriter, r *http.Request) {
	if !h.codesConfigured(w) {
		return
	}
	var req struct {
		Identifier string `json:"identifier"`
		Code       string `json:"code"`
		Challenge  string `json:"challenge"`
		Method     string `json:"method"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Code) == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "code is required", nil)
		return
	}
	if strings.TrimSpace(req.Challenge) != "" {
		h.verifySecondFactor(w, r, req.Challenge, req.Method, strings.TrimSpace(req.Code))
		return
	}
	identifier, ok := recoveryIdentifier(req.Identifier)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_identifier", "Enter your email address or phone number with its country code.", nil)
		return
	}
	if res := h.checkCode(r.Context(), h.recoveryCodeKey(identifier), strings.TrimSpace(req.Code)); res != codeOK {
		writeCodeError(w, res, "code")
		return
	}
	target, err := h.service.FindRecoveryTarget(r.Context(), identifier)
	if err != nil {
		writeCodeError(w, codeExpired, "code")
		return
	}
	token, err := h.service.IssueRecoveryResetToken(r.Context(), target.User.ID, clientIP(r), userAgent(r))
	if err != nil {
		h.logger.Error("recovery reset token", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not continue, try again", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reset_token": token})
}

// ── Security settings (/auth/me/security) ──

func (h *AuthHandler) securityProofKey(userID uuid.UUID, method string) string {
	return h.redisNamespace + ":security:proof:" + userID.String() + ":" + method
}

func (h *AuthHandler) securityContactKey(userID uuid.UUID, kind, value string) string {
	return h.redisNamespace + ":security:contact:" + userID.String() + ":" + kind + ":" + value
}

func (h *AuthHandler) securitySendRateKey(userID uuid.UUID) string {
	return h.redisNamespace + ":security:rate:" + userID.String()
}

func (h *AuthHandler) securityProofFailKey(userID uuid.UUID) string {
	return h.redisNamespace + ":security:proof_fail:" + userID.String()
}

func sessionTenantID(r *http.Request) uuid.UUID {
	if claims, ok := authmiddleware.ClaimsFromContext(r.Context()); ok && claims != nil {
		if id, err := uuid.Parse(claims.TenantID); err == nil {
			return id
		}
	}
	return uuid.Nil
}

// GetMySecurity returns the signed-in person's security settings.
// GET /api/v1/auth/me/security
func (h *AuthHandler) GetMySecurity(w http.ResponseWriter, r *http.Request) {
	userID, ok := h.myUserID(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	view, err := h.service.SecuritySettings(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "could not load security settings", nil)
		return
	}
	if view.Methods == nil {
		view.Methods = []auth.SecondFactorMethod{}
	}
	if view.ProofMethods == nil {
		view.ProofMethods = []auth.SecondFactorMethod{}
	}
	writeJSON(w, http.StatusOK, view)
}

// sendSecurityCode stores a code at key and hands it to send; it spends the person's security send
// budget.
func (h *AuthHandler) sendSecurityCode(w http.ResponseWriter, r *http.Request, userID uuid.UUID, key string, send func(otp string) error) {
	allowed, rateErr := h.codeSendAllowed(r.Context(), h.securitySendRateKey(userID))
	if !allowed || rateErr != nil {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many codes requested. Please try again later.", nil)
		return
	}
	otp, err := generateOTP()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to generate code", nil)
		return
	}
	if err := h.redis.Set(r.Context(), key, hashOTP(otp), phoneOTPTTL).Err(); err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "could not store the code", nil)
		return
	}
	if err := send(otp); err != nil {
		_ = h.redis.Del(r.Context(), key).Err()
		writeError(w, http.StatusBadRequest, "method_unavailable", "this method is not set up on the account", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sent": true, "expires_in": int(phoneOTPTTL.Seconds())})
}

// SendMySecurityProofCode sends a code to a current contact, to prove a change with it.
// POST /api/v1/auth/me/security/proof/send-code {method: email|phone}
func (h *AuthHandler) SendMySecurityProofCode(w http.ResponseWriter, r *http.Request) {
	if !h.codesConfigured(w) {
		return
	}
	userID, ok := h.myUserID(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	var req struct {
		Method string `json:"method"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != auth.MFAMethodEmail && method != auth.MFAMethodPhone {
		writeError(w, http.StatusBadRequest, "invalid_method", "method must be email or phone", nil)
		return
	}
	h.sendSecurityCode(w, r, userID, h.securityProofKey(userID, method), func(otp string) error {
		return h.service.SendSecurityProofCode(r.Context(), userID, sessionTenantID(r), method, otp, phoneOTPTTL)
	})
}

// normaliseContact validates a new recovery contact; kind is email or phone.
func normaliseContact(kind, raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	switch kind {
	case auth.MFAMethodEmail:
		e := normalizeSignupEmail(raw)
		return e, e != "" && strings.Contains(e, "@")
	case auth.MFAMethodPhone:
		p, err := validateAndNormalizePhone(raw)
		return p, err == nil
	}
	return "", false
}

// SendMySecurityContactCode sends a code to a new recovery email or phone.
// POST /api/v1/auth/me/security/contact/send-code {kind: email|phone, value}
func (h *AuthHandler) SendMySecurityContactCode(w http.ResponseWriter, r *http.Request) {
	if !h.codesConfigured(w) {
		return
	}
	userID, ok := h.myUserID(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	var req struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	value, ok := normaliseContact(kind, req.Value)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_contact", "Enter a valid email address, or a phone number with its country code.", nil)
		return
	}
	h.sendSecurityCode(w, r, userID, h.securityContactKey(userID, kind, value), func(otp string) error {
		return h.service.SendSecurityContactCode(r.Context(), userID, sessionTenantID(r), kind, value, otp, phoneOTPTTL)
	})
}

type securityProof struct {
	Method string `json:"method"`
	// Code is the password, the authenticator code, or the code sent by proof/send-code.
	Code string `json:"code"`
}

// checkSecurityProof verifies the proof of a current factor and writes the error answer when it
// fails. Wrong proofs per account are capped like the password step's authenticator codes.
func (h *AuthHandler) checkSecurityProof(w http.ResponseWriter, r *http.Request, userID uuid.UUID, p securityProof) bool {
	method := strings.ToLower(strings.TrimSpace(p.Method))
	failKey := h.securityProofFailKey(userID)
	if n, _ := h.redis.Get(r.Context(), failKey).Int(); n >= maxTOTPFailures {
		writeError(w, http.StatusTooManyRequests, "too_many_attempts", "Too many wrong attempts. Wait a few minutes and try again.", nil)
		return false
	}
	checked := false
	if method == auth.MFAMethodEmail || method == auth.MFAMethodPhone {
		if res := h.checkCode(r.Context(), h.securityProofKey(userID, method), strings.TrimSpace(p.Code)); res != codeOK {
			writeCodeError(w, res, "proof")
			return false
		}
		checked = true
	}
	if err := h.service.VerifySecurityProof(r.Context(), userID, method, p.Code, checked); err != nil {
		pipe := h.redis.TxPipeline()
		pipe.Incr(r.Context(), failKey)
		pipe.Expire(r.Context(), failKey, totpFailureWindow)
		_, _ = pipe.Exec(r.Context())
		writeError(w, http.StatusUnauthorized, "proof_invalid", "Confirm with your password, authenticator code or a code we send you.", nil)
		return false
	}
	_ = h.redis.Del(r.Context(), failKey).Err()
	return true
}

// SetMyRecoveryContact sets, changes or removes the recovery email or phone. A new contact needs
// the code sent to it; every change needs a fresh proof of one current factor. The old contacts
// are told.
// POST /api/v1/auth/me/security/recovery-email {email, code, proof: {method, code}}
// POST /api/v1/auth/me/security/recovery-phone {phone, code, proof: {method, code}}
func (h *AuthHandler) setMyRecoveryContact(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !h.codesConfigured(w) {
			return
		}
		userID, ok := h.myUserID(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
			return
		}
		var req struct {
			Email string        `json:"email"`
			Phone string        `json:"phone"`
			Code  string        `json:"code"`
			Proof securityProof `json:"proof"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
			return
		}
		raw := req.Email
		if kind == auth.MFAMethodPhone {
			raw = req.Phone
		}
		value := ""
		if strings.TrimSpace(raw) != "" {
			v, ok := normaliseContact(kind, raw)
			if !ok {
				writeError(w, http.StatusBadRequest, "invalid_contact", "Enter a valid email address, or a phone number with its country code.", nil)
				return
			}
			value = v
			if strings.TrimSpace(req.Code) == "" {
				writeError(w, http.StatusBadRequest, "invalid_request", "the code sent to the new contact is required", nil)
				return
			}
		}
		if !h.checkSecurityProof(w, r, userID, req.Proof) {
			return
		}
		if value != "" {
			if res := h.checkCode(r.Context(), h.securityContactKey(userID, kind, value), strings.TrimSpace(req.Code)); res != codeOK {
				writeCodeError(w, res, "code")
				return
			}
		}
		if err := h.service.SetRecoveryContact(r.Context(), userID, kind, value); err != nil {
			h.logger.Error("set recovery contact", zap.Error(err))
			writeError(w, http.StatusInternalServerError, "server_error", "could not save the change", nil)
			return
		}
		invalidateMeCacheKeys(r.Context(), h.redis, h.redisNamespace, userID)
		h.GetMySecurity(w, r)
	}
}

// SetMyRecoveryEmail is setMyRecoveryContact for the email.
func (h *AuthHandler) SetMyRecoveryEmail(w http.ResponseWriter, r *http.Request) {
	h.setMyRecoveryContact(auth.MFAMethodEmail)(w, r)
}

// SetMyRecoveryPhone is setMyRecoveryContact for the phone.
func (h *AuthHandler) SetMyRecoveryPhone(w http.ResponseWriter, r *http.Request) {
	h.setMyRecoveryContact(auth.MFAMethodPhone)(w, r)
}

// SetMyDefaultMFAMethod picks the default second-factor method (it must be set up), after a fresh
// proof of one current factor. The old contacts are told.
// POST /api/v1/auth/me/security/default-method {method, proof: {method, code}}
func (h *AuthHandler) SetMyDefaultMFAMethod(w http.ResponseWriter, r *http.Request) {
	if !h.codesConfigured(w) {
		return
	}
	userID, ok := h.myUserID(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth context", nil)
		return
	}
	var req struct {
		Method string        `json:"method"`
		Proof  securityProof `json:"proof"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload", nil)
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != auth.MFAMethodTOTP && method != auth.MFAMethodEmail && method != auth.MFAMethodPhone {
		writeError(w, http.StatusBadRequest, "invalid_method", "method must be totp, email or phone", nil)
		return
	}
	if !h.checkSecurityProof(w, r, userID, req.Proof) {
		return
	}
	if err := h.service.SetDefaultMFAMethod(r.Context(), userID, method); err != nil {
		if errors.Is(err, auth.ErrMFAMethodUnavailable) {
			writeError(w, http.StatusBadRequest, "method_unavailable", "Set up this method before making it the default.", nil)
			return
		}
		h.logger.Error("set default mfa method", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not save the change", nil)
		return
	}
	h.GetMySecurity(w, r)
}
