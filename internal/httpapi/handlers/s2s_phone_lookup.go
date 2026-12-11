package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/nyaruka/phonenumbers"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/services/auth"
)

// lookupDefaultRegion reads a national number ("0712...") as Kenyan, the platform's home market.
const lookupDefaultRegion = "KE"

// normalizeLookupPhone turns "+254712...", "254712..." or "0712..." into E.164. It accepts what
// validateAndNormalizePhone accepts (an international number) and, for this lookup only, an
// international number missing its "+" and a Kenyan national number: a WhatsApp sender id arrives
// without the "+".
func normalizeLookupPhone(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("phone is required")
	}
	if p, err := validateAndNormalizePhone(raw); err == nil {
		return p, nil
	}
	if !strings.HasPrefix(raw, "+") {
		if p, err := validateAndNormalizePhone("+" + raw); err == nil && !strings.HasPrefix(raw, "0") {
			return p, nil
		}
	}
	num, err := phonenumbers.Parse(raw, lookupDefaultRegion)
	if err != nil || !phonenumbers.IsValidNumber(num) {
		return "", errors.New("not a valid phone number")
	}
	return phonenumbers.Format(num, phonenumbers.E164), nil
}

// S2SUserByPhone answers which user holds a phone VERIFIED, and that user's active memberships,
// for platform services (marketflow-api's WhatsApp worker decides whether a sender on the platform
// number is a known user). An unverified phone never matches. Internal service key only.
// GET /api/v1/s2s/users/by-phone?phone=+254712345678
func (h *AuthHandler) S2SUserByPhone(w http.ResponseWriter, r *http.Request) {
	phone, err := normalizeLookupPhone(r.URL.Query().Get("phone"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_phone", err.Error(), nil)
		return
	}
	u, err := h.service.LookupVerifiedPhone(r.Context(), phone)
	if errors.Is(err, auth.ErrPhoneNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "no user has this phone verified", nil)
		return
	}
	if err != nil {
		h.logger.Error("s2s phone lookup failed", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "lookup_failed", "phone lookup failed", nil)
		return
	}
	writeJSON(w, http.StatusOK, u)
}

// S2SUserVerifiedPhone answers the verified phone of one user, for a platform service that must
// send that person a one-time code (marketflow-api's boost confirmation). 404 when the user holds
// no verified phone or cannot sign in. Internal service key only.
// GET /api/v1/s2s/users/{user_id}/phone
func (h *AuthHandler) S2SUserVerifiedPhone(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user_id", "user_id must be a UUID", nil)
		return
	}
	phone, err := h.service.VerifiedPhoneOf(r.Context(), userID)
	if errors.Is(err, auth.ErrPhoneNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "this user has no verified phone", nil)
		return
	}
	if err != nil {
		h.logger.Error("s2s user phone failed", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "lookup_failed", "phone lookup failed", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user_id": userID, "phone": phone, "phone_verified": true})
}

// S2SRecordProvenPhone records a phone that a platform service has just proven with its own code
// (Hadia's alerts number, 11 December 2026), on the user it belongs to. Without it a number proven
// in Hadia stayed unknown here, so signing in with it made a second account (an owner lost sight
// of her registry). The rules are the account Security tab's: verified on this user, primary when
// they have none, an unproven row elsewhere taken over, a number another account proved refused
// with 409. Internal service key only.
// POST /api/v1/s2s/users/{user_id}/phones/proven {"phone": "+2547...", "proven_by": "hadia"}
func (h *AuthHandler) S2SRecordProvenPhone(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user_id", "user_id must be a UUID", nil)
		return
	}
	var req struct {
		Phone    string `json:"phone"`
		ProvenBy string `json:"proven_by"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body", nil)
		return
	}
	phone, err := normalizeLookupPhone(req.Phone)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_phone", err.Error(), nil)
		return
	}
	// A missing user would otherwise fail the phone row's foreign key and read as "taken".
	if u, uerr := h.service.GetUser(r.Context(), userID); uerr != nil || u == nil {
		writeError(w, http.StatusNotFound, "not_found", "user not found", nil)
		return
	}
	err = h.service.VerifyAndSetUserPhone(r.Context(), userID, phone)
	switch {
	case errors.Is(err, auth.ErrPhoneAlreadyExists):
		writeError(w, http.StatusConflict, "phone_taken", "another account has proven this number", nil)
		return
	case err != nil:
		h.logger.Error("s2s proven phone not recorded", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "record_failed", "phone not recorded", nil)
		return
	}
	h.logger.Info("s2s proven phone recorded", zap.String("user_id", userID.String()),
		zap.String("proven_by", strings.TrimSpace(req.ProvenBy)))
	writeJSON(w, http.StatusOK, map[string]any{"user_id": userID, "phone_verified": true})
}
