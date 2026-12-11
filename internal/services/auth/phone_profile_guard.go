package auth

import (
	"context"
	"errors"
	"strings"

	entsql "entgo.io/ent/dialect/sql"
	"github.com/google/uuid"
	"github.com/nyaruka/phonenumbers"

	"github.com/bengobox/auth-api/internal/ent/user"
)

// ErrPhoneOnMemberProfile refuses a phone self-signup whose number an existing account lists in its
// profile: the caller has an account and must sign in with it.
var ErrPhoneOnMemberProfile = errors.New("phone is listed on an existing member's profile")

// profilePhoneRegion reads a profile phone typed without a country code as Kenyan.
const profilePhoneRegion = "KE"

// memberListsPhone reports whether an account that can sign in has this E.164 number in its
// profile phone, however it was typed ("0712...", "254712...", "+254 712 ..."). A phone names one
// person (owner, 11 December 2026), so any such account counts, in this tenant or another. The
// profile phone is free text, so the candidates are found by their last nine digits and then
// compared exactly.
func (s *Service) memberListsPhone(ctx context.Context, _ uuid.UUID, e164 string) (bool, error) {
	digits := strings.TrimPrefix(e164, "+")
	if len(digits) < 9 {
		return false, nil
	}
	tail := digits[len(digits)-9:]
	users, err := s.entClient.User.Query().
		Where(func(sel *entsql.Selector) {
			sel.Where(entsql.P(func(b *entsql.Builder) {
				b.WriteString("regexp_replace(COALESCE(" + sel.C(user.FieldProfile) + "->>'phone', ''), '[^0-9]', '', 'g') LIKE ").
					Arg("%" + tail)
			}))
		}).
		Limit(20).
		All(ctx)
	if err != nil {
		return false, err
	}
	for _, u := range users {
		if !UserCanSignIn(u.Status) {
			continue
		}
		raw, _ := u.Profile["phone"].(string)
		if samePhone(raw, e164) {
			return true, nil
		}
	}
	return false, nil
}

// samePhone reports whether a free-text profile phone is the E.164 number.
func samePhone(raw, e164 string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if !strings.HasPrefix(raw, "+") && !strings.HasPrefix(raw, "0") {
		raw = "+" + raw
	}
	num, err := phonenumbers.Parse(raw, profilePhoneRegion)
	if err != nil {
		return false
	}
	return phonenumbers.Format(num, phonenumbers.E164) == e164
}
