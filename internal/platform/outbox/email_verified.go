package outbox

import (
	"context"

	"github.com/google/uuid"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/hook"
	"github.com/bengobox/auth-api/internal/ent/user"
)

// Whether an account's email is verified is auth-api's to say, and every service that keeps a
// copy of the account (notifications gates staff email on it) must hear each change. Twice it did
// not: events written without the flag (a Google sign-up's created event, the admin user edit's
// updated event) were read downstream as "unverified", and a Google sign-in that confirmed an
// existing account's email wrote no event at all. On 12 Dec 2026 notifications still held a
// verified owner as unverified and her Jamhuri greeting was not sent. Two rules close this for
// every code path, present and future:
//   - withEmailVerified: every auth.user created and updated event carries the stored flag.
//   - EmailVerifiedHook: any change of the flag queues auth.user.updated, in the same
//     transaction as the change.

// withEmailVerified adds the account's stored email_verified to a created or updated member event
// that does not say. The read goes through the caller's client, so inside a transaction it sees
// the change being made.
func withEmailVerified(ctx context.Context, client *ent.Client, aggregateType string, userID uuid.UUID, eventType string, data map[string]any) map[string]any {
	if aggregateType != "auth.user" || (eventType != "created" && eventType != "updated") {
		return data
	}
	if _, set := data["email_verified"]; set {
		return data
	}
	u, err := client.User.Query().Where(user.ID(userID)).Select(user.FieldEmailVerified).Only(ctx)
	if err != nil {
		return data // unknown: say nothing rather than something wrong
	}
	out := make(map[string]any, len(data)+1)
	for k, v := range data {
		out[k] = v
	}
	out["email_verified"] = u.EmailVerified
	return out
}

// UserSnapshot is an auth.user.updated payload with every field a consumer copies (email, name,
// phone, status, email_verified), so applying it never blanks a field the event left out.
func UserSnapshot(u *ent.User) map[string]any {
	fullName, _ := u.Profile["name"].(string)
	phone, _ := u.Profile["phone"].(string)
	return map[string]any{
		"user_id":        u.ID.String(),
		"tenant_id":      u.PrimaryTenantID,
		"email":          u.Email,
		"full_name":      fullName,
		"phone":          phone,
		"status":         u.Status,
		"email_verified": u.EmailVerified,
	}
}

// EmailVerifiedHook queues auth.user.updated whenever a save changes an account's email_verified,
// whichever code made the save. Register it on the User client (client.User.Use); transactions
// opened from that client run it too, and the event commits or rolls back with the change.
// Other entities' saves pass straight through, so a registration on the whole client (client.Use)
// cannot break them: on 13 Dec 2026 it did, and every session revoke and OAuth code exchange
// failed with "unexpected mutation type".
func EmailVerifiedHook() ent.Hook {
	isUser := func(_ context.Context, m ent.Mutation) bool { return m.Type() == ent.TypeUser }
	return hook.On(hook.If(func(next ent.Mutator) ent.Mutator {
		return hook.UserFunc(func(ctx context.Context, m *ent.UserMutation) (ent.Value, error) {
			want, set := m.EmailVerified()
			if !set {
				return next.Mutate(ctx, m)
			}
			ids, err := m.IDs(ctx)
			if err != nil {
				return nil, err
			}
			client := m.Client()
			before := map[uuid.UUID]bool{}
			if len(ids) > 0 {
				rows, err := client.User.Query().Where(user.IDIn(ids...)).Select(user.FieldID, user.FieldEmailVerified).All(ctx)
				if err != nil {
					return nil, err
				}
				for _, r := range rows {
					before[r.ID] = r.EmailVerified
				}
			}
			v, err := next.Mutate(ctx, m)
			if err != nil {
				return v, err
			}
			for id, was := range before {
				if was == want {
					continue
				}
				u, err := client.User.Get(ctx, id)
				if err != nil {
					return v, err
				}
				tenantID, _ := uuid.Parse(u.PrimaryTenantID)
				if err := Write(ctx, client, tenantID, "auth.user", u.ID, "updated", "", UserSnapshot(u)); err != nil {
					return v, err
				}
			}
			return v, nil
		})
	}, isUser), ent.OpUpdate|ent.OpUpdateOne)
}
