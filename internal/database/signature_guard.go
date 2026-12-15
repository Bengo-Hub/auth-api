package database

import (
	"context"

	"entgo.io/ent/dialect"
	"entgo.io/ent/dialect/sql"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/user"
)

// SignatureProfileKey is where a user's saved signature reference sits in User.profile.
const SignatureProfileKey = "signature"

const signatureGuardAttempts = 4

type signatureWriteKey struct{}

// WithSignatureWrite marks a profile write that sets or removes the saved signature itself.
func WithSignatureWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, signatureWriteKey{}, true)
}

// GuardSignature stops every other profile write from changing the saved signature. Handlers read
// the profile, edit the map and write all of it back, so one that overlaps a signature save would
// put the old reference back, and the image behind that is already deleted. The hook writes the
// stored reference whatever the map says, and only while it is still the stored one: when a
// signature save lands in between, no row matches and it reads again.
func GuardSignature(client *ent.Client) {
	client.User.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
			um, ok := m.(*ent.UserMutation)
			if !ok || !um.Op().Is(ent.OpUpdateOne) || ctx.Value(signatureWriteKey{}) != nil {
				return next.Mutate(ctx, m)
			}
			profile, set := um.Profile()
			id, hasID := um.ID()
			if !set || !hasID {
				return next.Mutate(ctx, m)
			}
			storedRef := ""
			um.WhereP(func(s *sql.Selector) {
				if s.Dialect() != dialect.Postgres {
					return
				}
				column, ref := s.C(user.FieldProfile), storedRef
				s.Where(sql.P(func(b *sql.Builder) {
					b.WriteString("COALESCE(" + column + "->'" + SignatureProfileKey + "'->>'ref', '') = ")
					b.Arg(ref)
				}))
			})
			for attempt := 1; ; attempt++ {
				current, err := um.Client().User.Query().Where(user.ID(id)).Only(ctx)
				if err != nil {
					return nil, err
				}
				merged := make(map[string]any, len(profile)+1)
				for k, v := range profile {
					if k != SignatureProfileKey {
						merged[k] = v
					}
				}
				storedRef = ""
				if sig, has := current.Profile[SignatureProfileKey]; has {
					merged[SignatureProfileKey] = sig
					if ref, isMap := sig.(map[string]any); isMap {
						storedRef, _ = ref["ref"].(string)
					}
				}
				um.SetProfile(merged)
				v, err := next.Mutate(ctx, m)
				if err == nil || !ent.IsNotFound(err) || attempt == signatureGuardAttempts {
					return v, err
				}
			}
		})
	})
}
