package database

import (
	"context"
	"fmt"
	"regexp"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/useridentity"
)

// runFixups applies the data changes the versioned migrations record. Each one is idempotent: once
// it has run, its UPDATE matches no rows, so running it on every start is cheap.
func runFixups(ctx context.Context, client *ent.Client) error {
	if err := ClearIdentityOAuthTokens(ctx, client); err != nil {
		return fmt.Errorf("fixup clear identity oauth tokens: %w", err)
	}
	if _, err := RefileGitHubIdentities(ctx, client); err != nil {
		return fmt.Errorf("fixup refile github identities: %w", err)
	}
	return nil
}

// githubSubject is a GitHub account id: a short decimal number. Google's subject is always a 21
// digit number, so a "google" identity with a subject this short was written by a GitHub sign-in.
var githubSubject = regexp.MustCompile(`^[0-9]{1,12}$`)

// RefileGitHubIdentities moves GitHub identities that an old createIdentity saved under "google"
// back to "github" (2026-11-30). Such a row showed in Sign-in methods as a second Google, and the
// next GitHub sign-in never found it. Mirrors migrations/20261130090000_refile_github_identities.sql.
// A row whose GitHub id is already linked under "github" is left alone (the unique index would
// refuse it); it stays harmless, since no Google sign-in can match a GitHub id. Returns the rows moved.
func RefileGitHubIdentities(ctx context.Context, client *ent.Client) (int, error) {
	rows, err := client.UserIdentity.Query().Where(useridentity.ProviderEQ("google")).All(ctx)
	if err != nil {
		return 0, err
	}
	moved := 0
	for _, row := range rows {
		if !githubSubject.MatchString(row.ProviderSubject) {
			continue
		}
		taken, err := client.UserIdentity.Query().
			Where(useridentity.ProviderEQ("github"), useridentity.ProviderSubjectEQ(row.ProviderSubject)).
			Exist(ctx)
		if err != nil {
			return moved, err
		}
		if taken {
			continue
		}
		if err := client.UserIdentity.UpdateOneID(row.ID).SetProvider("github").Exec(ctx); err != nil {
			return moved, err
		}
		moved++
	}
	return moved, nil
}

// ClearIdentityOAuthTokens nulls the provider access and refresh tokens that social sign-in used
// to keep on user_identities (2026-11-19). Nothing reads them and sign-in no longer writes them.
// Mirrors migrations/20261119120000_clear_identity_oauth_tokens.sql.
func ClearIdentityOAuthTokens(ctx context.Context, client *ent.Client) error {
	return client.UserIdentity.Update().
		Where(useridentity.Or(useridentity.AccessTokenNotNil(), useridentity.RefreshTokenNotNil())).
		ClearAccessToken().
		ClearRefreshToken().
		Exec(ctx)
}
