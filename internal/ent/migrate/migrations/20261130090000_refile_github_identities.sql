-- Move GitHub identities that an old createIdentity saved under "google" back to "github"
-- (2026-11-30). Google's subject is always a 21 digit number and a GitHub account id is a short
-- one, so a "google" row with a subject of at most 12 digits came from a GitHub sign-in; it showed
-- in Sign-in methods as a second Google. A GitHub id already linked under "github" is left alone.
-- auth-api migrates with Schema.Create, which does not run this file, so
-- database.RefileGitHubIdentities runs the same change after every migrate. Idempotent.
-- Undo for one row: UPDATE "user_identities" SET "provider" = 'google' WHERE "id" = '<row id>';
UPDATE "user_identities" AS ui SET "provider" = 'github'
WHERE ui."provider" = 'google'
  AND ui."provider_subject" ~ '^[0-9]{1,12}$'
  AND NOT EXISTS (
    SELECT 1 FROM "user_identities" gh
    WHERE gh."provider" = 'github' AND gh."provider_subject" = ui."provider_subject"
  );
