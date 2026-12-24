package config

import (
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/caarlos0/env/v11"
)

// Config aggregates all runtime settings.
type Config struct {
	App           AppConfig           `envPrefix:""`
	HTTP          HTTPConfig          `envPrefix:"HTTP_"`
	Database      DatabaseConfig      `envPrefix:""`
	Redis         RedisConfig         `envPrefix:"REDIS_"`
	Token         TokenConfig         `envPrefix:"AUTH_TOKEN_"`
	Security      SecurityConfig      `envPrefix:"AUTH_SECURITY_"`
	Providers     ProvidersConfig     `envPrefix:"AUTH_PROVIDERS_"`
	Subscription  SubscriptionConfig  `envPrefix:""`
	Events        EventsConfig        `envPrefix:"AUTH_EVENTS_"`
	Backup        BackupConfig        `envPrefix:"BACKUP_"`
	WebAuthn      WebAuthnConfig      `envPrefix:"AUTH_WEBAUTHN_"`
	Notifications NotificationsConfig `envPrefix:""`
	DevOps        DevOpsConfig        `envPrefix:"DEVOPS_"`
	Domains       DomainsConfig       `envPrefix:""`
	Legal         LegalConfig         `envPrefix:"LEGAL_"`
	Merge         MergeConfig         `envPrefix:"MERGE_"`
	// InternalServiceKey is the shared platform service key: auth-api sends it on calls to other
	// services and accepts it on its internal routes. It is the secret of the platform App that
	// carries the internal_service_key scope.
	InternalServiceKey string `env:"INTERNAL_SERVICE_KEY"`
	// PlatformOwnerRoles are the roles that make a member of the platform tenant ("codevertex") a
	// platform owner (internal/platformowner). Only superuser accounts by default (owner decision
	// 2026-12-02): "admin" in the platform tenant is a tenant admin, not a platform owner.
	PlatformOwnerRoles []string `env:"PLATFORM_OWNER_ROLES" envSeparator:"," envDefault:"superuser,superusers"`
	// TenantAuthPermissions are the auth.* permission codes an organisation sees in its own
	// permission view (GET /admin/tenants/{id}/permissions) next to its plan's services. An entry
	// ending in "." matches every code under it. Empty: the self-service codes plus team and
	// profile management (handlers.defaultTenantAuthPermissions).
	TenantAuthPermissions []string `env:"TENANT_AUTH_PERMISSIONS" envSeparator:","`
	// RoleUseCases limits floor roles to the kinds of business that run that floor, as a JSON
	// object {"role": ["use_case", ...]}. Empty keeps usecase.DefaultRoleUseCases.
	RoleUseCases string `env:"ROLE_USE_CASES"`
	// TenantAppServices are services that are one tenant's own app (Hadia's gift registry), not a
	// platform service sold in plans: a customer's signup service among them is never plan-gated.
	TenantAppServices []string `env:"TENANT_APP_SERVICES" envSeparator:"," envDefault:"hadia"`
	// CustomerRoles are the roles of people a tenant serves, not its staff (internal/memberkind): a
	// membership holding only these is a customer. One list drives the member kind, the staff role
	// pickers and the access rules.
	CustomerRoles []string `env:"CUSTOMER_ROLES" envSeparator:"," envDefault:"customer,member,student,parent,client,isp_customer,library_member,guest,patient"`
	// ClientSignupServices map each customer-facing OAuth client to the service its customers sign
	// up for, as "client=service" entries. A customer membership records that service at signup.
	// An OAuth client's metadata key signup_service overrides it.
	ClientSignupServices []string `env:"CLIENT_SIGNUP_SERVICES" envSeparator:"," envDefault:"ordering-ui=ordering,codevertex-website=digitika,projects-portal=projects,hadia-ui=hadia"`
}

// LegalConfig drives the effective-dated legal documents (owner 2026-11-14): how much notice a
// new version must give before it applies. The admin's skip_notice still overrides it for an
// urgent legal change.
type LegalConfig struct {
	// MinNoticeDays is the minimum notice, in days, for every effective-dated document type.
	MinNoticeDays int `env:"MIN_NOTICE_DAYS" envDefault:"14"`
	// MinNoticeDaysByType overrides it per type, as "TYPE=days,..." (for example
	// "MARKETFLOW_AUTOPUBLISH_TERMS=30"). Empty: every type uses MinNoticeDays.
	MinNoticeDaysByType string `env:"MIN_NOTICE_DAYS_BY_TYPE"`
}

// MergeConfig drives tenant merges (internal/modules/tenantmerge).
type MergeConfig struct {
	// StepTimeout is how long a service has to answer a merge step before the step counts as
	// failed and the platform owner can retry it.
	StepTimeout time.Duration `env:"STEP_TIMEOUT" envDefault:"30m"`
}

// DomainsConfig drives self-service tenant domains (internal/services/domains). All values come
// from the cluster: the token and origin IP from the `cloudflare-api-token` secret in the auth
// namespace, never from a tracked file. With no origin IP the reconciler stays off and the
// screens say domains are unavailable.
type DomainsConfig struct {
	// CloudflareAPIToken edits DNS in zones that live in our Cloudflare account (same token as
	// the devops-k8s GitHub secret CF_API_TOKEN). Empty: every domain uses external DNS.
	CloudflareAPIToken string `env:"CF_API_TOKEN"`
	// OriginIP is the public address of the cluster ingress that tenant hostnames point at.
	OriginIP string `env:"DOMAINS_ORIGIN_IP"`
	// ClusterIssuer is the cert-manager issuer for tenant domain certificates (HTTP-01).
	ClusterIssuer string `env:"DOMAINS_CLUSTER_ISSUER" envDefault:"letsencrypt-prod"`
	// ReconcileSeconds is how often pending domains are checked.
	ReconcileSeconds int `env:"DOMAINS_RECONCILE_SECONDS" envDefault:"30"`
	// RequiredFeatures names the plan feature an app's custom domain needs, as
	// "service=feature,..." (owner, 2026-11-11: MarketFlow custom domains are Pro and up). Apps
	// not listed are open to every plan. Empty turns the gate off.
	RequiredFeatures string `env:"DOMAINS_REQUIRED_FEATURES" envDefault:"marketflow=marketflow_custom_domain"`
	// DowngradeGrace is how long a domain keeps working after the plan stops including it,
	// before it is paused (owner, 2026-11-12: 14 days).
	DowngradeGrace time.Duration `env:"DOMAINS_DOWNGRADE_GRACE" envDefault:"336h"`
	// CNAMETarget is the DNS-only platform hostname a tenant's subdomain points at with a CNAME
	// (devops-k8s zone file: "domains", never proxied, so HTTP-01 reaches the cluster). Apex
	// domains still get the A record. Empty: A record for every domain.
	CNAMETarget string `env:"DOMAINS_CNAME_TARGET"`
	// MaxPerTenant caps a tenant's domains (0 = no cap); AddsPerDay caps additions per tenant and
	// day, since each one orders a certificate on the platform's shared ACME account.
	MaxPerTenant int `env:"DOMAINS_MAX_PER_TENANT" envDefault:"10"`
	AddsPerDay   int `env:"DOMAINS_ADDS_PER_DAY" envDefault:"10"`
	// DNS checks of a pending domain back off from DNSCheckBase to DNSCheckMax with its age and
	// stop after DNSMaxWait (status dns_timeout; "Check again" still works).
	DNSCheckBase time.Duration `env:"DOMAINS_DNS_CHECK_BASE" envDefault:"30s"`
	DNSCheckMax  time.Duration `env:"DOMAINS_DNS_CHECK_MAX" envDefault:"1h"`
	DNSMaxWait   time.Duration `env:"DOMAINS_DNS_MAX_WAIT" envDefault:"168h"`
}

// DevOpsConfig holds credentials for auth-api's platform-admin "Infrastructure Monitor" panel to
// trigger devops-k8s GitHub Actions workflows (currently: Sealed Secrets key rotate/backup-refresh
// — see sealed_secrets_handler.go). RepoToken is a fine-grained PAT scoped ONLY to
// Bengo-Hub/devops-k8s with "Actions: write" permission — it dispatches workflows, it does NOT
// need (and should not be granted) "Secrets: write"; the workflow itself uses its own existing
// PROPAGATE_PAT/GH_PAT repo secret for the actual `gh secret set` call. Empty by default (every
// environment until explicitly configured) — the handler returns a clear 503 rather than failing
// to start.
type DevOpsConfig struct {
	RepoToken string `env:"REPO_TOKEN"`
	RepoOwner string `env:"REPO_OWNER" envDefault:"Bengo-Hub"`
	RepoName  string `env:"REPO_NAME" envDefault:"devops-k8s"`
}

// NotificationsConfig points to notifications-api for the handful of S2S emails auth-api itself
// sends (e.g. the eTIMS/integration-request notifier). Defaults to the internal ClusterIP DNS,
// not the public hostname, per the fleet's S2S-must-use-internal-DNS rule.
type NotificationsConfig struct {
	BaseURL string `env:"NOTIFICATIONS_API_URL" envDefault:"http://notifications-api.notifications.svc.cluster.local:4000"`
}

// BackupConfig points to the internal backup-server that serves PostgreSQL backup files.
// Platform admins can list and download backups via the /api/v1/platform/backups endpoint.
type BackupConfig struct {
	// Internal URL of the backup-server nginx service (ClusterIP, not exposed externally).
	// In K8s: http://backup-server.infra.svc.cluster.local
	ServiceURL string `env:"SERVICE_URL" envDefault:"http://backup-server.infra.svc.cluster.local"`
	// Whether the backup download feature is enabled.
	Enabled bool `env:"ENABLED" envDefault:"true"`
	// TenantServices lists the services a tenant backup collects, as name=base URL pairs
	// separated by commas (BACKUP_TENANT_SERVICES, set per environment in the deployment
	// values). Each service serves GET /api/v1/s2s/tenant-export (httpware/tenantexport).
	TenantServices string `env:"TENANT_SERVICES"`
}

// EventsConfig holds NATS and outbox publisher settings.
type EventsConfig struct {
	NATSURL          string        `env:"NATS_URL" envDefault:"nats://127.0.0.1:4222"`
	Enabled          bool          `env:"ENABLED" envDefault:"false"`
	OutboxPollPeriod time.Duration `env:"OUTBOX_POLL_PERIOD" envDefault:"5s"`
	OutboxBatchSize  int           `env:"OUTBOX_BATCH_SIZE" envDefault:"100"`
}

// SubscriptionConfig holds settings for subscription-service integration. BaseURL uses the
// canonical, service-agnostic SUBSCRIPTION_BASE_URL name (standardized fleet-wide 2026-08-07
// so every service reads the subscriptions-api URL from the same env var); the other fields
// keep auth-api's existing AUTH_SUBSCRIPTION_* names since those were never part of the
// cross-service inconsistency that caused the DNS-hostname regression.
type SubscriptionConfig struct {
	BaseURL string        `env:"SUBSCRIPTION_BASE_URL" envDefault:"http://localhost:4008"`
	Timeout time.Duration `env:"AUTH_SUBSCRIPTION_TIMEOUT" envDefault:"5s"`
	Enabled bool          `env:"AUTH_SUBSCRIPTION_ENABLED" envDefault:"true"`
}

type AppConfig struct {
	Environment string `env:"APP_ENV" envDefault:"development"`
	ServiceName string `env:"APP_NAME" envDefault:"auth-api"`
	AuthUIURL   string `env:"AUTH_UI_URL" envDefault:"https://accounts.codevertexafrica.com"`
	// BusinessInviteAppURLs maps the apps a business can be invited to onto their web address
	// (app=url, comma separated); the invite link opens the app's /join page.
	BusinessInviteAppURLs string `env:"BUSINESS_INVITE_APP_URLS" envDefault:"marketflow=https://marketflow.codevertexafrica.com"`
}

// WebAuthnConfig holds WebAuthn / passkey relying party settings.
type WebAuthnConfig struct {
	RPID          string   `env:"RPID" envDefault:"codevertexafrica.com"`
	RPDisplayName string   `env:"RP_DISPLAY_NAME" envDefault:"Codevertex Platform"`
	RPOrigins     []string `env:"RP_ORIGINS" envSeparator:"," envDefault:"https://accounts.codevertexafrica.com,https://pos.codevertexafrica.com,https://inventory.codevertexafrica.com,https://ordering.codevertexafrica.com"`
}

type HTTPConfig struct {
	Host              string        `env:"HOST" envDefault:"0.0.0.0"`
	Port              int           `env:"PORT" envDefault:"4000"`
	ReadTimeout       time.Duration `env:"READ_TIMEOUT" envDefault:"5s"`
	WriteTimeout      time.Duration `env:"WRITE_TIMEOUT" envDefault:"10s"`
	IdleTimeout       time.Duration `env:"IDLE_TIMEOUT" envDefault:"120s"`
	ReadHeaderTimeout time.Duration `env:"READ_HEADER_TIMEOUT" envDefault:"5s"`
	ShutdownTimeout   time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"25s"`
	TLSCertFile       string        `env:"TLS_CERT_FILE"`
	TLSKeyFile        string        `env:"TLS_KEY_FILE"`
}

type DatabaseConfig struct {
	URL             string        `env:"POSTGRES_URL"`
	MigrateURL      string        `env:"POSTGRES_MIGRATE_URL"` // direct PG for migrate/seed; bypasses PgBouncer transaction mode
	MaxOpenConns    int           `env:"POSTGRES_MAX_OPEN_CONNS" envDefault:"8"`
	MaxIdleConns    int           `env:"POSTGRES_MAX_IDLE_CONNS" envDefault:"3"`
	ConnMaxLifetime time.Duration `env:"POSTGRES_CONN_MAX_LIFETIME" envDefault:"15m"`
	RunMigrations   bool          `env:"POSTGRES_RUN_MIGRATIONS" envDefault:"false"`
}

type RedisConfig struct {
	Addr      string `env:"ADDR" envDefault:"127.0.0.1:6379"`
	Password  string `env:"PASSWORD"`
	DB        int    `env:"DB" envDefault:"0"`
	EnableTLS bool   `env:"ENABLE_TLS" envDefault:"false"`
	Namespace string `env:"NAMESPACE" envDefault:"auth"`
}

type TokenConfig struct {
	Issuer         string        `env:"ISSUER" envDefault:"https://auth.bengobox.local"`
	Audience       string        `env:"AUDIENCE" envDefault:"codevertex"`
	PrivateKeyPath string        `env:"PRIVATE_KEY_PATH"`
	PublicKeyPath  string        `env:"PUBLIC_KEY_PATH"`
	AccessTokenTTL time.Duration `env:"ACCESS_TTL" envDefault:"8h"`
	// RefreshTokenTTL is how long a staff app's session lasts since it was last used: every refresh
	// extends it. LongRefreshClients (rider and customer-facing apps) get LongRefreshTokenTTL instead.
	RefreshTokenTTL     time.Duration `env:"REFRESH_TTL" envDefault:"24h"`
	LongRefreshTokenTTL time.Duration `env:"LONG_REFRESH_TTL" envDefault:"168h"`
	LongRefreshClients  []string      `env:"LONG_REFRESH_CLIENTS" envSeparator:"," envDefault:"rider-app,ordering-ui,hadia-ui,codevertex-website,cafe-website"`
	// MaxSessionsPerClient is how many sessions one person keeps per app; the least recently used
	// beyond it end when a new one starts. Zero turns the limit off.
	MaxSessionsPerClient int      `env:"MAX_SESSIONS_PER_CLIENT" envDefault:"5"`
	RotateRefreshTokens  bool     `env:"ROTATE_REFRESH" envDefault:"true"`
	DefaultScopes        []string `env:"DEFAULT_SCOPES" envSeparator:"," envDefault:"profile,email,offline_access"`
	// ClientCredentialsAudience is the only audience of a token minted by the client_credentials
	// grant. It must differ from Audience so services that accept user sessions reject these
	// machine tokens; external API routes validate against this value instead.
	ClientCredentialsAudience string `env:"CLIENT_CREDENTIALS_AUDIENCE" envDefault:"codevertex-api"`
	// ClientCredentialsTTL is the lifetime of a client_credentials access token. Kept short
	// because the token is a bearer credential that is not checked against the database again.
	ClientCredentialsTTL time.Duration `env:"CLIENT_CREDENTIALS_TTL" envDefault:"15m"`
	// ClientSecretGrace is how long a rotated App credential (consumer secret or API key) keeps
	// working when the rotation request does not say otherwise. Zero makes rotation immediate.
	ClientSecretGrace time.Duration `env:"CLIENT_SECRET_GRACE" envDefault:"24h"`
	// ClientSecretMaxGrace caps the grace period a rotation request may ask for.
	ClientSecretMaxGrace time.Duration `env:"CLIENT_SECRET_MAX_GRACE" envDefault:"168h"`
}

// RefreshTTLFor is the session lifetime for an app.
func (t TokenConfig) RefreshTTLFor(clientID string) time.Duration {
	if t.LongRefreshTokenTTL > 0 && slices.Contains(t.LongRefreshClients, clientID) {
		return t.LongRefreshTokenTTL
	}
	return t.RefreshTokenTTL
}

type SecurityConfig struct {
	PasswordMinLength   int      `env:"PASSWORD_MIN_LENGTH" envDefault:"12"`
	Argon2Time          uint32   `env:"ARGON2_TIME" envDefault:"3"`
	Argon2Memory        uint32   `env:"ARGON2_MEMORY" envDefault:"65536"`
	Argon2Threads       uint8    `env:"ARGON2_THREADS" envDefault:"2"`
	Argon2KeyLength     uint32   `env:"ARGON2_KEY_LENGTH" envDefault:"32"`
	OAuthStateSecret    string   `env:"OAUTH_STATE_SECRET"`
	EncryptionKey       string   `env:"ENCRYPTION_KEY"`                                   // 32-byte hex string or raw key
	CookieDomain        string   `env:"COOKIE_DOMAIN" envDefault:".codevertexafrica.com"` // Domain for session cookies
	LogoutRedirectHosts []string `env:"LOGOUT_REDIRECT_HOSTS" envSeparator:"," envDefault:"theurbanloftcafe.com,ordering.codevertexafrica.com,accounts.codevertexafrica.com,sso.codevertexafrica.com,notifications.codevertexafrica.com,books.codevertexafrica.com,pricing.codevertexafrica.com,pos.codevertexafrica.com,inventory.codevertexafrica.com,logistics.codevertexafrica.com,riderapp.codevertexafrica.com,localhost"`
	// TenantAppHosts are tenants' own storefront domains served by ordering-frontend (outside
	// codevertexafrica.com). One list drives the ordering-ui OAuth redirect URIs (seed), the
	// sign-in return-to check and the logout redirect allowlist. Keep it in step with the
	// ordering-frontend ingress hosts and its TENANT_DOMAINS map.
	TenantAppHosts []string `env:"TENANT_APP_HOSTS" envSeparator:"," envDefault:"alphachinamarket.co.ke,www.alphachinamarket.co.ke,urbaneats.theurbanloftcafe.com"`
	// MFAAlwaysRequiredRoles must sign in with a second factor in every tenant, whatever that
	// tenant's own MFA policy says. Developers hold API credentials, so they are on it by default.
	MFAAlwaysRequiredRoles []string `env:"MFA_ALWAYS_REQUIRED_ROLES" envSeparator:"," envDefault:"developer"`
}

type ProvidersConfig struct {
	Google    GoogleProviderConfig    `envPrefix:"GOOGLE_"`
	GitHub    GitHubProviderConfig    `envPrefix:"GITHUB_"`
	Microsoft MicrosoftProviderConfig `envPrefix:"MICROSOFT_"`
	Apple     AppleProviderConfig     `envPrefix:"APPLE_"`
}

type GoogleProviderConfig struct {
	Enabled        bool     `env:"ENABLED" envDefault:"false"`
	ClientID       string   `env:"CLIENT_ID"`
	ClientSecret   string   `env:"CLIENT_SECRET"`
	RedirectURL    string   `env:"REDIRECT_URL"`
	AllowedDomains []string `env:"ALLOWED_DOMAINS" envSeparator:","`
}

type GitHubProviderConfig struct {
	Enabled        bool     `env:"ENABLED" envDefault:"false"`
	ClientID       string   `env:"CLIENT_ID"`
	ClientSecret   string   `env:"CLIENT_SECRET"`
	RedirectURL    string   `env:"REDIRECT_URL"`
	AllowedDomains []string `env:"ALLOWED_DOMAINS" envSeparator:","`
}

type MicrosoftProviderConfig struct {
	Enabled        bool     `env:"ENABLED" envDefault:"false"`
	ClientID       string   `env:"CLIENT_ID"`
	ClientSecret   string   `env:"CLIENT_SECRET"`
	RedirectURL    string   `env:"REDIRECT_URL"`
	AllowedDomains []string `env:"ALLOWED_DOMAINS" envSeparator:","`
}

type AppleProviderConfig struct {
	Enabled        bool     `env:"ENABLED" envDefault:"false"`
	ClientID       string   `env:"CLIENT_ID"`
	ClientSecret   string   `env:"CLIENT_SECRET"`
	RedirectURL    string   `env:"REDIRECT_URL"`
	AllowedDomains []string `env:"ALLOWED_DOMAINS" envSeparator:","`
}

// Load parses environment variables into Config and performs validation.
func Load() (*Config, error) {
	cfg := &Config{}
	if err := env.Parse(cfg); err != nil {
		return nil, fmt.Errorf("parse env: %w", err)
	}

	if cfg.Database.URL == "" {
		return nil, fmt.Errorf("POSTGRES_URL is required")
	}
	if cfg.Token.PrivateKeyPath == "" || cfg.Token.PublicKeyPath == "" {
		return nil, fmt.Errorf("AUTH_TOKEN_PRIVATE_KEY_PATH and AUTH_TOKEN_PUBLIC_KEY_PATH are required")
	}

	// OAuth provider credentials are loaded from DB (integration_configs) at runtime, not from env.
	// When any provider is enabled, only OAuthStateSecret is required (for CSRF protection).
	oauthEnabled := cfg.Providers.Google.Enabled || cfg.Providers.GitHub.Enabled ||
		cfg.Providers.Microsoft.Enabled || cfg.Providers.Apple.Enabled
	if oauthEnabled && cfg.Security.OAuthStateSecret == "" {
		return nil, fmt.Errorf("AUTH_SECURITY_OAUTH_STATE_SECRET is required when any OAuth provider is enabled")
	}
	// Standardized NATS URL: accept EVENTS_NATS_URL when AUTH_EVENTS_NATS_URL is not set
	if cfg.Events.NATSURL == "" {
		cfg.Events.NATSURL = os.Getenv("EVENTS_NATS_URL")
	}
	return cfg, nil
}

// LoadDatabaseOnly parses only database-related environment variables.
// Use this for migrations and setup scripts that don't need full config validation.
func LoadDatabaseOnly() (DatabaseConfig, error) {
	type dbOnlyConfig struct {
		Database DatabaseConfig `envPrefix:""`
	}
	cfg := &dbOnlyConfig{}
	if err := env.Parse(cfg); err != nil {
		return DatabaseConfig{}, fmt.Errorf("parse env: %w", err)
	}
	if cfg.Database.URL == "" {
		return DatabaseConfig{}, fmt.Errorf("POSTGRES_URL is required")
	}
	return cfg.Database, nil
}

// SeedConfig contains only what's needed for seeding (database + security + token issuer).
type SeedConfig struct {
	Database DatabaseConfig `envPrefix:""`
	Security SecurityConfig `envPrefix:"AUTH_SECURITY_"`
	Token    TokenConfig    `envPrefix:"AUTH_TOKEN_"`
}

// LoadForSeed parses config needed for seeding without OAuth validation.
func LoadForSeed() (*SeedConfig, error) {
	cfg := &SeedConfig{}
	if err := env.Parse(cfg); err != nil {
		return nil, fmt.Errorf("parse env: %w", err)
	}
	if cfg.Database.URL == "" {
		return nil, fmt.Errorf("POSTGRES_URL is required")
	}
	return cfg, nil
}
