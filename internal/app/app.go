package app

import (
	"context"
	"slices"
	"strings"

	"database/sql"
	"fmt"
	"net/http"
	"time"

	sharedcache "github.com/Bengo-Hub/cache"
	"github.com/Bengo-Hub/httpware/objectstore"
	"github.com/google/uuid"

	eventslib "github.com/Bengo-Hub/shared-events"
	"github.com/bengobox/auth-api/internal/audit"
	k8sclient "github.com/bengobox/auth-api/internal/clients/k8s"
	subscriptionclient "github.com/bengobox/auth-api/internal/clients/subscription"
	"github.com/bengobox/auth-api/internal/config"
	"github.com/bengobox/auth-api/internal/database"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/httpapi"
	"github.com/bengobox/auth-api/internal/httpapi/handlers"
	httpmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/memberkind"
	"github.com/bengobox/auth-api/internal/modules/tenantbackup"
	"github.com/bengobox/auth-api/internal/modules/tenantmerge"
	"github.com/bengobox/auth-api/internal/password"
	platformevents "github.com/bengobox/auth-api/internal/platform/events"
	"github.com/bengobox/auth-api/internal/platform/outbox"
	"github.com/bengobox/auth-api/internal/platformowner"
	githubprovider "github.com/bengobox/auth-api/internal/providers/github"
	googleprovider "github.com/bengobox/auth-api/internal/providers/google"
	microsoftprovider "github.com/bengobox/auth-api/internal/providers/microsoft"
	tiktokprovider "github.com/bengobox/auth-api/internal/providers/tiktok"
	"github.com/bengobox/auth-api/internal/revocation"
	"github.com/bengobox/auth-api/internal/services/access"
	"github.com/bengobox/auth-api/internal/services/auth"
	"github.com/bengobox/auth-api/internal/services/domains"
	"github.com/bengobox/auth-api/internal/services/integrations"
	"github.com/bengobox/auth-api/internal/services/members"
	"github.com/bengobox/auth-api/internal/services/mfa"
	"github.com/bengobox/auth-api/internal/services/oidc"
	"github.com/bengobox/auth-api/internal/services/usecase"
	webauthnSvc "github.com/bengobox/auth-api/internal/services/webauthn"
	"github.com/bengobox/auth-api/internal/token"
	"github.com/nats-io/nats.go"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// App wires core dependencies and exposes server lifecycle controls.
type App struct {
	cfg                    *config.Config
	logger                 *zap.Logger
	entClient              *ent.Client
	db                     *sql.DB
	redis                  *redis.Client
	natsConn               *nats.Conn
	outboxPublisher        *eventslib.OutboxPoller
	subscriptionSubscriber *platformevents.SubscriptionSubscriber
	etimsBranchSubscriber  *platformevents.EtimsBranchSubscriber
	mergeResultSubscriber  *platformevents.MergeResultSubscriber
	httpServer             *http.Server
}

// New constructs the application.
func New(ctx context.Context, cfg *config.Config, logger *zap.Logger) (*App, error) {
	// Who is a platform owner (PLATFORM_OWNER_ROLES), before anything mints a token or checks one.
	platformowner.Configure(cfg.PlatformOwnerRoles)
	logger.Info("platform owner roles", zap.Strings("roles", platformowner.Roles()))
	// Which roles make a member a customer rather than staff (CUSTOMER_ROLES), and which service a
	// customer-facing app's sign-ups belong to (CLIENT_SIGNUP_SERVICES).
	memberkind.Configure(cfg.CustomerRoles)
	memberkind.ConfigureSignupServices(cfg.ClientSignupServices)
	logger.Info("customer roles", zap.Strings("roles", memberkind.CustomerRoles()))
	entClient, sqlDB, err := database.NewClient(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	if cfg.Database.RunMigrations {
		if err := database.RunMigrations(ctx, entClient); err != nil {
			return nil, err
		}
	}

	redisClient, err := sharedcache.NewRedis(ctx, sharedcache.RedisConfig{
		Addr:     cfg.Redis.Addr,
		Password: cfg.Redis.Password,
		DB:       cfg.Redis.DB,
		TLS:      cfg.Redis.EnableTLS,
	})
	if err != nil {
		return nil, err
	}

	integrationSvc := integrations.New(entClient, redisClient, cfg.Security.EncryptionKey, cfg.Token.Issuer)
	if err := integrationSvc.Initialize(ctx); err != nil {
		return nil, fmt.Errorf("initialize integrations library: %w", err)
	}

	tokenSvc, err := token.NewService(cfg.Token)
	if err != nil {
		return nil, err
	}

	googleProvider, err := googleprovider.New(integrationSvc)
	if err != nil {
		return nil, err
	}
	githubProvider, err := githubprovider.New(integrationSvc)
	if err != nil {
		return nil, err
	}
	microsoftProvider, err := microsoftprovider.New(integrationSvc)
	if err != nil {
		return nil, err
	}
	tiktokProvider, err := tiktokprovider.New(integrationSvc)
	if err != nil {
		return nil, err
	}

	hasher := password.NewHasher(cfg.Security)
	auditor := audit.New(entClient, logger)

	subClient := NewSubscriptionClient(cfg, logger)

	// Initialize NATS event publishing (optional)
	var natsConn *nats.Conn
	var outboxPub *eventslib.OutboxPoller
	if cfg.Events.Enabled {
		natsConn, err = platformevents.Connect(cfg.Events)
		if err != nil {
			return nil, fmt.Errorf("connect to NATS: %w", err)
		}
		logger.Info("NATS connection established",
			zap.String("url", cfg.Events.NATSURL),
		)

		outboxRepo := eventslib.NewSQLOutboxRepository(sqlDB)
		outboxNatsPublisher := eventslib.NewNATSAdapter(natsConn, logger)
		outboxPub = eventslib.NewOutboxPoller(outboxRepo, outboxNatsPublisher, logger, eventslib.PollerConfig{
			BatchSize:  cfg.Events.OutboxBatchSize,
			PollPeriod: cfg.Events.OutboxPollPeriod,
		})
		outboxPub.Start(ctx)

		// Announce API key / App token changes to every service's pods (auth-client
		// APIKeyValidator.InvalidateHash) so revocation takes effect at once.
		handlers.SetKeyBroadcaster(eventslib.NewBroadcaster(logger, natsConn, "auth"))
	}

	authService := auth.New(auth.Dependencies{
		EntClient:          entClient,
		TokenSvc:           tokenSvc,
		Hasher:             hasher,
		Config:             cfg,
		Auditor:            auditor,
		Logger:             logger,
		Google:             googleProvider,
		Revoker:            revocation.New(redisClient, cfg.Redis.Namespace),
		GitHub:             githubProvider,
		Microsoft:          microsoftProvider,
		TikTok:             tiktokProvider,
		SubscriptionClient: subClient,
		Integrations:       integrationSvc,
	})

	// Which services keep a local copy of each member (access package): stamped on every
	// auth.user created/updated/pin_set event and on the user_services token claim.
	accessResolver := access.New(entClient, MemberPlanLookup(subClient))
	outbox.SetUserServices(accessResolver.MemberServices)
	authService.SetAccessResolver(accessResolver)
	// Every change of an account's email_verified is announced (auth.user.updated), whichever
	// code path saved it, so no service's copy of the account drifts from auth.
	entClient.User.Use(outbox.EmailVerifiedHook())

	usecaseSvc := usecase.NewService()
	// Session payloads link tenant logos by URL on this public origin instead of inlining them.
	handlers.SetLogoPublicBase(cfg.Token.Issuer)
	authHandler := handlers.NewAuthHandler(authService, integrationSvc, usecaseSvc, logger, redisClient, cfg.Redis.Namespace, cfg.Security.CookieDomain, append(append([]string{}, cfg.Security.LogoutRedirectHosts...), cfg.Security.TenantAppHosts...))
	revocationStore := revocation.New(redisClient, cfg.Redis.Namespace)
	authMiddleware := httpmiddleware.NewAuth(authService, revocationStore)
	// Enable session cookie resolution: bb_session cookies now contain a session
	// UUID instead of the full JWT (admin tokens exceed browser 4KB cookie limit).
	authMiddleware.SetSessionResolver(httpmiddleware.NewRedisSessionResolver(redisClient, cfg.Redis.Namespace))
	rateLimits := httpmiddleware.NewRateLimits(redisClient, logger, cfg.Redis.Namespace).WithServiceKey(cfg.InternalServiceKey)
	oidcService := oidc.New(entClient, tokenSvc, cfg)
	oidcHandler := handlers.NewOIDCHandlerWithRolesPermissions(cfg, oidcService, authMiddleware, tokenSvc, authService, logger)
	oidcHandler.SetAppStore(entClient) // enables grant_type=client_credentials for developer Apps
	mfaService := mfa.New(entClient, cfg.Token.Issuer)
	authService.SetBackupCodes(mfaService)
	mfaHandler := handlers.NewMFAHandler(mfaService, logger)

	webAuthnService, webAuthnErr := webauthnSvc.New(webauthnSvc.Config{
		RPID:          cfg.WebAuthn.RPID,
		RPDisplayName: cfg.WebAuthn.RPDisplayName,
		RPOrigins:     cfg.WebAuthn.RPOrigins,
	}, entClient, redisClient, cfg.Redis.Namespace, logger)
	if webAuthnErr != nil {
		logger.Warn("webauthn disabled: failed to init", zap.Error(webAuthnErr))
	}
	var webAuthnHandler *handlers.WebAuthnHandler
	if webAuthnService != nil {
		webAuthnHandler = handlers.NewWebAuthnHandler(webAuthnService, authService, logger, redisClient, cfg.Redis.Namespace)
		webAuthnHandler.SetCookieOnlyOrigins([]string{cfg.App.AuthUIURL})
	}
	// The accounts UI keeps its session in cookies only, so its sign-in replies leave out
	// refresh_token and session_id. Every other client still receives them.
	authHandler.SetCookieOnlyOrigins([]string{cfg.App.AuthUIURL})

	adminHandler := handlers.NewAdminHandler(entClient, tokenSvc, integrationSvc, subClient, hasher, cfg.App.AuthUIURL, logger).
		WithSetPasswordLinks(authService).
		WithAppAccessLinks(authService).
		WithBusinessInvites(authService, parseAppURLs(cfg.App.BusinessInviteAppURLs))
	adminHandler.SetTenantCache(redisClient)
	adminHandler.SetAccessResolver(accessResolver)
	adminHandler.SetTenantAuthPermissions(cfg.TenantAuthPermissions)
	roleUseCases, err := usecase.ParseRoleUseCases(cfg.RoleUseCases)
	if err != nil {
		logger.Warn("ROLE_USE_CASES is not valid JSON; using the default map", zap.Error(err))
		roleUseCases = usecase.DefaultRoleUseCases
	}
	adminHandler.SetRoleUseCases(roleUseCases)
	access.SetTenantAppServices(cfg.TenantAppServices)
	adminHandler.SetDB(sqlDB)
	// Tenant logos and service icons on the shared object storage (httpware/objectstore). Logos
	// still inline as data: URIs are moved once in the background (a no-op once none remain).
	mediaStore, err := objectstore.New("auth", objectstore.FromEnv())
	if err != nil {
		return nil, fmt.Errorf("object storage: %w", err)
	}
	handlers.SetLogoStore(mediaStore)
	// Tenant backups on demand from the SSO client area: each listed service's tenant export,
	// one zip per tenant on the private bucket, only the newest kept.
	adminHandler.SetTenantBackups(tenantbackup.New(sqlDB, mediaStore,
		tenantbackup.ParseServices(cfg.Backup.TenantServices), subClient, cfg.InternalServiceKey, logger))
	// Tenant merges (platform owners): one business becomes an outlet of another. Without a
	// subscriptions client the dry run cannot check the target's plan and blocks the merge.
	var mergeSubs tenantmerge.SubscriptionLookup
	if subClient != nil {
		mergeSubs = subClient
	}
	tenantMerges := tenantmerge.New(entClient, mergeSubs, adminHandler.MergeRoleRanker()).WithStepTimeout(cfg.Merge.StepTimeout)
	adminHandler.SetTenantMerges(tenantMerges)
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if n, err := adminHandler.RelinkInlineImages(rctx); err != nil {
			logger.Warn("inline tenant images not relinked", zap.Error(err))
		} else if n > 0 {
			logger.Info("inline tenant images moved to object storage", zap.Int("tenants", n))
		}
	}()
	// Self-service tenant domains: DNS (our Cloudflare zones), Ingress + certificate, OAuth
	// redirects. One replica reconciles at a time (shared Redis lock).
	domainSvc := domains.New(entClient, logger, cfg.Domains.CloudflareAPIToken, cfg.Domains.OriginIP, cfg.Domains.ClusterIssuer)
	if subClient != nil {
		// A custom domain can be a plan feature (DOMAINS_REQUIRED_FEATURES; MarketFlow: Pro and up).
		// With subscriptions off every tenant stays ungated, as everywhere else.
		domainSvc.SetPlanGate(domains.ParseRequiredFeatures(cfg.Domains.RequiredFeatures), DomainPlanLookup(subClient))
		// After a downgrade the domain keeps working for the grace, then pauses (owner, 2026-11-12);
		// the business hears about each step at its contact email.
		domainSvc.SetDowngrade(cfg.Domains.DowngradeGrace, DomainDowngradeNotifier(entClient, cfg.App.AuthUIURL, logger))
		go func() {
			ticker := time.NewTicker(6 * time.Hour)
			defer ticker.Stop()
			for {
				rctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				if _, err := sharedcache.RunOnce(rctx, redisClient, logger, cfg.Redis.Namespace+":domains:plans", 6*time.Hour,
					func(ctx context.Context) error { return domainSvc.EnforcePlans(ctx, time.Now()) }); err != nil {
					logger.Warn("tenant domains plan check", zap.Error(err))
				}
				cancel()
				<-ticker.C
			}
		}()
	}
	if subClient != nil {
		// Tenants whose trial could not be made at sign-up get it as soon as subscriptions-api
		// takes it (auth.SweepTrials).
		go func() {
			ticker := time.NewTicker(15 * time.Minute)
			defer ticker.Stop()
			for {
				rctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				if _, err := sharedcache.RunOnce(rctx, redisClient, logger, cfg.Redis.Namespace+":tenants:trials", 15*time.Minute,
					func(ctx context.Context) error { return auth.SweepTrials(ctx, entClient, subClient, logger) }); err != nil {
					logger.Warn("trial sweep", zap.Error(err))
				}
				cancel()
				<-ticker.C
			}
		}()
	}
	// DNS check backoff, the CNAME target shown to tenants and the add limits (dnswait.go).
	domainSvc.SetDNSWait(domains.DNSWait{Base: cfg.Domains.DNSCheckBase, Cap: cfg.Domains.DNSCheckMax,
		MaxWait: cfg.Domains.DNSMaxWait, Jitter: 0.1})
	domainSvc.SetCNAMETarget(cfg.Domains.CNAMETarget)
	domainSvc.SetAddLimits(cfg.Domains.MaxPerTenant, DomainAddLimiter(redisClient, cfg.Redis.Namespace, cfg.Domains.AddsPerDay))
	domainHandler := handlers.NewDomainHandler(domainSvc, adminHandler.CanManageTenant, logger)
	authService.SetExtraTrustedHosts(domainSvc.ActiveHosts)
	// A sign-out may return to any app registered for sign-in and to tenants' own domains.
	authHandler.SetExtraLogoutHosts(func(ctx context.Context) []string {
		return slices.Concat(domainSvc.ActiveHosts(ctx), oidcService.AppHosts(ctx))
	})
	authHandler.SetMembershipServices(handlers.NewMembershipServices(MemberServiceTags(subClient), redisClient, cfg.Redis.Namespace))
	if domainSvc.Enabled() {
		go func() {
			every := time.Duration(max(cfg.Domains.ReconcileSeconds, 10)) * time.Second
			ticker := time.NewTicker(every)
			defer ticker.Stop()
			for range ticker.C {
				rctx, cancel := context.WithTimeout(context.Background(), every)
				if _, err := sharedcache.RunOnce(rctx, redisClient, logger, cfg.Redis.Namespace+":domains:reconcile", every, domainSvc.Reconcile); err != nil {
					logger.Warn("tenant domains reconcile", zap.Error(err))
				}
				cancel()
			}
		}()
	}
	// Platform backups (list and download the CronJob's pg_dumpall files via backup-server).
	backupHandler := handlers.NewBackupHandler(cfg.Backup.ServiceURL, cfg.Backup.Enabled)
	outletHandler := handlers.NewOutletHandler(entClient, tokenSvc, subClient, authService, logger)
	apiKeyHandler := handlers.NewAPIKeyHandler(entClient, logger)
	apiKeyHandler.SetInternalServiceKey(cfg.InternalServiceKey) // trust X-Original-Client-IP from S2S callers only
	appHandler := handlers.NewAppHandler(entClient, logger)
	appHandler.SetRotationGrace(cfg.Token.ClientSecretGrace, cfg.Token.ClientSecretMaxGrace)
	etimsNotifier := handlers.NewEtimsSupportNotifier(integrationSvc, cfg.Notifications.BaseURL, cfg.InternalServiceKey, logger)
	integrationRequestHandler := handlers.NewIntegrationRequestHandler(entClient, etimsNotifier, hasher, authService, logger)
	integrationRequestHandler.SetAuthUIURL(cfg.App.AuthUIURL)
	userHandler := handlers.NewUserHandler(entClient, hasher, authService, redisClient, cfg.Redis.Namespace, cfg.App.AuthUIURL, logger).
		WithSetPasswordLinks(authService)
	userHandler.SetAccessResolver(accessResolver)
	// Saved user signatures live on the private bucket (auth/users/<id>/signatures/).
	userHandler.SetSignatureStore(mediaStore)
	// Profile pictures still inline as data: URIs move to object storage once (no-op after).
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if n, err := userHandler.RelinkInlineAvatars(rctx); err != nil {
			logger.Warn("inline profile pictures not relinked", zap.Error(err))
		} else if n > 0 {
			logger.Info("inline profile pictures moved to object storage", zap.Int("users", n))
		}
	}()
	// Legal signatures go to the private bucket (auth/<tenant>/signatures/), the row keeps the key.
	handlers.RegisterLegalMediaTypes()
	legalHandler := handlers.NewLegalHandler(entClient, mediaStore, logger).
		WithMinNotice(cfg.Legal.MinNoticeDays, cfg.Legal.MinNoticeDaysByType).
		WithPublicSite(cfg.App.AuthUIURL)
	resellerHandler := handlers.NewResellerHandler(entClient, logger)
	resellerPortalHandler := handlers.NewResellerPortalHandler(entClient, logger)
	referralLinkHandler := handlers.NewReferralLinkHandler(entClient, logger)
	equityPortalHandler := handlers.NewEquityPortalHandler(entClient, tokenSvc, cfg.Token.Issuer, cfg.App.AuthUIURL, logger)
	rbacHandler := handlers.NewRBACHandler(authService, logger)

	// Platform infrastructure monitoring — reads live cluster state via the
	// auth-api-monitor ServiceAccount (read-only RBAC). Absent in local dev
	// (no in-cluster token available), where the handler degrades to 503
	// rather than blocking startup.
	k8sMonitorClient, k8sErr := k8sclient.NewInClusterClient()
	if k8sErr != nil {
		logger.Warn("platform infra monitoring disabled: not running in-cluster", zap.Error(k8sErr))
	} else {
		// Surfaced as DependencyHealth in the platform-monitor dashboard — a
		// pod can be Running while unable to reach Redis, which is exactly
		// what happened during the 2026-08-16 AOF-corruption incident.
		k8sMonitorClient.SetDependencyPing("redis", func(ctx context.Context) error {
			return redisClient.Ping(ctx).Err()
		})
		k8sMonitorClient.SetServiceKey(cfg.InternalServiceKey)
	}
	k8sMonitorHandler := handlers.NewK8sMonitorHandler(k8sMonitorClient, logger)

	// Sealed Secrets rotate/backup-refresh trigger — dispatches a devops-k8s GitHub Action,
	// never touches the cluster or key material directly. cfg.DevOps.RepoToken is empty until
	// explicitly configured; the handler degrades to a clear 503 rather than blocking startup.
	sealedSecretsHandler := handlers.NewSealedSecretsHandler(cfg.DevOps.RepoToken, cfg.DevOps.RepoOwner, cfg.DevOps.RepoName, logger)

	swaggerHandler, err := handlers.NewSwaggerHandler(apiKeyHandler)
	if err != nil {
		return nil, fmt.Errorf("build swagger handler: %w", err)
	}

	router := httpapi.NewRouter(httpapi.RouterDeps{
		TenantAppHosts:         cfg.Security.TenantAppHosts,
		Development:            cfg.App.Environment == "development" || cfg.App.Environment == "local",
		DomainHandler:          domainHandler,
		OutletHandler:          outletHandler,
		InternalServiceKey:     cfg.InternalServiceKey,
		ValidateInternalAppKey: appHandler.IsValidInternalServiceToken,
		SwaggerHandler:         swaggerHandler,
		HealthHandler:          handlers.Health,
		MetricsHandler:         promhttp.Handler(),
		UserHandler:            userHandler,
		LegalHandler:           legalHandler,
		ResellerHandler:        resellerHandler,
		ResellerPortalHandler:  resellerPortalHandler,
		ReferralLinkHandler:    referralLinkHandler,
		EquityPortalHandler:    equityPortalHandler,
		RBACHandler:            rbacHandler,
		K8sMonitorHandler:      k8sMonitorHandler,
		SealedSecretsHandler:   sealedSecretsHandler,
		EquityPortalAuth:       handlers.EquityPortalAuth(tokenSvc),
		AuthHandlers: httpapi.AuthHandlers{
			Register:                           authHandler.Register,
			RegisterOAuth:                      authHandler.RegisterOAuth,
			SendEmailCode:                      authHandler.SendEmailCode,
			VerifyEmailCode:                    authHandler.VerifyEmailCode,
			SendMyEmailCode:                    authHandler.SendMyEmailCode,
			RequestPhoneOTP:                    authHandler.RequestPhoneOTP,
			VerifyPhoneOTP:                     authHandler.VerifyPhoneOTP,
			VerifyMyEmailCode:                  authHandler.VerifyMyEmailCode,
			S2SSendUserEmailCode:               authHandler.S2SSendUserEmailCode,
			S2SVerifyUserEmailCode:             authHandler.S2SVerifyUserEmailCode,
			S2SUserPlatformOwner:               authHandler.S2SUserPlatformOwner,
			S2SUserByPhone:                     authHandler.S2SUserByPhone,
			S2SUserVerifiedPhone:               authHandler.S2SUserVerifiedPhone,
			S2SRecordProvenPhone:               authHandler.S2SRecordProvenPhone,
			S2SUserMergedFrom:                  authHandler.S2SUserMergedFrom,
			S2SUserSignature:                   userHandler.S2SUserSignature,
			S2SPutUserSignature:                userHandler.S2SPutUserSignature,
			S2SDeleteUserSignature:             userHandler.S2SDeleteUserSignature,
			AdminMergeUser:                     authHandler.AdminMergeUser,
			ListMyEmails:                       authHandler.ListMyEmails,
			ListMyIdentities:                   authHandler.ListMyIdentities,
			LinkMyIdentity:                     authHandler.LinkMyIdentity,
			UnlinkMyIdentity:                   authHandler.UnlinkMyIdentity,
			SendAddEmailCode:                   authHandler.SendAddEmailCode,
			VerifyAddEmailCode:                 authHandler.VerifyAddEmailCode,
			SetPrimaryMyEmail:                  authHandler.SetPrimaryMyEmail,
			DeleteMyEmail:                      authHandler.DeleteMyEmail,
			ListMyPhones:                       authHandler.ListMyPhones,
			AddMyPhone:                         authHandler.AddMyPhone,
			SendMyPhoneCode:                    authHandler.SendMyPhoneCode,
			VerifyMyPhoneCode:                  authHandler.VerifyMyPhoneCode,
			SetPrimaryMyPhone:                  authHandler.SetPrimaryMyPhone,
			DeleteMyPhone:                      authHandler.DeleteMyPhone,
			Login:                              authHandler.Login,
			Refresh:                            authHandler.Refresh,
			SessionStart:                       authHandler.SessionStart,
			SessionRefresh:                     authHandler.SessionRefresh,
			SessionEnd:                         authHandler.SessionEnd,
			RequestPasswordReset:               authHandler.RequestPasswordReset,
			ConfirmPasswordReset:               authHandler.ConfirmPasswordReset,
			Me:                                 authHandler.Me,
			MyMemberships:                      authHandler.MyMemberships,
			SwitchMySessionTenant:              authHandler.SwitchMySessionTenant,
			Logout:                             authHandler.Logout,
			LogoutGet:                          authHandler.LogoutGet,
			GoogleOAuthStart:                   authHandler.GoogleOAuthStart,
			GoogleOAuthCallback:                authHandler.GoogleOAuthCallback,
			GitHubOAuthStart:                   authHandler.GitHubOAuthStart,
			GitHubOAuthCallback:                authHandler.GitHubOAuthCallback,
			MicrosoftOAuthStart:                authHandler.MicrosoftOAuthStart,
			SocialMFAVerify:                    authHandler.SocialMFAVerify,
			SocialMFAMethods:                   authHandler.SocialMFAMethods,
			SocialMFASendCode:                  authHandler.SocialMFASendCode,
			VerifyPhoneTOTP:                    authHandler.VerifyPhoneTOTP,
			RecoveryStart:                      authHandler.RecoveryStart,
			RecoveryVerify:                     authHandler.RecoveryVerify,
			GetMySecurity:                      authHandler.GetMySecurity,
			SendMySecurityProofCode:            authHandler.SendMySecurityProofCode,
			SendMySecurityContactCode:          authHandler.SendMySecurityContactCode,
			SetMyRecoveryEmail:                 authHandler.SetMyRecoveryEmail,
			SetMyRecoveryPhone:                 authHandler.SetMyRecoveryPhone,
			SetMyDefaultMFAMethod:              authHandler.SetMyDefaultMFAMethod,
			MicrosoftOAuthCallback:             authHandler.MicrosoftOAuthCallback,
			TikTokOAuthStart:                   authHandler.TikTokOAuthStart,
			TikTokOAuthCallback:                authHandler.TikTokOAuthCallback,
			WellKnownConfig:                    oidcHandler.WellKnownConfig,
			JWKS:                               oidcHandler.JWKS,
			Authorize:                          oidcHandler.Authorize,
			Token:                              oidcHandler.Token,
			UserInfo:                           oidcHandler.UserInfo,
			MFAStartTOTP:                       mfaHandler.StartTOTP,
			MFAConfirmTOTP:                     mfaHandler.ConfirmTOTP,
			MFARegenerateBackupCodes:           mfaHandler.RegenerateBackupCodes,
			MFAConsumeBackupCode:               mfaHandler.ConsumeBackupCode,
			AcceptTerms:                        authHandler.AcceptTerms,
			ChangePassword:                     authHandler.ChangePassword,
			ListSessions:                       authHandler.ListSessions,
			RevokeSession:                      authHandler.RevokeSession,
			RevokeAllSessions:                  authHandler.RevokeAllSessions,
			ListActiveIntegrations:             authHandler.ListActiveIntegrations,
			AdminUpsertEntitlement:             adminHandler.UpsertEntitlement,
			AdminListEntitlements:              adminHandler.ListEntitlements,
			AdminIncrementUsage:                adminHandler.IncrementUsage,
			AdminCreateTenant:                  adminHandler.CreateTenant,
			AdminListTenants:                   adminHandler.ListTenants,
			AdminUpdateTenant:                  adminHandler.UpdateTenant,
			GetTenantPrivate:                   adminHandler.GetTenantPrivate,
			AdminDeleteTenant:                  adminHandler.DeleteTenant,
			AdminApproveTenant:                 adminHandler.ApproveTenant,
			AdminInviteBusiness:                adminHandler.InviteBusiness,
			AdminRejectTenant:                  adminHandler.RejectTenant,
			AdminProvisionTenantOAuthRedirects: adminHandler.ProvisionTenantOAuthRedirects,
			AdminGetTenantBackup:               adminHandler.GetTenantBackup,
			AdminStartTenantBackup:             adminHandler.StartTenantBackup,
			AdminDownloadTenantBackup:          adminHandler.DownloadTenantBackup,
			AdminBackupServices:                adminHandler.BackupServices,
			PreviewTenantMerge:                 adminHandler.PreviewTenantMerge,
			StartTenantMerge:                   adminHandler.StartTenantMerge,
			GetTenantMerge:                     adminHandler.GetTenantMerge,
			RetryTenantMerge:                   adminHandler.RetryTenantMerge,
			AdminCreateClient:                  adminHandler.CreateClient,
			AdminListClients:                   adminHandler.ListClients,
			AdminGetClient:                     adminHandler.GetClient,
			AdminUpdateClient:                  adminHandler.UpdateClient,
			AdminDeleteClient:                  adminHandler.DeleteClient,
			AdminRotateClientSecret:            adminHandler.RotateClientSecret,
			AdminRotateKeys:                    adminHandler.RotateKeys,
			PublicCreateTenant:                 adminHandler.CreateTenantPublic,
			PublicGetTenantBySlug:              adminHandler.GetTenantBySlugPublic,
			PublicGetTenantLogo:                adminHandler.GetTenantLogoPublic,
			PublicGetTenantByID:                adminHandler.GetTenantByIDPublic,
			PublicListMarketplaceTenants:       adminHandler.ListMarketplaceTenants,
			AdminCreateIntegrationConfig:       adminHandler.CreateIntegrationConfig,
			AdminGetIntegrationConfig:          adminHandler.GetIntegrationConfig,
			AdminListIntegrationConfigs:        adminHandler.ListIntegrationConfigs,
			S2SPlatformAlertSettings:           adminHandler.S2SPlatformAlertSettings,
			AdminDeleteIntegrationConfig:       adminHandler.DeleteIntegrationConfig,
			AdminUpdateIntegrationStatus:       adminHandler.UpdateIntegrationStatus,
			// Tenant member management
			AddTenantMember:               adminHandler.AddTenantMember,
			S2SMemberAppAccess:            adminHandler.S2SMemberAppAccess,
			MyInvitations:                 adminHandler.MyInvitations,
			AcceptInvitation:              adminHandler.AcceptInvitation,
			DeclineInvitation:             adminHandler.DeclineInvitation,
			ListTenantMembers:             adminHandler.ListTenantMembers,
			UpdateTenantMember:            adminHandler.UpdateTenantMember,
			GetOrgSwitcherMembers:         adminHandler.GetOrgSwitcherMembers,
			PutOrgSwitcherMembers:         adminHandler.PutOrgSwitcherMembers,
			S2SMemberOutletLimit:          adminHandler.S2SMemberOutletLimit,
			RemoveTenantMember:            adminHandler.RemoveTenantMember,
			AdminAssignableRoles:          adminHandler.AssignableRoles,
			AdminTenantPermissions:        adminHandler.TenantPermissions,
			AdminBackfillCustomerServices: adminHandler.BackfillCustomerServices,
			S2SListTenantUsers:            adminHandler.S2SListTenantUsers,
			S2STenantBillingContact:       adminHandler.S2STenantBillingContact,
			S2STenantTaxIdentity:          adminHandler.S2STenantTaxIdentity,
			S2SSetGoogleReview:            adminHandler.S2SSetGoogleReview,
			S2STenantsReach:               adminHandler.S2STenantsReach,
			S2SUserEmailVerification:      adminHandler.S2SUserEmailVerification,
			S2SMFAStatus:                  adminHandler.S2SMFAStatus,
			S2SMFAVerify:                  adminHandler.S2SMFAVerify,
			SetUserServicePIN:             adminHandler.SetUserServicePIN,
			ValidateAPIKey:                apiKeyHandler.ValidateAPIKey,
			// App management
			AdminCreateApp:       appHandler.CreateApp,
			AdminListApps:        appHandler.ListApps,
			AdminGetApp:          appHandler.GetApp,
			AdminUpdateApp:       appHandler.UpdateApp,
			AdminRevokeApp:       appHandler.RevokeApp,
			AdminDeleteApp:       appHandler.DeleteApp,
			AdminRotateAppToken:  appHandler.RotateToken,
			AdminRotateAppSecret: appHandler.RotateSecret,
			AdminSuspendApp:      appHandler.SuspendApp,
			AdminResumeApp:       appHandler.ResumeApp,
			AdminPromoteApp:      appHandler.PromoteToProduction,
			// Integration requests (eTIMS + future integrations)
			CreateIntegrationRequest:      integrationRequestHandler.CreateIntegrationRequest,
			ListMyIntegrationRequests:     integrationRequestHandler.ListMyIntegrationRequests,
			AdminListIntegrationRequests:  integrationRequestHandler.ListIntegrationRequests,
			AdminUpdateIntegrationRequest: integrationRequestHandler.UpdateIntegrationRequestStatus,
			S2SNotifyIntegrationRequest:   integrationRequestHandler.S2SNotifyIntegrationRequest,
			// OTP (email verification for Vera AI ticket flow)
			SendOTP:   authHandler.SendOTP,
			VerifyOTP: authHandler.VerifyOTP,
			// Public widget codes and the S2S token trade for ticketing-api.
			SendPublicOTP:       authHandler.SendPublicOTP,
			VerifyPublicOTP:     authHandler.VerifyPublicOTP,
			S2SValidateOTPToken: authHandler.S2SValidateOTPToken,
			// Platform backup management (single shared handler instance)
			ListBackups:    backupHandler.ListBackups,
			DownloadBackup: backupHandler.DownloadBackup,
			// WebAuthn / passkey biometric login
			WebAuthnBeginRegistration:    webAuthnHandlerFunc(webAuthnHandler, func(h *handlers.WebAuthnHandler) http.HandlerFunc { return h.BeginRegistration }),
			WebAuthnFinishRegistration:   webAuthnHandlerFunc(webAuthnHandler, func(h *handlers.WebAuthnHandler) http.HandlerFunc { return h.FinishRegistration }),
			WebAuthnBeginAuthentication:  webAuthnHandlerFunc(webAuthnHandler, func(h *handlers.WebAuthnHandler) http.HandlerFunc { return h.BeginAuthentication }),
			WebAuthnFinishAuthentication: webAuthnHandlerFunc(webAuthnHandler, func(h *handlers.WebAuthnHandler) http.HandlerFunc { return h.FinishAuthentication }),
			WebAuthnListCredentials:      webAuthnHandlerFunc(webAuthnHandler, func(h *handlers.WebAuthnHandler) http.HandlerFunc { return h.ListCredentials }),
			WebAuthnDeleteCredential:     webAuthnHandlerFunc(webAuthnHandler, func(h *handlers.WebAuthnHandler) http.HandlerFunc { return h.DeleteCredential }),
		},
		RequireAuthHandler: authMiddleware.RequireAuth,
		TryAuthHandler:     authMiddleware.TryAuth,
		RateLimitLogin:     rateLimits.Login(),
		RateLimitToken:     rateLimits.Token(),
		RateLimitSensitive: rateLimits.Sensitive(),
	})

	server := &http.Server{
		Addr:              fmt.Sprintf("%s:%d", cfg.HTTP.Host, cfg.HTTP.Port),
		Handler:           router,
		ReadTimeout:       cfg.HTTP.ReadTimeout,
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout,
		WriteTimeout:      cfg.HTTP.WriteTimeout,
		IdleTimeout:       cfg.HTTP.IdleTimeout,
	}

	// Start NATS subscription sync subscriber (updates denormalised sub fields on tenant)
	var subSubscriber *platformevents.SubscriptionSubscriber
	if natsConn != nil {
		subSubscriber = platformevents.NewSubscriptionSubscriber(entClient, redisClient, cfg.Redis.Namespace, logger)
		if err := subSubscriber.Start(natsConn); err != nil {
			logger.Warn("failed to start subscription subscriber", zap.Error(err))
			subSubscriber = nil
		}
	}

	// Outlet/branch two-way sync: mirrors treasury-api's registered KRA branch_id onto the
	// outlet's own metadata so inventory-api/pos-api/treasury-api itself can all read one
	// shared label instead of each needing a copy of treasury-api's EtimsDevice.
	var etimsBranchSub *platformevents.EtimsBranchSubscriber
	if natsConn != nil {
		etimsBranchSub = platformevents.NewEtimsBranchSubscriber(entClient, logger)
		if err := etimsBranchSub.Start(natsConn); err != nil {
			logger.Warn("failed to start etims-branch subscriber", zap.Error(err))
			etimsBranchSub = nil
		}
	}

	// Tenant merges: each service answers its merge step on <service>.tenant.merge.completed|failed.
	var mergeResultSub *platformevents.MergeResultSubscriber
	if natsConn != nil {
		mergeResultSub = platformevents.NewMergeResultSubscriber(tenantMerges, logger)
		if err := mergeResultSub.Start(natsConn); err != nil {
			logger.Warn("failed to start tenant-merge subscriber", zap.Error(err))
			mergeResultSub = nil
		}
	}

	// HR exits: a person who left a company in the ERP loses their login there, and gets it back
	// when they are taken back.
	if natsConn != nil {
		employment := platformevents.NewEmploymentSubscriber(members.NewEmployment(entClient, logger), logger)
		if err := employment.Start(natsConn); err != nil {
			logger.Warn("failed to start employment subscriber", zap.Error(err))
		}
	}

	return &App{
		cfg:                    cfg,
		logger:                 logger,
		entClient:              entClient,
		db:                     sqlDB,
		redis:                  redisClient,
		natsConn:               natsConn,
		outboxPublisher:        outboxPub,
		subscriptionSubscriber: subSubscriber,
		etimsBranchSubscriber:  etimsBranchSub,
		mergeResultSubscriber:  mergeResultSub,
		httpServer:             server,
	}, nil
}

// Run starts the HTTP server with TLS if certificates are configured.
func (a *App) Run() error {
	if a.cfg.HTTP.TLSCertFile != "" && a.cfg.HTTP.TLSKeyFile != "" {
		a.logger.Info("starting HTTPS server",
			zap.String("cert", a.cfg.HTTP.TLSCertFile),
			zap.String("key", a.cfg.HTTP.TLSKeyFile),
			zap.String("addr", a.httpServer.Addr),
		)
		return a.httpServer.ListenAndServeTLS(a.cfg.HTTP.TLSCertFile, a.cfg.HTTP.TLSKeyFile)
	}
	a.logger.Info("starting HTTP server", zap.String("addr", a.httpServer.Addr))
	return a.httpServer.ListenAndServe()
}

// Shutdown gracefully stops the HTTP server and closes resources.
func (a *App) Shutdown(ctx context.Context) error {
	shutdownErr := a.httpServer.Shutdown(ctx)

	// Stop subscribers and outbox publisher
	if a.subscriptionSubscriber != nil {
		a.subscriptionSubscriber.Stop()
	}
	if a.etimsBranchSubscriber != nil {
		a.etimsBranchSubscriber.Stop()
	}
	if a.mergeResultSubscriber != nil {
		a.mergeResultSubscriber.Stop()
	}
	if a.outboxPublisher != nil {
		a.outboxPublisher.Stop()
	}

	// Drain and close NATS
	if a.natsConn != nil {
		a.natsConn.Drain()
		a.natsConn.Close()
	}

	if err := a.entClient.Close(); err != nil {
		a.logger.Warn("failed to close ent client", zap.Error(err))
		if shutdownErr == nil {
			shutdownErr = err
		}
	}
	if a.db != nil {
		if err := a.db.Close(); err != nil {
			a.logger.Warn("failed to close database", zap.Error(err))
			if shutdownErr == nil {
				shutdownErr = err
			}
		}
	}
	if err := a.redis.Close(); err != nil {
		a.logger.Warn("failed to close redis client", zap.Error(err))
		if shutdownErr == nil {
			shutdownErr = err
		}
	}
	return shutdownErr
}

// webAuthnHandlerFunc returns nil if handler is nil (WebAuthn disabled), or calls f(handler).
func webAuthnHandlerFunc(h *handlers.WebAuthnHandler, f func(*handlers.WebAuthnHandler) http.HandlerFunc) http.HandlerFunc {
	if h == nil {
		return nil
	}
	return f(h)
}

// MemberPlanLookup adapts subscription-service to access.EntitlementFunc: nil when subscriptions
// are off (every tenant ungated); tags nil when the tenant has no subscription.
func MemberPlanLookup(subClient *subscriptionclient.Client) access.EntitlementFunc {
	if subClient == nil {
		return nil
	}
	return func(ctx context.Context, tenantID uuid.UUID) ([]string, string, error) {
		sub, err := subClient.GetTenantSubscription(ctx, tenantID)
		if err != nil || sub == nil {
			return nil, "", err
		}
		tags := sub.ActiveServiceTags
		if tags == nil {
			tags = []string{}
		}
		return tags, sub.BillingMode, nil
	}
}

// MemberServiceTags reads a tenant's active service tags for the organisation switcher: nil
// when subscriptions are off (every tenant ungated), empty when the tenant has no subscription.
func MemberServiceTags(subClient *subscriptionclient.Client) func(context.Context, uuid.UUID) ([]string, error) {
	if subClient == nil {
		return nil
	}
	return func(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
		sub, err := subClient.GetTenantSubscription(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		if sub == nil || sub.ActiveServiceTags == nil {
			return []string{}, nil
		}
		return sub.ActiveServiceTags, nil
	}
}

// DomainPlanLookup reads what the custom domain plan gate needs: whether the tenant is exempt
// from gating (platform, demo) and its plan's feature codes. No subscription means no features.
// DomainAddLimiter allows perDay domain additions per tenant and UTC day, counted in Redis (shared
// by every replica). perDay <= 0 turns the limit off.
func DomainAddLimiter(rdb redis.Cmdable, namespace string, perDay int) domains.AddLimiter {
	if perDay <= 0 || rdb == nil {
		return nil
	}
	return func(ctx context.Context, tenantID uuid.UUID) (bool, error) {
		key := fmt.Sprintf("%s:domains:adds:%s:%s", namespace, tenantID, time.Now().UTC().Format("20060102"))
		n, err := rdb.Incr(ctx, key).Result()
		if err != nil {
			return false, err
		}
		if n == 1 {
			rdb.Expire(ctx, key, 25*time.Hour)
		}
		return n <= int64(perDay), nil
	}
}

func DomainPlanLookup(subClient *subscriptionclient.Client) domains.PlanLookup {
	return func(ctx context.Context, tenantID uuid.UUID) (domains.PlanInfo, error) {
		entitled, err := subClient.GetEntitledServices(ctx, tenantID)
		if err != nil {
			return domains.PlanInfo{}, err
		}
		if entitled.Exempt {
			return domains.PlanInfo{Exempt: true}, nil
		}
		sub, err := subClient.GetTenantSubscription(ctx, tenantID)
		if err != nil {
			return domains.PlanInfo{}, err
		}
		if sub == nil {
			return domains.PlanInfo{}, nil
		}
		return domains.PlanInfo{Features: sub.Features}, nil
	}
}

// DomainDowngradeNotifier emails the business (its contact email) when a custom domain enters
// its grace after a downgrade, is paused, or comes back: outbox event
// auth.domain.<grace|paused|restored>.notify for notifications-api (one template, auth/domain_notice,
// with the sentence for each kind in "reason" and a link to the Domains tab in "login_url").
// A tenant with no contact email gets no email; the Domains tab still shows the state.
func DomainDowngradeNotifier(client *ent.Client, authUIURL string, logger *zap.Logger) domains.DowngradeNotifier {
	return func(ctx context.Context, tenantID uuid.UUID, host, service, kind string, until time.Time) {
		t, err := client.Tenant.Get(ctx, tenantID)
		if err != nil || t.ContactEmail == nil || strings.TrimSpace(*t.ContactEmail) == "" {
			return
		}
		app := service
		if target, ok := domains.Target(service); ok {
			app = target.Name
		}
		reason := ""
		switch kind {
		case domains.NoticeGrace:
			reason = fmt.Sprintf("Your plan no longer includes a custom domain for %s. %s keeps working until %s; upgrade before then to keep it.",
				app, host, until.Format("2 January 2006"))
		case domains.NoticePaused:
			reason = fmt.Sprintf("%s is paused because your plan no longer includes a custom domain for %s. Upgrade and it comes back at once.", host, app)
		case domains.NoticeRestored:
			reason = fmt.Sprintf("%s is working again on %s.", host, app)
		}
		data := map[string]any{
			"tenant_id": tenantID.String(), "email": strings.TrimSpace(*t.ContactEmail), "name": t.Name, "org_name": t.Name,
			"hostname": host, "service": service, "reason": reason,
			"login_url": strings.TrimRight(authUIURL, "/") + "/dashboard/my-tenant?tab=domains",
		}
		if !until.IsZero() {
			data["grace_until"] = until.UTC().Format(time.RFC3339)
		}
		if err := outbox.Write(ctx, client, tenantID, "auth.domain", tenantID, kind+".notify", "", data); err != nil {
			logger.Warn("domain downgrade notice not queued", zap.String("hostname", host), zap.Error(err))
		}
	}
}

// NewSubscriptionClient builds the subscription-service client for JWT enrichment and member
// services, or nil when subscriptions are off. Shared by the server and cmd/member-services.
func NewSubscriptionClient(cfg *config.Config, logger *zap.Logger) *subscriptionclient.Client {
	var subClient *subscriptionclient.Client
	// Subscription client for JWT enrichment (optional), authenticated with the shared
	// internal service key. Rotating the key means rotating the platform App's secret and the
	// INTERNAL_SERVICE_KEY secret of every service, so there is no second copy in the database.
	if cfg.Subscription.Enabled && cfg.Subscription.BaseURL != "" {
		subClient = subscriptionclient.NewClient(subscriptionclient.Config{
			BaseURL: cfg.Subscription.BaseURL,
			APIKey:  cfg.InternalServiceKey,
			Timeout: cfg.Subscription.Timeout,
		}, logger)
		logger.Info("subscription client initialized", zap.String("base_url", cfg.Subscription.BaseURL))
	}
	return subClient
}

// parseAppURLs reads "app=url,app2=url2" (BUSINESS_INVITE_APP_URLS). Only https addresses are
// kept, so an invite link can never point at a plain-http or script URL.
func parseAppURLs(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if ok && k != "" && strings.HasPrefix(v, "https://") {
			out[k] = v
		}
	}
	return out
}
