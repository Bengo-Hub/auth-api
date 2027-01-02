package oidc

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/bengobox/auth-api/internal/ent/oauthclient"
)

// appHostsTTL is how long the hosts of the registered apps are kept in memory.
const appHostsTTL = 5 * time.Minute

// AppHosts lists the hosts of every app registered for sign-in, from its redirect addresses. An app
// that may receive a sign-in may also be returned to after a sign-out, so a new app needs no entry
// in a second list. A failed read answers the last known hosts.
func (s *Service) AppHosts(ctx context.Context) []string {
	s.hostsMu.Lock()
	defer s.hostsMu.Unlock()
	if s.hosts != nil && time.Since(s.hostsAt) < appHostsTTL {
		return s.hosts
	}
	rows, err := s.entClient.OAuthClient.Query().Select(oauthclient.FieldRedirectUris).All(ctx)
	if err != nil {
		return s.hosts
	}
	hosts := []string{}
	for _, c := range rows {
		hosts = append(hosts, c.RedirectUris...)
	}
	s.hosts, s.hostsAt = redirectHosts(hosts), time.Now()
	return s.hosts
}

// redirectHosts returns the distinct https hosts of redirect addresses, lower case and without
// "www.". Development addresses (http) are left out.
func redirectHosts(uris []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range uris {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Scheme != "https" || u.Host == "" {
			continue
		}
		host := strings.TrimPrefix(strings.ToLower(u.Host), "www.")
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}
