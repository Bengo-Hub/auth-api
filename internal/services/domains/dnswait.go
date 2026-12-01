package domains

import (
	"context"
	"errors"
	"hash/fnv"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/publicsuffix"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantdomain"
)

// StatusDNSTimeout is a domain whose DNS never pointed at the platform within the wait. The
// reconciler stops checking it; "Check again" still runs one check and moves it on when DNS is
// right.
const StatusDNSTimeout = "dns_timeout"

var (
	ErrTooManyDomains  = errors.New("this business already has the most custom domains allowed; remove one first")
	ErrAddRateLimited  = errors.New("too many domains added today; try again tomorrow")
	ErrAddLimitUnknown = errors.New("could not check the daily domain limit; try again shortly")
)

// DNSWait bounds how often and how long the reconciler checks DNS for a pending domain. Checks
// back off with the domain's age (the next check waits a quarter of the age so far, between Base
// and Cap, plus up to Jitter of it), so a fresh domain is seen within seconds and a forgotten one
// costs a lookup an hour. After MaxWait the domain moves to dns_timeout and is no longer checked.
type DNSWait struct {
	Base    time.Duration
	Cap     time.Duration
	MaxWait time.Duration
	Jitter  float64
}

// DefaultDNSWait: 30 s to 1 h between checks, give up after 7 days, 10% jitter.
func DefaultDNSWait() DNSWait {
	return DNSWait{Base: 30 * time.Second, Cap: time.Hour, MaxWait: 7 * 24 * time.Hour, Jitter: 0.1}
}

func (w DNSWait) normalised() DNSWait {
	d := DefaultDNSWait()
	if w.Base > 0 {
		d.Base = w.Base
	}
	if w.Cap > 0 {
		d.Cap = w.Cap
	}
	if d.Cap < d.Base {
		d.Cap = d.Base
	}
	if w.MaxWait > 0 {
		d.MaxWait = w.MaxWait
	}
	if w.Jitter >= 0 && w.Jitter <= 1 {
		d.Jitter = w.Jitter
	}
	return d
}

// delay is the wait before the next DNS check of a domain of this age. The jitter is derived from
// the host and the last check so replicas agree and tests are repeatable.
func (w DNSWait) delay(age time.Duration, host string, last time.Time) time.Duration {
	w = w.normalised()
	d := age / 4
	if d < w.Base {
		d = w.Base
	}
	if d > w.Cap {
		d = w.Cap
	}
	if w.Jitter > 0 {
		h := fnv.New32a()
		_, _ = h.Write([]byte(host + "|" + last.UTC().Format(time.RFC3339)))
		frac := float64(h.Sum32()%1000) / 1000
		d += time.Duration(float64(d) * w.Jitter * frac)
	}
	return d
}

// SetDNSWait sets the DNS check schedule (config DOMAINS_DNS_*).
func (s *Service) SetDNSWait(w DNSWait) { s.dnsWait = w.normalised() }

// dnsCheckDue reports whether the reconciler should step this row now. Only pending domains are
// spaced out; issuing, failed and removing rows are cheap cluster reads and step every round.
func (s *Service) dnsCheckDue(row *ent.TenantDomain, now time.Time) bool {
	if row.Status != StatusPendingDNS || row.LastCheckedAt == nil {
		return true
	}
	age := now.Sub(row.CreatedAt)
	return !now.Before(row.LastCheckedAt.Add(s.dnsWait.delay(age, row.Hostname, *row.LastCheckedAt)))
}

// dnsGivenUp reports whether a pending domain has waited longer than MaxWait.
func (s *Service) dnsGivenUp(row *ent.TenantDomain, now time.Time) bool {
	w := s.dnsWait.normalised()
	return now.Sub(row.CreatedAt) > w.MaxWait
}

// SetCNAMETarget sets the DNS-only platform hostname a tenant's subdomain points at with a CNAME
// (config DOMAINS_CNAME_TARGET). Empty keeps the A record for every domain.
func (s *Service) SetCNAMETarget(host string) {
	s.cnameTarget = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// cnameTargetTTL is how long the answer of cnameTargetReady is kept.
const cnameTargetTTL = 10 * time.Minute

// cnameTargetReady reports whether the CNAME target resolves to the origin, so a tenant is never
// told to point at a name that does not exist yet (the A record is shown until it does). The
// answer is cached for cnameTargetTTL; a test can preset it with targetOK.
func (s *Service) cnameTargetReady() bool {
	s.cacheMu.Lock()
	if s.targetOK != nil && time.Since(s.targetAt) < cnameTargetTTL {
		ok := *s.targetOK
		s.cacheMu.Unlock()
		return ok
	}
	s.cacheMu.Unlock()
	// The lookup runs outside the lock so host resolution is never held up by it.
	ok := s.originIP == "" || s.resolvesTo(s.cnameTarget, s.originIP)
	s.cacheMu.Lock()
	s.targetOK, s.targetAt = &ok, time.Now()
	s.cacheMu.Unlock()
	return ok
}

// isApex reports whether host is a registrable domain itself (example.co.ke), where DNS allows no
// CNAME, so the record to add is an A record.
func isApex(host string) bool {
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	return err != nil || root == host
}

// dnsRecordFor is the record a tenant adds at their own DNS provider: a CNAME to the platform
// target for a subdomain, an A record to the origin for an apex domain or without a target.
func (s *Service) dnsRecordFor(host string) *DNSRecord {
	if s.cnameTarget != "" && !isApex(host) && s.cnameTargetReady() {
		return &DNSRecord{Type: "CNAME", Name: host, Value: s.cnameTarget}
	}
	if s.originIP == "" {
		return nil
	}
	return &DNSRecord{Type: "A", Name: host, Value: s.originIP}
}

// AddLimiter counts one domain addition for a tenant and reports whether it is within the daily
// allowance. Backed by Redis in the app (one counter per tenant and day).
type AddLimiter func(ctx context.Context, tenantID uuid.UUID) (bool, error)

// SetAddLimits caps a tenant's domains (maxPerTenant, 0 = no cap) and its additions per day.
// Each addition orders a Let's Encrypt certificate on the platform's shared ACME account, so a
// tenant adding and removing in a loop must not use up the platform's issuance limits.
func (s *Service) SetAddLimits(maxPerTenant int, limiter AddLimiter) {
	s.maxPerTenant, s.addLimiter = maxPerTenant, limiter
}

// checkAddLimits runs before a domain row is created.
func (s *Service) checkAddLimits(ctx context.Context, tenantID uuid.UUID) error {
	if s.maxPerTenant > 0 {
		n, err := s.ent.TenantDomain.Query().Where(tenantdomain.TenantID(tenantID)).Count(ctx)
		if err != nil {
			return err
		}
		if n >= s.maxPerTenant {
			return ErrTooManyDomains
		}
	}
	if s.addLimiter != nil {
		ok, err := s.addLimiter(ctx, tenantID)
		if err != nil {
			return ErrAddLimitUnknown
		}
		if !ok {
			return ErrAddRateLimited
		}
	}
	return nil
}
