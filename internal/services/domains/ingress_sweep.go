package domains

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantdomain"
)

// The reconciler only steps domains that are not settled, so an active domain's Ingress is
// rewritten only on "Check again". When the desired Ingress changes (cookie affinity was added on
// 2026-12-01) the active ones would keep the old shape, so each process sweeps them once: every
// active domain's Ingress is brought to the desired shape (unchanged ones are not written). A
// failed sweep is retried with backoff and abandoned after sweepMaxAttempts, never looped.
const (
	sweepPageSize    = 100
	sweepMaxPages    = 50 // 5,000 active domains, far above today's count
	sweepMaxAttempts = 6
	sweepBaseBackoff = time.Minute
	sweepMaxBackoff  = time.Hour
)

// retryGate tracks one bounded job: due until it succeeds or runs out of attempts, waiting an
// exponentially growing delay after each failure.
type retryGate struct {
	done     bool
	failures int
	next     time.Time
}

func (g *retryGate) due(now time.Time) bool { return !g.done && !now.Before(g.next) }

// record notes an attempt's outcome and reports whether the job was given up.
func (g *retryGate) record(now time.Time, failed bool) (gaveUp bool) {
	if !failed {
		g.done = true
		return false
	}
	g.failures++
	if g.failures >= sweepMaxAttempts {
		g.done = true
		return true
	}
	delay := sweepBaseBackoff << (g.failures - 1)
	if delay > sweepMaxBackoff {
		delay = sweepMaxBackoff
	}
	g.next = now.Add(delay)
	return false
}

// sweepActiveIngresses runs the once-per-process sweep when it is due.
func (s *Service) sweepActiveIngresses(ctx context.Context, now time.Time) {
	s.sweepMu.Lock()
	defer s.sweepMu.Unlock()
	if !s.sweep.due(now) {
		return
	}
	checked, failed := 0, false
	for page := 0; page < sweepMaxPages; page++ {
		rows, err := s.ent.TenantDomain.Query().Where(tenantdomain.Status(StatusActive)).
			Order(ent.Asc(tenantdomain.FieldID)).Offset(page * sweepPageSize).Limit(sweepPageSize).All(ctx)
		if err != nil {
			s.log.Warn("tenant domains: ingress sweep query", zap.Error(err))
			failed = true
			break
		}
		for _, r := range rows {
			t, ok := Target(r.Service)
			if !ok {
				continue
			}
			checked++
			if err := s.k8s.ensureIngress(ctx, r.Hostname, t); err != nil {
				failed = true
				s.log.Warn("tenant domains: ingress sweep", zap.String("host", r.Hostname), zap.Error(err))
			}
		}
		if len(rows) < sweepPageSize {
			break
		}
	}
	if s.sweep.record(now, failed) {
		s.log.Warn("tenant domains: ingress sweep gave up after retries", zap.Int("attempts", sweepMaxAttempts))
		return
	}
	if !failed {
		s.log.Info("tenant domains: active ingresses swept", zap.Int("domains", checked))
	}
}
