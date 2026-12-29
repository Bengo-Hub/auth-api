package events

import (
	"context"
	"errors"
	"time"

	eventslib "github.com/Bengo-Hub/shared-events"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"go.uber.org/zap"
)

const (
	erpStream          = "erp"
	employmentSubject  = "erp.employee.upserted"
	employmentDurable  = "auth-erp-employment"
	employmentMaxTries = 6
	employmentTimeout  = 20 * time.Second
)

// EmploymentApplier closes or reopens a person's login in a company (members.Employment).
type EmploymentApplier interface {
	Apply(ctx context.Context, tenantID, userID uuid.UUID, left bool) (string, error)
}

// EmploymentSubscriber follows HR: when erp-api records that a person left a company, their login
// there closes; when they are taken back, it opens again. It is a durable consumer, because an
// exit missed while auth restarts would leave a former employee with a working login.
type EmploymentSubscriber struct {
	members EmploymentApplier
	logger  *zap.Logger
}

func NewEmploymentSubscriber(members EmploymentApplier, logger *zap.Logger) *EmploymentSubscriber {
	return &EmploymentSubscriber{members: members, logger: logger.Named("employment.subscriber")}
}

// Start consumes erp.employee.upserted. The first start begins at new events: an old one could
// close a login that was opened again since.
func (s *EmploymentSubscriber) Start(conn *nats.Conn) error {
	js, err := conn.JetStream()
	if err != nil {
		return err
	}
	if _, err := js.StreamInfo(erpStream); errors.Is(err, nats.ErrStreamNotFound) {
		if _, err := js.AddStream(&nats.StreamConfig{
			Name: erpStream, Subjects: []string{"erp.>"}, Retention: nats.LimitsPolicy,
			MaxAge: 72 * time.Hour, Storage: nats.FileStorage,
		}); err != nil && !errors.Is(err, nats.ErrStreamNameAlreadyInUse) {
			return err
		}
	}
	eventslib.SubscribeQueueWithRebind(s.logger, js, erpStream, employmentSubject, employmentDurable, s.handle,
		nats.Durable(employmentDurable), nats.ManualAck(), nats.DeliverNew(),
		nats.AckWait(30*time.Second), nats.MaxDeliver(employmentMaxTries))
	return nil
}

func (s *EmploymentSubscriber) handle(msg *nats.Msg) {
	change, ok := parseEmployment(msg.Data)
	if !ok {
		_ = msg.Ack()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), employmentTimeout)
	defer cancel()
	outcome, err := s.members.Apply(ctx, change.TenantID, change.UserID, change.Left)
	if err != nil {
		tries := uint64(1)
		if meta, merr := msg.Metadata(); merr == nil {
			tries = meta.NumDelivered
		}
		s.logger.Error("employment change not applied to the login; will retry",
			zap.String("tenant_id", change.TenantID.String()), zap.String("user_id", change.UserID.String()),
			zap.Bool("left", change.Left), zap.Uint64("try", tries), zap.Error(err))
		_ = msg.NakWithDelay(retryDelay(tries))
		return
	}
	s.logger.Info("employment change applied to the login",
		zap.String("tenant_id", change.TenantID.String()), zap.String("user_id", change.UserID.String()),
		zap.Bool("left", change.Left), zap.String("outcome", outcome))
	_ = msg.Ack()
}

// retryDelay grows from 10 seconds to at most 10 minutes.
func retryDelay(tries uint64) time.Duration {
	d := 10 * time.Second
	for i := uint64(1); i < tries && d < 10*time.Minute; i++ {
		d *= 3
	}
	return min(d, 10*time.Minute)
}

type employmentChange struct {
	TenantID uuid.UUID
	UserID   uuid.UUID
	Left     bool
}

// parseEmployment reads the event and reports false when it says nothing about the person's job:
// a changed name or staff number, a brand new record, or an employee without a login.
func parseEmployment(data []byte) (employmentChange, bool) {
	evt, err := eventslib.FromJSON(data)
	if err != nil {
		return employmentChange{}, false
	}
	changed, _ := evt.Payload["exit_changed"].(bool)
	raw, _ := evt.Payload["auth_user_id"].(string)
	userID, err := uuid.Parse(raw)
	if !changed || err != nil || userID == uuid.Nil || evt.TenantID == uuid.Nil {
		return employmentChange{}, false
	}
	left, _ := evt.Payload["terminated"].(bool)
	return employmentChange{TenantID: evt.TenantID, UserID: userID, Left: left}, true
}
