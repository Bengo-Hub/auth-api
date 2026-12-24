package events

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	eventslib "github.com/Bengo-Hub/shared-events"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"go.uber.org/zap"
)

// Merge result subjects: each service answers auth.tenant.merge.requested on
// <service>.tenant.merge.completed or <service>.tenant.merge.failed.
var mergeResultSubjects = []string{"*.tenant.merge.completed", "*.tenant.merge.failed"}

// MergeResultRecorder applies a service's answer to a tenant merge (tenantmerge.Service).
type MergeResultRecorder interface {
	RecordResult(ctx context.Context, mergeID uuid.UUID, service string, ok bool, rows int, reason string) error
}

// MergeResultSubscriber feeds the services' merge answers to the tenant merge. A core queue
// subscription is enough: an answer lost while auth is down shows as a timed-out step the
// platform owner retries.
type MergeResultSubscriber struct {
	merges MergeResultRecorder
	logger *zap.Logger
	subs   []*nats.Subscription
}

func NewMergeResultSubscriber(merges MergeResultRecorder, logger *zap.Logger) *MergeResultSubscriber {
	return &MergeResultSubscriber{merges: merges, logger: logger.Named("tenant-merge.subscriber")}
}

// Start subscribes to both result subjects in queue auth-tenant-merge.
func (s *MergeResultSubscriber) Start(conn *nats.Conn) error {
	for _, subject := range mergeResultSubjects {
		sub, err := eventslib.QueueSubscribe(s.logger, conn, subject, "auth-tenant-merge", s.handle)
		if err != nil {
			s.Stop()
			return err
		}
		s.subs = append(s.subs, sub)
	}
	return nil
}

// Stop drains the subscriptions.
func (s *MergeResultSubscriber) Stop() {
	for _, sub := range s.subs {
		_ = sub.Drain()
	}
	s.subs = nil
}

type mergeResult struct {
	MergeID uuid.UUID
	Service string
	OK      bool
	Rows    int
	Reason  string
}

// parseMergeResult reads a result event. The service is the payload's, or the subject's first
// token; completed or failed is the subject's last.
func parseMergeResult(subject string, data []byte) (mergeResult, error) {
	tokens := strings.Split(subject, ".")
	if len(tokens) != 4 || tokens[1] != "tenant" || tokens[2] != "merge" ||
		(tokens[3] != "completed" && tokens[3] != "failed") {
		return mergeResult{}, errors.New("not a merge result subject: " + subject)
	}
	var wrapper struct {
		Payload struct {
			MergeID string `json:"merge_id"`
			Service string `json:"service"`
			Rows    int    `json:"rows"`
			Reason  string `json:"reason"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		return mergeResult{}, err
	}
	p := wrapper.Payload
	id, err := uuid.Parse(p.MergeID)
	if err != nil || id == uuid.Nil {
		return mergeResult{}, errors.New("merge result without a valid merge_id")
	}
	service := strings.ToLower(strings.TrimSpace(p.Service))
	if service == "" {
		service = tokens[0]
	}
	return mergeResult{MergeID: id, Service: service, OK: tokens[3] == "completed", Rows: p.Rows, Reason: p.Reason}, nil
}

func (s *MergeResultSubscriber) handle(msg *nats.Msg) {
	r, err := parseMergeResult(msg.Subject, msg.Data)
	if err != nil {
		s.logger.Warn("dropping a malformed tenant merge result", zap.String("subject", msg.Subject), zap.Error(err))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.merges.RecordResult(ctx, r.MergeID, r.Service, r.OK, r.Rows, r.Reason); err != nil {
		s.logger.Warn("could not record a tenant merge result", zap.String("merge_id", r.MergeID.String()),
			zap.String("service", r.Service), zap.Error(err))
		return
	}
	s.logger.Info("tenant merge result recorded", zap.String("merge_id", r.MergeID.String()),
		zap.String("service", r.Service), zap.Bool("ok", r.OK), zap.Int("rows", r.Rows))
}
