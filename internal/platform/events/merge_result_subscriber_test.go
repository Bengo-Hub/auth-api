package events

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"go.uber.org/zap"
)

func TestSubscriberParses(t *testing.T) {
	id := uuid.New()
	ok, err := parseMergeResult("treasury.tenant.merge.completed",
		[]byte(`{"payload":{"merge_id":"`+id.String()+`","service":"treasury","rows":42}}`))
	if err != nil || ok.MergeID != id || ok.Service != "treasury" || !ok.OK || ok.Rows != 42 {
		t.Fatalf("completed = %+v, %v", ok, err)
	}
	failed, err := parseMergeResult("pos.tenant.merge.failed",
		[]byte(`{"payload":{"merge_id":"`+id.String()+`","reason":"till open"}}`))
	if err != nil || failed.Service != "pos" || failed.OK || failed.Reason != "till open" {
		t.Fatalf("failed = %+v, %v", failed, err)
	}
	for name, c := range map[string]struct{ subject, data string }{
		"bad json":    {"pos.tenant.merge.failed", `{`},
		"no merge id": {"pos.tenant.merge.failed", `{"payload":{}}`},
		"requested":   {"auth.tenant.merge.requested", `{"payload":{"merge_id":"` + id.String() + `"}}`},
	} {
		if _, err := parseMergeResult(c.subject, []byte(c.data)); err == nil {
			t.Fatalf("%s must be rejected", name)
		}
	}
}

type recordedResult struct {
	id      uuid.UUID
	service string
	ok      bool
}

type fakeRecorder struct{ got []recordedResult }

func (f *fakeRecorder) RecordResult(_ context.Context, id uuid.UUID, service string, ok bool, _ int, _ string) error {
	f.got = append(f.got, recordedResult{id, service, ok})
	return nil
}

func TestSubscriberHandles(t *testing.T) {
	rec := &fakeRecorder{}
	s := NewMergeResultSubscriber(rec, zap.NewNop())
	id := uuid.New()
	s.handle(&nats.Msg{Subject: "marketflow.tenant.merge.completed", Data: []byte(`{"payload":{"merge_id":"` + id.String() + `"}}`)})
	s.handle(&nats.Msg{Subject: "marketflow.tenant.merge.completed", Data: []byte(`not json`)})
	if len(rec.got) != 1 || rec.got[0] != (recordedResult{id, "marketflow", true}) {
		t.Fatalf("recorded = %+v", rec.got)
	}
}
