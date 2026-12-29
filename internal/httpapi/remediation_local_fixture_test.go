package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/example/autostream-observability/internal/auth"
	"github.com/example/autostream-observability/internal/remediation"
	"github.com/example/autostream-observability/internal/store"
)

type ws504TestOwner struct {
	count int
	err   error
}

func (o *ws504TestOwner) Apply(_ context.Context, req remediation.FixtureLocalAttemptRequest) (remediation.FixtureLocalAttemptResult, error) {
	o.count++
	return remediation.FixtureLocalAttemptResult{Action: store.RemediationAction{ID: req.ActionID, Result: "fixture-only"}, SyntheticOnly: true}, o.err
}

func TestWS504FixturePrivateHTTPBoundary(t *testing.T) {
	st := store.NewMemoryStore()
	exec := &fakeControlExecutor{}
	notifier := &eventRecordingNotifier{}
	server := NewServerWithStoreAuthNotifierAndExecutor("observability", st, auth.NewVerifierFromRawTokens("fixture-token"), notifier, exec)
	for _, tt := range []struct {
		name, path, operation, token, id string
		err                              error
		want, called                     int
	}{
		{"approve", "approve", "approve", "fixture-token", "action-1", nil, 200, 1},
		{"execute", "execute", "execute", "fixture-token", "action-1", nil, 200, 1},
		{"conflict", "execute", "execute", "fixture-token", "action-1", remediation.ErrFixtureAttemptConflict, 409, 1},
		{"unknown", "execute", "execute", "fixture-token", "action-1", remediation.ErrFixtureAttemptUnknown, 503, 1},
		{"wrong-id", "execute", "execute", "fixture-token", "action-2", nil, 403, 0},
		{"wrong-operation", "execute", "approve", "fixture-token", "action-1", nil, 403, 0},
		{"unauthorized", "execute", "execute", "", "action-1", nil, 401, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			owner := &ws504TestOwner{err: tt.err}
			req := httptest.NewRequest(http.MethodPost, "/remediation-actions/action-1/"+tt.path, nil)
			req = req.WithContext(withFixtureLocalAttempt(req.Context(), owner, remediation.FixtureLocalAttemptRequest{ActionID: tt.id, Operation: tt.operation}))
			if tt.token != "" {
				req.Header.Set("Authorization", "Bearer "+tt.token)
			}
			res := httptest.NewRecorder()
			server.ServeHTTP(res, req)
			if res.Code != tt.want || owner.count != tt.called {
				t.Fatalf("status=%d calls=%d", res.Code, owner.count)
			}
			if len(exec.calls) != 0 || len(notifier.events) != 0 {
				t.Fatal("fixture fell into legacy external path")
			}
		})
	}
}
