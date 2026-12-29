//go:build !ws502_mariadb_fixture

package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/example/autostream-observability/internal/auth"
	"github.com/example/autostream-observability/internal/notifications"
	"github.com/example/autostream-observability/internal/store"
)

const ws502TestPath = "/notification-channels/channel-fixture-1/test"

func ws502RequestBytes(ctx context.Context, handler http.Handler, method, path, header string, authorized bool) (int, []byte) {
	req := httptest.NewRequestWithContext(ctx, method, path, nil)
	req.Header.Set(notificationLifecycleHeader, header)
	if authorized {
		req.Header.Set("Authorization", "Bearer fixture-admin")
	}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	return res.Code, res.Body.Bytes()
}

func ws502FixtureHandler(d *notifications.EffectDispatcher) http.Handler {
	return NewServerWithFixtureNotificationEffects("observability", store.NewMemoryStore(),
		auth.NewVerifierFromRawTokens("fixture-ingest"), auth.NewVerifierFromRawTokens("fixture-admin"),
		&eventRecordingNotifier{}, d)
}

func TestWS502ExplicitChannelTestWithoutFixtureDoesNotFallback(t *testing.T) {
	status, _ := ws502RequestBytes(t.Context(), ws502FixtureHandler(nil), http.MethodPost, ws502TestPath, "{}", true)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("explicit unconfigured request: status %d", status)
	}
}
