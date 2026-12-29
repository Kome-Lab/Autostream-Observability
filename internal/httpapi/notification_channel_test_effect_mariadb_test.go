//go:build ws502_mariadb_fixture

package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	lc "github.com/Kome-Lab/Autostream-Contracts/v3lifecycle"
	"github.com/example/autostream-observability/internal/auth"
	"github.com/example/autostream-observability/internal/notifications"
	"github.com/example/autostream-observability/internal/store"
	"github.com/go-sql-driver/mysql"
)

const ws502TestPath = "/notification-channels/channel-fixture-1/test"

func ws502Request(t *testing.T, handler http.Handler, method, path string, r lc.Record, authorized bool) (int, lc.Record) {
	t.Helper()
	header, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	status, body := ws502RequestBytes(t.Context(), handler, method, path, string(header), authorized)
	var result lc.Record
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatal("non-JSON fixture response")
	}
	return status, result
}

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

func ws502Frozen(t *testing.T) (lc.Record, lc.ComparisonProfile) {
	t.Helper()
	profileBytes, err := os.ReadFile("../notifications/testdata/effect-profile.json")
	if err != nil {
		t.Fatal(err)
	}
	var p lc.ComparisonProfile
	if err := json.Unmarshal(profileBytes, &p); err != nil {
		t.Fatal(err)
	}
	requestBytes, err := os.ReadFile("../notifications/testdata/effect-request.json")
	if err != nil {
		t.Fatal(err)
	}
	r, v := lc.DecodeRecord(requestBytes, p)
	if v.Kind != lc.StructurallyCoherent {
		t.Fatal("existing frozen vector invalid")
	}
	r.Effect.EffectID = notifications.ChannelTestFixtureEffectID
	r.Effect.ContentRef.Ref = "ws5-02-content-fixture-1"
	if lc.ValidateRecord(r, p).Kind != lc.StructurallyCoherent {
		t.Fatal("derived channel-test vector invalid")
	}
	return r, p
}

func ws502Open(t *testing.T, root, name string) (*sql.DB, string) {
	t.Helper()
	dir := filepath.Join(root, name)
	real, err := filepath.EvalSymlinks(dir)
	if !filepath.IsAbs(root) || err != nil || real != dir {
		t.Fatal("expected absolute non-symlink fixture path")
	}
	socket := filepath.Join(dir, "mariadb.sock")
	socketInfo, err := os.Lstat(socket)
	if err != nil || socketInfo.Mode()&os.ModeSocket == 0 {
		t.Fatal("missing fixture Unix socket; TCP/DSN fallback disabled")
	}
	markerPath := filepath.Join(dir, "nonce")
	marker, err := os.Lstat(markerPath)
	if err != nil || !marker.Mode().IsRegular() || marker.Size() != 32 {
		t.Fatal("missing exact provisioner nonce file")
	}
	raw, err := os.ReadFile(markerPath)
	if err != nil || len(raw) != 32 {
		t.Fatal("fixture marker unreadable")
	}
	cfg := mysql.NewConfig()
	cfg.Net, cfg.Addr, cfg.User, cfg.DBName = "unix", socket, "ws5_02_test", "autostream_ws5_02_fixture"
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = 2*time.Second, 2*time.Second, 2*time.Second
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal("fixture connector unavailable")
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(3)
	t.Cleanup(func() { _ = db.Close() })
	return db, string(raw)
}

type ws502Gate struct {
	mu                   sync.Mutex
	frame                notifications.CurrentEffectFrame
	reads                int
	revokeBeforeDispatch bool
}

func (g *ws502Gate) WithCurrent(ctx context.Context, _ lc.Record, fn func(notifications.CurrentEffectFrame) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reads++
	frame := g.frame
	if g.revokeBeforeDispatch && g.reads >= 2 {
		frame.Allowed = false
	}
	return fn(frame)
}

type ws502Mock struct {
	journal            notifications.EffectJournal
	calls              atomic.Int32
	sawDurableDispatch atomic.Bool
	ackLost            bool
	entered, release   chan struct{}
}

func (m *ws502Mock) Dispatch(ctx context.Context, r lc.Record) (lc.BoundaryObservation, error) {
	m.calls.Add(1)
	snapshot, found, err := m.journal.Read(ctx, r.Effect.EffectID)
	m.sawDurableDispatch.Store(err == nil && found && snapshot.Model.DispatchState == lc.MayDispatch && len(snapshot.Model.Observations.Observations) == 0)
	if m.entered != nil {
		close(m.entered)
		<-m.release
	}
	if m.ackLost {
		return lc.BoundaryObservation{}, errors.New("fixture ACK lost")
	}
	outcome := lc.SuccessAtBoundary
	return lc.BoundaryObservation{
		Address:   lc.BoundaryAddress{Kind: lc.Provider, OwnerID: r.Effect.Target.OwnerID, Resource: r.Effect.Target, SubBoundary: lc.RemoteAccept},
		Knowledge: lc.Known, Presence: lc.Present,
		Outcome: lc.Fact[lc.Outcome]{State: lc.Observed, Value: &outcome, Observation: &lc.ObservationContext{
			OwnerID: r.Effect.Target.OwnerID, FrameRef: "provider-frame-fixture-1", Scope: r.Header.DomainRef.DomainID, SourceRevision: 1,
		}},
	}, nil
}

type ws502UnwrittenResult struct {
	notifications.EffectJournal
	updates atomic.Int32
}

func (f *ws502UnwrittenResult) Update(ctx context.Context, id lc.ID, apply func(*notifications.StoredEffect) (notifications.StoredEffect, error)) (notifications.StoredEffect, error) {
	if f.updates.Add(1) == 3 {
		return notifications.StoredEffect{}, notifications.ErrEffectCommitUnknown
	}
	return f.EffectJournal.Update(ctx, id, apply)
}

func ws502Boundary(t *testing.T, result lc.Record, kind lc.BoundaryKind, sub lc.SubBoundary, known bool) {
	t.Helper()
	if result.Inspection == nil || result.Inspection.Observations.Gate != lc.NotQualified {
		t.Fatal("missing fixture-only CC08 observation")
	}
	for _, observed := range result.Inspection.Observations.Observations {
		if observed.Address.Kind == kind && observed.Address.SubBoundary == sub {
			if known && (observed.Knowledge != lc.Known || observed.Outcome.Value == nil || *observed.Outcome.Value != lc.SuccessAtBoundary) ||
				!known && observed.Knowledge != lc.KnowledgeUnknown {
				t.Fatalf("unexpected evidence for boundary %s", sub)
			}
			return
		}
	}
	t.Fatalf("missing boundary %s", sub)
}

func TestWS502ChannelTestMariaDBFixture(t *testing.T) {
	root := os.Getenv("AUTOSTREAM_WS5_02_FIXTURE_ROOT")
	if root == "" {
		t.Skip("disposable isolated six-instance fixture not supplied")
	}
	for _, name := range []string{"accept", "revoked", "concurrent", "ack-lost", "result-not-written", "reopen"} {
		t.Run(name, func(t *testing.T) {
			r, p := ws502Frozen(t)
			lookup := "/v3/notification-effects/" + string(r.Effect.EffectID) + "/" + string(r.Header.Correlation.AttemptID)
			db, nonce := ws502Open(t, root, name)
			j, err := notifications.NewMariaDBChannelTestFixtureJournal(t.Context(), db, nonce, p, r)
			if err != nil {
				t.Fatal(err)
			}
			var n int
			if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM ws5_02_effect_journal").Scan(&n); err != nil || n != 0 {
				t.Fatal("fixture journal must be empty before its one attempt")
			}
			gate := &ws502Gate{frame: notifications.CurrentEffectFrame{
				ReadFrame:        lc.SourceFrame{FrameRef: "trusted-owner-read-frame-1", OwnerID: r.Header.RecordKey.OwnerID, Scope: r.Header.DomainRef.DomainID, SourceRevision: 1},
				ImmutableRequest: r, Domain: r.Header.DomainRef, Producer: r.Header.ProducerRef, Target: r.Effect.Target, Vector: r.Effect.SourceVector, Allowed: true,
			}, revokeBeforeDispatch: name == "revoked"}
			mock := &ws502Mock{journal: j, ackLost: name == "ack-lost"}
			var journal notifications.EffectJournal = j
			if name == "result-not-written" {
				journal = &ws502UnwrittenResult{EffectJournal: j}
			}
			newHandler := func(current notifications.EffectJournal) http.Handler {
				d, err := notifications.NewFixtureEffectDispatcher(p, current, gate, mock, notifications.EffectFixtureProfile)
				if err != nil || d.ProductionQualified() {
					t.Fatal("expected fixture-only dispatcher")
				}
				return ws502FixtureHandler(d)
			}
			handler := newHandler(journal)
			if name == "accept" {
				for _, path := range []string{"/notification-channels/other/test", "/notification-events"} {
					status, _ := ws502Request(t, handler, http.MethodPost, path, r, true)
					if status != http.StatusConflict || mock.calls.Load() != 0 {
						t.Fatalf("wrong operation/target admitted: status %d", status)
					}
				}
			}
			var status int
			var result lc.Record
			if name == "concurrent" {
				mock.entered, mock.release = make(chan struct{}), make(chan struct{})
				var once sync.Once
				release := func() { once.Do(func() { close(mock.release) }) }
				defer release()
				header, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				done := make(chan int, 1)
				go func() {
					s, _ := ws502RequestBytes(t.Context(), handler, http.MethodPost, ws502TestPath, string(header), true)
					done <- s
				}()
				select {
				case <-mock.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("mock dispatch was not reached")
				}
				s, duplicate := ws502Request(t, handler, http.MethodPost, ws502TestPath, r, true)
				if s != http.StatusOK || mock.calls.Load() != 1 {
					t.Fatalf("duplicate unexpectedly dispatched: status %d", s)
				}
				ws502Boundary(t, duplicate, lc.Provider, lc.RemoteAccept, false)
				release()
				select {
				case status = <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("first attempt did not complete")
				}
			} else {
				status, result = ws502Request(t, handler, http.MethodPost, ws502TestPath, r, true)
			}

			if name == "revoked" {
				if status != http.StatusForbidden || mock.calls.Load() != 0 {
					t.Fatalf("revoked authority reached provider: status %d", status)
				}
				stored, found, err := j.Read(t.Context(), r.Effect.EffectID)
				if err != nil || !found || stored.Model.DispatchState == lc.NoIntent || stored.Model.DispatchState == lc.MayDispatch {
					t.Fatal("expected persisted intent without dispatch claim")
				}
				return
			}
			if mock.calls.Load() != 1 || !mock.sawDurableDispatch.Load() {
				t.Fatal("expected exactly one provider call after durable dispatch admission")
			}
			if name == "result-not-written" {
				if status != http.StatusServiceUnavailable {
					t.Fatalf("missing local result unexpectedly successful: status %d", status)
				}
				ws502Boundary(t, result, lc.Provider, lc.RemoteAccept, true)
				ws502Boundary(t, result, lc.LocalPersistence, lc.LocalResultRecord, false)
			} else if status != http.StatusOK {
				t.Fatalf("unexpected POST status %d", status)
			}
			if name == "accept" {
				ws502Boundary(t, result, lc.LocalPersistence, lc.Intent, true)
				ws502Boundary(t, result, lc.Provider, lc.RemoteAccept, true)
				ws502Boundary(t, result, lc.LocalPersistence, lc.LocalResultRecord, true)
			}
			if name == "reopen" || name == "result-not-written" {
				if err := db.Close(); err != nil {
					t.Fatal("fixture pool close failed")
				}
				nextDB, nextNonce := ws502Open(t, root, name)
				newJournal, err := notifications.NewMariaDBChannelTestFixtureJournal(t.Context(), nextDB, nextNonce, p, r)
				if err != nil {
					t.Fatal(err)
				}
				mock.journal = newJournal
				handler = newHandler(newJournal)
			}
			status, result = ws502Request(t, handler, http.MethodGet, lookup, r, true)
			if status != http.StatusOK || result.Inspection == nil || result.Inspection.Target.Correlation != r.Header.Correlation {
				t.Fatal("lookup failed to return original attempt")
			}
			ws502Boundary(t, result, lc.LocalPersistence, lc.Intent, true)
			ws502Boundary(t, result, lc.Provider, lc.RemoteAccept, name != "ack-lost" && name != "result-not-written")
			ws502Boundary(t, result, lc.LocalPersistence, lc.LocalResultRecord, name != "result-not-written")
			status, _ = ws502Request(t, handler, http.MethodPost, ws502TestPath, r, true)
			if status != http.StatusOK || mock.calls.Load() != 1 {
				t.Fatal("replay caused more than one provider call")
			}
		})
	}
}
