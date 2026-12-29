package incidentlifecycle

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// This fixture stands in only for the storage boundary. None of the mocks
// grant source authority or invoke a provider, HTTP route or product database.
type fixtureLedger struct {
	mu                  sync.Mutex
	snapshot            Snapshot
	attempts            map[string]Change
	receipts            map[string]Receipt
	signals             map[string]Signal
	writes              int
	loseAcknowledgement bool
}

func (f *fixtureLedger) reserve(_ context.Context, c Change) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.attempts[c.AttemptID]; ok {
		return false, nil
	}
	f.attempts[c.AttemptID] = c
	return true, nil
}
func (f *fixtureLedger) applyReserved(_ context.Context, c Change) (Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.attempts[c.AttemptID] != c {
		return Receipt{}, ErrMismatch
	}
	var previous *Signal
	if signal, ok := f.signals[c.Incoming.ID]; ok && c.Operation == Reevaluate {
		previous = &signal
	}
	next, result := decide(f.snapshot, c, previous)
	if result.Outcome == Committed {
		f.snapshot = next
		f.writes++
		if c.Operation == Reevaluate {
			f.signals[c.Incoming.ID] = c.Incoming
		}
	}
	f.receipts[c.AttemptID] = result
	if f.loseAcknowledgement {
		return Receipt{}, ErrUnknown
	}
	return result, nil
}
func (f *fixtureLedger) lookup(_ context.Context, c Change) (Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	known, ok := f.attempts[c.AttemptID]
	if !ok {
		return Receipt{}, ErrUnknown
	}
	if known != c {
		return Receipt{}, ErrMismatch
	}
	result, ok := f.receipts[c.AttemptID]
	if !ok {
		return Receipt{}, ErrUnknown
	}
	return result, nil
}
func fixture() (*Recorder, *fixtureLedger, Change) {
	origin := Origin{SourceID: "synthetic-source", RunID: "fixture-run", Generation: 2}
	signal := Signal{ID: "initial-signal", Sequence: 4}
	f := &fixtureLedger{
		snapshot: Snapshot{ID: "fixture-incident", Origin: origin, Version: 1, OpenedBy: signal, Current: signal, State: Open},
		attempts: map[string]Change{}, receipts: map[string]Receipt{}, signals: map[string]Signal{signal.ID: signal},
	}
	return &Recorder{ledger: f}, f, Change{AttemptID: "try-one", IncidentID: "fixture-incident", Origin: origin, ExpectedVersion: 1, ExpectedSignal: signal}
}
func apply(t *testing.T, r *Recorder, c Change) (Receipt, error) {
	t.Helper()
	a, err := newAttemptFromOwner(c)
	if err != nil {
		t.Fatal(err)
	}
	return r.ApplyNew(context.Background(), a)
}

func TestWS503NormalUpdateKeepsOrigin(t *testing.T) {
	r, f, c := fixture()
	c.Operation = Reevaluate
	c.Incoming = Signal{ID: "next-signal", Sequence: 5}
	out, err := apply(t, r, c)
	s := f.snapshot
	if err != nil || out.Outcome != Committed || out.BeforeVersion != 1 || out.AfterVersion != 2 ||
		s.Origin != c.Origin || s.OpenedBy != c.ExpectedSignal || s.Current != c.Incoming || s.Version != 2 || f.writes != 1 {
		t.Fatal("ordinary update lost provenance, evidence or version")
	}
}
func TestWS503ConcurrentSameVersionHasOneWriter(t *testing.T) {
	r, f, first := fixture()
	first.Operation = Acknowledge
	second := first
	second.AttemptID = "try-two"
	requests := []Change{first, second}
	var wg sync.WaitGroup
	results := make(chan Outcome, 2)
	for _, c := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := newAttemptFromOwner(c)
			if err != nil {
				results <- ""
				return
			}
			o, err := r.ApplyNew(context.Background(), p)
			if err != nil {
				results <- ""
				return
			}
			results <- o.Outcome
		}()
	}
	wg.Wait()
	close(results)
	counts := map[Outcome]int{}
	for o := range results {
		counts[o]++
	}
	if counts[Committed] != 1 || counts[Rejected] != 1 || f.writes != 1 || f.snapshot.Version != 2 {
		t.Fatal("same version allowed more or less than one mutation")
	}
}
func TestWS503OldGenerationCannotReopenResolved(t *testing.T) {
	r, f, c := fixture()
	f.snapshot.State = Resolved
	before := f.snapshot
	c.Origin.Generation--
	c.Operation = Reevaluate
	c.Incoming = Signal{ID: "stale-generation-event", Sequence: 6}
	out, err := apply(t, r, c)
	if err != nil || out.Outcome != Rejected || out.Reason != "origin_changed" || f.writes != 0 || f.snapshot != before {
		t.Fatal("old generation reopened or changed the original Incident")
	}
	c.AttemptID = "still-terminal"
	c.Origin = before.Origin
	out, err = apply(t, r, c)
	if err != nil || out.Outcome != Rejected || out.Reason != "terminal_incident" || f.snapshot != before {
		t.Fatal("new signal silently reopened a terminal Incident")
	}
}
func TestWS503DuplicateSignalDoesNotWrite(t *testing.T) {
	r, f, c := fixture()
	c.Operation = Reevaluate
	c.Incoming = Signal{ID: "next-signal", Sequence: 5}
	if o, err := apply(t, r, c); err != nil || o.Outcome != Committed {
		t.Fatal("first signal not recorded")
	}
	c.AttemptID = "duplicate-original-signal"
	before := f.snapshot
	out, err := apply(t, r, c)
	if err != nil || out.Outcome != NoChange || out.Reason != "duplicate_signal" || f.snapshot != before || f.writes != 1 {
		t.Fatal("duplicate changed the source or version")
	}
	c.AttemptID = "changed-signal"
	c.Incoming.Sequence = 6
	out, err = apply(t, r, c)
	if err != nil || out.Outcome != Rejected || out.Reason != "signal_identity_conflict" || f.snapshot != before {
		t.Fatal("same Signal id was silently rebound")
	}
	// A missing older lineage row cannot unbind the opening Signal already
	// retained in the incident snapshot.
	delete(f.signals, before.OpenedBy.ID)
	c.AttemptID = "reused-opening-id"
	c.ExpectedVersion = before.Version
	c.ExpectedSignal = before.Current
	c.Incoming = Signal{ID: before.OpenedBy.ID, Sequence: 7}
	out, err = apply(t, r, c)
	if err != nil || out.Outcome != Rejected || out.Reason != "signal_identity_conflict" || f.snapshot != before || f.writes != 1 {
		t.Fatal("opening signal was rebound when lineage row was absent")
	}
}
func TestWS503ResolveVersusDiagnostic(t *testing.T) {
	for _, order := range []Operation{Resolve, RecordDiagnostic} {
		t.Run(string(order), func(t *testing.T) {
			r, f, first := fixture()
			first.Operation = Resolve
			second := first
			second.AttemptID = "diagnostic"
			second.Operation = RecordDiagnostic
			second.Diagnosis = DiagnosticObserved
			if order == RecordDiagnostic {
				first, second = second, first
			}
			out, err := apply(t, r, first)
			if err != nil || out.Outcome != Committed {
				t.Fatal("first authorized update did not commit")
			}
			before := f.snapshot
			out, err = apply(t, r, second)
			if err != nil || out.Outcome != Rejected || out.Reason != "version_or_signal_changed" || f.snapshot != before || f.writes != 1 {
				t.Fatal("delayed update replaced newer evidence")
			}
		})
	}
}
func TestWS503LostAcknowledgementLookupOnly(t *testing.T) {
	r, f, c := fixture()
	c.Operation = Resolve
	f.loseAcknowledgement = true
	a, err := newAttemptFromOwner(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.ApplyNew(context.Background(), a); !errors.Is(err, ErrUnknown) {
		t.Fatal("an unobserved response was marked known")
	}
	if _, err = r.ApplyNew(context.Background(), a); !errors.Is(err, ErrLookupOnly) {
		t.Fatal("consumed slot became reusable")
	}
	if _, err = apply(t, r, c); !errors.Is(err, ErrLookupOnly) {
		t.Fatal("durable slot became reusable")
	}
	o, err := r.Inspect(context.Background(), c)
	if err != nil || o.Outcome != Committed || f.snapshot.State != Resolved || f.writes != 1 {
		t.Fatal("lookup did not recover original receipt without mutation")
	}
}
func TestWS503ReopenedRecorderUsesOriginalReceipt(t *testing.T) {
	r, f, c := fixture()
	c.Operation = Resolve
	o, err := apply(t, r, c)
	if err != nil {
		t.Fatal(err)
	}
	// Simulates a new recorder using retained storage, not a MariaDB restart.
	other := &Recorder{ledger: f}
	again, err := other.Inspect(context.Background(), c)
	if err != nil || again != o || f.writes != 1 {
		t.Fatal("reopened recorder replaced the prior result")
	}
	wrong := c
	wrong.Origin.RunID = "other-source-run"
	if _, err = other.Inspect(context.Background(), wrong); !errors.Is(err, ErrMismatch) {
		t.Fatal("different identity acquired the result")
	}
	absent := c
	absent.AttemptID = "unknown-attempt"
	if _, err = other.Inspect(context.Background(), absent); !errors.Is(err, ErrUnknown) || f.writes != 1 {
		t.Fatal("unknown lookup produced a new result or effect")
	}
}
