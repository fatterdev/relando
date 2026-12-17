package health

import (
	"context"
	"sync"
	"testing"
	"time"
)

type progressCall struct {
	jobID     string
	stepIndex int
	stepTotal int
	label     string
}

type fakeReporter struct {
	mu       sync.Mutex
	health   []Snapshot
	progress []progressCall
	entered  chan struct{}
	release  chan struct{}
}

func (f *fakeReporter) PostHealth(ctx context.Context, hostID string, snap any) error {
	if f.entered != nil {
		select {
		case f.entered <- struct{}{}:
		default:
		}
	}
	if f.release != nil {
		select {
		case <-f.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	if s, ok := snap.(Snapshot); ok {
		f.health = append(f.health, s)
	}
	f.mu.Unlock()
	return nil
}

func (f *fakeReporter) PostJobProgress(ctx context.Context, hostID, jobID string, stepIndex, stepTotal int, label string, pct *int) error {
	f.mu.Lock()
	f.progress = append(f.progress, progressCall{jobID: jobID, stepIndex: stepIndex, stepTotal: stepTotal, label: label})
	f.mu.Unlock()
	return nil
}

func (f *fakeReporter) progressCalls() []progressCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]progressCall(nil), f.progress...)
}

func TestSnapshotTickLagQueueAndLease(t *testing.T) {
	tr := New("test-1", time.Hour, time.Hour)
	tr.Tick()
	tr.RecordTick(3, "held")
	tr.SetLastError(nil)
	tr.SetSQLiteOK(true)
	tr.SetProbeHealth(true, 0, "")
	tr.SetCapabilities([]byte(`{"probeApi":3}`))

	snap := tr.Snapshot()
	if snap.Version != "test-1" {
		t.Fatalf("version = %q", snap.Version)
	}
	if snap.LastTickAt == nil || snap.TickLagSeconds == nil || *snap.TickLagSeconds < 0 {
		t.Fatalf("tick lag missing: %+v", snap)
	}
	if snap.QueueDepth == nil || *snap.QueueDepth != 3 {
		t.Fatalf("queue depth = %v", snap.QueueDepth)
	}
	if snap.Lease != "held" {
		t.Fatalf("lease = %q", snap.Lease)
	}
	if snap.SQLiteOK == nil || !*snap.SQLiteOK {
		t.Fatalf("sqlite ok = %v", snap.SQLiteOK)
	}
	if len(snap.Capabilities) == 0 {
		t.Fatalf("capabilities missing")
	}
}

func TestProgressBoundariesArePublished(t *testing.T) {
	tr := New("test", time.Hour, time.Hour)
	rep := &fakeReporter{}
	stop := tr.Start(context.Background(), "host-1", rep)
	defer stop()

	tr.BeginStep("job-1", 2, 5, "entry-b")
	waitFor(t, func() bool { return len(rep.progressCalls()) >= 1 })
	calls := rep.progressCalls()
	if calls[0].jobID != "job-1" || calls[0].stepIndex != 2 || calls[0].stepTotal != 5 {
		t.Fatalf("begin progress = %+v", calls[0])
	}

	tr.EndStep("job-1", 2, 5, "entry-b")
	waitFor(t, func() bool { return len(rep.progressCalls()) >= 2 })
}

func TestHeartbeatDoesNotBlockTheControlPath(t *testing.T) {
	tr := New("test", time.Hour, time.Hour)
	rep := &fakeReporter{entered: make(chan struct{}, 1), release: make(chan struct{})}
	stop := tr.Start(context.Background(), "host-1", rep)
	defer stop()
	// Start sends one immediate heartbeat, which blocks in the fake.
	select {
	case <-rep.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("initial heartbeat did not start")
	}

	done := make(chan struct{})
	go func() {
		tr.BeginStep("job-1", 1, 1, "entry")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("BeginStep blocked behind a blocked heartbeat")
	}
	close(rep.release)
}

func TestGracefulStop(t *testing.T) {
	tr := New("test", 5*time.Millisecond, 5*time.Millisecond)
	rep := &fakeReporter{}
	stop := tr.Start(context.Background(), "host-1", rep)
	time.Sleep(20 * time.Millisecond)
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not return")
	}
}

func TestInvalidProgressIsIgnored(t *testing.T) {
	tr := New("test", time.Hour, time.Hour)
	tr.BeginStep("job", 0, 3, "bad")
	tr.BeginStep("job", 4, 3, "bad")
	snap := tr.Snapshot()
	if snap.CurrentStep != "" {
		t.Fatalf("invalid progress leaked: %q", snap.CurrentStep)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}
