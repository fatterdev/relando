package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/fatterdev/relando/pkg/packsig"
)

type fakeService struct {
	calls          []string
	healthFailures int
	files          map[string][]byte
}

func (f *fakeService) Stop(ctx context.Context) error {
	f.calls = append(f.calls, "stop")
	return nil
}
func (f *fakeService) Start(ctx context.Context) error {
	f.calls = append(f.calls, "start")
	return nil
}
func (f *fakeService) Config(ctx context.Context, binPath string) error {
	f.calls = append(f.calls, "config:"+binPath)
	return nil
}
func (f *fakeService) ProbeHealth(ctx context.Context, url string) error {
	f.calls = append(f.calls, "probe")
	if f.healthFailures > 0 {
		f.healthFailures--
		return fmt.Errorf("not ready")
	}
	return nil
}
func (f *fakeService) Copy(from, to string) error {
	f.calls = append(f.calls, "copy")
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	if err := os.WriteFile(to, data, 0o755); err != nil {
		return err
	}
	if f.files != nil {
		f.files[to] = data
	}
	return nil
}

func testKey(t *testing.T) (ed25519.PrivateKey, packsig.TrustStore) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, packsig.TrustStore{packsig.KeyID(pub): pub}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestRunHealthy(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "agent.exe")
	backup := target + ".previous"
	staged := filepath.Join(dir, "staged.exe")
	statePath := filepath.Join(dir, "state.json")
	old := []byte("old-agent")
	next := []byte("new-agent")
	writeFile(t, target, old)
	writeFile(t, staged, next)
	priv, trust := testKey(t)
	hash := hashOf(next)

	svc := &fakeService{}
	state, err := Run(context.Background(), Options{
		StagedPath: staged, TargetPath: target, BackupPath: backup, StatePath: statePath,
		HealthURL: "http://127.0.0.1:1/healthz",
		ToHash:    hash, FromHash: hashOf(old),
		Signature: packsig.SignSelfUpdate(priv, "", hash), Trust: trust,
		Service: svc,
	})
	if err != nil {
		t.Fatalf("run: %v (state=%+v)", err, state)
	}
	if state.Phase != PhaseHealthy {
		t.Fatalf("phase = %s", state.Phase)
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(next) {
		t.Fatalf("target = %q", got)
	}
	persisted, found, err := ReadState(statePath)
	if err != nil || !found || persisted.Phase != PhaseHealthy {
		t.Fatalf("state file: %+v %v %v", persisted, found, err)
	}
	// Stop must happen before the copy; the health probe is last.
	order := fmt.Sprint(svc.calls)
	if order != "[copy stop copy config:"+target+" start probe]" {
		t.Fatalf("call order = %v", svc.calls)
	}
}

func TestSignatureMismatchDoesNotStopTheService(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "agent.exe")
	staged := filepath.Join(dir, "staged.exe")
	writeFile(t, target, []byte("old"))
	writeFile(t, staged, []byte("new"))
	_, trust := testKey(t)
	otherPriv, _ := testKey(t)
	svc := &fakeService{}
	state, err := Run(context.Background(), Options{
		StagedPath: staged, TargetPath: target, BackupPath: target + ".prev",
		StatePath: filepath.Join(dir, "state.json"), HealthURL: "http://127.0.0.1:1/healthz",
		ToHash: hashOf([]byte("new")), Signature: packsig.SignSelfUpdate(otherPriv, "", hashOf([]byte("new"))),
		Trust: trust, Service: svc,
	})
	if err == nil || state.Phase != PhaseFailed {
		t.Fatalf("want failed, got %+v err=%v", state, err)
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service touched on a bad signature: %v", svc.calls)
	}
}

func TestHashMismatchDoesNotStopTheService(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "agent.exe")
	staged := filepath.Join(dir, "staged.exe")
	writeFile(t, target, []byte("old"))
	writeFile(t, staged, []byte("tampered"))
	priv, trust := testKey(t)
	wantHash := hashOf([]byte("expected"))
	svc := &fakeService{}
	state, err := Run(context.Background(), Options{
		StagedPath: staged, TargetPath: target, BackupPath: target + ".prev",
		StatePath: filepath.Join(dir, "state.json"), HealthURL: "http://127.0.0.1:1/healthz",
		ToHash: wantHash, Signature: packsig.SignSelfUpdate(priv, "", wantHash), Trust: trust, Service: svc,
	})
	if err == nil || state.Phase != PhaseFailed {
		t.Fatalf("want failed, got %+v err=%v", state, err)
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service touched on a hash mismatch: %v", svc.calls)
	}
}

func TestRollbackRestoresPreviousBinary(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "agent.exe")
	backup := target + ".previous"
	staged := filepath.Join(dir, "staged.exe")
	old := []byte("old-agent")
	next := []byte("new-agent")
	writeFile(t, target, old)
	writeFile(t, staged, next)
	priv, trust := testKey(t)
	svc := &fakeService{healthFailures: 2}
	state, err := Run(context.Background(), Options{
		StagedPath: staged, TargetPath: target, BackupPath: backup,
		StatePath: filepath.Join(dir, "state.json"), HealthURL: "http://127.0.0.1:1/healthz",
		ToHash: hashOf(next), Signature: packsig.SignSelfUpdate(priv, "", hashOf(next)), Trust: trust,
		Service: svc, HealthAttempts: 2, HealthInterval: 1,
	})
	if err == nil || state.Phase != PhaseRolledBack {
		t.Fatalf("want rolled-back, got %+v err=%v", state, err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(old) {
		t.Fatalf("rollback target = %q, want old", got)
	}
}

func TestMissingTargetFailsBeforeStop(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "staged.exe")
	writeFile(t, staged, []byte("new"))
	priv, trust := testKey(t)
	svc := &fakeService{}
	state, err := Run(context.Background(), Options{
		StagedPath: staged, TargetPath: filepath.Join(dir, "missing.exe"),
		BackupPath: filepath.Join(dir, "backup.exe"), StatePath: filepath.Join(dir, "state.json"),
		HealthURL: "http://127.0.0.1:1/healthz",
		ToHash:    hashOf([]byte("new")), Signature: packsig.SignSelfUpdate(priv, "", hashOf([]byte("new"))),
		Trust: trust, Service: svc,
	})
	if err == nil || state.Phase != PhaseFailed {
		t.Fatalf("want failed, got %+v err=%v", state, err)
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service touched with a missing target: %v", svc.calls)
	}
}
