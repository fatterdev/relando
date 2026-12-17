package selfupdate

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCommandServiceInvokesServiceManager(t *testing.T) {
	var calls [][]string
	svc := CommandService{
		StopCmd:  []string{"sc.exe", "stop", "relando-agent"},
		StartCmd: []string{"sc.exe", "start", "relando-agent"},
		ConfigCmd: func(binPath string) []string {
			return []string{"sc.exe", "config", "relando-agent", "binPath=", binPath}
		},
		Run: func(ctx context.Context, args []string) error {
			calls = append(calls, append([]string(nil), args...))
			return nil
		},
	}
	if err := svc.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := svc.Config(context.Background(), `C:\Program Files\relando\agent.exe`); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 {
		t.Fatalf("calls = %v", calls)
	}
	if fmt.Sprint(calls[0]) != "[sc.exe stop relando-agent]" {
		t.Fatalf("stop = %v", calls[0])
	}
	if fmt.Sprint(calls[1]) != "[sc.exe start relando-agent]" {
		t.Fatalf("start = %v", calls[1])
	}
	if fmt.Sprint(calls[2]) != `[sc.exe config relando-agent binPath= C:\Program Files\relando\agent.exe]` {
		t.Fatalf("config = %v", calls[2])
	}
}

func TestCommandServicePropagatesFailure(t *testing.T) {
	svc := CommandService{
		StopCmd: []string{"sc.exe", "stop", "relando-agent"},
		Run: func(ctx context.Context, args []string) error {
			return fmt.Errorf("service manager failed")
		},
	}
	if err := svc.Stop(context.Background()); err == nil {
		t.Fatal("expected the service-manager failure to propagate")
	}
}

func TestCopyFileAndHTTPProbe(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("agent-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CopyFile(src, dst); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if string(got) != "agent-binary" {
		t.Fatalf("copied bytes = %q", got)
	}

	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	if err := HTTPProbe(context.Background(), ok.URL); err != nil {
		t.Fatalf("healthy probe: %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer bad.Close()
	if err := HTTPProbe(context.Background(), bad.URL); err == nil {
		t.Fatal("unhealthy probe accepted")
	}
}
