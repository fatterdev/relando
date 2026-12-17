// relando-agent-updater performs the signed two-phase Agent self-update (O6).
//
// It is invoked by the Agent's exec.self_update executor with a staged binary,
// a detached Ed25519 signature, and the existing pack trust store. It never
// uninstalls the service: stop -> copy -> config -> start -> health ->
// commit/rollback. The outcome is written to a state file the restarted Agent
// reports as evidence.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/fatterdev/relando/agent/internal/selfupdate"
	"github.com/fatterdev/relando/pkg/packsig"
)

func main() {
	var (
		staged      = flag.String("staged", "", "staged new Agent binary")
		target      = flag.String("target", "", "target Agent binary path")
		backup      = flag.String("backup", "", "previous binary backup path")
		statePath   = flag.String("state", "self-update.state.json", "state file")
		fromVersion = flag.String("from-version", "", "current Agent version")
		toVersion   = flag.String("to-version", "", "new Agent version")
		fromHash    = flag.String("from-hash", "", "current binary sha256")
		toHash      = flag.String("to-hash", "", "new binary sha256")
		sigRaw      = flag.String("signature", "", "detached signature JSON or file")
		trustRaw    = flag.String("trust", os.Getenv("AGENT_PACK_TRUST"), "trust store JSON or file")
		healthURL   = flag.String("health-url", "", "Agent health URL probed after start")
		serviceName = flag.String("service", "relando-agent", "service identity (never uninstalled)")
		mode        = flag.String("mode", "service", "service|process (process is lab-only)")
		command     = flag.String("command", "", "process mode: command line for the Agent")
		pidFile     = flag.String("pid-file", "", "process mode: PID file")
		opsID       = flag.String("ops-id", "", "OpsJob id to report after restart")
		jobID       = flag.String("job-id", "", "InstallJob id to report after restart")
		hostID      = flag.String("host-id", "", "host id to report after restart")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sig, err := loadSignature(*sigRaw)
	if err != nil {
		fatalf("signature: %v", err)
	}
	trust, err := packsig.ParseTrust(*trustRaw)
	if err != nil {
		fatalf("trust: %v", err)
	}
	svc, err := buildService(*mode, *serviceName, *command, *pidFile, *healthURL, *target)
	if err != nil {
		fatalf("service: %v", err)
	}
	state, err := selfupdate.Run(ctx, selfupdate.Options{
		StagedPath:     *staged,
		TargetPath:     *target,
		BackupPath:     *backup,
		StatePath:      *statePath,
		HealthURL:      *healthURL,
		FromVersion:    *fromVersion,
		ToVersion:      *toVersion,
		FromHash:       *fromHash,
		ToHash:         *toHash,
		Signature:      sig,
		Trust:          trust,
		Service:        svc,
		OpsID:          *opsID,
		JobID:          *jobID,
		HostID:         *hostID,
		HealthAttempts: 30,
		HealthInterval: time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "self-update: %v (phase=%s)\n", err, state.Phase)
		os.Exit(1)
	}
	fmt.Printf("self-update: phase=%s\n", state.Phase)
}

func buildService(mode, name, command, pidFile, healthURL, target string) (selfupdate.Service, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "service":
		if runtime.GOOS == "windows" {
			return selfupdate.CommandService{
				StopCmd:  []string{"sc.exe", "stop", name},
				StartCmd: []string{"sc.exe", "start", name},
				ConfigCmd: func(binPath string) []string {
					return []string{"sc.exe", "config", name, "binPath=", binPath}
				},
			}, nil
		}
		return selfupdate.CommandService{
			StopCmd:  []string{"systemctl", "stop", name},
			StartCmd: []string{"systemctl", "start", name},
			// The unit file owns the binary path; a systemd drop-in rewrite is
			// outside this updater's least-privilege scope.
			ConfigCmd: nil,
		}, nil
	case "process":
		if strings.TrimSpace(command) == "" {
			return nil, fmt.Errorf("process mode requires -command (fail-closed)")
		}
		fields := strings.Fields(command)
		return selfupdate.ProcessService{
			Command: fields,
			PidFile: pidFile,
			LogPath: pidFile + ".log",
		}, nil
	default:
		return nil, fmt.Errorf("unknown mode %q (want service|process; fail-closed)", mode)
	}
}

func loadSignature(raw string) (packsig.Signature, error) {
	var sig packsig.Signature
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return sig, fmt.Errorf("detached signature is required (fail-closed)")
	}
	if !strings.HasPrefix(trimmed, "{") {
		data, err := os.ReadFile(trimmed)
		if err != nil {
			return sig, err
		}
		trimmed = string(data)
	}
	if err := json.Unmarshal([]byte(trimmed), &sig); err != nil {
		return sig, err
	}
	if err := sig.Validate(); err != nil {
		return sig, err
	}
	return sig, nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "relando-agent-updater: "+format+"\n", args...)
	os.Exit(1)
}
