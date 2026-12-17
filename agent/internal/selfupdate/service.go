package selfupdate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// CommandService drives a platform service manager (sc.exe on Windows,
// systemctl on Linux). It never uninstalls the service: stop/start/config only.
type CommandService struct {
	StopCmd   []string
	StartCmd  []string
	ConfigCmd func(binPath string) []string
	CopyFn    func(from, to string) error
	ProbeFn   func(ctx context.Context, url string) error
	// Run is a test seam; nil uses the real process runner.
	Run func(ctx context.Context, args []string) error
}

func (s CommandService) run(ctx context.Context, args []string) error {
	if s.Run != nil {
		return s.Run(ctx, args)
	}
	return runCommand(ctx, args)
}

func (s CommandService) Stop(ctx context.Context) error {
	return s.run(ctx, s.StopCmd)
}

func (s CommandService) Start(ctx context.Context) error {
	return s.run(ctx, s.StartCmd)
}

func (s CommandService) Config(ctx context.Context, binPath string) error {
	if s.ConfigCmd == nil {
		return nil
	}
	return s.run(ctx, s.ConfigCmd(binPath))
}

func (s CommandService) Copy(from, to string) error {
	if s.CopyFn != nil {
		return s.CopyFn(from, to)
	}
	return CopyFile(from, to)
}

func (s CommandService) ProbeHealth(ctx context.Context, url string) error {
	if s.ProbeFn != nil {
		return s.ProbeFn(ctx, url)
	}
	return HTTPProbe(ctx, url)
}

func runCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ProcessService is the lab transport: the "service" is a managed child
// process identified by a PID file. It never installs or uninstalls anything.
// Production uses CommandService; this exists so the two-phase state machine is
// exercised end-to-end on a workstation.
type ProcessService struct {
	Command     []string
	Env         []string
	PidFile     string
	LogPath     string
	StopTimeout time.Duration
	CopyFn      func(from, to string) error
	ProbeFn     func(ctx context.Context, url string) error
}

func (s ProcessService) Stop(ctx context.Context) error {
	pid, err := readPID(s.PidFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	_ = proc.Kill()
	_ = os.Remove(s.PidFile)
	// Wait briefly for the OS to release the image so the copy can proceed.
	timeout := s.StopTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.FindProcess(pid); err != nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}

func (s ProcessService) Start(ctx context.Context) error {
	if len(s.Command) == 0 {
		return fmt.Errorf("process service: command is required (fail-closed)")
	}
	cmd := exec.Command(s.Command[0], s.Command[1:]...)
	cmd.Env = append(os.Environ(), s.Env...)
	if s.LogPath != "" {
		if err := os.MkdirAll(filepath.Dir(s.LogPath), 0o755); err != nil {
			return err
		}
		logFile, err := os.OpenFile(s.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		defer logFile.Close()
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if s.PidFile != "" {
		if err := os.WriteFile(s.PidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o644); err != nil {
			_ = cmd.Process.Kill()
			return err
		}
	}
	// Detach: do not wait here; the health probe is the readiness signal.
	_ = cmd.Process.Release()
	return nil
}

func (s ProcessService) Config(ctx context.Context, binPath string) error { return nil }

func (s ProcessService) Copy(from, to string) error {
	if s.CopyFn != nil {
		return s.CopyFn(from, to)
	}
	return CopyFile(from, to)
}

func (s ProcessService) ProbeHealth(ctx context.Context, url string) error {
	if s.ProbeFn != nil {
		return s.ProbeFn(ctx, url)
	}
	return HTTPProbe(ctx, url)
}

func readPID(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("pid file %s: %w", path, err)
	}
	return pid, nil
}
