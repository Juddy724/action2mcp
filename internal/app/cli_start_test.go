package app

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCLIBackgroundStartAndQuit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping subprocess build test in short mode")
	}

	tmpDir := t.TempDir()
	binName := "a2m"
	if runtime.GOOS == "windows" {
		binName = "a2m.exe"
	}
	binPath := filepath.Join(tmpDir, binName)
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/a2m")
	buildCmd.Dir = moduleRoot(t)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	dataDir := filepath.Join(tmpDir, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgJSON := fmt.Sprintf(`{"port":%d,"open_console":false}`, port)
	if err := os.WriteFile(filepath.Join(dataDir, "config.json"), []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	runCLI := func(args ...string) (string, error) {
		c := exec.Command(binPath, args...)
		c.Env = append(os.Environ(), "A2M_DATA="+dataDir)
		out, err := c.CombinedOutput()
		return string(out), err
	}
	t.Cleanup(func() {
		_, _ = runCLI("quit")
	})

	// 1. Running `a2m` (no args -> default background start) must spawn detached daemon and exit cleanly.
	out, err := runCLI()
	if err != nil {
		t.Fatalf("default background start failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "已在后台启动") {
		t.Fatalf("expected background startup message, got:\n%s", out)
	}
	if !serverAlive(dataDir) {
		t.Fatal("expected background server to be alive after CLI exited")
	}
	if _, err := os.Stat(filepath.Join(dataDir, "server.log")); err != nil {
		t.Fatalf("expected data/server.log to be created: %v", err)
	}

	// 2. Running `a2m start --no-open` again must be idempotent and report already running.
	out2, err := runCLI("start", "--no-open")
	if err != nil {
		t.Fatalf("second start failed: %v\n%s", err, out2)
	}
	if !strings.Contains(out2, "已在后台运行") {
		t.Fatalf("expected already-running message, got:\n%s", out2)
	}

	// 3. Running `a2m quit` must cleanly stop the detached background daemon.
	out3, err := runCLI("quit")
	if err != nil {
		t.Fatalf("quit failed: %v\n%s", err, out3)
	}
	if serverAlive(dataDir) {
		t.Fatal("expected server to be stopped after quit")
	}
}
