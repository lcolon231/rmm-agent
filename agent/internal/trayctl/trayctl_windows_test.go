//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package trayctl

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// startFakeTray copies ping.exe into dir as rmm-agent-tray.exe and starts it,
// so a real process holds an image with the tray's name at that path.
func startFakeTray(t *testing.T, dir string) *exec.Cmd {
	t.Helper()
	src := filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE")
	dst := filepath.Join(dir, ImageName)
	in, err := os.Open(src)
	if err != nil {
		t.Skipf("ping.exe unavailable: %v", err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	out.Close()

	cmd := exec.Command(dst, "-n", "120", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	return cmd
}

func TestStopTerminatesTheInstallDirTrayAndSparesOthers(t *testing.T) {
	installDir, otherDir := t.TempDir(), t.TempDir()
	ours := startFakeTray(t, installDir)
	theirs := startFakeTray(t, otherDir)

	exited := make(chan error, 1)
	go func() { exited <- ours.Wait() }()

	n, err := Stop(installDir)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if n != 1 {
		t.Fatalf("stopped %d, want 1", n)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("install-dir tray still running")
	}
	// Its image is no longer locked, which is what the installer needs.
	if err := os.Remove(filepath.Join(installDir, ImageName)); err != nil {
		t.Fatalf("tray image still locked: %v", err)
	}

	procs, err := platform.listTrays()
	if err != nil {
		t.Fatal(err)
	}
	alive := false
	for _, p := range procs {
		if p.PID == uint32(theirs.Process.Pid) {
			alive = true
		}
	}
	if !alive {
		t.Fatal("a same-named process outside the install dir was stopped")
	}
}

func TestStopWithNothingRunningSucceeds(t *testing.T) {
	n, err := Stop(t.TempDir())
	if err != nil || n != 0 {
		t.Fatalf("Stop = %d, %v; want 0, nil", n, err)
	}
}
