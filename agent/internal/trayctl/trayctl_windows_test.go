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

// fakeTray is a running stand-in. done receives the one cmd.Wait result;
// nothing else may wait on the process (a second wait can hang on Go 1.22).
type fakeTray struct {
	cmd  *exec.Cmd
	done chan error
}

// startFakeTray copies ping.exe into dir as rmm-agent-tray.exe and starts it,
// so a real process holds an image with the tray's name at that path.
func startFakeTray(t *testing.T, dir string) *fakeTray {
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
	ft := &fakeTray{cmd: cmd, done: make(chan error, 1)}
	go func() { ft.done <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill() // harmless if it already exited
		select {
		case <-ft.done:
		case <-time.After(10 * time.Second):
			t.Errorf("fake tray pid %d did not exit after kill", cmd.Process.Pid)
		}
	})
	return ft
}

// exited reports whether the process has exited, without consuming the
// result for the cleanup.
func (ft *fakeTray) exited(within time.Duration) bool {
	select {
	case err := <-ft.done:
		ft.done <- err
		return true
	case <-time.After(within):
		return false
	}
}

func TestStopTerminatesTheInstallDirTrayAndSparesOthers(t *testing.T) {
	installDir, otherDir := t.TempDir(), t.TempDir()
	ours := startFakeTray(t, installDir)
	theirs := startFakeTray(t, otherDir)

	n, err := Stop(installDir)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if n != 1 {
		t.Fatalf("stopped %d, want 1", n)
	}
	if !ours.exited(5 * time.Second) {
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
		if p.PID == uint32(theirs.cmd.Process.Pid) {
			alive = true
		}
	}
	if !alive || theirs.exited(0) {
		t.Fatal("a same-named process outside the install dir was stopped")
	}
}

func TestStopWithNothingRunningSucceeds(t *testing.T) {
	n, err := Stop(t.TempDir())
	if err != nil || n != 0 {
		t.Fatalf("Stop = %d, %v; want 0, nil", n, err)
	}
}
