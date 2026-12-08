// SPDX-License-Identifier: AGPL-3.0-only
// Package trayctl stops the NodeLink Support tray processes that run from one
// install directory, so the installer can replace rmm-agent-tray.exe (issue
// #396).
//
// The tray runs non-elevated in every interactive session, launched by the
// all-users Startup shortcut. It never answers Restart Manager's close request,
// so an upgrade over a running tray stalls on "Setup was unable to
// automatically close all applications". The installer runs the new release
// binary's `stop-trays` verb before replacing files instead.
//
// Only a process whose image is exactly <dir>\rmm-agent-tray.exe is stopped. A
// same-named process anywhere else is left alone, and the image path is
// re-checked when the process is opened for termination so a reused PID cannot
// redirect the kill.
package trayctl

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ImageName is the tray's file name inside the install directory.
const ImageName = "rmm-agent-tray.exe"

// stopTimeout bounds how long one terminated tray may take to exit.
const stopTimeout = 10 * time.Second

// Process is one running process with a tray image name.
type Process struct {
	PID  uint32
	Path string // full image path; empty when it could not be read
}

// system is the platform seam: list candidate processes, and terminate one
// after confirming its image is still wantPath.
type system interface {
	listTrays() ([]Process, error)
	terminate(p Process, wantPath string, timeout time.Duration) error
}

// Stop terminates every tray process running from dir and waits for each to
// exit. It returns how many it stopped. A tray it matched but could not stop is
// an error, because the installer cannot replace a file that is still in use.
func Stop(dir string) (int, error) {
	return stop(platform, dir, stopTimeout)
}

func stop(sys system, dir string, timeout time.Duration) (int, error) {
	if strings.TrimSpace(dir) == "" {
		return 0, errors.New("install directory is required")
	}
	want := trayPath(dir)
	procs, err := sys.listTrays()
	if err != nil {
		return 0, fmt.Errorf("list tray processes: %w", err)
	}
	stopped := 0
	var errs []error
	for _, p := range procs {
		if !samePath(p.Path, want) {
			continue
		}
		if err := sys.terminate(p, want, timeout); err != nil {
			errs = append(errs, fmt.Errorf("pid %d: %w", p.PID, err))
			continue
		}
		stopped++
	}
	return stopped, errors.Join(errs...)
}

// trayPath is the tray image path for an install directory.
func trayPath(dir string) string {
	return normalize(dir) + `\` + ImageName
}

// samePath compares Windows paths: separators unified, trailing separators
// dropped, case-insensitive. An empty path never matches.
func samePath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(normalize(a), normalize(b))
}

func normalize(p string) string {
	return strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`), `\`)
}
