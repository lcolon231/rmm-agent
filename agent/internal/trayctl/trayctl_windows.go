//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
package trayctl

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var platform system = winSystem{}

type winSystem struct{}

// listTrays snapshots every process named rmm-agent-tray.exe, in all sessions,
// with its full image path. A process whose path cannot be read is returned
// with an empty Path, which never matches an install directory.
func (winSystem) listTrays() ([]Process, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	var procs []Process
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		if !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), ImageName) {
			continue
		}
		path, _ := imagePath(entry.ProcessID)
		procs = append(procs, Process{PID: entry.ProcessID, Path: path})
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	return procs, nil
}

// terminate opens the process, confirms its image is still wantPath (the PID
// may have been reused since the snapshot), terminates it, and waits for exit.
// A process that has already exited counts as stopped.
func (winSystem) terminate(p Process, wantPath string, timeout time.Duration) error {
	h, err := windows.OpenProcess(
		windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE,
		false, p.PID)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return nil // already gone
	}
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer windows.CloseHandle(h)

	path, err := queryImagePath(h)
	if err != nil {
		return fmt.Errorf("read image path: %w", err)
	}
	if !samePath(path, wantPath) {
		return nil // PID reused by an unrelated process; nothing of ours to stop
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("terminate: %w", err)
	}
	ev, err := windows.WaitForSingleObject(h, uint32(timeout/time.Millisecond))
	if err != nil {
		return fmt.Errorf("wait: %w", err)
	}
	if ev != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("did not exit within %s", timeout)
	}
	return nil
}

func imagePath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	return queryImagePath(h)
}

func queryImagePath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}
