// SPDX-License-Identifier: AGPL-3.0-only
package trayctl

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeSystem struct {
	procs      []Process
	listErr    error
	failPIDs   map[uint32]error
	terminated []uint32
	wantPaths  []string
}

func (f *fakeSystem) listTrays() ([]Process, error) { return f.procs, f.listErr }

func (f *fakeSystem) terminate(p Process, wantPath string, _ time.Duration) error {
	f.wantPaths = append(f.wantPaths, wantPath)
	if err := f.failPIDs[p.PID]; err != nil {
		return err
	}
	f.terminated = append(f.terminated, p.PID)
	return nil
}

func TestStopOnlyTerminatesTraysFromTheInstallDir(t *testing.T) {
	sys := &fakeSystem{procs: []Process{
		{PID: 10, Path: `C:\Program Files\NodeLink\Agent\rmm-agent-tray.exe`},
		{PID: 11, Path: `c:\program files\nodelink\agent\RMM-AGENT-TRAY.EXE`}, // another session
		{PID: 12, Path: `C:\Users\u\Downloads\rmm-agent-tray.exe`},            // same name, elsewhere
		{PID: 13, Path: `C:\Program Files\NodeLink\Agent\sub\rmm-agent-tray.exe`},
		{PID: 14, Path: ""}, // image path unreadable
	}}

	n, err := stop(sys, `C:\Program Files\NodeLink\Agent\`, time.Second)
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if n != 2 || !reflect.DeepEqual(sys.terminated, []uint32{10, 11}) {
		t.Fatalf("stopped %d %v, want 2 [10 11]", n, sys.terminated)
	}
	for _, p := range sys.wantPaths {
		if p != `C:\Program Files\NodeLink\Agent\rmm-agent-tray.exe` {
			t.Fatalf("terminate re-check path = %q", p)
		}
	}
}

func TestStopWithNoTraysRunningIsANoOp(t *testing.T) {
	n, err := stop(&fakeSystem{}, `C:\NodeLink`, time.Second)
	if err != nil || n != 0 {
		t.Fatalf("stop = %d, %v; want 0, nil", n, err)
	}
}

func TestStopReportsATrayItCouldNotStopAndContinues(t *testing.T) {
	sys := &fakeSystem{
		procs: []Process{
			{PID: 20, Path: `C:\NodeLink\rmm-agent-tray.exe`},
			{PID: 21, Path: `C:\NodeLink\rmm-agent-tray.exe`},
		},
		failPIDs: map[uint32]error{20: errors.New("access denied")},
	}
	n, err := stop(sys, `C:\NodeLink`, time.Second)
	if err == nil || !strings.Contains(err.Error(), "pid 20: access denied") {
		t.Fatalf("err = %v, want the pid 20 failure", err)
	}
	if n != 1 || !reflect.DeepEqual(sys.terminated, []uint32{21}) {
		t.Fatalf("stopped %d %v, want 1 [21]", n, sys.terminated)
	}
}

func TestStopRefusesAnEmptyDirAndSurfacesListErrors(t *testing.T) {
	if _, err := stop(&fakeSystem{}, "  ", time.Second); err == nil {
		t.Fatal("empty dir accepted")
	}
	if _, err := stop(&fakeSystem{listErr: errors.New("snapshot failed")}, `C:\NodeLink`, time.Second); err == nil ||
		!strings.Contains(err.Error(), "snapshot failed") {
		t.Fatalf("list error = %v", err)
	}
}

func TestSamePath(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{`C:\A\rmm-agent-tray.exe`, `c:/a/RMM-AGENT-TRAY.exe`, true},
		{`C:\A\`, `C:\A`, true},
		{`C:\A\rmm-agent-tray.exe`, `C:\AB\rmm-agent-tray.exe`, false},
		{"", "", false},
		{"", `C:\A`, false},
	}
	for _, c := range cases {
		if got := samePath(c.a, c.b); got != c.want {
			t.Errorf("samePath(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
