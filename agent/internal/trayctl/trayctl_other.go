//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package trayctl

import (
	"errors"
	"time"
)

var platform system = unsupported{}

// The tray and its installer are Windows-only.
type unsupported struct{}

func (unsupported) listTrays() ([]Process, error) {
	return nil, errors.New("stopping the tray is unsupported on this platform")
}

func (unsupported) terminate(Process, string, time.Duration) error {
	return errors.New("stopping the tray is unsupported on this platform")
}
