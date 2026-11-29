//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
package chatpipe

import (
	"context"
	"testing"
)

func TestSupportPipeIsUnsupportedOffWindows(t *testing.T) {
	ctx := context.Background()
	if err := Serve(ctx, Handlers{OpenChat: func(context.Context, uint32) error { return nil }}); err != ErrUnsupported {
		t.Fatalf("Serve = %v, want ErrUnsupported", err)
	}
	if err := Request(ctx, OpenChat); err != ErrUnsupported {
		t.Fatalf("Request = %v, want ErrUnsupported", err)
	}
}
