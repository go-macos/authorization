// Copyright (c) 2026, the go-macos authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

//go:build !darwin

package authorization

import (
	"errors"
	"testing"
)

func TestUnsupported(t *testing.T) {
	if _, err := New(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("New: %v", err)
	}
	r := &Ref{}
	if err := r.AcquireAdmin(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("AcquireAdmin: %v", err)
	}
	if _, err := r.Run("/bin/true"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Run: %v", err)
	}
	if _, err := r.Run("true"); err == nil || errors.Is(err, ErrUnsupported) {
		t.Fatalf("Run relative: %v", err)
	}
	r.Free()
}
