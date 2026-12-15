// Copyright (c) 2026, the go-macos authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

//go:build !darwin

package authorization

// Ref is an authorisation reference; off macOS none can be created.
type Ref struct{}

// New returns ErrUnsupported off macOS.
func New() (*Ref, error) { return nil, ErrUnsupported }

// AcquireAdmin returns ErrUnsupported off macOS.
func (r *Ref) AcquireAdmin() error { return ErrUnsupported }

// Run returns ErrUnsupported off macOS.
func (r *Ref) Run(tool string, args ...string) (Pipe, error) {
	if err := checkRun(tool, args); err != nil {
		return nil, err
	}
	return nil, ErrUnsupported
}

// Free does nothing off macOS.
func (r *Ref) Free() {}
