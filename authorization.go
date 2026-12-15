// Copyright (c) 2026, the go-macos authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

// Package authorization binds the macOS Authorization Services of the Security
// framework (Security/Authorization.h) from pure Go, without cgo: it asks the
// user for administrator rights through the system dialog (password or Touch
// ID) and runs one tool as root.
//
// The entry point used to run the tool, AuthorizationExecuteWithPrivileges, is
// deprecated since macOS 10.7 and the header recommends a launchd helper or
// SMAppService instead. It remains exported by the Security framework (checked
// on Darwin 27), and it is the only call that works from an application that
// is not signed with a Developer ID, which SMAppService and SMJobBless
// require. A program that has a signed identity should prefer those.
//
// The tool runs as root with an argv taken from the caller: it must validate
// every argument it receives.
package authorization

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// Right is the name of the right that asks for administrator authentication,
// kAuthorizationRightExecute in Security/AuthorizationTags.h.
const Right = "system.privilege.admin"

// OSStatus values of Security/Authorization.h that callers act on.
const (
	statusDenied   = -60005 // errAuthorizationDenied
	statusCanceled = -60006 // errAuthorizationCanceled
)

var (
	// ErrUnsupported is returned off macOS.
	ErrUnsupported = errors.New("authorization: not supported on this platform")
	// ErrCanceled means the user dismissed the authorisation dialog.
	ErrCanceled = errors.New("authorization: canceled by the user")
	// ErrDenied means the authorisation was refused (wrong password, or the
	// user is not an administrator).
	ErrDenied = errors.New("authorization: denied")
	// ErrFreed is returned when a Ref is used after Free.
	ErrFreed = errors.New("authorization: reference already freed")
)

// StatusError is an OSStatus from the Security framework with no sentinel of
// its own.
type StatusError struct {
	Call   string
	Status int32
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("authorization: %s failed with OSStatus %d", e.Call, e.Status)
}

// statusErr maps an OSStatus to an error; zero is success.
func statusErr(call string, status int32) error {
	switch status {
	case 0:
		return nil
	case statusCanceled:
		return ErrCanceled
	case statusDenied:
		return ErrDenied
	}
	return &StatusError{Call: call, Status: status}
}

// checkRun validates what is handed to the privileged tool: an absolute path
// and strings that survive the trip through a C argv.
func checkRun(tool string, args []string) error {
	if !strings.HasPrefix(tool, "/") {
		return fmt.Errorf("authorization: tool %q is not an absolute path", tool)
	}
	if strings.IndexByte(tool, 0) >= 0 {
		return errors.New("authorization: tool path contains a NUL byte")
	}
	for i, a := range args {
		if strings.IndexByte(a, 0) >= 0 {
			return fmt.Errorf("authorization: argument %d contains a NUL byte", i)
		}
	}
	return nil
}

// Pipe is the communication channel to the privileged tool: its standard input
// and output. Reading returns io.EOF when the tool exits or closes stdout.
type Pipe interface {
	io.ReadWriteCloser
}
