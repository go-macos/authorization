// Copyright (c) 2026, the go-macos authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

//go:build darwin

package authorization

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

// Frameworks are the binaries that are loaded.
const (
	SecurityFramework = "/System/Library/Frameworks/Security.framework/Security"
	libSystem         = "/usr/lib/libSystem.B.dylib"
)

// Flags of AuthorizationFlags, Security/Authorization.h.
const (
	flagInteractionAllowed = 1 << 0
	flagExtendRights       = 1 << 1
	flagPreAuthorize       = 1 << 4
)

// authItem is AuthorizationItem; authItemSet is AuthorizationItemSet. The C
// declarations carry no packing pragma, so the natural layout of Go is the
// layout of C: 32 and 16 bytes on a 64-bit platform.
type authItem struct {
	name        *byte
	valueLength uintptr
	value       unsafe.Pointer
	flags       uint32
}

type authItemSet struct {
	count uint32
	items *authItem
}

var (
	authorizationCreate  func(rights, env unsafe.Pointer, flags uint32, out *uintptr) int32
	authorizationCopy    func(ref uintptr, rights, env unsafe.Pointer, flags uint32, authorized unsafe.Pointer) int32
	authorizationFree    func(ref uintptr, flags uint32) int32
	authorizationExecute func(ref uintptr, path *byte, options uint32, args **byte, pipe *uintptr) int32
	cFileno              func(f uintptr) int32
	cFclose              func(f uintptr) int32

	loadErr error
)

func init() { loadErr = bindAll(SecurityFramework, libSystem, symbols{}) }

// symbols overrides the names of the entry points that are bound; the zero
// value is the real ones. It exists so that a missing symbol can be tested.
type symbols struct{ create, execute string }

func (s symbols) orDefault() symbols {
	if s.create == "" {
		s.create = "AuthorizationCreate"
	}
	if s.execute == "" {
		// Deprecated since 10.7 but still exported; its absence is reported by
		// name rather than by a crash.
		s.execute = "AuthorizationExecuteWithPrivileges"
	}
	return s
}

// bindAll opens both libraries and binds every entry point. The paths and the
// names are parameters so that the failure branches can be tested.
func bindAll(secPath, libcPath string, names symbols) error {
	names = names.orDefault()
	sec, err := purego.Dlopen(secPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return fmt.Errorf("authorization: load Security: %w", err)
	}
	libc, err := purego.Dlopen(libcPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return fmt.Errorf("authorization: load libSystem: %w", err)
	}
	var firstErr error
	bind := func(fptr any, h uintptr, name string) {
		if firstErr != nil {
			return
		}
		p, err := purego.Dlsym(h, name)
		if err != nil {
			firstErr = fmt.Errorf("authorization: missing symbol %s", name)
			return
		}
		purego.RegisterFunc(fptr, p)
	}
	bind(&authorizationCreate, sec, names.create)
	bind(&authorizationCopy, sec, "AuthorizationCopyRights")
	bind(&authorizationFree, sec, "AuthorizationFree")
	bind(&authorizationExecute, sec, names.execute)
	bind(&cFileno, libc, "fileno")
	bind(&cFclose, libc, "fclose")
	return firstErr
}

// Ref is an authorisation reference (AuthorizationRef). It is not safe for
// concurrent use.
type Ref struct {
	ref uintptr
}

// New creates an empty authorisation reference (AuthorizationCreate with no
// rights and no environment). It never shows a dialog.
func New() (*Ref, error) {
	if loadErr != nil {
		return nil, loadErr
	}
	var ref uintptr
	if err := statusErr("AuthorizationCreate", authorizationCreate(nil, nil, 0, &ref)); err != nil {
		return nil, err
	}
	return &Ref{ref: ref}, nil
}

// AcquireAdmin asks for the administrator right (system.privilege.admin)
// through the system dialog, which offers Touch ID where the Mac has it. It
// blocks until the user answers: ErrCanceled when the dialog is dismissed,
// ErrDenied when authentication fails. Never call it from a test that no one
// is watching.
func (r *Ref) AcquireAdmin() error {
	if r == nil || r.ref == 0 {
		return ErrFreed
	}
	name := append([]byte(Right), 0)
	item := &authItem{name: &name[0]}
	set := &authItemSet{count: 1, items: item}
	flags := uint32(flagInteractionAllowed | flagExtendRights | flagPreAuthorize)
	st := authorizationCopy(r.ref, unsafe.Pointer(set), nil, flags, nil)
	runtime.KeepAlive(name)
	runtime.KeepAlive(item)
	runtime.KeepAlive(set)
	return statusErr("AuthorizationCopyRights", st)
}

// Run executes tool (an absolute path) as root with args, after the right
// was acquired, and returns the pipe connected to the tool's stdin and
// stdout. The call returns as soon as the tool is started; read the pipe to
// EOF to wait for it to finish. The exit status of the tool is not available
// from this API, so a tool must report its outcome on stdout.
//
// The tool's process is not ours to wait for: the API does not return its pid,
// so it is reaped only when the caller exits. Closing the pipe closes both
// directions at once; read to EOF first.
//
// The tool is started with an argv taken from the caller: it must validate
// every argument itself.
func (r *Ref) Run(tool string, args ...string) (Pipe, error) {
	if err := checkRun(tool, args); err != nil {
		return nil, err
	}
	if loadErr != nil {
		return nil, loadErr
	}
	if r == nil || r.ref == 0 {
		return nil, ErrFreed
	}
	path := append([]byte(tool), 0)
	argv := make([]*byte, len(args)+1) // NULL terminated
	bufs := make([][]byte, len(args))
	for i, a := range args {
		bufs[i] = append([]byte(a), 0)
		argv[i] = &bufs[i][0]
	}
	// The pipe's descriptor is not known to be close-on-exec while it is in the
	// framework's FILE: no os/exec child may be forked between its creation and
	// our own close-on-exec duplicate, or it would inherit a channel to a root
	// process. os/exec forks under ForkLock.Lock, so a read lock excludes it.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	var file uintptr
	st := authorizationExecute(r.ref, &path[0], 0, &argv[0], &file)
	runtime.KeepAlive(path)
	runtime.KeepAlive(argv)
	runtime.KeepAlive(bufs)
	if err := statusErr("AuthorizationExecuteWithPrivileges", st); err != nil {
		return nil, err
	}
	return adoptFile(file)
}

// adoptFile turns the FILE* of the communications pipe into an *os.File: the
// descriptor is duplicated and the FILE is closed, so Go owns what remains.
func adoptFile(file uintptr) (Pipe, error) {
	if file == 0 {
		return nil, fmt.Errorf("authorization: no communications pipe returned")
	}
	fd := cFileno(file)
	nfd, err := syscall.Dup(int(fd))
	cFclose(file)
	if err != nil {
		return nil, fmt.Errorf("authorization: duplicate pipe: %w", err)
	}
	syscall.CloseOnExec(nfd)
	return os.NewFile(uintptr(nfd), "authorization-pipe"), nil
}

// Free releases the reference (AuthorizationFree, with the default flags the
// rights already obtained stay valid for the children that were started). It is
// safe to call twice.
func (r *Ref) Free() {
	if r == nil || r.ref == 0 {
		return
	}
	authorizationFree(r.ref, 0)
	r.ref = 0
}
