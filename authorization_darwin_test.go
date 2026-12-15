// Copyright (c) 2026, the go-macos authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

//go:build darwin

package authorization

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"unsafe"
)

func TestLayoutMatchesC(t *testing.T) {
	// AuthorizationItem is {char*, size_t, void*, UInt32} and
	// AuthorizationItemSet is {UInt32, AuthorizationItem*}: 32 and 16 bytes.
	if s := unsafe.Sizeof(authItem{}); s != 32 {
		t.Fatalf("authItem is %d bytes, want 32", s)
	}
	if s := unsafe.Sizeof(authItemSet{}); s != 16 {
		t.Fatalf("authItemSet is %d bytes, want 16", s)
	}
}

func TestBound(t *testing.T) {
	if loadErr != nil {
		t.Fatalf("bind: %v", loadErr)
	}
	// Including the deprecated call: if a future macOS drops it, this is the
	// test that says so.
	if authorizationExecute == nil {
		t.Fatal("AuthorizationExecuteWithPrivileges not bound")
	}
}

func TestBindAllFailures(t *testing.T) {
	if err := bindAll("/nonexistent/Security", libSystem, symbols{}); err == nil || !strings.Contains(err.Error(), "Security") {
		t.Fatalf("missing Security: %v", err)
	}
	if err := bindAll(SecurityFramework, "/nonexistent/libc", symbols{}); err == nil || !strings.Contains(err.Error(), "libSystem") {
		t.Fatalf("missing libSystem: %v", err)
	}
	// A missing symbol is reported by name, and the FIRST one is kept. A bind
	// that ignored the failure would register a nil entry point and crash.
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("binding a missing symbol panicked: %v", r)
		}
	}()
	err := bindAll(SecurityFramework, libSystem, symbols{create: "AuthorizationNoSuchCreate", execute: "AuthorizationNoSuchExecute"})
	if err == nil || !strings.Contains(err.Error(), "AuthorizationNoSuchCreate") {
		t.Fatalf("first missing symbol: %v", err)
	}
	err = bindAll(SecurityFramework, libSystem, symbols{execute: "AuthorizationNoSuchExecute"})
	if err == nil || !strings.Contains(err.Error(), "AuthorizationNoSuchExecute") {
		t.Fatalf("missing execute symbol: %v", err)
	}
	if err := bindAll(SecurityFramework, libSystem, symbols{}); err != nil {
		t.Fatalf("real bind: %v", err)
	}
}

// swap replaces the C calls by fakes for one test.
func swap(t *testing.T) {
	t.Helper()
	c, p, f, e, fn, fc, le := authorizationCreate, authorizationCopy, authorizationFree, authorizationExecute, cFileno, cFclose, loadErr
	t.Cleanup(func() {
		authorizationCreate, authorizationCopy, authorizationFree, authorizationExecute, cFileno, cFclose, loadErr = c, p, f, e, fn, fc, le
	})
}

// New and Free against the real framework never show a dialog.
func TestNewFreeReal(t *testing.T) {
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if r.ref == 0 {
		t.Fatal("no reference")
	}
	r.Free()
	if r.ref != 0 {
		t.Fatal("Free left the reference")
	}
	r.Free() // twice is safe
}

func TestUseAfterFree(t *testing.T) {
	swap(t)
	frees := 0
	authorizationFree = func(uintptr, uint32) int32 { frees++; return 0 }
	r := &Ref{ref: 7}
	r.Free()
	r.Free()
	if frees != 1 {
		t.Fatalf("AuthorizationFree called %d times, want 1", frees)
	}
	if err := r.AcquireAdmin(); !errors.Is(err, ErrFreed) {
		t.Fatalf("AcquireAdmin after Free: %v", err)
	}
	if _, err := r.Run("/usr/bin/id"); !errors.Is(err, ErrFreed) {
		t.Fatalf("Run after Free: %v", err)
	}
	var nilRef *Ref
	nilRef.Free()
	if err := nilRef.AcquireAdmin(); !errors.Is(err, ErrFreed) {
		t.Fatalf("nil AcquireAdmin: %v", err)
	}
	if _, err := nilRef.Run("/usr/bin/id"); !errors.Is(err, ErrFreed) {
		t.Fatalf("nil Run: %v", err)
	}
	if frees != 1 {
		t.Fatalf("nil Free reached the framework: %d", frees)
	}
}

func TestLoadFailureIsReported(t *testing.T) {
	swap(t)
	loadErr = errors.New("boom")
	called := 0
	authorizationCreate = func(_, _ unsafe.Pointer, _ uint32, _ *uintptr) int32 { called++; return -1 }
	authorizationExecute = func(uintptr, *byte, uint32, **byte, *uintptr) int32 { called++; return -1 }
	if _, err := New(); err == nil || err.Error() != "boom" {
		t.Fatalf("New: %v", err)
	}
	if _, err := (&Ref{ref: 1}).Run("/usr/bin/id"); err == nil || err.Error() != "boom" {
		t.Fatalf("Run: %v", err)
	}
	if called != 0 {
		t.Fatalf("an unbound framework was called %d times", called)
	}
}

func TestNewStatus(t *testing.T) {
	swap(t)
	authorizationCreate = func(rights, env unsafe.Pointer, flags uint32, out *uintptr) int32 {
		if rights != nil || env != nil || flags != 0 {
			t.Errorf("AuthorizationCreate(%v, %v, %d), want an empty request", rights, env, flags)
		}
		return -60005
	}
	if _, err := New(); !errors.Is(err, ErrDenied) {
		t.Fatalf("New: %v", err)
	}
}

func TestAcquireAdminAsksForTheAdminRight(t *testing.T) {
	swap(t)
	var gotName string
	var gotFlags uint32
	var gotCount uint32
	authorizationCopy = func(ref uintptr, rights, env unsafe.Pointer, flags uint32, authorized unsafe.Pointer) int32 {
		set := (*authItemSet)(rights)
		gotCount = set.count
		gotName = cString(set.items.name)
		gotFlags = flags
		return -60006
	}
	r := &Ref{ref: 5}
	if err := r.AcquireAdmin(); !errors.Is(err, ErrCanceled) {
		t.Fatalf("AcquireAdmin: %v", err)
	}
	if gotName != "system.privilege.admin" || gotCount != 1 {
		t.Fatalf("asked for %d item(s) named %q", gotCount, gotName)
	}
	// InteractionAllowed | ExtendRights | PreAuthorize: without the first no
	// dialog can appear.
	if gotFlags != 1|2|16 {
		t.Fatalf("flags = %#x, want 0x13", gotFlags)
	}
}

func cString(p *byte) string {
	var b []byte
	for ; *p != 0; p = (*byte)(unsafe.Add(unsafe.Pointer(p), 1)) {
		b = append(b, *p)
	}
	return string(b)
}

func TestRunRejectsBadInputBeforeAnyCall(t *testing.T) {
	swap(t)
	calls := 0
	authorizationExecute = func(uintptr, *byte, uint32, **byte, *uintptr) int32 { calls++; return 0 }
	r := &Ref{ref: 5}
	for _, bad := range [][]string{{"relative/tool"}, {"/usr/bin/id", "a\x00b"}} {
		if _, err := r.Run(bad[0], bad[1:]...); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if calls != 0 {
		t.Fatalf("the privileged call was made %d times for invalid input", calls)
	}
}

func TestRunStatus(t *testing.T) {
	swap(t)
	authorizationExecute = func(uintptr, *byte, uint32, **byte, *uintptr) int32 { return -60005 }
	if _, err := (&Ref{ref: 5}).Run("/usr/bin/id"); !errors.Is(err, ErrDenied) {
		t.Fatalf("Run: %v", err)
	}
}

func TestRunNoPipe(t *testing.T) {
	swap(t)
	authorizationExecute = func(uintptr, *byte, uint32, **byte, *uintptr) int32 { return 0 }
	used := 0
	cFileno = func(uintptr) int32 { used++; return -1 }
	cFclose = func(uintptr) int32 { used++; return 0 }
	if _, err := (&Ref{ref: 5}).Run("/usr/bin/id"); err == nil {
		t.Fatal("a nil FILE* was accepted")
	}
	if used != 0 {
		t.Fatal("a nil FILE* was handed to libc")
	}
}

func TestRunDupFailure(t *testing.T) {
	swap(t)
	authorizationExecute = func(_ uintptr, _ *byte, _ uint32, _ **byte, pipe *uintptr) int32 { *pipe = 9; return 0 }
	closed := 0
	cFileno = func(uintptr) int32 { return -1 }
	cFclose = func(uintptr) int32 { closed++; return 0 }
	if _, err := (&Ref{ref: 5}).Run("/usr/bin/id"); err == nil {
		t.Fatal("a bad descriptor was accepted")
	}
	if closed != 1 {
		t.Fatalf("FILE closed %d times, want 1", closed)
	}
}

// The argv reaches the call NULL-terminated and the pipe reads back.
func TestRunPassesArgvAndAdoptsThePipe(t *testing.T) {
	swap(t)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	var tool string
	var argv []string
	authorizationExecute = func(ref uintptr, path *byte, opt uint32, args **byte, pipe *uintptr) int32 {
		tool = cString(path)
		for p := args; *p != nil; p = (**byte)(unsafe.Add(unsafe.Pointer(p), unsafe.Sizeof(uintptr(0)))) {
			argv = append(argv, cString(*p))
		}
		if opt != 0 {
			t.Errorf("options = %d, must be zero", opt)
		}
		*pipe = 1
		return 0
	}
	cFileno = func(uintptr) int32 { return int32(pr.Fd()) }
	cFclose = func(uintptr) int32 { return 0 }
	p, err := (&Ref{ref: 5}).Run("/usr/bin/tool", "--a", "b c")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if tool != "/usr/bin/tool" || len(argv) != 2 || argv[0] != "--a" || argv[1] != "b c" {
		t.Fatalf("tool %q argv %q", tool, argv)
	}
	if _, err := pw.WriteString("hello"); err != nil {
		t.Fatal(err)
	}
	pw.Close()
	got, err := io.ReadAll(p)
	if err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v", got, err)
	}
}

// TestInteractive shows the system authorisation dialog and waits for a human.
// It is opt-in and must never run unattended:
//
//	AUTHORIZATION_INTERACTIVE=1 go test -run TestInteractive -v .
func TestInteractive(t *testing.T) {
	if os.Getenv("AUTHORIZATION_INTERACTIVE") != "1" {
		t.Skip("set AUTHORIZATION_INTERACTIVE=1 to show the authorisation dialog")
	}
	r, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Free()
	if err := r.AcquireAdmin(); err != nil {
		t.Fatal(err)
	}
	p, err := r.Run("/usr/bin/id", "-u")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	out, err := io.ReadAll(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) != "0" {
		t.Fatalf("id -u = %q, want 0", out)
	}
}
