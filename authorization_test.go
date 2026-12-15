// Copyright (c) 2026, the go-macos authors. All rights reserved.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file.

package authorization

import (
	"errors"
	"strings"
	"testing"
)

func TestStatusErr(t *testing.T) {
	if err := statusErr("x", 0); err != nil {
		t.Fatalf("0: %v", err)
	}
	if err := statusErr("x", -60006); !errors.Is(err, ErrCanceled) {
		t.Fatalf("canceled: %v", err)
	}
	if err := statusErr("x", -60005); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied: %v", err)
	}
	err := statusErr("AuthorizationCreate", -60001)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != -60001 || !strings.Contains(err.Error(), "-60001") {
		t.Fatalf("status error: %v", err)
	}
}

func TestCheckRun(t *testing.T) {
	cases := []struct {
		tool string
		args []string
		ok   bool
	}{
		{"/usr/bin/id", []string{"-u"}, true},
		{"/usr/bin/id", nil, true},
		{"id", nil, false},
		{"", nil, false},
		{"./id", nil, false},
		{"/usr/bin/i\x00d", nil, false},
		{"/usr/bin/id", []string{"a\x00b"}, false},
	}
	for _, c := range cases {
		err := checkRun(c.tool, c.args)
		if (err == nil) != c.ok {
			t.Errorf("checkRun(%q, %q) = %v, want ok=%v", c.tool, c.args, err, c.ok)
		}
	}
}
